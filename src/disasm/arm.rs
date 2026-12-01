//! 32-bit arm (A32) decoding, as far as the scanners need it. Go emits A32
//! only, little-endian, and loads an address or a wide constant from a
//! literal pool after the function's code (`MOVW 0x130(R15), R0`); with
//! `GOARM=7` a 16-bit constant is a `MOVW` immediate. An instruction that
//! runs on a condition is modelled as one that may or may not write.

use super::risc::{sign_extend, Insn, Kind, Mem, Part, Src};

const SP: u8 = 13;
const LR: u8 = 14;
const PC: u8 = 15;

/// Decodes the instruction word `w` at `pc`.
pub(crate) fn decode(w: u32, pc: u64) -> Insn {
    let (kind, imm_bits) = kind(w, pc);
    Insn {
        len: 4,
        kind,
        bits: w as u64,
        imm_bits: imm_bits as u64,
    }
}

/// The literal-pool word a PC-relative load reads: its address and size.
pub(crate) fn pool_ref(w: u32, pc: u64) -> Option<(u64, u64)> {
    let cond = w >> 28;
    if cond == 0xf || (w >> 16) & 15 != PC as u32 {
        return None;
    }
    let up = w & (1 << 23) != 0;
    let at = |offset: u32| {
        let base = pc.wrapping_add(8);
        let addr = if up {
            base.wrapping_add(offset as u64)
        } else {
            base.wrapping_sub(offset as u64)
        };
        addr & 0xffff_ffff
    };
    // LDR and LDRB (immediate).
    if w & 0x0e10_0000 == 0x0410_0000 {
        let size = if w & (1 << 22) != 0 { 1 } else { 4 };
        return Some((at(w & 0xfff), size));
    }
    // LDRH, LDRSB, LDRSH and LDRD (immediate).
    if w & 0x0e40_0090 == 0x0040_0090 && (w >> 5) & 3 != 0 {
        let load = w & (1 << 20) != 0;
        let size = match ((w >> 5) & 3, load) {
            (1, true) | (3, true) => 2,
            (2, true) => 1,
            (2, false) => 8,
            _ => return None,
        };
        return Some((at(((w >> 4) & 0xf0) | (w & 15)), size));
    }
    // VLDR.
    if w & 0x0f30_0e00 == 0x0d10_0a00 {
        let size = if w & (1 << 8) != 0 { 8 } else { 4 };
        return Some((at((w & 0xff) * 4), size));
    }
    None
}

fn bit(r: u32) -> u32 {
    1 << (r & 15)
}

fn other(writes: u32, mem: Mem) -> Kind {
    Kind::Other { writes, mem }
}

/// The kind of `w` and the bits of its immediate.
fn kind(w: u32, pc: u64) -> (Kind, u32) {
    let cond = w >> 28;
    let always = cond == 0xe;
    let rn = (w >> 16) & 15;
    let rd = (w >> 12) & 15;
    let rm = w & 15;
    if cond == 0xf {
        // Unconditional space: barriers, preloads, and BLX to Thumb, which
        // Go does not emit.
        return (other(0, Mem::None), 0);
    }
    // B and BL.
    if w & 0x0e00_0000 == 0x0a00_0000 {
        let offset = sign_extend(((w & 0x00ff_ffff) << 2) as u64, 26);
        let target = Some(pc.wrapping_add(8).wrapping_add(offset) & 0xffff_ffff);
        let kind = if w & (1 << 24) != 0 {
            Kind::Call { target }
        } else {
            Kind::Jump {
                target,
                conditional: !always,
            }
        };
        return (kind, 0x00ff_ffff);
    }
    // BX and BLX (register).
    if w & 0x0fff_fff0 == 0x012f_ff10 {
        let kind = match (rm as u8, always) {
            (LR, true) => Kind::Ret,
            (_, conditional) => Kind::Jump {
                target: None,
                conditional: !conditional,
            },
        };
        return (kind, 0);
    }
    if w & 0x0fff_fff0 == 0x012f_ff30 {
        return (Kind::Call { target: None }, 0);
    }
    match (w >> 25) & 7 {
        0b000 | 0b001 => data_processing(w, pc, always),
        0b010 | 0b011 => {
            if w & (1 << 25) != 0 && w & (1 << 4) != 0 {
                // Media instructions, SDIV and UDIV among them: the
                // destination is in either field.
                return (other(bit(rn) | bit(rd), Mem::None), 0);
            }
            load_store(w, pc, always)
        }
        0b100 => {
            let load = w & (1 << 20) != 0;
            let writeback = if w & (1 << 21) != 0 { bit(rn) } else { 0 };
            let list = w & 0xffff;
            if load && list & (1 << PC) != 0 {
                let kind = if rn == SP as u32 && always {
                    Kind::Ret
                } else {
                    Kind::Jump {
                        target: None,
                        conditional: !always,
                    }
                };
                return (kind, 0);
            }
            if load {
                (other(list | writeback, Mem::None), 0)
            } else {
                (other(writeback, Mem::Base(rn as u8)), 0)
            }
        }
        0b110 => {
            // Coprocessor loads and stores (VLDR, VSTR, VPUSH, VLDM), and
            // the two-register moves.
            if w & 0x0fe0_0000 == 0x0c40_0000 {
                let writes = if w & (1 << 20) != 0 {
                    bit(rd) | bit(rn)
                } else {
                    0
                };
                return (other(writes, Mem::None), 0);
            }
            let load = w & (1 << 20) != 0;
            let writeback = if w & (1 << 21) != 0 { bit(rn) } else { 0 };
            let offset = ((w & 0xff) * 4) as i64;
            let offset = if w & (1 << 23) != 0 { offset } else { -offset };
            // VLDR and VSTR: P set, W clear, a VFP register.
            let single = w & 0x0f20_0e00 == 0x0d00_0a00 && always;
            if load {
                if single && rn != PC as u32 {
                    let kind = Kind::LoadFp {
                        base: rn as u8,
                        offset,
                        writeback: false,
                    };
                    return (kind, 0xff);
                }
                (other(writeback, Mem::None), 0xff)
            } else {
                if single {
                    let width = if w & (1 << 8) != 0 { 8 } else { 4 };
                    let kind = Kind::Store {
                        base: rn as u8,
                        offset,
                        src: Src::Unknown,
                        width,
                        writeback: false,
                    };
                    return (kind, 0xff);
                }
                (other(writeback, Mem::Base(rn as u8)), 0xff)
            }
        }
        _ => {
            if w & 0x0f00_0000 == 0x0f00_0000 {
                // SVC: the kernel may change anything.
                return (other(0xffff & !bit(SP as u32), Mem::Unknown), 0);
            }
            // MRC and VMOV to a core register write Rt; with Rt 15 they
            // set the flags.
            if w & 0x0f10_0010 == 0x0e10_0010 && rd != PC as u32 {
                return (other(bit(rd), Mem::None), 0);
            }
            (other(0, Mem::None), 0)
        }
    }
}

fn data_processing(w: u32, pc: u64, always: bool) -> (Kind, u32) {
    let rn = (w >> 16) & 15;
    let rd = (w >> 12) & 15;
    let immediate = w & (1 << 25) != 0;
    // Multiplies, swaps, exclusives and the halfword and doubleword loads
    // and stores share bits 7 and 4 set.
    if !immediate && w & 0x90 == 0x90 {
        if (w >> 5) & 3 == 0 {
            // Multiply (Rd in 19:16, RdLo in 15:12) or swap/exclusive.
            let mem = if w & (1 << 24) != 0 && w & (1 << 20) == 0 {
                Mem::Base(rn as u8)
            } else {
                Mem::None
            };
            return (other(bit(rn) | bit(rd), mem), 0);
        }
        return halfword_load_store(w, always);
    }
    let opcode = (w >> 21) & 15;
    let sets_flags = w & (1 << 20) != 0;
    // TST, TEQ, CMP, CMN; without S this space holds MOVW, MOVT, MRS, MSR,
    // CLZ and the saturating adds.
    if (8..=11).contains(&opcode) && !sets_flags {
        if immediate && opcode == 8 {
            let imm = ((w >> 4) & 0xf000) | (w & 0xfff);
            let kind = if always {
                Kind::Const {
                    dst: rd as u8,
                    value: imm as u64,
                    part: Part::Number,
                }
            } else {
                other(bit(rd), Mem::None)
            };
            return (kind, 0x000f_0fff);
        }
        if immediate && opcode == 10 {
            let imm = ((w >> 4) & 0xf000) | (w & 0xfff);
            let kind = if always {
                Kind::MovTop {
                    dst: rd as u8,
                    imm: imm as u64,
                }
            } else {
                other(bit(rd), Mem::None)
            };
            return (kind, 0x000f_0fff);
        }
        if immediate {
            // MSR (immediate) and hints.
            return (other(0, Mem::None), 0);
        }
        return (other(bit(rd), Mem::None), 0);
    }
    if (8..=11).contains(&opcode) {
        let imm_bits = if immediate { 0xfff } else { 0 };
        return (other(0, Mem::None), imm_bits);
    }
    if rd == PC as u32 {
        // A data-processing write to PC: `MOVW R14, R15` returns.
        let ret = !immediate && opcode == 13 && w & 0xff0 == 0 && w & 15 == LR as u32;
        let kind = if ret && always {
            Kind::Ret
        } else {
            Kind::Jump {
                target: None,
                conditional: !always,
            }
        };
        return (kind, 0);
    }
    if !always {
        return (other(bit(rd), Mem::None), if immediate { 0xfff } else { 0 });
    }
    let dst = rd as u8;
    if immediate {
        let rotate = ((w >> 8) & 15) * 2;
        let imm = (w & 0xff).rotate_right(rotate) as u64;
        let pc_value = pc.wrapping_add(8);
        let kind = match opcode {
            13 => Kind::Const {
                dst,
                value: imm,
                part: Part::Number,
            },
            15 => Kind::Const {
                dst,
                value: !imm & 0xffff_ffff,
                part: Part::Number,
            },
            4 if rn == PC as u32 => Kind::Const {
                dst,
                value: pc_value.wrapping_add(imm) & 0xffff_ffff,
                part: Part::Address,
            },
            2 if rn == PC as u32 => Kind::Const {
                dst,
                value: pc_value.wrapping_sub(imm) & 0xffff_ffff,
                part: Part::Address,
            },
            4 => Kind::AddImm {
                dst,
                src: rn as u8,
                imm,
                w32: false,
            },
            2 => Kind::AddImm {
                dst,
                src: rn as u8,
                imm: imm.wrapping_neg(),
                w32: false,
            },
            12 => Kind::OrImm {
                dst,
                src: rn as u8,
                imm,
            },
            _ => other(bit(rd), Mem::None),
        };
        return (kind, 0xfff);
    }
    // MOV Rd, Rm with no shift.
    if opcode == 13 && w & 0xff0 == 0 {
        return (
            Kind::Mov {
                dst,
                src: (w & 15) as u8,
            },
            0,
        );
    }
    (other(bit(rd), Mem::None), 0)
}

/// LDR, STR, LDRB and STRB.
fn load_store(w: u32, pc: u64, always: bool) -> (Kind, u32) {
    let rn = (w >> 16) & 15;
    let rt = (w >> 12) & 15;
    let pre = w & (1 << 24) != 0;
    let up = w & (1 << 23) != 0;
    let byte = w & (1 << 22) != 0;
    let writeback = !pre || w & (1 << 21) != 0;
    let load = w & (1 << 20) != 0;
    let register_offset = w & (1 << 25) != 0;
    let wb_bits = if writeback { bit(rn) } else { 0 };
    if load && rt == PC as u32 {
        let kind = if rn == SP as u32 && always {
            Kind::Ret
        } else {
            Kind::Jump {
                target: None,
                conditional: !always,
            }
        };
        return (kind, 0);
    }
    let imm_bits = if register_offset { 0 } else { 0xfff };
    if register_offset || !always {
        let kind = if load {
            other(bit(rt) | wb_bits, Mem::None)
        } else {
            other(wb_bits, Mem::Base(rn as u8))
        };
        return (kind, imm_bits);
    }
    let imm = (w & 0xfff) as i64;
    let offset = if up { imm } else { -imm };
    let width = if byte { 1 } else { 4 };
    if load && rn == PC as u32 {
        let (addr, _) = pool_ref(w, pc).unwrap_or((0, 0));
        return (
            Kind::LoadAt {
                dst: rt as u8,
                addr,
                width,
            },
            imm_bits,
        );
    }
    let effective = if pre { offset } else { 0 };
    let kind = if load {
        Kind::Load {
            dst: rt as u8,
            base: rn as u8,
            offset: effective,
            width,
            writeback,
        }
    } else {
        Kind::Store {
            base: rn as u8,
            offset: effective,
            src: Src::Reg(rt as u8),
            width,
            writeback,
        }
    };
    (kind, imm_bits)
}

/// LDRH, STRH, LDRSB, LDRSH, LDRD and STRD.
fn halfword_load_store(w: u32, always: bool) -> (Kind, u32) {
    let rn = (w >> 16) & 15;
    let rt = (w >> 12) & 15;
    let pre = w & (1 << 24) != 0;
    let up = w & (1 << 23) != 0;
    let immediate = w & (1 << 22) != 0;
    let writeback = !pre || w & (1 << 21) != 0;
    let load = w & (1 << 20) != 0;
    let op = (w >> 5) & 3;
    let wb_bits = if writeback { bit(rn) } else { 0 };
    let imm_bits = if immediate { 0xf0f } else { 0 };
    // LDRD (op 2 without L) loads two registers, STRD (op 3 without L)
    // stores two.
    let (loads, pair) = match (op, load) {
        (2, false) => (true, true),
        (3, false) => (false, true),
        (_, l) => (l, false),
    };
    if loads {
        let mut writes = bit(rt) | wb_bits;
        if pair {
            writes |= bit(rt + 1);
        }
        return (other(writes, Mem::None), imm_bits);
    }
    if !immediate || !always || pair {
        return (other(wb_bits, Mem::Base(rn as u8)), imm_bits);
    }
    let imm = (((w >> 4) & 0xf0) | (w & 15)) as i64;
    let offset = if up { imm } else { -imm };
    let kind = Kind::Store {
        base: rn as u8,
        offset: if pre { offset } else { 0 },
        src: Src::Reg(rt as u8),
        width: 2,
        writeback,
    };
    (kind, imm_bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind_of(w: u32, pc: u64) -> Kind {
        decode(w, pc).kind
    }

    #[test]
    fn go_arm_forms_decode() {
        // From a Go 1.26 linux/arm build of testdata/strlits.go.
        // MOVW 0x130(R15), R0 at 0xc41d4: the pool word at 0xc430c.
        assert_eq!(
            kind_of(0xe59f_0130, 0xc41d4),
            Kind::LoadAt {
                dst: 0,
                addr: 0xc430c,
                width: 4
            }
        );
        // MOVW R0, 0x4(R13).
        assert_eq!(
            kind_of(0xe58d_0004, 0),
            Kind::Store {
                base: SP,
                offset: 4,
                src: Src::Reg(0),
                width: 4,
                writeback: false
            }
        );
        // MOVW.W R14, -0x2c(R13): the prologue's pre-indexed store.
        assert_eq!(
            kind_of(0xe52d_e02c, 0),
            Kind::Store {
                base: SP,
                offset: -0x2c,
                src: Src::Reg(LR),
                width: 4,
                writeback: true
            }
        );
        // BL runtime.newobject(SB) at 0xc41dc.
        assert_eq!(
            kind_of(0xebfd_afa7, 0xc41dc),
            Kind::Call {
                target: Some(0xc41dc + 8 - 0x94164)
            }
        );
        // MOVW $28, R1; MOVW $443, R1 (MOVW imm16).
        assert_eq!(
            kind_of(0xe3a0_101c, 0),
            Kind::Const {
                dst: 1,
                value: 28,
                part: Part::Number
            }
        );
        assert_eq!(
            kind_of(0xe300_11bb, 0),
            Kind::Const {
                dst: 1,
                value: 443,
                part: Part::Number
            }
        );
        // RET #44 is LDR PC, [SP], #44.
        assert_eq!(kind_of(0xe49d_f02c, 0), Kind::Ret);
        // B.EQ is conditional, B.LS too.
        assert_eq!(
            kind_of(0x0a00_0003, 0xc4258),
            Kind::Jump {
                target: Some(0xc426c),
                conditional: true
            }
        );
    }

    #[test]
    fn conditional_writes_are_not_values() {
        // MOVW.EQ $1, R0.
        assert_eq!(
            kind_of(0x03a0_0001, 0),
            Kind::Other {
                writes: 1,
                mem: Mem::None
            }
        );
    }
}

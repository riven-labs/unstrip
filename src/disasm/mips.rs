//! MIPS decoding (mips, mipsle, mips64, mips64le), as far as the scanners
//! need it. Go builds an address with `LUI` and `ADDIU`, on mips64 with
//! `LUI`, `DADDU` of REGSB (R28, which holds the high half of the PC) and
//! `DADDIU`; a wide constant with `LUI` and `ORI`; and fills every branch
//! delay slot with a `NOP` in compiled code. [`super::risc::decode_function`] moves the delay slot before the
//! branch for assembly that fills it.

use super::risc::{sign_extend, Insn, Kind, Mem, Part, Src};

const RA: u32 = 31;
/// REGSB on mips64.
const SB: u32 = 28;

/// Decodes the instruction word `w` at `pc`; `wide` for mips64.
pub(crate) fn decode(w: u32, pc: u64, wide: bool) -> Insn {
    let (kind, imm_bits) = kind(w, pc, wide);
    Insn {
        len: 4,
        kind,
        bits: w as u64,
        imm_bits: imm_bits as u64,
    }
}

fn bit(r: u32) -> u32 {
    // R0 always reads zero; writing it does nothing.
    if r == 0 {
        0
    } else {
        1 << r
    }
}

fn other(writes: u32, mem: Mem) -> Kind {
    Kind::Other { writes, mem }
}

fn kind(w: u32, pc: u64, wide: bool) -> (Kind, u32) {
    let op = w >> 26;
    let rs = (w >> 21) & 31;
    let rt = (w >> 16) & 31;
    let rd = (w >> 11) & 31;
    let imm = (w & 0xffff) as u64;
    let simm = sign_extend(imm, 16);
    let branch_target = pc.wrapping_add(4).wrapping_add(simm << 2);
    let narrow = |v: u64| if wide { v } else { v & 0xffff_ffff };
    let reg = |r: u32| r as u8;
    let src = |r: u32| if r == 0 { Src::Zero } else { Src::Reg(r as u8) };
    match op {
        0 => (special(w, pc, wide, rs, rt, rd), 0),
        // REGIMM: BLTZ, BGEZ, BLTZAL, BGEZAL (BAL with R0).
        1 => {
            let kind = match rt {
                0x10 | 0x11 => Kind::Call {
                    target: Some(narrow(branch_target)),
                },
                0..=3 => Kind::Jump {
                    target: Some(narrow(branch_target)),
                    conditional: !(rt == 1 && rs == 0),
                },
                _ => other(0, Mem::None),
            };
            (kind, 0xffff)
        }
        2 | 3 => {
            let region = pc.wrapping_add(4) & !0x0fff_ffff;
            let target = Some(narrow(region | (((w & 0x03ff_ffff) as u64) << 2)));
            let kind = if op == 3 {
                Kind::Call { target }
            } else {
                Kind::Jump {
                    target,
                    conditional: false,
                }
            };
            (kind, 0x03ff_ffff)
        }
        // BEQ, BNE, BLEZ, BGTZ and their branch-likely forms.
        4..=7 | 0x14..=0x17 => {
            let always = (op == 4 || op == 0x14) && rs == rt;
            let kind = Kind::Jump {
                target: Some(narrow(branch_target)),
                conditional: !always,
            };
            (kind, 0xffff)
        }
        // ADDI, ADDIU, DADDI, DADDIU.
        8 | 9 | 0x18 | 0x19 => {
            let w32 = op < 0x18;
            let kind = match (rt, rs) {
                (0, _) => other(0, Mem::None),
                (_, 0) => Kind::Const {
                    dst: reg(rt),
                    value: narrow(simm),
                    part: Part::Number,
                },
                _ => Kind::AddImm {
                    dst: reg(rt),
                    src: reg(rs),
                    imm: simm,
                    w32: w32 && wide,
                },
            };
            (kind, 0xffff)
        }
        // ORI.
        0x0d => {
            let kind = match (rt, rs) {
                (0, _) => other(0, Mem::None),
                (_, 0) => Kind::Const {
                    dst: reg(rt),
                    value: imm,
                    part: Part::Number,
                },
                _ => Kind::OrImm {
                    dst: reg(rt),
                    src: reg(rs),
                    imm,
                },
            };
            (kind, 0xffff)
        }
        // LUI.
        0x0f => {
            let kind = match rt {
                0 => other(0, Mem::None),
                _ => Kind::Const {
                    dst: reg(rt),
                    value: narrow(sign_extend(imm << 16, 32)),
                    part: Part::Upper,
                },
            };
            (kind, 0xffff)
        }
        // SLTI, SLTIU, ANDI, XORI.
        0x0a | 0x0b | 0x0c | 0x0e => (other(bit(rt), Mem::None), 0xffff),
        // Coprocessor moves to a general register (MFC0, MFC1, DMFC1, CFC1,
        // MFHC1), and BC1T/BC1F.
        0x10..=0x13 => {
            if op == 0x11 && rs == 8 {
                let kind = Kind::Jump {
                    target: Some(narrow(branch_target)),
                    conditional: true,
                };
                return (kind, 0xffff);
            }
            let writes = if rs < 4 { bit(rt) } else { 0 };
            (other(writes, Mem::None), 0)
        }
        // SPECIAL2 (MUL, CLZ) and SPECIAL3 (EXT, INS, RDHWR, SEB, SEH).
        0x1c | 0x1f => (other(bit(rt) | bit(rd), Mem::None), 0),
        // Loads: LB, LH, LW, LBU, LHU, LWU, LD, LL, LLD.
        0x20 | 0x21 | 0x23 | 0x24 | 0x25 | 0x27 | 0x37 | 0x30 | 0x34 => {
            if rt == 0 {
                return (other(0, Mem::None), 0xffff);
            }
            let width = match op {
                0x20 | 0x24 => 1,
                0x21 | 0x25 => 2,
                0x23 | 0x27 | 0x30 => 4,
                _ => 8,
            };
            let kind = Kind::Load {
                dst: reg(rt),
                base: reg(rs),
                offset: simm as i64,
                width,
                writeback: false,
            };
            (kind, 0xffff)
        }
        // LWL, LWR, LDL, LDR.
        0x22 | 0x26 | 0x1a | 0x1b => (other(bit(rt), Mem::None), 0xffff),
        // Stores: SB, SH, SW, SD; SWC1 and SDC1 store a float register.
        0x28 | 0x29 | 0x2b | 0x3f | 0x39 | 0x3d => {
            let (width, value) = match op {
                0x28 => (1, src(rt)),
                0x29 => (2, src(rt)),
                0x2b => (4, src(rt)),
                0x3f => (8, src(rt)),
                0x39 => (4, Src::Unknown),
                _ => (8, Src::Unknown),
            };
            let kind = Kind::Store {
                base: reg(rs),
                offset: simm as i64,
                src: value,
                width,
                writeback: false,
            };
            (kind, 0xffff)
        }
        // SWL, SWR, SDL, SDR.
        0x2a | 0x2e | 0x2c | 0x2d => (other(0, Mem::Base(reg(rs))), 0xffff),
        // SC and SCD write their status to rt.
        0x38 | 0x3c => (other(bit(rt), Mem::Base(reg(rs))), 0xffff),
        // LWC1, LDC1.
        0x31 | 0x35 => {
            let kind = Kind::LoadFp {
                base: reg(rs),
                offset: simm as i64,
                writeback: false,
            };
            (kind, 0xffff)
        }
        // PREF, CACHE.
        0x33 | 0x2f => (other(0, Mem::None), 0xffff),
        _ => (other(bit(rt) | bit(rd), Mem::None), 0),
    }
}

/// The SPECIAL opcode space: register arithmetic, jumps through registers,
/// moves from HI and LO, system calls.
fn special(w: u32, pc: u64, wide: bool, rs: u32, rt: u32, rd: u32) -> Kind {
    let funct = w & 63;
    match funct {
        // DADDU of REGSB.
        0x2d if wide && rd != 0 && (rt == SB) != (rs == SB) => Kind::AddBase {
            dst: rd as u8,
            src: if rt == SB { rs as u8 } else { rt as u8 },
            base: pc & !0xffff_ffff,
        },
        // JR; `JMP (R31)` is RET.
        8 => {
            if rs == RA {
                Kind::Ret
            } else {
                Kind::Jump {
                    target: None,
                    conditional: false,
                }
            }
        }
        // JALR.
        9 => Kind::Call { target: None },
        // SYSCALL.
        0x0c => other(!(1 << 29), Mem::Unknown),
        // BREAK ends the path.
        0x0d => Kind::Ret,
        // SYNC, MTHI, MTLO, and the multiplies and divides that write only
        // HI and LO.
        0x0f | 0x11 | 0x13 | 0x18..=0x1f => other(0, Mem::None),
        // ADDU, DADDU and OR with R0: a move (`MOVW R1, R2`).
        0x21 | 0x2d | 0x25 if rd != 0 && (rs == 0 || rt == 0) => {
            let from = if rs == 0 { rt } else { rs };
            if from == 0 {
                Kind::Const {
                    dst: rd as u8,
                    value: 0,
                    part: Part::Number,
                }
            } else {
                Kind::Mov {
                    dst: rd as u8,
                    src: from as u8,
                }
            }
        }
        _ => other(bit(rd), Mem::None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_mips_forms_decode() {
        // LUI R1, 0x7; ADDIU R1, R1, -0x2ab0: MOVW $sym(SB), R1.
        assert_eq!(
            decode(0x3c01_0007, 0, false).kind,
            Kind::Const {
                dst: 1,
                value: 0x7_0000,
                part: Part::Upper
            }
        );
        assert_eq!(
            decode(0x2421_d550, 0, false).kind,
            Kind::AddImm {
                dst: 1,
                src: 1,
                imm: (-0x2ab0i64) as u64,
                w32: false
            }
        );
        // MOVW R1, 4(R29); MOVW $28, R2 (ADDIU R2, R0, 28); MOVW R0, 4(R29).
        assert_eq!(
            decode(0xafa1_0004, 0, false).kind,
            Kind::Store {
                base: 29,
                offset: 4,
                src: Src::Reg(1),
                width: 4,
                writeback: false
            }
        );
        assert_eq!(
            decode(0x2402_001c, 0, false).kind,
            Kind::Const {
                dst: 2,
                value: 28,
                part: Part::Number
            }
        );
        assert_eq!(
            decode(0xafa0_0004, 0, false).kind,
            Kind::Store {
                base: 29,
                offset: 4,
                src: Src::Zero,
                width: 4,
                writeback: false
            }
        );
        // JAL in the 256 MiB region of the PC; JR R31.
        assert_eq!(
            decode(0x0c01_0000, 0x0040_0000, false).kind,
            Kind::Call {
                target: Some(0x0004_0000)
            }
        );
        assert_eq!(decode(0x03e0_0008, 0, false).kind, Kind::Ret);
        // DADDU R28, R1, R1 on mips64 adds the static base.
        assert_eq!(
            decode(0x003c_082d, 0x1_2000_0000, true).kind,
            Kind::AddBase {
                dst: 1,
                src: 1,
                base: 0x1_0000_0000
            }
        );
        // LUI on mips64 sign-extends.
        assert_eq!(
            decode(0x3c01_8000, 0, true).kind,
            Kind::Const {
                dst: 1,
                value: 0xffff_ffff_8000_0000,
                part: Part::Upper
            }
        );
    }
}

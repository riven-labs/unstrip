//! ppc64 and ppc64le decoding, as far as the scanners need it. Go builds an
//! address with `ADDIS` from zero and `ADDI` (`MOVD $sym(SB), R3`), a wide
//! constant with `ADDIS` and `ORI`, and keeps R0 zero in compiled code. On
//! POWER10 (`GOPPC64=power10`) an address is one prefixed `PADDI` relative
//! to the PC, and an access one prefixed load or store.

use super::risc::{sign_extend, Insn, Kind, Mem, Part, Src};

/// Decodes the instruction at `pc` whose first word is `w`; `next` is the
/// word after it, which a prefixed instruction needs. None for a prefix
/// with no word after it.
pub(crate) fn decode(w: u32, next: Option<u32>, pc: u64) -> Option<Insn> {
    if w >> 26 == 1 {
        let suffix = next?;
        let kind = prefixed(w, suffix, pc);
        return Some(Insn {
            len: 8,
            kind,
            bits: ((w as u64) << 32) | suffix as u64,
            imm_bits: (0x3_ffffu64 << 32) | 0xffff,
        });
    }
    let (kind, imm_bits) = kind(w, pc);
    Some(Insn {
        len: 4,
        kind,
        bits: w as u64,
        imm_bits: imm_bits as u64,
    })
}

fn bit(r: u32) -> u32 {
    1 << (r & 31)
}

fn other(writes: u32, mem: Mem) -> Kind {
    Kind::Other { writes, mem }
}

/// The source of a store from register `r`: R0 is zero in Go code.
fn src(r: u32) -> Src {
    if r == 0 {
        Src::Zero
    } else {
        Src::Reg(r as u8)
    }
}

fn kind(w: u32, pc: u64) -> (Kind, u32) {
    let op = w >> 26;
    let rt = (w >> 21) & 31;
    let ra = (w >> 16) & 31;
    let uimm = (w & 0xffff) as u64;
    let simm = sign_extend(uimm, 16);
    let reg = |r: u32| r as u8;
    match op {
        // ADDI: LI from R0.
        14 => {
            let kind = if ra == 0 {
                Kind::Const {
                    dst: reg(rt),
                    value: simm,
                    part: Part::Number,
                }
            } else {
                Kind::AddImm {
                    dst: reg(rt),
                    src: reg(ra),
                    imm: simm,
                    w32: false,
                }
            };
            (kind, 0xffff)
        }
        // ADDIS: LIS from R0.
        15 => {
            let kind = if ra == 0 {
                Kind::Const {
                    dst: reg(rt),
                    value: simm << 16,
                    part: Part::Upper,
                }
            } else {
                Kind::AddImm {
                    dst: reg(rt),
                    src: reg(ra),
                    imm: simm << 16,
                    w32: false,
                }
            };
            (kind, 0xffff)
        }
        // ORI and ORIS write RA from RS; `ORI R0, R0, 0` is the NOP.
        24 | 25 => {
            let imm = if op == 25 { uimm << 16 } else { uimm };
            let kind = match (ra, rt) {
                (0, _) => other(0, Mem::None),
                (_, 0) => Kind::Const {
                    dst: reg(ra),
                    value: imm,
                    part: Part::Number,
                },
                _ => Kind::OrImm {
                    dst: reg(ra),
                    src: reg(rt),
                    imm,
                },
            };
            (kind, 0xffff)
        }
        // XORI, XORIS, ANDI., ANDIS., and the rotates write RA.
        26..=29 | 20 | 21 | 23 | 30 => (other(bit(ra), Mem::None), 0),
        // MULLI, SUBFIC, ADDIC, ADDIC. write RT.
        7 | 8 | 12 | 13 => (other(bit(rt), Mem::None), 0xffff),
        // CMPLI, CMPI, TWI, TDI.
        10 | 11 | 2 | 3 => (other(0, Mem::None), 0xffff),
        // BC: always when BO has both "ignore" bits. With LK (BCL 20,31,
        // which Go uses to read the PC) it writes only LR.
        16 => {
            let bo = rt;
            let offset = sign_extend((w & 0xfffc) as u64, 16);
            let base = if w & 2 != 0 { 0 } else { pc };
            let kind = if w & 1 != 0 {
                other(0, Mem::None)
            } else {
                Kind::Jump {
                    target: Some(base.wrapping_add(offset)),
                    conditional: bo & 0x14 != 0x14,
                }
            };
            (kind, 0xfffc)
        }
        // B and BL.
        18 => {
            let offset = sign_extend((w & 0x03ff_fffc) as u64, 26);
            let base = if w & 2 != 0 { 0 } else { pc };
            let target = Some(base.wrapping_add(offset));
            let kind = if w & 1 != 0 {
                Kind::Call { target }
            } else {
                Kind::Jump {
                    target,
                    conditional: false,
                }
            };
            (kind, 0x03ff_fffc)
        }
        // SC: the kernel may change anything.
        17 => (other(!bit(1), Mem::Unknown), 0),
        19 => {
            let xo = (w >> 1) & 0x3ff;
            let always = rt & 0x14 == 0x14;
            let link = w & 1 != 0;
            let kind = match xo {
                // BCLR: BLR returns.
                16 => match (always, link) {
                    (true, false) => Kind::Ret,
                    (_, true) => Kind::Call { target: None },
                    (false, false) => Kind::Jump {
                        target: None,
                        conditional: true,
                    },
                },
                // BCCTR: BCTRL calls through CTR, BCTR jumps.
                528 => match link {
                    true => Kind::Call { target: None },
                    false => Kind::Jump {
                        target: None,
                        conditional: !always,
                    },
                },
                _ => other(0, Mem::None),
            };
            (kind, 0)
        }
        31 => (x_form(w, rt, ra), 0),
        // LWZ, LWZU, LBZ, LBZU, LHZ, LHZU, LHA, LHAU.
        32..=35 | 40..=43 => {
            let width = match op {
                32 | 33 => 4,
                34 | 35 => 1,
                _ => 2,
            };
            (load(rt, ra, simm, width, op & 1 == 1), 0xffff)
        }
        // LD, LDU, LWA.
        58 => {
            let offset = sign_extend((w & 0xfffc) as u64, 16);
            let kind = match w & 3 {
                0 => load(rt, ra, offset, 8, false),
                1 => load(rt, ra, offset, 8, true),
                2 => load(rt, ra, offset, 4, false),
                _ => other(bit(rt), Mem::None),
            };
            (kind, 0xfffc)
        }
        // STW, STWU, STB, STBU, STH, STHU.
        36..=39 | 44 | 45 => {
            let width = match op {
                36 | 37 => 4,
                38 | 39 => 1,
                _ => 2,
            };
            (store(src(rt), ra, simm, width, op & 1 == 1), 0xffff)
        }
        // STD, STDU; STQ.
        62 => {
            let offset = sign_extend((w & 0xfffc) as u64, 16);
            let kind = match w & 3 {
                0 => store(src(rt), ra, offset, 8, false),
                1 => store(src(rt), ra, offset, 8, true),
                _ => other(0, Mem::Base(ra as u8)),
            };
            (kind, 0xfffc)
        }
        // LFS, LFSU, LFD, LFDU write a float register, and RA on update.
        48..=51 => {
            let kind = if ra == 0 {
                other(0, Mem::None)
            } else {
                Kind::LoadFp {
                    base: reg(ra),
                    offset: simm as i64,
                    writeback: op & 1 == 1,
                }
            };
            (kind, 0xffff)
        }
        // STFS, STFSU, STFD, STFDU.
        52..=55 => {
            let width = if op < 54 { 4 } else { 8 };
            (store(Src::Unknown, ra, simm, width, op & 1 == 1), 0xffff)
        }
        // LMW, LQ.
        46 => (other(u32::MAX << rt, Mem::None), 0xffff),
        56 => (other(bit(rt) | bit(rt + 1), Mem::None), 0xfff0),
        // STMW; the vector stores in opcode 61 (STXSD, STXV, STFDP).
        47 | 61 => (other(0, Mem::Base(ra as u8)), 0xfffc),
        // Vector and float loads in opcode 57; float and VSX arithmetic.
        57 | 59 | 60 | 63 => (other(0, Mem::None), 0),
        _ => (other(bit(rt) | bit(ra), Mem::None), 0),
    }
}

fn load(rt: u32, ra: u32, offset: u64, width: u8, update: bool) -> Kind {
    if ra == 0 {
        // RA 0 in a D-form access is the number zero, not R0.
        return other(bit(rt), Mem::None);
    }
    Kind::Load {
        dst: rt as u8,
        base: ra as u8,
        offset: offset as i64,
        width,
        writeback: update,
    }
}

fn store(src: Src, ra: u32, offset: u64, width: u8, update: bool) -> Kind {
    if ra == 0 {
        return other(0, Mem::Unknown);
    }
    Kind::Store {
        base: ra as u8,
        offset: offset as i64,
        src,
        width,
        writeback: update,
    }
}

/// Opcode 31: register arithmetic and logic, indexed loads and stores, and
/// the moves to and from special registers.
fn x_form(w: u32, rt: u32, ra: u32) -> Kind {
    let rb = (w >> 11) & 31;
    let xo = (w >> 1) & 0x3ff;
    // OR RA, RS, RS is MR.
    if xo == 444 && rt == rb {
        if ra == 0 {
            return other(0, Mem::None);
        }
        if rt == 0 {
            return Kind::Const {
                dst: ra as u8,
                value: 0,
                part: Part::Number,
            };
        }
        return Kind::Mov {
            dst: ra as u8,
            src: rt as u8,
        };
    }
    // Indexed and conditional stores, byte-reversed stores, vector stores,
    // and DCBZ, which zeroes a cache block.
    const STORES: [u32; 25] = [
        151, 183, 215, 247, 407, 439, 149, 181, 150, 214, 694, 726, 662, 918, 660, 663, 695, 727,
        759, 983, 231, 487, 972, 908, 1014,
    ];
    const UPDATE: [u32; 4] = [183, 247, 439, 181];
    if STORES.contains(&xo) {
        let writes = if UPDATE.contains(&xo) { bit(ra) } else { 0 };
        let mem = if ra == 0 {
            Mem::Unknown
        } else {
            Mem::Base(ra as u8)
        };
        return other(writes, mem);
    }
    // MTSPR (MTLR, MTCTR), compares, traps, cache hints, SYNC.
    if matches!(
        xo,
        467 | 0 | 32 | 4 | 68 | 54 | 86 | 278 | 598 | 854 | 246 | 470
    ) {
        return other(0, Mem::None);
    }
    // Everything else writes RT or RA, depending on the form.
    other(bit(rt) | bit(ra), Mem::None)
}

/// A prefixed POWER10 instruction: PADDI, and the loads and stores Go emits
/// with an offset relative to the PC (R set) or to a register.
fn prefixed(prefix: u32, suffix: u32, pc: u64) -> Kind {
    let kind = (prefix >> 24) & 3;
    let pc_relative = prefix & (1 << 20) != 0;
    let imm = sign_extend(
        (((prefix & 0x3_ffff) as u64) << 16) | (suffix & 0xffff) as u64,
        34,
    );
    let op = suffix >> 26;
    let rt = (suffix >> 21) & 31;
    let ra = (suffix >> 16) & 31;
    let addr = pc.wrapping_add(imm);
    // 8LS (kind 0) holds PLWA, PLD, PSTD and the vector forms; MLS (kind 2)
    // holds PADDI and the forms of the plain D-form loads and stores.
    let width = match (kind, op) {
        (2, 14) => {
            return match (pc_relative, ra) {
                (true, _) => Kind::Const {
                    dst: rt as u8,
                    value: addr,
                    part: Part::Address,
                },
                (false, 0) => Kind::Const {
                    dst: rt as u8,
                    value: imm,
                    part: Part::Number,
                },
                (false, _) => Kind::AddImm {
                    dst: rt as u8,
                    src: ra as u8,
                    imm,
                    w32: false,
                },
            };
        }
        (2, 32) | (2, 36) | (0, 41) => 4,
        (2, 34) | (2, 38) => 1,
        (2, 40) | (2, 42) | (2, 44) => 2,
        (0, 57) | (0, 61) => 8,
        // PLFS and PLFD (MLS); PLXSD, PLXSSP and PLXV (8LS): a float or
        // vector register.
        (2, 48) | (2, 50) | (0, 42) | (0, 43) | (0, 50) | (0, 51) => {
            return match (pc_relative, ra) {
                (true, _) => Kind::LoadFpAt { addr },
                (false, 0) => other(0, Mem::None),
                (false, _) => Kind::LoadFp {
                    base: ra as u8,
                    offset: imm as i64,
                    writeback: false,
                },
            };
        }
        // PSTFS and PSTFD (MLS); PSTXSD, PSTXSSP and PSTXV (8LS).
        (2, 52) | (2, 54) | (0, 46) | (0, 47) | (0, 54) | (0, 55) => {
            let width = match (kind, op) {
                (2, 52) | (0, 47) => 4,
                (0, 54) | (0, 55) => 16,
                _ => 8,
            };
            return match pc_relative {
                true => Kind::StoreAt { addr, width },
                false => store(Src::Unknown, ra, imm, width, false),
            };
        }
        _ => return other(bit(rt) | bit(ra), Mem::Base(ra as u8)),
    };
    let is_store = matches!((kind, op), (2, 36) | (2, 38) | (2, 44) | (0, 61));
    match (is_store, pc_relative) {
        (false, true) => Kind::LoadAt {
            dst: rt as u8,
            addr,
            width,
        },
        (true, true) => Kind::StoreAt { addr, width },
        (false, false) => load(rt, ra, imm, width, false),
        (true, false) => store(src(rt), ra, imm, width, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind_of(w: u32, pc: u64) -> Kind {
        decode(w, None, pc).expect("not prefixed").kind
    }

    #[test]
    fn go_ppc64_forms_decode() {
        // From a Go 1.26 linux/ppc64le build of testdata/strlits.go:
        // ADDIS $0,$15,R4; ADD R4,$-23673,R4 (MOVD $sym(SB), R4).
        assert_eq!(
            kind_of(0x3c80_000f, 0),
            Kind::Const {
                dst: 4,
                value: 0xf_0000,
                part: Part::Upper
            }
        );
        assert_eq!(
            kind_of(0x3884_a387, 0),
            Kind::AddImm {
                dst: 4,
                src: 4,
                imm: (-23673i64) as u64,
                w32: false
            }
        );
        // MOVD $28,R4; MOVD R4,8(R3); MOVDU R31,-96(R1).
        assert_eq!(
            kind_of(0x3880_001c, 0),
            Kind::Const {
                dst: 4,
                value: 28,
                part: Part::Number
            }
        );
        assert_eq!(
            kind_of(0xf883_0008, 0),
            Kind::Store {
                base: 3,
                offset: 8,
                src: Src::Reg(4),
                width: 8,
                writeback: false
            }
        );
        assert_eq!(
            kind_of(0xfbe1_ffa1, 0),
            Kind::Store {
                base: 1,
                offset: -96,
                src: Src::Reg(31),
                width: 8,
                writeback: true
            }
        );
        // CALL runtime.newobject(SB) at 0xbc250; BEQ; BLR.
        assert_eq!(
            kind_of(0x4bf7_0be1, 0xbc250),
            Kind::Call {
                target: Some(0xbc250 - 0x8f420)
            }
        );
        assert_eq!(
            kind_of(0x4182_0014, 0xbc2b4),
            Kind::Jump {
                target: Some(0xbc2c8),
                conditional: true
            }
        );
        assert_eq!(kind_of(0x4e80_0020, 0), Kind::Ret);
        // MOVD R3, R31 is OR R31, R3, R3.
        assert_eq!(kind_of(0x7c7f_1b78, 0), Kind::Mov { dst: 31, src: 3 });
    }

    #[test]
    fn paddi_relative_to_the_pc_is_an_address() {
        // PADDI R3, 0, 0x1234, 1 at 0x10000.
        let insn = decode(0x0610_0000, Some(0x3860_1234), 0x10000).expect("decodes");
        assert_eq!(insn.len, 8);
        assert_eq!(
            insn.kind,
            Kind::Const {
                dst: 3,
                value: 0x11234,
                part: Part::Address
            }
        );
    }
}

//! riscv64 decoding (RV64GC), as far as the scanners need it. Go builds an
//! address with `AUIPC` and `ADDI`, a wide constant with `LUI` and `ADDIW`,
//! and calls with `JAL`, or `AUIPC` and `JALR` when the target is out of
//! `JAL`'s reach. Go 1.26 emits compressed (two-byte) instructions too.

use super::risc::{sign_extend, Insn, Kind, Mem, Part, Src};

const RA: u32 = 1;
const SP: u32 = 2;

/// Decodes the 32-bit instruction `w` at `pc`. None for an opcode outside
/// RV64GCV, such as the zero padding after a function.
pub(crate) fn decode(w: u32, pc: u64) -> Option<Insn> {
    let (kind, imm_bits) = kind(w, pc)?;
    Some(Insn {
        len: 4,
        kind,
        bits: w as u64,
        imm_bits: imm_bits as u64,
    })
}

/// Decodes the compressed instruction `h` at `pc`. None for the all-zero
/// halfword, which is illegal.
pub(crate) fn decode_compressed(h: u16, pc: u64) -> Option<Insn> {
    let (kind, imm_bits) = compressed(h, pc)?;
    Some(Insn {
        len: 2,
        kind,
        bits: h as u64,
        imm_bits: imm_bits as u64,
    })
}

/// The `JALR` in `bits`, if it is one: `(rd, rs1, offset)`.
pub(crate) fn jalr(bits: u64) -> Option<(u32, u8, u64)> {
    let w = bits as u32;
    if bits > u32::MAX as u64 || w & 0x7f != 0x67 || (w >> 12) & 7 != 0 {
        return None;
    }
    let rd = (w >> 7) & 31;
    let rs1 = ((w >> 15) & 31) as u8;
    Some((rd, rs1, sign_extend((w >> 20) as u64, 12)))
}

fn bit(r: u32) -> u32 {
    // X0 reads zero; writing it does nothing.
    if r == 0 {
        0
    } else {
        1 << r
    }
}

fn other(writes: u32, mem: Mem) -> Kind {
    Kind::Other { writes, mem }
}

fn src(r: u32) -> Src {
    if r == 0 {
        Src::Zero
    } else {
        Src::Reg(r as u8)
    }
}

/// The kind of the 32-bit instruction `w` and the bits of its immediate.
fn kind(w: u32, pc: u64) -> Option<(Kind, u32)> {
    let rd = (w >> 7) & 31;
    let f3 = (w >> 12) & 7;
    let rs1 = (w >> 15) & 31;
    let rs2 = (w >> 20) & 31;
    let i_imm = sign_extend((w >> 20) as u64, 12);
    let s_imm = sign_extend((((w >> 25) << 5) | ((w >> 7) & 31)) as u64, 12);
    let reg = |r: u32| r as u8;
    Some(match w & 0x7f {
        // LUI and AUIPC.
        0x37 | 0x17 => {
            let upper = sign_extend((w & 0xffff_f000) as u64, 32);
            let kind = match (rd, w & 0x7f) {
                (0, _) => other(0, Mem::None),
                (_, 0x37) => Kind::Const {
                    dst: reg(rd),
                    value: upper,
                    part: Part::Upper,
                },
                _ => Kind::Const {
                    dst: reg(rd),
                    value: pc.wrapping_add(upper),
                    part: Part::PcUpper,
                },
            };
            (kind, 0xffff_f000)
        }
        // JAL: a call when it links (X1, or X5 for morestack).
        0x6f => {
            let imm = ((w >> 31) << 20)
                | (((w >> 12) & 0xff) << 12)
                | (((w >> 20) & 1) << 11)
                | (((w >> 21) & 0x3ff) << 1);
            let target = Some(pc.wrapping_add(sign_extend(imm as u64, 21)));
            let kind = if rd == 0 {
                Kind::Jump {
                    target,
                    conditional: false,
                }
            } else {
                Kind::Call { target }
            };
            (kind, 0xffff_f000)
        }
        // JALR.
        0x67 => {
            let kind = match (rd, rs1, i_imm) {
                (0, RA, 0) => Kind::Ret,
                (0, ..) => Kind::Jump {
                    target: None,
                    conditional: false,
                },
                _ => Kind::Call { target: None },
            };
            (kind, 0xfff0_0000)
        }
        // Conditional branches.
        0x63 => {
            let imm = ((w >> 31) << 12)
                | (((w >> 7) & 1) << 11)
                | (((w >> 25) & 0x3f) << 5)
                | (((w >> 8) & 0xf) << 1);
            let kind = Kind::Jump {
                target: Some(pc.wrapping_add(sign_extend(imm as u64, 13))),
                conditional: true,
            };
            (kind, 0xfe00_0f80)
        }
        // Loads.
        0x03 => {
            let width = match f3 {
                0 | 4 => 1,
                1 | 5 => 2,
                2 | 6 => 4,
                3 => 8,
                _ => return None,
            };
            let kind = if rd == 0 {
                other(0, Mem::None)
            } else {
                Kind::Load {
                    dst: reg(rd),
                    base: reg(rs1),
                    offset: i_imm as i64,
                    width,
                    writeback: false,
                }
            };
            (kind, 0xfff0_0000)
        }
        // Stores.
        0x23 => {
            let width = match f3 {
                0 => 1,
                1 => 2,
                2 => 4,
                3 => 8,
                _ => return None,
            };
            let kind = Kind::Store {
                base: reg(rs1),
                offset: s_imm as i64,
                src: src(rs2),
                width,
                writeback: false,
            };
            (kind, 0xfe00_0f80)
        }
        // ADDI (LI) and ORI; the other immediate forms write rd. `ADDI $0`
        // is MV, and also completes an address whose low bits are zero,
        // so it stays an add.
        0x13 => {
            let kind = match (f3, rd, rs1) {
                (_, 0, _) => other(0, Mem::None),
                (0 | 6, _, 0) => Kind::Const {
                    dst: reg(rd),
                    value: i_imm,
                    part: Part::Number,
                },
                (0, ..) => Kind::AddImm {
                    dst: reg(rd),
                    src: reg(rs1),
                    imm: i_imm,
                    w32: false,
                },
                (6, ..) => Kind::OrImm {
                    dst: reg(rd),
                    src: reg(rs1),
                    imm: i_imm,
                },
                _ => other(bit(rd), Mem::None),
            };
            (kind, 0xfff0_0000)
        }
        // ADDIW (SEXT.W); the 32-bit shifts write rd.
        0x1b => {
            let kind = match (f3, rd, rs1) {
                (_, 0, _) => other(0, Mem::None),
                (0, _, 0) => Kind::Const {
                    dst: reg(rd),
                    value: i_imm,
                    part: Part::Number,
                },
                (0, ..) => Kind::AddImm {
                    dst: reg(rd),
                    src: reg(rs1),
                    imm: i_imm,
                    w32: true,
                },
                _ => other(bit(rd), Mem::None),
            };
            (kind, 0xfff0_0000)
        }
        // Register arithmetic, and the float and vector operations that may
        // write an integer register (FMV.X.D, FCVT, FEQ, VSETVLI, VMV.X.S).
        0x33 | 0x3b | 0x53 | 0x57 => (other(bit(rd), Mem::None), 0),
        // FLW and FLD; vector loads write no integer register either.
        0x07 => {
            let kind = match f3 {
                2 | 3 => Kind::LoadFp {
                    base: reg(rs1),
                    offset: i_imm as i64,
                    writeback: false,
                },
                _ => other(0, Mem::None),
            };
            (kind, 0xfff0_0000)
        }
        // FSW, FSD; vector stores.
        0x27 => {
            let kind = match f3 {
                2 | 3 => Kind::Store {
                    base: reg(rs1),
                    offset: s_imm as i64,
                    src: Src::Unknown,
                    width: if f3 == 2 { 4 } else { 8 },
                    writeback: false,
                },
                _ => other(0, Mem::Base(reg(rs1))),
            };
            (kind, 0xfe00_0f80)
        }
        // Atomics.
        0x2f => (other(bit(rd), Mem::Base(reg(rs1))), 0),
        // Fused multiply-add on floats; FENCE.
        0x43 | 0x47 | 0x4b | 0x4f | 0x0f => (other(0, Mem::None), 0),
        // ECALL may change anything; EBREAK ends the path; the CSR
        // instructions write rd.
        0x73 => {
            let kind = match (f3, w >> 20) {
                (0, 1) => Kind::Ret,
                (0, _) => other(!bit(SP), Mem::Unknown),
                _ => other(bit(rd), Mem::None),
            };
            (kind, 0)
        }
        _ => return None,
    })
}

/// The kind of the compressed instruction `h` and the bits of its
/// immediate.
fn compressed(h: u16, pc: u64) -> Option<(Kind, u16)> {
    if h == 0 {
        return None;
    }
    let h32 = h as u32;
    let f3 = h32 >> 13;
    let b = |hi: u32, lo: u32| (h32 >> lo) & ((1 << (hi - lo + 1)) - 1);
    // The three-bit register fields name X8 to X15.
    let rd_low = b(4, 2) + 8;
    let rs1_low = b(9, 7) + 8;
    let rd = b(11, 7);
    let rs2 = b(6, 2);
    let reg = |r: u32| r as u8;
    // CI-format six-bit signed immediate.
    let ci = sign_extend(((b(12, 12) << 5) | b(6, 2)) as u64, 6);
    // Offsets of the word and doubleword loads and stores.
    let w_off = ((b(12, 10) << 3) | (b(6, 6) << 2) | (b(5, 5) << 6)) as i64;
    let d_off = ((b(12, 10) << 3) | (b(6, 5) << 6)) as i64;
    Some(match (h32 & 3, f3) {
        // C.ADDI4SPN: an address on the stack.
        (0, 0) => (other(bit(rd_low), Mem::None), 0x1fe0),
        // C.FLD.
        (0, 1) => {
            let kind = Kind::LoadFp {
                base: reg(rs1_low),
                offset: d_off,
                writeback: false,
            };
            (kind, 0x1c60)
        }
        // C.LW, C.LD.
        (0, 2) | (0, 3) => {
            let (offset, width) = if f3 == 2 { (w_off, 4) } else { (d_off, 8) };
            let kind = Kind::Load {
                dst: reg(rd_low),
                base: reg(rs1_low),
                offset,
                width,
                writeback: false,
            };
            (kind, 0x1c60)
        }
        // C.FSD, C.SW, C.SD.
        (0, 5..=7) => {
            let (offset, width, value) = match f3 {
                5 => (d_off, 8, Src::Unknown),
                6 => (w_off, 4, Src::Reg(reg(rd_low))),
                _ => (d_off, 8, Src::Reg(reg(rd_low))),
            };
            let kind = Kind::Store {
                base: reg(rs1_low),
                offset,
                src: value,
                width,
                writeback: false,
            };
            (kind, 0x1c60)
        }
        // The Zcb byte and halfword loads and stores.
        (0, 4) => (other(bit(rd_low), Mem::Base(reg(rs1_low))), 0),
        // C.ADDI (C.NOP with rd 0).
        (1, 0) => {
            let kind = match rd {
                0 => other(0, Mem::None),
                _ => Kind::AddImm {
                    dst: reg(rd),
                    src: reg(rd),
                    imm: ci,
                    w32: false,
                },
            };
            (kind, 0x107c)
        }
        // C.ADDIW.
        (1, 1) => {
            let kind = match rd {
                0 => other(0, Mem::None),
                _ => Kind::AddImm {
                    dst: reg(rd),
                    src: reg(rd),
                    imm: ci,
                    w32: true,
                },
            };
            (kind, 0x107c)
        }
        // C.LI.
        (1, 2) => {
            let kind = match rd {
                0 => other(0, Mem::None),
                _ => Kind::Const {
                    dst: reg(rd),
                    value: ci,
                    part: Part::Number,
                },
            };
            (kind, 0x107c)
        }
        // C.ADDI16SP moves the stack pointer; C.LUI.
        (1, 3) => {
            let kind = match rd {
                0 => other(0, Mem::None),
                SP => other(bit(SP), Mem::None),
                _ => Kind::Const {
                    dst: reg(rd),
                    value: ci << 12,
                    part: Part::Upper,
                },
            };
            (kind, 0x107c)
        }
        // C.SRLI, C.SRAI, C.ANDI, C.SUB, C.XOR, C.OR, C.AND, C.SUBW, C.ADDW.
        (1, 4) => (other(bit(rs1_low), Mem::None), 0x107c),
        // C.J.
        (1, 5) => {
            let imm = (b(12, 12) << 11)
                | (b(11, 11) << 4)
                | (b(10, 9) << 8)
                | (b(8, 8) << 10)
                | (b(7, 7) << 6)
                | (b(6, 6) << 7)
                | (b(5, 3) << 1)
                | (b(2, 2) << 5);
            let kind = Kind::Jump {
                target: Some(pc.wrapping_add(sign_extend(imm as u64, 12))),
                conditional: false,
            };
            (kind, 0x1ffc)
        }
        // C.BEQZ, C.BNEZ.
        (1, 6) | (1, 7) => {
            let imm = (b(12, 12) << 8)
                | (b(11, 10) << 3)
                | (b(6, 5) << 6)
                | (b(4, 3) << 1)
                | (b(2, 2) << 5);
            let kind = Kind::Jump {
                target: Some(pc.wrapping_add(sign_extend(imm as u64, 9))),
                conditional: true,
            };
            (kind, 0x1c7c)
        }
        // C.SLLI.
        (2, 0) => (other(bit(rd), Mem::None), 0x107c),
        // C.FLDSP.
        (2, 1) => {
            let offset = (b(12, 12) << 5) | (b(6, 5) << 3) | (b(4, 2) << 6);
            let kind = Kind::LoadFp {
                base: SP as u8,
                offset: offset as i64,
                writeback: false,
            };
            (kind, 0x107c)
        }
        // C.LWSP, C.LDSP.
        (2, 2) | (2, 3) => {
            let (offset, width) = if f3 == 2 {
                ((b(12, 12) << 5) | (b(6, 4) << 2) | (b(3, 2) << 6), 4)
            } else {
                ((b(12, 12) << 5) | (b(6, 5) << 3) | (b(4, 2) << 6), 8)
            };
            let kind = match rd {
                0 => other(0, Mem::None),
                _ => Kind::Load {
                    dst: reg(rd),
                    base: SP as u8,
                    offset: offset as i64,
                    width,
                    writeback: false,
                },
            };
            (kind, 0x107c)
        }
        // C.JR (RET with X1), C.MV, C.EBREAK, C.JALR, C.ADD.
        (2, 4) => {
            let kind = match (b(12, 12), rd, rs2) {
                (0, RA, 0) => Kind::Ret,
                (0, _, 0) => Kind::Jump {
                    target: None,
                    conditional: false,
                },
                (0, 0, _) => other(0, Mem::None),
                (0, ..) => Kind::Mov {
                    dst: reg(rd),
                    src: reg(rs2),
                },
                (_, 0, 0) => Kind::Ret,
                (_, _, 0) => Kind::Call { target: None },
                _ => other(bit(rd), Mem::None),
            };
            (kind, 0)
        }
        // C.FSDSP, C.SWSP, C.SDSP.
        (2, 5..=7) => {
            let (offset, width, value) = match f3 {
                5 => ((b(12, 10) << 3) | (b(9, 7) << 6), 8, Src::Unknown),
                6 => ((b(12, 9) << 2) | (b(8, 7) << 6), 4, src(rs2)),
                _ => ((b(12, 10) << 3) | (b(9, 7) << 6), 8, src(rs2)),
            };
            let kind = Kind::Store {
                base: SP as u8,
                offset: offset as i64,
                src: value,
                width,
                writeback: false,
            };
            (kind, 0x1f80)
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn half(h: u16) -> Kind {
        decode_compressed(h, 0).expect("decodes").kind
    }

    #[test]
    fn go_riscv64_compressed_forms_decode() {
        // From a Go 1.26 linux/riscv64 build of testdata/strlits.go.
        // MOV X10, 8(X2) (C.SDSP); MOV 8(X2), X10 (C.LDSP).
        assert_eq!(
            half(0xe42a),
            Kind::Store {
                base: 2,
                offset: 8,
                src: Src::Reg(10),
                width: 8,
                writeback: false
            }
        );
        assert_eq!(
            half(0x6522),
            Kind::Load {
                dst: 10,
                base: 2,
                offset: 8,
                width: 8,
                writeback: false
            }
        );
        // ADDI $28, X0, X5 (C.LI); MOV X0, X10 (C.LI 0); MOV 80(X2), X13.
        assert_eq!(
            half(0x42f1),
            Kind::Const {
                dst: 5,
                value: 28,
                part: Part::Number
            }
        );
        assert_eq!(
            half(0x4501),
            Kind::Const {
                dst: 10,
                value: 0,
                part: Part::Number
            }
        );
        assert_eq!(
            half(0x66c6),
            Kind::Load {
                dst: 13,
                base: 2,
                offset: 80,
                width: 8,
                writeback: false
            }
        );
        assert_eq!(half(0x8082), Kind::Ret);
    }

    #[test]
    fn go_riscv64_forms_decode() {
        // AUIPC $42, X10 at 0x90476; ADDI $554, X10, X10.
        assert_eq!(
            decode(0x0002_a517, 0x90476).expect("decodes").kind,
            Kind::Const {
                dst: 10,
                value: 0x90476 + (42 << 12),
                part: Part::PcUpper
            }
        );
        assert_eq!(
            decode(0x22a5_0513, 0).expect("decodes").kind,
            Kind::AddImm {
                dst: 10,
                src: 10,
                imm: 554,
                w32: false
            }
        );
        // CALL runtime.newobject(SB) is JAL X1 at 0x9047e.
        let Some(Insn {
            kind: Kind::Call {
                target: Some(target),
            },
            ..
        }) = decode(0xb2a9_60ef, 0x9047e)
        else {
            panic!("JAL X1 is a call");
        };
        assert_eq!(target, 0x9047e - 0x69cd6);
        // MOV X5, 8(X10).
        assert_eq!(
            decode(0x0055_3423, 0).expect("decodes").kind,
            Kind::Store {
                base: 10,
                offset: 8,
                src: Src::Reg(5),
                width: 8,
                writeback: false
            }
        );
        // MOV X10, X10 after an AUIPC is ADDI $0: it completes an address.
        assert_eq!(
            decode(0x0005_0513, 0).expect("decodes").kind,
            Kind::AddImm {
                dst: 10,
                src: 10,
                imm: 0,
                w32: false
            }
        );
        assert_eq!(decode(0, 0), None, "zero padding is no instruction");
    }
}

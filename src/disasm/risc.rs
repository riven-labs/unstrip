//! The fixed-width architectures besides arm64: 32-bit arm, mips and mips64,
//! ppc64 and riscv64. Each has its own decoder ([`super::arm`],
//! [`super::mips`], [`super::ppc64`], [`super::riscv64`]); all of them give
//! the same [`Kind`], so one scanner reads them all.
//!
//! None of these builds an address in one instruction the way `LEA` does.
//! Go's assemblers emit a fixed pair for every `$sym(SB)` operand: an upper
//! part (`LUI` on mips, `ADDIS` from zero on ppc64, `AUIPC` on riscv64) and
//! an `ADD` of the low bits, or an access that adds them as its offset. arm
//! loads the whole address from a literal pool placed after the function's
//! code. A constant too wide for one instruction is an upper part and an
//! `OR` on mips and ppc64, and `LUI` with an `ADD` on riscv64, so the
//! instruction that completes the value says whether it is an address.

use crate::gobin::{Arch, GoBinary};
use crate::pclntab::{Function, Pclntab};
use crate::Result;

use super::{arm, function_code, mips, ppc64, riscv64, Val};

/// The instruction sets this module decodes, with what tells their encodings
/// and conventions apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Isa {
    Arm,
    Mips { wide: bool, big_endian: bool },
    Ppc64 { big_endian: bool },
    Riscv64,
}

impl Isa {
    pub(crate) fn of(arch: Arch) -> Option<Isa> {
        Some(match arch {
            Arch::Arm => Isa::Arm,
            Arch::Mips => Isa::Mips {
                wide: false,
                big_endian: true,
            },
            Arch::Mipsle => Isa::Mips {
                wide: false,
                big_endian: false,
            },
            Arch::Mips64 => Isa::Mips {
                wide: true,
                big_endian: true,
            },
            Arch::Mips64le => Isa::Mips {
                wide: true,
                big_endian: false,
            },
            Arch::Ppc64 => Isa::Ppc64 { big_endian: true },
            Arch::Ppc64le => Isa::Ppc64 { big_endian: false },
            Arch::Riscv64 => Isa::Riscv64,
            _ => return None,
        })
    }

    /// The stack pointer.
    pub(crate) fn sp(self) -> u8 {
        match self {
            Isa::Arm => 13,
            Isa::Mips { .. } => 29,
            Isa::Ppc64 { .. } => 1,
            Isa::Riscv64 => 2,
        }
    }

    /// The register Go's assembler builds an address in for an access to a
    /// global (`REGTMP`).
    pub(crate) fn tmp(self) -> u8 {
        match self {
            Isa::Arm => 11,
            Isa::Mips { .. } => 23,
            Isa::Ppc64 { .. } => 31,
            Isa::Riscv64 => 31,
        }
    }

    /// Bytes from the stack pointer to the first argument of an ABI0 call:
    /// the saved link register on arm, mips and riscv64, the fixed frame on
    /// ppc64 (`MinFrameSize` in `internal/goarch`).
    pub(crate) fn fixed_frame(self) -> i64 {
        match self {
            Isa::Arm | Isa::Mips { wide: false, .. } => 4,
            Isa::Mips { wide: true, .. } | Isa::Riscv64 => 8,
            Isa::Ppc64 { .. } => 32,
        }
    }

    pub(crate) fn word(self) -> u8 {
        match self {
            Isa::Arm | Isa::Mips { wide: false, .. } => 4,
            _ => 8,
        }
    }

    /// Integer argument and result registers of Go's register ABI, in order
    /// (`paramIntReg` in the compiler's `opGen.go`). Empty where every call
    /// passes its arguments on the stack.
    pub(crate) fn abi(self) -> &'static [u8] {
        match self {
            Isa::Ppc64 { .. } => &[3, 4, 5, 6, 7, 8, 9, 10, 14, 15, 16, 17],
            Isa::Riscv64 => &[10, 11, 12, 13, 14, 15, 16, 17, 8, 9, 18, 19, 20, 21, 22, 23],
            Isa::Arm | Isa::Mips { .. } => &[],
        }
    }

    /// The register `runtime.gcWriteBarrier1` to `8` (Go 1.21 and later)
    /// return the buffer slot in. They save every other one.
    pub(crate) fn write_barrier_scratch(self) -> u8 {
        match self {
            Isa::Arm => 8,
            Isa::Mips { .. } => 25,
            Isa::Ppc64 { .. } => 29,
            Isa::Riscv64 => 24,
        }
    }

    /// Whether an upper part plus an `ADD` is an address. On riscv64 it is a
    /// constant: addresses there come from `AUIPC`.
    pub(crate) fn absolute_upper_is_address(self) -> bool {
        !matches!(self, Isa::Riscv64)
    }
}

/// One decoded instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Insn {
    /// Length in bytes: 4, or 2 for a compressed riscv64 instruction and 8
    /// for a prefixed ppc64 one.
    pub(crate) len: u8,
    pub(crate) kind: Kind,
    /// The instruction's bits, as a number (a ppc64 prefix in the high word).
    pub(crate) bits: u64,
    /// The bits that hold its immediate or offset, if it has one.
    pub(crate) imm_bits: u64,
}

/// Where a constant came from, which decides what the instruction that
/// completes it makes of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Part {
    /// A plain number.
    Number,
    /// The upper bits of an address or of a constant: `LUI`, `ADDIS` from
    /// zero (`LIS`).
    Upper,
    /// The upper bits of a PC-relative address: `AUIPC`.
    PcUpper,
    /// A whole address: `ADD Rd, PC, #imm` on arm, `PADDI` with R set on
    /// ppc64.
    Address,
}

/// The source of a stored value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Src {
    Reg(u8),
    /// The zero register (or R0 on ppc64, which Go keeps zero).
    Zero,
    /// A floating-point or vector register.
    Unknown,
}

/// Memory an instruction the decoders do not name may write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mem {
    None,
    /// Somewhere off this base register.
    Base(u8),
    Unknown,
}

/// What one instruction does, as far as the scanners read it. A register
/// the zero register stands for is resolved by the decoder: a move from it
/// is a constant, a write to it is no write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Const {
        dst: u8,
        value: u64,
        part: Part,
    },
    /// `dst = src + imm`; with `w32`, the 32-bit sum sign-extended (mips64
    /// `ADDIU`, riscv64 `ADDIW`).
    AddImm {
        dst: u8,
        src: u8,
        imm: u64,
        w32: bool,
    },
    OrImm {
        dst: u8,
        src: u8,
        imm: u64,
    },
    /// `dst = src + base`, where `base` is a register Go keeps constant:
    /// REGSB (R28) on mips64, the high half of the PC. An upper part stays
    /// one.
    AddBase {
        dst: u8,
        src: u8,
        base: u64,
    },
    /// arm `MOVT`: the top half of the register replaced.
    MovTop {
        dst: u8,
        imm: u64,
    },
    Mov {
        dst: u8,
        src: u8,
    },
    /// A load from an address the instruction names outright: arm's
    /// literal pool, a PC-relative ppc64 load.
    LoadAt {
        dst: u8,
        addr: u64,
        width: u8,
    },
    /// A store to an address the instruction names outright.
    StoreAt {
        addr: u64,
        width: u8,
    },
    Load {
        dst: u8,
        base: u8,
        offset: i64,
        width: u8,
        /// The base register is updated.
        writeback: bool,
    },
    /// A load into a floating-point or vector register from an address the
    /// instruction names outright (a PC-relative POWER10 `PLFD`).
    LoadFpAt {
        addr: u64,
    },
    /// A load into a floating-point or vector register.
    LoadFp {
        base: u8,
        offset: i64,
        writeback: bool,
    },
    /// A store `width` bytes wide at `base + offset`, the base as it was
    /// before any update.
    Store {
        base: u8,
        offset: i64,
        src: Src,
        width: u8,
        writeback: bool,
    },
    Call {
        target: Option<u64>,
    },
    Jump {
        target: Option<u64>,
        conditional: bool,
    },
    Ret,
    Other {
        /// Registers the instruction may write, one bit each.
        writes: u32,
        mem: Mem,
    },
}

impl Kind {
    /// Every register the instruction may write. A call may write any.
    pub(crate) fn writes(self) -> u32 {
        let bit = |r: u8| 1u32 << (r & 31);
        match self {
            Kind::Const { dst, .. }
            | Kind::AddImm { dst, .. }
            | Kind::OrImm { dst, .. }
            | Kind::AddBase { dst, .. }
            | Kind::MovTop { dst, .. }
            | Kind::Mov { dst, .. }
            | Kind::LoadAt { dst, .. } => bit(dst),
            Kind::Load {
                dst,
                base,
                writeback,
                ..
            } => bit(dst) | if writeback { bit(base) } else { 0 },
            Kind::Store {
                base, writeback, ..
            }
            | Kind::LoadFp {
                base, writeback, ..
            } => {
                if writeback {
                    bit(base)
                } else {
                    0
                }
            }
            Kind::Call { .. } => u32::MAX,
            Kind::StoreAt { .. } | Kind::LoadFpAt { .. } | Kind::Jump { .. } | Kind::Ret => 0,
            Kind::Other { writes, .. } => writes,
        }
    }
}

/// The value an instruction leaves in its destination register, for the
/// instructions that compute one from constants and registers: `(register,
/// value)`. `read` gives what a register holds before the instruction, and
/// `pool` the value of a literal-pool word. Values wrap at 32 bits on
/// 32-bit targets.
pub(crate) fn value(
    isa: Isa,
    pc: u64,
    kind: Kind,
    read: impl Fn(u8) -> Val,
    pool: impl Fn(u64, u8) -> Val,
) -> Option<(u8, Val)> {
    let narrow = |v: u64| {
        if isa.word() == 4 {
            v & 0xffff_ffff
        } else {
            v
        }
    };
    let sp = isa.sp();
    let (dst, val) = match kind {
        Kind::Const { dst, value, part } => {
            let value = narrow(value);
            let val = match part {
                Part::Number => Val::Imm(value),
                Part::Upper => Val::Upper {
                    value,
                    pc,
                    pc_relative: false,
                },
                Part::PcUpper => Val::Upper {
                    value,
                    pc,
                    pc_relative: true,
                },
                Part::Address => Val::Addr { target: value, pc },
            };
            (dst, val)
        }
        Kind::AddImm { dst, src, imm, w32 } => {
            let add = |v: u64| {
                let sum = v.wrapping_add(imm);
                narrow(if w32 { sum as i32 as i64 as u64 } else { sum })
            };
            let val = match read(src) {
                _ if src == sp => Val::Unknown,
                Val::Imm(v) => Val::Imm(add(v)),
                Val::Addr { target, pc } => Val::Addr {
                    target: add(target),
                    pc,
                },
                Val::Upper {
                    value,
                    pc,
                    pc_relative,
                } => {
                    if pc_relative || isa.absolute_upper_is_address() {
                        Val::Addr {
                            target: add(value),
                            pc,
                        }
                    } else {
                        Val::Imm(add(value))
                    }
                }
                Val::Unknown => Val::Unknown,
            };
            (dst, val)
        }
        Kind::OrImm { dst, src, imm } => {
            let val = match read(src) {
                Val::Imm(v) | Val::Upper { value: v, .. } => Val::Imm(narrow(v | imm)),
                _ => Val::Unknown,
            };
            (dst, val)
        }
        Kind::AddBase { dst, src, base } => {
            let val = match read(src) {
                Val::Imm(v) => Val::Imm(narrow(v.wrapping_add(base))),
                Val::Addr { target, pc } => Val::Addr {
                    target: narrow(target.wrapping_add(base)),
                    pc,
                },
                Val::Upper {
                    value,
                    pc,
                    pc_relative,
                } => Val::Upper {
                    value: narrow(value.wrapping_add(base)),
                    pc,
                    pc_relative,
                },
                Val::Unknown => Val::Unknown,
            };
            (dst, val)
        }
        Kind::MovTop { dst, imm } => {
            let val = match read(dst) {
                Val::Imm(v) => Val::Imm((v & 0xffff) | (imm << 16)),
                _ => Val::Unknown,
            };
            (dst, val)
        }
        Kind::Mov { dst, src } => (dst, read(src)),
        Kind::LoadAt { dst, addr, width } => (dst, pool(addr, width)),
        _ => return None,
    };
    Some((dst, val))
}

/// The value of the literal-pool word at `addr`, `width` bytes, read by the
/// instruction at `pc` of the function whose code spans `[start, end)`: an
/// address when it lands in the image, a constant otherwise. Unknown for a
/// word outside the function, which is data the load reads, not a pool.
pub(crate) fn pool_value(
    bin: &GoBinary,
    (start, end): (u64, u64),
    addr: u64,
    width: u8,
    pc: u64,
) -> Val {
    if addr < start || end <= addr {
        return Val::Unknown;
    }
    match read_word(bin, addr, usize::from(width)) {
        Some(v) if bin.section_for_addr(v).is_some() => Val::Addr { target: v, pc },
        Some(v) => Val::Imm(v),
        None => Val::Unknown,
    }
}

/// What an upper part means when it is used as a whole value, not completed
/// by an `ADD`.
pub(crate) fn settle(val: Val) -> Val {
    match val {
        Val::Upper {
            value,
            pc,
            pc_relative: true,
        } => Val::Addr { target: value, pc },
        Val::Upper { value, .. } => Val::Imm(value),
        other => other,
    }
}

/// Decodes one instruction of `isa` at the start of `code`. None when the
/// bytes are no instruction the decoder can size.
pub(crate) fn decode(isa: Isa, code: &[u8], pc: u64) -> Option<Insn> {
    let word_at = |at: usize, big_endian: bool| -> Option<u32> {
        let b: [u8; 4] = code.get(at..at + 4)?.try_into().ok()?;
        Some(if big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    match isa {
        Isa::Arm => Some(arm::decode(word_at(0, false)?, pc)),
        Isa::Mips { wide, big_endian } => Some(mips::decode(word_at(0, big_endian)?, pc, wide)),
        Isa::Ppc64 { big_endian } => {
            let first = word_at(0, big_endian)?;
            ppc64::decode(first, word_at(4, big_endian), pc)
        }
        Isa::Riscv64 => {
            let half = u16::from_le_bytes(code.get(..2)?.try_into().ok()?);
            if half & 3 != 3 {
                return riscv64::decode_compressed(half, pc);
            }
            riscv64::decode(word_at(0, false)?, pc)
        }
    }
}

/// Decodes `code`, the bytes of the function at `entry`, in the order the
/// instructions run:
///
/// - on arm, the literal pool words the function's loads read are data and
///   left out;
/// - on mips, the instruction in a branch's delay slot runs before the
///   branch takes effect, so it comes first;
/// - on riscv64, `AUIPC` and the `JALR` through its register that Go emits
///   for a far call or jump are one call or jump to the sum.
///
/// Decoding stops at the first bytes that are no instruction (the padding
/// after the code).
pub(crate) fn decode_function(isa: Isa, code: &[u8], entry: u64) -> Vec<(u64, Insn)> {
    let mut insns: Vec<(u64, Insn)> = Vec::new();
    let mut off = 0usize;
    while off < code.len() {
        let pc = entry + off as u64;
        let Some(insn) = decode(isa, &code[off..], pc) else {
            break;
        };
        insns.push((pc, insn));
        off += insn.len as usize;
    }
    match isa {
        Isa::Arm => {
            // Go's assembler places a pool after the code that loads from
            // it, so a load reads forward. In address order, a word already
            // known to be pool data is not an instruction, and the load it
            // would decode as names nothing.
            let end = entry + code.len() as u64;
            let mut pool = std::collections::HashSet::new();
            for &(pc, insn) in &insns {
                if pool.contains(&pc) {
                    continue;
                }
                if let Some((addr, size)) = arm::pool_ref(insn.bits as u32, pc) {
                    if pc < addr && addr < end {
                        pool.extend((addr & !3..addr + size).step_by(4));
                    }
                }
            }
            insns.retain(|(pc, _)| !pool.contains(pc));
        }
        Isa::Mips { .. } => {
            let mut k = 0;
            while k + 1 < insns.len() {
                let branch = matches!(
                    insns[k].1.kind,
                    Kind::Call { .. } | Kind::Jump { .. } | Kind::Ret
                );
                if branch {
                    insns.swap(k, k + 1);
                    k += 2;
                } else {
                    k += 1;
                }
            }
        }
        Isa::Riscv64 => {
            for k in 1..insns.len() {
                let (
                    Kind::Const {
                        dst,
                        value,
                        part: Part::PcUpper,
                    },
                    Some((rd, rs1, imm)),
                ) = (insns[k - 1].1.kind, riscv64::jalr(insns[k].1.bits))
                else {
                    continue;
                };
                if rs1 != dst {
                    continue;
                }
                let target = Some(value.wrapping_add(imm));
                insns[k].1.kind = if rd == 0 {
                    Kind::Jump {
                        target,
                        conditional: false,
                    }
                } else {
                    Kind::Call { target }
                };
            }
        }
        Isa::Ppc64 { .. } => (),
    }
    insns
}

/// Decodes every function in the function table of `bin` (whose
/// architecture is `isa`) and hands each one to `visit` with its
/// instructions, as [`decode_function`] gives them.
pub(crate) fn each_function(
    bin: &GoBinary,
    pcln: &Pclntab<'_>,
    isa: Isa,
    mut visit: impl FnMut(&Function, &[(u64, Insn)]),
) -> Result<()> {
    for func in pcln.functions()? {
        let Some(code) = func
            .size
            .and_then(|size| function_code(bin, func.address, size))
        else {
            continue;
        };
        let insns = decode_function(isa, code, func.address);
        visit(&func, &insns);
    }
    Ok(())
}

/// Whether calls on `bin` pass arguments in registers: ppc64 from Go 1.18,
/// riscv64 from Go 1.19 (`regabiSupported` in `internal/buildcfg`), and
/// never on arm and mips. Go 1.18 and 1.19 share a table layout, so on
/// riscv64 the recorded version tells them apart, and with none recorded
/// the answer is no: a wrong "no" loses register pairs, a wrong "yes" would
/// read stale registers as arguments.
pub(crate) fn register_abi(bin: &GoBinary, pcln: &Pclntab<'_>, isa: Isa) -> bool {
    match isa {
        Isa::Ppc64 { .. } => pcln.is_go118_or_later(),
        Isa::Riscv64 if !pcln.is_go118_or_later() => false,
        Isa::Riscv64 if pcln.magic() == crate::pclntab::MAGIC_1_20 => true,
        Isa::Riscv64 => {
            let minor = crate::output::go_version(bin).and_then(|v| {
                let rest = v.strip_prefix("go1.")?.to_string();
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                digits.parse::<u32>().ok()
            });
            minor.is_some_and(|m| m >= 19)
        }
        Isa::Arm | Isa::Mips { .. } => false,
    }
}

/// Reads the `width`-byte word at `addr` in the byte order of `bin`.
pub(crate) fn read_word(bin: &GoBinary, addr: u64, width: usize) -> Option<u64> {
    let bytes = bin.read_at_addr(addr, width)?;
    let mut value = 0u64;
    for k in 0..width {
        let byte = if bin.little_endian {
            bytes[k]
        } else {
            bytes[width - 1 - k]
        };
        value |= (byte as u64) << (8 * k);
    }
    Some(value)
}

pub(crate) fn sign_extend(v: u64, bits: u32) -> u64 {
    let shift = 64 - bits;
    (((v << shift) as i64) >> shift) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(isa: Isa, words: &[u32]) -> Vec<u8> {
        let big = matches!(
            isa,
            Isa::Mips {
                big_endian: true,
                ..
            } | Isa::Ppc64 { big_endian: true }
        );
        words
            .iter()
            .flat_map(|w| {
                if big {
                    w.to_be_bytes()
                } else {
                    w.to_le_bytes()
                }
            })
            .collect()
    }

    #[test]
    fn arm_pool_words_are_not_code() {
        // MOVW 0x0(R15), R0 reads the word at 0x1008; B to itself; then the
        // pool word, which would decode as a BL.
        let code = words(Isa::Arm, &[0xe59f_0000, 0xeaff_fffe, 0xebff_fff0]);
        let insns = decode_function(Isa::Arm, &code, 0x1000);
        assert_eq!(
            insns.iter().map(|&(pc, _)| pc).collect::<Vec<u64>>(),
            vec![0x1000, 0x1004],
            "the pool word is data"
        );
    }

    #[test]
    fn mips_delay_slot_runs_before_the_call() {
        let isa = Isa::Mips {
            wide: false,
            big_endian: true,
        };
        // JAL; ADDIU R4, R0, 5 in the delay slot; NOP.
        let code = words(isa, &[0x0c00_0400, 0x2404_0005, 0x0000_0000]);
        let insns = decode_function(isa, &code, 0x1000);
        let pcs: Vec<u64> = insns.iter().map(|&(pc, _)| pc).collect();
        assert_eq!(pcs, vec![0x1004, 0x1000, 0x1008]);
        assert_eq!(
            insns[1].1.kind,
            Kind::Call {
                target: Some(0x1000)
            }
        );
    }

    #[test]
    fn riscv64_auipc_jalr_is_one_call() {
        // AUIPC X5, 0x1; JALR X1, 0x10(X5).
        let code = words(Isa::Riscv64, &[0x0000_1297, 0x0102_80e7]);
        let insns = decode_function(Isa::Riscv64, &code, 0x2000);
        assert_eq!(
            insns[1].1.kind,
            Kind::Call {
                target: Some(0x3010)
            }
        );
    }

    #[test]
    fn upper_and_add_make_an_address_except_lui_on_riscv64() {
        let regs = |val: Val| move |_: u8| val;
        let no_pool = |_: u64, _: u8| Val::Unknown;
        let upper = Val::Upper {
            value: 0x7_0000,
            pc: 0x100,
            pc_relative: false,
        };
        let add = Kind::AddImm {
            dst: 4,
            src: 4,
            imm: 0x10,
            w32: false,
        };
        let mips = Isa::Mips {
            wide: false,
            big_endian: true,
        };
        assert_eq!(
            value(mips, 0x104, add, regs(upper), no_pool),
            Some((
                4,
                Val::Addr {
                    target: 0x7_0010,
                    pc: 0x100
                }
            ))
        );
        assert_eq!(
            value(Isa::Riscv64, 0x104, add, regs(upper), no_pool),
            Some((4, Val::Imm(0x7_0010))),
            "LUI and ADDI build a constant on riscv64"
        );
        let or = Kind::OrImm {
            dst: 4,
            src: 4,
            imm: 0x10,
        };
        assert_eq!(
            value(mips, 0x104, or, regs(upper), no_pool),
            Some((4, Val::Imm(0x7_0010))),
            "LUI and ORI build a constant"
        );
    }
}

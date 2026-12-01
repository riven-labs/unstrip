//! Instruction decoding for the code scanners: x86 in its amd64 and 386
//! modes, AArch64, and through [`risc`] 32-bit arm, mips, ppc64 and
//! riscv64. Each decoder models only what the scanners read.

pub(crate) mod arm;
pub(crate) mod arm64;
pub(crate) mod mips;
pub(crate) mod ppc64;
pub(crate) mod risc;
pub(crate) mod riscv64;
pub(crate) mod x86;

use crate::gobin::{GoBinary, SectionKind};
use crate::pclntab::{Function, Pclntab};
use crate::Result;

/// The bytes of the function at `addr`, `size` bytes long, cut at the end
/// of its text section.
pub(crate) fn function_code(bin: &GoBinary, addr: u64, size: u64) -> Option<&[u8]> {
    let section = bin.section_for_addr(addr)?;
    if section.kind != SectionKind::Text {
        return None;
    }
    let start = section.file_offset_of(addr)?;
    let section_end = section.file_offset.saturating_add(section.file_size);
    let end = start
        .saturating_add(usize::try_from(size).ok()?)
        .min(section_end)
        .min(bin.bytes.len());
    bin.bytes.get(start..end)
}

/// Decodes every function in the function table as 386 code and hands each
/// one to `visit` with its bytes and its instructions in address order.
///
/// A function is decoded from its entry to the next function's entry, so
/// the walk never starts inside an instruction the way a byte sweep can. It
/// stops at the first instruction the decoder cannot size; that loses the
/// rest of the function and nothing else.
pub(crate) fn each_function_386(
    bin: &GoBinary,
    pcln: &Pclntab<'_>,
    visit: impl FnMut(&Function, &[u8], &[(u64, x86::Insn)]),
) -> Result<()> {
    each_function_x86(bin, pcln, x86::decode32, visit)
}

/// [`each_function_386`] for amd64 code.
pub(crate) fn each_function_amd64(
    bin: &GoBinary,
    pcln: &Pclntab<'_>,
    visit: impl FnMut(&Function, &[u8], &[(u64, x86::Insn)]),
) -> Result<()> {
    each_function_x86(bin, pcln, x86::decode, visit)
}

fn each_function_x86(
    bin: &GoBinary,
    pcln: &Pclntab<'_>,
    decode: fn(&[u8], u64) -> Option<x86::Insn>,
    mut visit: impl FnMut(&Function, &[u8], &[(u64, x86::Insn)]),
) -> Result<()> {
    let mut insns = Vec::new();
    for func in pcln.functions()? {
        let Some(code) = func
            .size
            .and_then(|size| function_code(bin, func.address, size))
        else {
            continue;
        };
        insns.clear();
        let mut off = 0usize;
        while off < code.len() {
            let pc = func.address + off as u64;
            let Some(insn) = decode(&code[off..], pc) else {
                break;
            };
            insns.push((pc, insn));
            off += insn.len;
        }
        visit(&func, code, &insns);
    }
    Ok(())
}

/// The value a register or a stored word holds, as far as a scan knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Val {
    Unknown,
    /// An address, loaded at `pc` (the first instruction that built it).
    Addr {
        target: u64,
        pc: u64,
    },
    Imm(u64),
    /// The upper bits of an address or of a constant (`LUI`, `ADDIS`,
    /// `AUIPC`), set at `pc`; the instruction that adds the low bits says
    /// which. See [`risc`].
    Upper {
        value: u64,
        pc: u64,
        pc_relative: bool,
    },
}

/// The architectures the code scanners read, as GOARCH names them.
pub(crate) const SCANNED: &str =
    "amd64, arm64, 386, arm, mips, mipsle, mips64, mips64le, ppc64, ppc64le and riscv64";

/// Why the code scanners do not read `bin`, or None when they do.
pub(crate) fn unscanned(bin: &GoBinary) -> Option<String> {
    use crate::gobin::Arch;

    let x86_or_arm64 = matches!(bin.arch, Arch::X86_64 | Arch::Aarch64 | Arch::X86);
    if risc::Isa::of(bin.arch).is_some() || (x86_or_arm64 && bin.little_endian) {
        return None;
    }
    Some(format!(
        "no instruction scanner for {}; {SCANNED} are read",
        bin.arch.as_str()
    ))
}

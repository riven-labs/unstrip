//! What `--diff` reads from each function's machine code: two fingerprints
//! that survive garble's renaming and a relink, and the functions it refers to.
//!
//! The exact fingerprint hashes the instruction bytes with every field that
//! names an address zeroed: a RIP-relative displacement, an absolute address
//! on 386, the displacement of a call or jump that leaves the function, the
//! page and offset an `ADRP` pair builds on arm64. Those are the bytes that
//! change when the linker places code and data elsewhere, which is what a
//! different garble seed does: every hashed name has a new length and sort
//! position, so strings, types and functions move. On 32-bit arm, mips,
//! ppc64 and riscv64 the upper part of an address and the low bits that
//! complete it are zeroed, and an arm literal pool is left out. The offset
//! of a stack slot is zeroed too: the compiler breaks ties in a frame's
//! layout by the names of its variables, which garble renames. A branch inside the function keeps
//! its displacement, which depends only on the function's own code.
//!
//! The shape fingerprint hashes the opcodes alone, with immediates and
//! displacements dropped. Garble's `-literals` mode writes a literal as code
//! that rebuilds it from constants it draws from the seed; where two seeds
//! picked the same obfuscator for every literal, only those constants differ
//! and the shapes agree.

use std::collections::{HashMap, HashSet};

use crate::disasm::{self, arm64, risc, x86};
use crate::error::Error;
use crate::gobin::{Arch, GoBinary, SectionKind};
use crate::pclntab::Pclntab;
use crate::Result;

/// The code of one function as the diff compares it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FunctionCode {
    /// Hash of the instructions with address-bearing fields and stack offsets
    /// zeroed.
    pub exact: u64,
    /// Hash of the opcodes with every immediate and displacement dropped.
    pub shape: u64,
    /// Instructions hashed, padding after the code excluded.
    pub instructions: usize,
    /// Entries of the functions its code calls, tail-jumps to or takes the
    /// address of (directly, or through the funcval a closure or a deferred
    /// call uses), sorted, each once.
    pub references: Vec<u64>,
}

impl FunctionCode {
    /// A function known only by one precomputed signature, with no shape of
    /// its own and no calls. [`super::compute`] builds these from the maps it
    /// takes.
    pub fn from_signature(signature: u64) -> FunctionCode {
        FunctionCode {
            exact: signature,
            shape: signature,
            instructions: usize::MAX,
            references: Vec::new(),
        }
    }
}

/// Every function's [`FunctionCode`], keyed by entry address.
#[derive(Debug, Clone, Default)]
pub struct CodeFacts {
    pub functions: HashMap<u64, FunctionCode>,
}

/// Reads the code of every function in the table: amd64, arm64 and 386
/// (little-endian), 32-bit arm, mips, mips64, ppc64 and riscv64.
pub fn read_code(bin: &GoBinary, pcln: &Pclntab<'_>) -> Result<CodeFacts> {
    if let Some(reason) = disasm::unscanned(bin) {
        return Err(Error::Diff(reason));
    }
    let isa = risc::Isa::of(bin.arch);
    let images = image_ranges(bin);
    let entries: HashSet<u64> = pcln.functions()?.iter().map(|f| f.address).collect();
    let ptr_size = bin.pointer_size();
    // The function an address names: an entry, or a funcval (a word in data
    // holding an entry) as closures and deferred calls pass them.
    let resolve = |addr: u64| -> Option<u64> {
        if entries.contains(&addr) {
            return Some(addr);
        }
        if bin.section_for_addr(addr)?.kind == SectionKind::Text {
            return None;
        }
        let word = bin.read_at_addr(addr, ptr_size)?;
        let value = match ptr_size {
            8 => u64::from_le_bytes(word.try_into().ok()?),
            _ => u32::from_le_bytes(word.try_into().ok()?) as u64,
        };
        if !entries.contains(&value) {
            return None;
        }
        Some(value)
    };
    let mut facts = CodeFacts::default();
    if let Some(isa) = isa {
        let pool_word = |addr: u64, width: u8| risc::read_word(bin, addr, usize::from(width));
        risc::each_function(bin, pcln, isa, |func, insns| {
            let end = func.address.saturating_add(func.size.unwrap_or(0));
            let res = risc_function(isa, insns, (func.address, end), &pool_word, &resolve);
            facts.functions.insert(func.address, res);
        })?;
        return Ok(facts);
    }
    match bin.arch {
        Arch::X86_64 => disasm::each_function_amd64(bin, pcln, |func, code, insns| {
            let res = x86_function(code, func.address, insns, false, &images, &resolve);
            facts.functions.insert(func.address, res);
        })?,
        Arch::X86 => disasm::each_function_386(bin, pcln, |func, code, insns| {
            let res = x86_function(code, func.address, insns, true, &images, &resolve);
            facts.functions.insert(func.address, res);
        })?,
        Arch::Aarch64 => {
            for func in pcln.functions()? {
                let Some(code) = func
                    .size
                    .and_then(|size| disasm::function_code(bin, func.address, size))
                else {
                    continue;
                };
                let res = arm64_function(code, func.address, &resolve);
                facts.functions.insert(func.address, res);
            }
        }
        other => {
            return Err(Error::Diff(format!(
                "code is not read on {}; only amd64, arm64, 386, arm, mips, mips64, ppc64 and \
                 riscv64",
                other.as_str()
            )))
        }
    }
    Ok(facts)
}

/// Address ranges of the sections the image maps. A section at address 0
/// (debug information, the symbol table) is not part of the image, and
/// counting it would make every small constant look like an address.
fn image_ranges(bin: &GoBinary) -> Vec<(u64, u64)> {
    bin.sections
        .iter()
        .filter(|s| s.addr != 0)
        .map(|s| {
            let len = s.vmsize.max(s.file_size as u64);
            (s.addr, s.addr.saturating_add(len))
        })
        .collect()
}

fn in_image(images: &[(u64, u64)], value: u64) -> bool {
    images
        .iter()
        .any(|&(start, end)| start <= value && value < end)
}

fn x86_function(
    code: &[u8],
    start: u64,
    insns: &[(u64, x86::Insn)],
    bits32: bool,
    images: &[(u64, u64)],
    resolve: &dyn Fn(u64) -> Option<u64>,
) -> FunctionCode {
    // The linker pads x86 text with INT3 up to the next function's alignment.
    let body_len = code.len() - code.iter().rev().take_while(|&&b| b == 0xcc).count();
    let end = start.saturating_add(code.len() as u64);
    let inside = |addr: u64| start <= addr && addr < end;
    let mut shape = Fnv::default();
    let mut references = Vec::new();
    // Each instruction's bytes after masking, hashed once the function is
    // read: a call through a register masks the load that fed it, which came
    // earlier.
    let mut masked_insns: Vec<([u8; 16], usize)> = Vec::new();
    // The instruction that last loaded each register from memory.
    let mut last_load: [Option<usize>; 16] = [None; 16];

    for &(pc, insn) in insns {
        let off = (pc - start) as usize;
        if off >= body_len {
            break;
        }
        let Some(bytes) = code.get(off..off + insn.len) else {
            break;
        };
        let mut buf = [0u8; 16];
        let len = bytes.len().min(buf.len());
        buf[..len].copy_from_slice(&bytes[..len]);
        let masked = &mut buf[..len];
        let next = pc.wrapping_add(insn.len as u64);
        let mut named = Vec::new();

        let branch = match insn.kind {
            x86::Kind::Call { target } => target,
            x86::Kind::Jump { target, .. } => target,
            _ => None,
        };
        if let Some(target) = branch {
            if !inside(target) {
                // The displacement is the instruction's last field: four bytes
                // for a rel32 form, one for rel8.
                let width = if len >= 5 { 4 } else { 1 };
                masked[len - width..].fill(0);
                named.push(target);
            }
        }
        if let Some(target) = insn.mem_target {
            let field = if bits32 {
                target as u32
            } else {
                target.wrapping_sub(next) as u32
            };
            mask_u32(masked, field);
            named.push(target);
        }
        // An absolute address in an immediate: 386 code builds addresses with
        // `MOV r32, imm32` and pushes them as arguments, and a non-PIE amd64
        // binary has its image below 4 GiB.
        let mut i = 1;
        while i + 4 <= masked.len() {
            let window = [masked[i], masked[i + 1], masked[i + 2], masked[i + 3]];
            let value = u32::from_le_bytes(window) as u64;
            if value >= 0x1000 && in_image(images, value) {
                masked[i..i + 4].fill(0);
                named.push(value);
                i += 4;
            } else {
                i += 1;
            }
        }
        if let x86::Kind::MovImm { value, .. } = insn.kind {
            if len >= 10 && in_image(images, value) {
                masked[len - 8..].fill(0);
                named.push(value);
            }
        }
        if let Some(x86::Mem::Base { reg: x86::RSP, .. }) = insn.mem {
            mask_disp(masked, bits32);
        }
        // An interface call loads the method from its slot in the itab and
        // calls through the register. The slot follows the order of the
        // interface's method names, which garble hashes, so the offset of
        // that load changes with the seed.
        if let x86::Kind::Call { target: None } = insn.kind {
            match (indirect_call_reg(bytes, bits32), insn.mem) {
                (Some(reg), _) => {
                    if let Some(load) = last_load[reg as usize] {
                        let (load_bytes, load_len) = &mut masked_insns[load];
                        mask_disp(&mut load_bytes[..*load_len], bits32);
                    }
                }
                (None, Some(x86::Mem::Base { .. })) => mask_disp(masked, bits32),
                _ => (),
            }
        }
        match (insn.kind, insn.mem) {
            (x86::Kind::Other { writes, .. }, Some(x86::Mem::Base { .. }))
                if writes.count_ones() == 1 =>
            {
                last_load[writes.trailing_zeros() as usize] = Some(masked_insns.len());
            }
            (x86::Kind::Other { writes, .. }, _) => {
                for (reg, load) in last_load.iter_mut().enumerate() {
                    if writes & (1 << reg) != 0 {
                        *load = None;
                    }
                }
            }
            (x86::Kind::MovReg { dst, src }, _) => {
                last_load[dst as usize & 15] = last_load[src as usize & 15];
            }
            (x86::Kind::MovImm { dst, .. } | x86::Kind::Lea { dst, .. }, _) => {
                last_load[dst as usize & 15] = None;
            }
            (x86::Kind::Call { .. }, _) => last_load = [None; 16],
            _ => (),
        }
        for addr in named {
            if inside(addr) {
                continue;
            }
            if let Some(entry) = resolve(addr) {
                references.push(entry);
            }
        }

        shape.byte(len as u8);
        shape.bytes(x86_opcode(bytes, bits32));
        masked_insns.push((buf, len));
    }

    let mut exact = Fnv::default();
    for (bytes, len) in &masked_insns {
        exact.byte(*len as u8);
        exact.bytes(&bytes[..*len]);
    }
    references.sort_unstable();
    references.dedup();
    FunctionCode {
        exact: exact.finish(),
        shape: shape.finish(),
        instructions: masked_insns.len(),
        references,
    }
}

/// The register a `CALL r` (FF /2 with a register operand) calls through.
fn indirect_call_reg(bytes: &[u8], bits32: bool) -> Option<u8> {
    let (head, has_modrm) = x86_head(bytes, bits32);
    if !has_modrm || head < 2 || bytes[head - 2] != 0xff {
        return None;
    }
    let modrm = bytes[head - 1];
    if modrm >> 6 != 3 || (modrm >> 3) & 7 != 2 {
        return None;
    }
    let rex_b = match head >= 3 && !bits32 && (0x40..=0x4f).contains(&bytes[head - 3]) {
        true => (bytes[head - 3] & 1) << 3,
        false => 0,
    };
    Some((modrm & 7) | rex_b)
}

/// Zeroes the first four-byte field after the opcode byte that holds `value`.
fn mask_u32(bytes: &mut [u8], value: u32) {
    if value == 0 {
        return;
    }
    let needle = value.to_le_bytes();
    let mut i = 1;
    while i + 4 <= bytes.len() {
        if bytes[i..i + 4] == needle {
            bytes[i..i + 4].fill(0);
            return;
        }
        i += 1;
    }
}

/// The prefixes, opcode and ModRM byte of an x86 instruction: everything but
/// its displacement and immediate. The ModRM byte stays because its `reg`
/// field picks the operation in the group opcodes (`ADD` and `XOR` of an
/// immediate share 0x81).
fn x86_opcode(bytes: &[u8], bits32: bool) -> &[u8] {
    let (len, _) = x86_head(bytes, bits32);
    &bytes[..len]
}

/// Zeroes the displacement of a ModRM memory operand with a base register.
///
/// The exact fingerprint drops two kinds of these. A stack slot's offset: the
/// compiler breaks ties between a frame's slots by the names of the variables
/// in them, and garble renames locals, so the same function puts the same
/// variable at another offset under another seed. And an itab slot's offset,
/// for the reason the interface-call masking gives.
fn mask_disp(bytes: &mut [u8], bits32: bool) {
    let (head, has_modrm) = x86_head(bytes, bits32);
    if !has_modrm || head == 0 {
        return;
    }
    let modrm = bytes[head - 1];
    let width = match modrm >> 6 {
        1 => 1,
        2 => 4,
        _ => return,
    };
    // An `rm` of 4 means a SIB byte comes before the displacement.
    let at = if modrm & 7 == 4 { head + 1 } else { head };
    if at + width <= bytes.len() {
        bytes[at..at + width].fill(0);
    }
}

/// The length of the prefixes, opcode and (when there is one) ModRM byte, and
/// whether there is a ModRM byte.
fn x86_head(bytes: &[u8], bits32: bool) -> (usize, bool) {
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let prefix = matches!(
            b,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3
        ) || (!bits32 && (0x40..=0x4f).contains(&b));
        if !prefix {
            break;
        }
        i += 1;
    }
    let Some(&op) = bytes.get(i) else {
        return (bytes.len(), false);
    };
    let (opcode_end, has_modrm) = match op {
        0x0f => match bytes.get(i + 1) {
            Some(0x38 | 0x3a) => (i + 3, true),
            Some(0x80..=0x8f) => (i + 2, false),
            Some(_) => (i + 2, true),
            None => (i + 1, false),
        },
        // VEX and EVEX: the opcode sits behind a payload this does not walk.
        0xc4 | 0xc5 | 0x62 => (i + 1, false),
        0x00..=0x03
        | 0x08..=0x0b
        | 0x10..=0x13
        | 0x18..=0x1b
        | 0x20..=0x23
        | 0x28..=0x2b
        | 0x30..=0x33
        | 0x38..=0x3b
        | 0x63
        | 0x69
        | 0x6b
        | 0x80..=0x8f
        | 0xc0
        | 0xc1
        | 0xc6
        | 0xc7
        | 0xd0..=0xd3
        | 0xd8..=0xdf
        | 0xf6
        | 0xf7
        | 0xfe
        | 0xff => (i + 1, true),
        _ => (i + 1, false),
    };
    let keep = if has_modrm {
        opcode_end + 1
    } else {
        opcode_end
    };
    (keep.min(bytes.len()), has_modrm)
}

fn arm64_function(code: &[u8], start: u64, resolve: &dyn Fn(u64) -> Option<u64>) -> FunctionCode {
    let words: Vec<u32> = code
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
        .collect();
    // The linker pads arm64 text with zero words.
    let body_len = words.len() - words.iter().rev().take_while(|&&w| w == 0).count();
    let end = start.saturating_add(code.len() as u64);
    let inside = |addr: u64| start <= addr && addr < end;
    let mut shape = Fnv::default();
    let mut references = Vec::new();
    // The `ADRP` page each register holds until an instruction completes it
    // into an address or writes the register.
    let mut pages: [Option<u64>; 32] = [None; 32];
    // Normalized words, hashed at the end: `BLR` masks the load that fed it.
    let mut normalized: Vec<u32> = Vec::with_capacity(body_len);
    // The `LDR` (unsigned offset) that last wrote each register.
    let mut last_load: [Option<usize>; 32] = [None; 32];

    for (idx, &word) in words[..body_len].iter().enumerate() {
        let pc = start.wrapping_add(4 * idx as u64);
        let rd = (word & 31) as usize;
        let rn = ((word >> 5) & 31) as usize;
        let mut norm = word;
        let mut named = None;

        match arm64::decode(word, pc) {
            arm64::Kind::Addr { dst, target } => {
                // ADRP and ADR: keep the opcode and the register.
                norm = word & 0x9f00_001f;
                let is_adrp = word & 0x8000_0000 != 0;
                pages[dst as usize] = if is_adrp { Some(target) } else { None };
                if !is_adrp {
                    named = Some(target);
                }
            }
            arm64::Kind::Call {
                target: Some(target),
            } => {
                norm = word & 0xfc00_0000;
                named = Some(target);
                pages[30] = None;
            }
            arm64::Kind::Jump {
                target: Some(target),
                conditional: false,
            } if !inside(target) => {
                norm = word & 0xfc00_0000;
                named = Some(target);
            }
            _ => {
                let add_imm = word & 0xff80_0000 == 0x9100_0000;
                // Load and store, unsigned immediate offset.
                let ldst_imm = word & 0x3b00_0000 == 0x3900_0000;
                match pages[rn] {
                    Some(page) if add_imm || ldst_imm => {
                        norm = word & !(0xfff << 10);
                        pages[rn] = None;
                        if add_imm {
                            let imm = ((word >> 10) & 0xfff) as u64;
                            named = Some(page.wrapping_add(imm));
                        }
                    }
                    // Any other instruction may write its destination field.
                    _ => pages[rd] = None,
                }
                if rn == arm64::SP as usize {
                    norm = mask_stack_offset(norm);
                }
            }
        }
        // An interface call through `BLR`: the itab slot offset of the load
        // that fed it changes with garble's seed (see `x86_function`).
        if word & 0xffff_fc1f == 0xd63f_0000 {
            if let Some(load) = last_load[rn] {
                normalized[load] &= !(0xfff << 10);
            }
            last_load = [None; 32];
        } else {
            match arm64::decode(word, pc) {
                arm64::Kind::Load { dst, .. } => last_load[dst as usize] = Some(normalized.len()),
                // The method is often copied to another register for the call.
                arm64::Kind::MovReg { dst, src } => {
                    last_load[dst as usize] = last_load[src as usize]
                }
                _ => last_load[rd] = None,
            }
        }
        if let Some(addr) = named {
            if let (false, Some(entry)) = (inside(addr), resolve(addr)) {
                references.push(entry);
            }
        }

        // Data processing with an immediate: drop the immediate and the source
        // register it combines with, keep the operation and the destination.
        let shape_word = if (norm >> 26) & 7 == 4 {
            norm & 0xff80_001f
        } else if norm & 0x3b00_0000 == 0x3900_0000 {
            norm & !(0xfff << 10)
        } else {
            norm
        };
        normalized.push(norm);
        shape.bytes(&shape_word.to_le_bytes());
    }

    let mut exact = Fnv::default();
    for word in &normalized {
        exact.bytes(&word.to_le_bytes());
    }
    references.sort_unstable();
    references.dedup();
    FunctionCode {
        exact: exact.finish(),
        shape: shape.finish(),
        instructions: body_len,
        references,
    }
}

/// [`arm64_function`] for the architectures [`risc`] decodes: the fields
/// that hold an upper part and the low bits completing it, a call's or an
/// outgoing jump's target, a stack offset, and a PC-relative data address
/// are zeroed. An arm literal pool is left out of both fingerprints; the
/// addresses in it still name the functions it refers to.
fn risc_function(
    isa: risc::Isa,
    insns: &[(u64, risc::Insn)],
    (start, end): (u64, u64),
    pool_word: &dyn Fn(u64, u8) -> Option<u64>,
    resolve: &dyn Fn(u64) -> Option<u64>,
) -> FunctionCode {
    use risc::Kind;

    let inside = |addr: u64| start <= addr && addr < end;
    let sp = isa.sp();
    let mut shape = Fnv::default();
    let mut normalized: Vec<(u64, u8)> = Vec::with_capacity(insns.len());
    let mut references = Vec::new();
    // The upper part each register holds until an instruction completes it
    // or writes the register.
    let mut uppers: [Option<u64>; 32] = [None; 32];
    // The last load since the last call, which an interface call through a
    // register most likely took its method from.
    let mut last_load: Option<usize> = None;

    for &(_, insn) in insns {
        let imm = insn.imm_bits;
        let mut bits = insn.bits;
        let mut named = None;
        let mut upper = None;
        let base_upper = |base: u8| uppers[base as usize % 32];
        match insn.kind {
            Kind::Call {
                target: Some(target),
            } => {
                bits &= !imm;
                named = Some(target);
            }
            Kind::Jump {
                target: Some(target),
                ..
            } if !inside(target) => {
                bits &= !imm;
                named = Some(target);
            }
            Kind::Call { target: None } => {
                if let Some(load) = last_load.take() {
                    let (load_bits, _) = normalized[load];
                    let (_, load_insn) = insns[load];
                    normalized[load].0 = load_bits & !load_insn.imm_bits;
                }
            }
            Kind::Const {
                dst, value, part, ..
            } => {
                if part != risc::Part::Number {
                    bits &= !imm;
                    upper = Some((dst, value));
                }
                if part == risc::Part::Address {
                    named = Some(value);
                }
            }
            Kind::AddBase { dst, src, base } => {
                upper = base_upper(src).map(|v| (dst, v.wrapping_add(base)));
            }
            Kind::AddImm { src, imm: low, .. } => {
                if let Some(value) = base_upper(src) {
                    bits &= !imm;
                    named = Some(value.wrapping_add(low));
                } else if src == sp {
                    bits &= !imm;
                }
            }
            Kind::Load { base, offset, .. }
            | Kind::LoadFp { base, offset, .. }
            | Kind::Store { base, offset, .. } => {
                if let Some(value) = base_upper(base) {
                    bits &= !imm;
                    named = Some(value.wrapping_add(offset as u64));
                } else if base == sp {
                    bits &= !imm;
                } else if matches!(insn.kind, Kind::Load { .. }) {
                    last_load = Some(normalized.len());
                }
            }
            Kind::LoadAt { addr, width, .. } => {
                if inside(addr) {
                    named = pool_word(addr, width);
                } else {
                    bits &= !imm;
                    named = Some(addr);
                }
            }
            Kind::StoreAt { addr, .. } | Kind::LoadFpAt { addr } => {
                bits &= !imm;
                named = Some(addr);
            }
            _ => (),
        }
        let writes = insn.kind.writes();
        for (r, slot) in uppers.iter_mut().enumerate() {
            if writes & (1 << r) != 0 {
                *slot = None;
            }
        }
        if let Some((dst, value)) = upper {
            uppers[dst as usize % 32] = Some(value);
        }
        if matches!(insn.kind, Kind::Call { .. }) {
            last_load = None;
        }
        if let Some(addr) = named {
            if let (false, Some(entry)) = (inside(addr), resolve(addr)) {
                references.push(entry);
            }
        }
        shape.byte(insn.len);
        shape.bytes(&(insn.bits & !imm).to_le_bytes());
        normalized.push((bits, insn.len));
    }

    let mut exact = Fnv::default();
    for (bits, len) in &normalized {
        exact.byte(*len);
        exact.bytes(&bits.to_le_bytes());
    }
    references.sort_unstable();
    references.dedup();
    FunctionCode {
        exact: exact.finish(),
        shape: shape.finish(),
        instructions: normalized.len(),
        references,
    }
}

/// Zeroes the offset of an arm64 load, store or address computation based on
/// the stack pointer, for the reason [`mask_disp`] gives.
fn mask_stack_offset(word: u32) -> u32 {
    // Load and store: unsigned offset, register pair, unscaled offset.
    if word & 0x3b00_0000 == 0x3900_0000 {
        return word & !(0xfff << 10);
    }
    if word & 0x3a00_0000 == 0x2800_0000 {
        return word & !(0x7f << 15);
    }
    if word & 0x3b20_0c00 == 0x3800_0000 {
        return word & !(0x1ff << 12);
    }
    // ADD and SUB (immediate).
    if word & 0x1f00_0000 == 0x1100_0000 {
        return word & !(0xfff << 10);
    }
    word
}

/// 64-bit FNV-1a. The fingerprints need no resistance to a crafted input: a
/// collision costs one pairing, and the pairing passes refuse a fingerprint
/// two functions share.
struct Fnv(u64);

impl Default for Fnv {
    fn default() -> Fnv {
        Fnv(0xcbf2_9ce4_8422_2325)
    }
}

impl Fnv {
    fn byte(&mut self, b: u8) {
        self.0 ^= b as u64;
        self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
    }

    fn bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.byte(b);
        }
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amd64(code: &[u8], start: u64) -> FunctionCode {
        let mut insns = Vec::new();
        let mut off = 0;
        while off < code.len() {
            let pc = start + off as u64;
            let insn = x86::decode(&code[off..], pc).expect("test code decodes");
            insns.push((pc, insn));
            off += insn.len;
        }
        let images = [(0x40_0000, 0x80_0000)];
        let entries: HashSet<u64> = [0x45_0000, 0x46_0000].into_iter().collect();
        let resolve = |addr: u64| -> Option<u64> {
            if !entries.contains(&addr) {
                return None;
            }
            Some(addr)
        };
        x86_function(code, start, &insns, false, &images, &resolve)
    }

    fn call_rel32(at: u64, target: u64) -> [u8; 5] {
        let rel = target.wrapping_sub(at + 5) as u32;
        let r = rel.to_le_bytes();
        [0xe8, r[0], r[1], r[2], r[3]]
    }

    #[test]
    fn exact_fingerprint_ignores_where_the_function_and_its_callee_sit() {
        // LEA RAX, [RIP+d]; CALL callee; RET, placed at two addresses with the
        // displacement and the call pointing at the same targets.
        let build = |start: u64, callee: u64| {
            let lea_disp = (0x50_0000u64.wrapping_sub(start + 7)) as u32;
            let d = lea_disp.to_le_bytes();
            let mut code = vec![0x48, 0x8d, 0x05, d[0], d[1], d[2], d[3]];
            code.extend_from_slice(&call_rel32(start + 7, callee));
            code.push(0xc3);
            code.extend_from_slice(&[0xcc; 3]);
            amd64(&code, start)
        };
        let a = build(0x41_0000, 0x45_0000);
        let b = build(0x42_3450, 0x46_0000);
        assert_eq!(a.exact, b.exact, "only addresses differ");
        assert_eq!(a.instructions, 3, "the INT3 padding is not hashed");
        assert_eq!(a.references, vec![0x45_0000]);
    }

    #[test]
    fn stack_slot_offsets_do_not_change_the_exact_fingerprint() {
        // MOV [RSP+0x48], RDX and MOV [RSP+0x50], RDX: garble renamed the
        // locals and the compiler laid the frame out in another order.
        let a = amd64(&[0x48, 0x89, 0x54, 0x24, 0x48, 0xc3], 0x41_0000);
        let b = amd64(&[0x48, 0x89, 0x54, 0x24, 0x50, 0xc3], 0x41_0000);
        assert_eq!(a.exact, b.exact);
        // The same store through RBX keeps its offset: a field, not a slot.
        let c = amd64(&[0x48, 0x89, 0x53, 0x48, 0xc3], 0x41_0000);
        let d = amd64(&[0x48, 0x89, 0x53, 0x50, 0xc3], 0x41_0000);
        assert_ne!(c.exact, d.exact);
    }

    #[test]
    fn a_funcval_load_names_the_function_it_holds() {
        // LEA RAX, [RIP+d] at a funcval in data whose word is 0x46_0000.
        let start = 0x41_0000u64;
        let d = (0x50_0000u64.wrapping_sub(start + 7) as u32).to_le_bytes();
        let code = [0x48, 0x8d, 0x05, d[0], d[1], d[2], d[3], 0xc3];
        let mut insns = Vec::new();
        let mut off = 0;
        while off < code.len() {
            let insn = x86::decode(&code[off..], start + off as u64).expect("decodes");
            insns.push((start + off as u64, insn));
            off += insn.len;
        }
        let resolve = |addr: u64| -> Option<u64> {
            if addr != 0x50_0000 {
                return None;
            }
            Some(0x46_0000)
        };
        let images = [(0x40_0000, 0x80_0000)];
        let res = x86_function(&code, start, &insns, false, &images, &resolve);
        assert_eq!(res.references, vec![0x46_0000]);
    }

    #[test]
    fn arm64_stack_offsets_are_masked() {
        // STR X0, [SP, #8] and STR X0, [SP, #16].
        let build = |imm: u32| {
            let str_sp = 0xf900_03e0 | (imm << 10);
            let code: Vec<u8> = [str_sp, 0xd65f_03c0]
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect();
            arm64_function(&code, 0x1_0000, &|_| None)
        };
        assert_eq!(build(1).exact, build(2).exact);
    }

    #[test]
    fn exact_fingerprint_keeps_constants_and_shape_drops_them() {
        // MOV EAX, imm32; RET with two keys, as garble's literal code differs
        // between seeds.
        let a = amd64(&[0xb8, 0x11, 0x22, 0x33, 0x44, 0xc3], 0x41_0000);
        let b = amd64(&[0xb8, 0x55, 0x66, 0x77, 0x08, 0xc3], 0x41_0000);
        assert_ne!(a.exact, b.exact, "the constants are part of the code");
        assert_eq!(a.shape, b.shape, "the opcodes agree");
    }

    #[test]
    fn shape_tells_group_operations_apart() {
        // ADD and XOR of an immediate share opcode 0x83 and differ in ModRM.
        let add = amd64(&[0x83, 0xc0, 0x05, 0xc3], 0x41_0000);
        let xor = amd64(&[0x83, 0xf0, 0x05, 0xc3], 0x41_0000);
        assert_ne!(add.shape, xor.shape);
    }

    #[test]
    fn arm64_page_and_call_fields_are_masked() {
        // ADRP X0, page; ADD X0, X0, #lo; BL callee; RET at two placements.
        let build = |start: u64, page_delta: u32, lo: u32, bl: u32| {
            let adrp = 0x9000_0000 | ((page_delta & 3) << 29) | ((page_delta >> 2) << 5);
            let add = 0x9100_0000 | (lo << 10);
            let words = [adrp, add, 0x9400_0000 | bl, 0xd65f_03c0, 0];
            let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            arm64_function(&code, start, &|_| None)
        };
        let a = build(0x1_0000, 4, 0x10, 0x100);
        let b = build(0x2_0000, 9, 0x2f0, 0x340);
        assert_eq!(a.exact, b.exact);
        assert_eq!(a.instructions, 4, "the zero padding word is not hashed");
    }

    #[test]
    fn arm64_offset_from_a_register_that_holds_no_page_is_kept() {
        // LDR X1, [X0, #8] and LDR X1, [X0, #16] with no ADRP before them.
        let build = |imm: u32| {
            let ldr = 0xf940_0001 | (imm << 10);
            let code: Vec<u8> = [ldr, 0xd65f_03c0]
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect();
            arm64_function(&code, 0x1_0000, &|_| None)
        };
        assert_ne!(build(1).exact, build(2).exact, "a field offset is code");
    }
}

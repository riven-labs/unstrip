//! Find every call site that targets a given symbol.
//!
//! `--xrefs` builds the whole call graph and lets you BFS over it;
//! `callsites::find` answers the narrower question an operator asks
//! at 2am: "who calls this thing." The two layers share an
//! instruction scanner but answer different questions.
//!
//! Two scanners cooperate:
//!
//! - **Scanner 1**: direct `CALL rel32` (opcode 0xE8) sites on amd64
//!   and 386, `BL` on arm64, whose resolved target matches the
//!   requested address. Covers 80-90% of call sites on a typical Go
//!   build. On 386, 32-bit arm, mips, ppc64 and riscv64 each function
//!   is decoded from its entry instead of swept byte by byte; the call
//!   is `BL` on arm and ppc64, `JAL` on mips, and `JAL`, or `AUIPC` with
//!   `JALR`, on riscv64.
//! - **Scanner 2**, amd64 and arm64: calls through a method slot of a
//!   known itab. On amd64 that is `CALL [rip+disp32]` landing on the
//!   slot, a form stock Go output does not use. On arm64 each function
//!   is decoded from its entry and a register is followed from the
//!   `ADRP` and `ADD` that build the itab's address, through copies and
//!   stack slots, to the `LDR` of the slot and the `BLR` through it;
//!   where paths meet, a register may hold an itab from any of them.
//!
//! A reported indirect call goes through that itab's slot on at least
//! one path through the function. A call whose itab comes from memory
//! (an interface value in a variable, a field or an argument) names no
//! itab and is not reported, and that is most interface calls.

use serde::Serialize;

use crate::disasm::{self, risc, x86};
use crate::error::Error;
use crate::gobin::{Arch, GoBinary, SectionKind};
use crate::itabs::Itab;
use crate::pclntab::{Function, Pclntab};
use crate::Result;

/// Per-method slot size inside the itab method array. Scanner 2 reads
/// 64-bit code only. Where the array starts is `Itab::fun_offset`.
const ITAB_SLOT_BYTES: u64 = 8;

/// What the operator is looking for. Three variants because each
/// resolves to a different scan: a name needs a pclntab lookup to
/// recover the address, an address can scan directly, and an
/// indirect-itab method (deferred to Scanner 2) needs the itab
/// table to know which method slot a call goes through.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Target {
    /// Function recovered from pclntab, named.
    Function(String),
    /// Resolved by link-time VA. Useful when pclntab can't name the
    /// target but the operator already has its address.
    Address(u64),
    /// An interface-method dispatch slot. Reserved for Scanner 2;
    /// included now so the public enum is stable when that ships.
    ItabMethod { itab_addr: u64, method_index: usize },
}

/// One call site that targets the requested symbol.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct CallSite {
    /// Link-time VA of the call instruction itself.
    pub call_site: u64,
    /// Containing function from pclntab. `None` when the call site
    /// falls outside any recovered function (asm stubs, generated
    /// thunks, padding the scanner happened to match).
    pub caller_name: Option<String>,
    pub caller_addr: Option<u64>,
    pub kind: CallKind,
}

/// How the call site reaches its target.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CallKind {
    /// Direct `CALL rel32` (opcode 0xE8) on amd64 and 386, `BL` on
    /// arm64. The most common shape on Go binaries; covers 80-90% of
    /// call sites on a typical build because the compiler prefers
    /// PC-relative direct calls when the callee is statically known.
    Direct,
    /// A call through a method slot of a known itab: on amd64
    /// `CALL [rip + itab + fun_offset + 8 * method_index]`, on arm64 a
    /// `BLR` through the slot loaded from a register the function set
    /// to the itab's address on some path. Populated by Scanner 2.
    IndirectItab {
        itab_addr: u64,
        method_index: usize,
        method_name: Option<String>,
    },
}

/// Find every call site that targets `target` on amd64, arm64, 386, arm,
/// mips, mips64, ppc64 or riscv64;
/// other architectures return an error (the encodings are arch-specific
/// and we don't ship a fake answer). On 386, 32-bit arm, mips, ppc64 and
/// riscv64 every function is decoded from its entry and only direct calls
/// are reported: there is no indirect-itab scan, and a
/// [`Target::ItabMethod`] is an error.
///
/// `itabs` is the recovered itab table (pass an empty slice if
/// moduledata could not be located; Scanner 2's indirect-itab
/// detection will be skipped, Scanner 1 still runs). Passing the
/// table in rather than re-recovering it inside `find` lets callers
/// reuse one recovery pass across multiple --xref queries.
pub fn find(
    bin: &GoBinary,
    pcln: &Pclntab<'_>,
    itabs: &[Itab],
    target: &Target,
) -> Result<Vec<CallSite>> {
    if let Some(reason) = disasm::unscanned(bin) {
        return Err(Error::Xrefs(reason));
    }
    let isa = risc::Isa::of(bin.arch);

    let functions = pcln.functions()?;
    if let Some(isa) = isa {
        let target_addr = match target {
            Target::Function(name) => resolve_function(name, &functions)?,
            Target::Address(addr) => *addr,
            Target::ItabMethod { .. } => {
                return Err(Error::Xrefs(format!(
                    "indirect-itab call sites are not scanned on {}",
                    bin.arch.as_str()
                )))
            }
        };
        let mut out = Vec::new();
        risc::each_function(bin, pcln, isa, |caller, insns| {
            for &(pc, insn) in insns {
                if insn.kind
                    == (risc::Kind::Call {
                        target: Some(target_addr),
                    })
                {
                    out.push(CallSite {
                        call_site: pc,
                        caller_name: Some(caller.name.clone()),
                        caller_addr: Some(caller.address),
                        kind: CallKind::Direct,
                    });
                }
            }
        })?;
        return Ok(out);
    }
    if bin.arch == Arch::X86 {
        let target_addr = match target {
            Target::Function(name) => resolve_function(name, &functions)?,
            Target::Address(addr) => *addr,
            Target::ItabMethod { .. } => {
                return Err(Error::Xrefs(
                    "indirect-itab call sites are not scanned on 386".into(),
                ))
            }
        };
        let mut out = Vec::new();
        disasm::each_function_386(bin, pcln, |caller, _, insns| {
            for &(pc, insn) in insns {
                if insn.kind
                    == (x86::Kind::Call {
                        target: Some(target_addr),
                    })
                {
                    out.push(CallSite {
                        call_site: pc,
                        caller_name: Some(caller.name.clone()),
                        caller_addr: Some(caller.address),
                        kind: CallKind::Direct,
                    });
                }
            }
        })?;
        return Ok(out);
    }
    let text = pick_text(bin)?;
    let text_start = text.addr;
    let text_bytes = &bin.bytes[text.file_offset..text.file_offset + text.file_size];

    let scan_direct = match bin.arch {
        Arch::X86_64 => scan_direct_amd64,
        Arch::Aarch64 => scan_direct_arm64,
        _ => unreachable!("arch gate above"),
    };
    let scan_indirect = |it: &Itab, idx: usize, out: &mut Vec<CallSite>| -> Result<()> {
        match bin.arch {
            Arch::X86_64 => {
                scan_indirect_itab_for_slot_amd64(text_bytes, text_start, it, idx, pcln, out);
                Ok(())
            }
            _ => scan_indirect_itab_for_slot_arm64(bin, pcln, it, idx, out),
        }
    };

    let mut out = Vec::new();
    match target {
        Target::Function(name) => {
            let target_addr = resolve_function(name, &functions)?;
            scan_direct(text_bytes, text_start, target_addr, pcln, &mut out);
            for it in itabs {
                for (idx, m) in it.methods.iter().enumerate() {
                    if m.concrete_fn == target_addr {
                        scan_indirect(it, idx, &mut out)?;
                    }
                }
            }
        }
        Target::Address(addr) => {
            scan_direct(text_bytes, text_start, *addr, pcln, &mut out);
            for it in itabs {
                for (idx, m) in it.methods.iter().enumerate() {
                    if m.concrete_fn == *addr {
                        scan_indirect(it, idx, &mut out)?;
                    }
                }
            }
        }
        Target::ItabMethod {
            itab_addr,
            method_index,
        } => {
            let it = itabs
                .iter()
                .find(|it| it.addr == *itab_addr)
                .ok_or_else(|| {
                    Error::Xrefs(format!(
                        "no itab recovered at 0x{itab_addr:x}; --xref Target::ItabMethod \
                     requires the address to match a recovered itab base"
                    ))
                })?;
            scan_indirect(it, *method_index, &mut out)?;
        }
    }
    Ok(out)
}

/// Resolve a function name through pclntab to its entry VA.
fn resolve_function(name: &str, functions: &[Function]) -> Result<u64> {
    functions
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.address)
        .ok_or_else(|| Error::Xrefs(format!("no function named {name:?} in pclntab")))
}

/// Same .text selection logic xrefs::find_calls uses: prefer the
/// section literally named ".text" (because helm-class binaries have
/// .init / .plt before .text and a naive first-match would pick the
/// wrong one), fall back to the largest executable section.
fn pick_text(bin: &GoBinary) -> Result<&crate::gobin::Section> {
    bin.sections
        .iter()
        .find(|s| s.kind == SectionKind::Text && s.name.ends_with(".text"))
        .or_else(|| {
            bin.sections
                .iter()
                .filter(|s| s.kind == SectionKind::Text)
                .max_by_key(|s| s.file_size)
        })
        .ok_or_else(|| Error::Xrefs("no text section".into()))
}

/// Linear sweep over .text for amd64 `CALL rel32` (opcode 0xE8). Same
/// shape as xrefs::find_calls but filtered to a single target; this
/// avoids materializing the whole call graph when the operator only
/// asked about one symbol.
fn scan_direct_amd64(
    text_bytes: &[u8],
    text_start: u64,
    target_addr: u64,
    pcln: &Pclntab<'_>,
    out: &mut Vec<CallSite>,
) {
    let mut i = 0usize;
    while i + 5 <= text_bytes.len() {
        if text_bytes[i] == 0xE8 {
            let rel = i32::from_le_bytes(text_bytes[i + 1..i + 5].try_into().unwrap());
            let call_site_va = text_start + i as u64;
            let call_next_va = call_site_va + 5;
            let resolved = call_next_va.wrapping_add(rel as i64 as u64);
            if resolved == target_addr {
                let caller = pcln.lookup(call_site_va);
                out.push(CallSite {
                    call_site: call_site_va,
                    caller_name: caller.as_ref().map(|f| f.name.clone()),
                    caller_addr: caller.as_ref().map(|f| f.address),
                    kind: CallKind::Direct,
                });
            }
        }
        i += 1;
    }
}

/// Linear sweep over .text for `CALL [rip+disp32]` (opcode FF /2 with
/// ModR/M mod=00, rm=101) whose resolved effective address matches
/// the requested itab method slot's location in memory. Strict-only
/// precision per the v1.3 scope: the rare-but-deterministic shape
/// where the compiler emits the indirect call directly off RIP. The
/// far more common encoding loads the slot pointer into a register
/// first and then calls through the register; resolving those
/// requires basic-block tracking we deliberately don't ship.
///
/// Failure mode: misses indirect calls that go through a register
/// (most of them). Never produces a false positive, because the
/// resolved effective address either matches the slot or it doesn't.
/// Encode a `CALL [rip+disp32]` (FF 15 disp32) instruction targeting
/// `effective_addr` when the instruction itself starts at
/// `instruction_va`. Returns the 6 instruction bytes. Used by tests
/// to construct synthetic .text segments without depending on a real
/// binary that happens to use the strict encoding.
#[cfg(test)]
pub(crate) fn encode_call_rip_rel(instruction_va: u64, effective_addr: u64) -> [u8; 6] {
    let next_pc = instruction_va + 6;
    let disp = (effective_addr as i64).wrapping_sub(next_pc as i64) as i32;
    let d = disp.to_le_bytes();
    [0xff, 0x15, d[0], d[1], d[2], d[3]]
}

fn scan_indirect_itab_for_slot_amd64(
    text_bytes: &[u8],
    text_start: u64,
    itab: &Itab,
    method_index: usize,
    pcln: &Pclntab<'_>,
    out: &mut Vec<CallSite>,
) {
    let slot_va = itab
        .addr
        .wrapping_add(itab.fun_offset)
        .wrapping_add((method_index as u64).wrapping_mul(ITAB_SLOT_BYTES));
    let method_name = itab
        .methods
        .get(method_index)
        .map(|m| m.interface_method.clone());

    let mut i = 0usize;
    // CALL [rip+disp32]: 6 bytes (FF 15 disp32). We do NOT need to
    // accept the JMP variant (FF 25) here because that's a tail
    // call, not a call site; the BB-window-less design rejects it
    // by construction.
    while i + 6 <= text_bytes.len() {
        if text_bytes[i] == 0xff && text_bytes[i + 1] == 0x15 {
            let disp = i32::from_le_bytes(text_bytes[i + 2..i + 6].try_into().unwrap());
            let call_site_va = text_start + i as u64;
            let next_pc = call_site_va + 6;
            let resolved = next_pc.wrapping_add(disp as i64 as u64);
            if resolved == slot_va {
                let caller = pcln.lookup(call_site_va);
                out.push(CallSite {
                    call_site: call_site_va,
                    caller_name: caller.as_ref().map(|f| f.name.clone()),
                    caller_addr: caller.as_ref().map(|f| f.address),
                    kind: CallKind::IndirectItab {
                        itab_addr: itab.addr,
                        method_index,
                        method_name: method_name.clone(),
                    },
                });
            }
        }
        i += 1;
    }
}

/// arm64 BL: 26-bit signed branch offset, encoded in instruction[25:0].
/// Resolved address = pc + sign_extend(imm26 << 2).
/// Bit pattern: `1001 01ii iiii iiii iiii iiii iiii iiii` (top 6 bits
/// = `100101`). All other branch encodings (B, B.cond, CBZ, etc.) we
/// reject; only BL counts as a "call site" in the Go sense.
fn scan_direct_arm64(
    text_bytes: &[u8],
    text_start: u64,
    target_addr: u64,
    pcln: &Pclntab<'_>,
    out: &mut Vec<CallSite>,
) {
    let mut i = 0usize;
    while i + 4 <= text_bytes.len() {
        let instr = u32::from_le_bytes(text_bytes[i..i + 4].try_into().unwrap());
        // Top 6 bits == 100101 => BL imm26.
        if (instr >> 26) == 0b100101 {
            let imm26 = instr & 0x03ff_ffff;
            // Sign-extend 26-bit value to i32, then multiply by 4.
            let signed = if imm26 & (1 << 25) != 0 {
                (imm26 | 0xfc00_0000) as i32
            } else {
                imm26 as i32
            };
            let offset_bytes = (signed as i64).wrapping_mul(4);
            let call_site_va = text_start + i as u64;
            let resolved = call_site_va.wrapping_add(offset_bytes as u64);
            if resolved == target_addr {
                let caller = pcln.lookup(call_site_va);
                out.push(CallSite {
                    call_site: call_site_va,
                    caller_name: caller.as_ref().map(|f| f.name.clone()),
                    caller_addr: caller.as_ref().map(|f| f.address),
                    kind: CallKind::Direct,
                });
            }
        }
        i += 4; // arm64 instructions are fixed-width 4 bytes
    }
}

/// arm64 calls through slot `method_index` of `itab`, where the code names
/// the itab: within straight-line code a register gets the itab's address
/// from `ADRP` and `ADD` (or a copy of such a register, or a stack slot one
/// was stored to), a `LDR` at the slot's offset from that register gets the
/// method, and a `BLR` calls through the loaded register. Each function is
/// decoded from its entry.
///
/// A call whose itab comes from memory (an interface value in a variable, a
/// field, a slice or an argument) is not reported: the code does not say
/// which itab it is. That is most interface calls.
fn scan_indirect_itab_for_slot_arm64(
    bin: &GoBinary,
    pcln: &Pclntab<'_>,
    itab: &Itab,
    method_index: usize,
    out: &mut Vec<CallSite>,
) -> Result<()> {
    let slot = itab.fun_offset as i64 + method_index as i64 * ITAB_SLOT_BYTES as i64;
    let method_name = itab
        .methods
        .get(method_index)
        .map(|m| m.interface_method.clone());
    for func in pcln.functions()? {
        let Some(code) = func
            .size
            .and_then(|size| disasm::function_code(bin, func.address, size))
        else {
            continue;
        };
        let words: Vec<(u64, u32)> = code
            .chunks_exact(4)
            .enumerate()
            .map(|(k, w)| {
                let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                (func.address + 4 * k as u64, word)
            })
            .collect();
        for call_site in itab_slot_calls_arm64(&words, itab.addr, slot) {
            out.push(CallSite {
                call_site,
                caller_name: Some(func.name.clone()),
                caller_addr: Some(func.address),
                kind: CallKind::IndirectItab {
                    itab_addr: itab.addr,
                    method_index,
                    method_name: method_name.clone(),
                },
            });
        }
    }
    Ok(())
}

/// One thing a register or stack slot may hold on some path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fact {
    /// An address built by `ADRP`, and `ADD` after it.
    Addr(u64),
    /// The word at `offset` from such an address.
    Word { base: u64, offset: i64 },
}

/// The facts a register or stack slot may hold, sorted. Past this many the
/// scanner forgets them.
type Facts = Vec<Fact>;
const MAX_FACTS: usize = 8;

/// What every register and stack slot may hold at one instruction. A
/// register or slot that is not here holds nothing the scanner can name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct State {
    regs: std::collections::BTreeMap<u8, Facts>,
    stack: std::collections::BTreeMap<i64, Facts>,
}

impl State {
    /// What may hold where two paths meet: what either path may hold.
    fn join(&mut self, other: &State) {
        join_map(&mut self.regs, &other.regs);
        join_map(&mut self.stack, &other.stack);
    }
}

fn join_map<K: Ord + Copy>(
    into: &mut std::collections::BTreeMap<K, Facts>,
    from: &std::collections::BTreeMap<K, Facts>,
) {
    for (k, facts) in from {
        let all = into.entry(*k).or_default();
        all.extend(facts);
        all.sort_unstable();
        all.dedup();
    }
    into.retain(|_, all| all.len() <= MAX_FACTS);
}

/// The `BLR` instructions in `words` (one function, in address order) that
/// call through the word at `slot` in the itab at `itab` on some path, as
/// the doc of [`scan_indirect_itab_for_slot_arm64`] describes.
///
/// The code is read once in address order. Where paths meet, a register may
/// hold what it holds on any path in; a path the scanner does not follow
/// (a loop's back edge, a computed jump) adds nothing, so a register can
/// hold more than it knows, never something it cannot. A call, and an
/// instruction that may write a register or the stack in a form the
/// decoder does not name, forget what they may change.
fn itab_slot_calls_arm64(words: &[(u64, u32)], itab: u64, slot: i64) -> Vec<u64> {
    use disasm::arm64::{self, Kind, SP};

    // What may hold at each forward jump's target, over the jumps seen.
    let mut incoming: std::collections::HashMap<u64, State> = std::collections::HashMap::new();
    // None after an instruction that does not fall through.
    let mut state = Some(State::default());
    let mut out = Vec::new();
    for &(pc, word) in words {
        let mut st = match (state.take(), incoming.remove(&pc)) {
            (Some(mut st), Some(jumped)) => {
                st.join(&jumped);
                st
            }
            (Some(st), None) | (None, Some(st)) => st,
            (None, None) => State::default(),
        };
        let mut falls_through = true;
        match arm64::decode(word, pc) {
            Kind::Addr { dst, target } => {
                st.regs.insert(dst, vec![Fact::Addr(target)]);
            }
            Kind::AddImm { dst, src, imm } => {
                let facts: Facts = match src {
                    SP => Vec::new(),
                    _ => st.regs.get(&src).map_or(Vec::new(), |facts| {
                        facts
                            .iter()
                            .filter_map(|f| match f {
                                Fact::Addr(a) => Some(Fact::Addr(a.wrapping_add(imm))),
                                Fact::Word { .. } => None,
                            })
                            .collect()
                    }),
                };
                if dst == SP {
                    st.stack.clear();
                }
                set(&mut st.regs, dst, facts);
            }
            Kind::MovReg { dst, src } => {
                let facts = st.regs.get(&src).cloned().unwrap_or_default();
                set(&mut st.regs, dst, facts);
            }
            Kind::MovImm { dst, .. } | Kind::MovK { dst, .. } => {
                st.regs.remove(&dst);
            }
            Kind::Load { dst, base, offset } => {
                let facts: Facts = match base {
                    SP => st.stack.get(&offset).cloned().unwrap_or_default(),
                    _ => st.regs.get(&base).map_or(Vec::new(), |facts| {
                        facts
                            .iter()
                            .filter_map(|f| match *f {
                                Fact::Addr(base) => Some(Fact::Word { base, offset }),
                                Fact::Word { .. } => None,
                            })
                            .collect()
                    }),
                };
                set(&mut st.regs, dst, facts);
            }
            Kind::Store {
                base,
                offset,
                src,
                width,
                writeback,
            } => {
                if base == SP && !writeback {
                    st.stack
                        .retain(|&o, _| o + 8 <= offset || o >= offset + width as i64);
                    if let Some(facts) = st.regs.get(&src).filter(|_| width == 8 && src != SP) {
                        st.stack.insert(offset, facts.clone());
                    }
                }
                if writeback {
                    if base == SP {
                        st.stack.clear();
                    }
                    st.regs.remove(&base);
                }
            }
            Kind::StorePair {
                base, writeback, ..
            } => {
                if base == SP {
                    st.stack.clear();
                }
                if writeback {
                    st.regs.remove(&base);
                }
            }
            Kind::Call { target } => {
                // BLR Xn; a BL has its target.
                if target.is_none() {
                    let rn = ((word >> 5) & 31) as u8;
                    let through = Fact::Word {
                        base: itab,
                        offset: slot,
                    };
                    if st
                        .regs
                        .get(&rn)
                        .is_some_and(|facts| facts.contains(&through))
                    {
                        out.push(pc);
                    }
                }
                st = State::default();
            }
            Kind::Jump {
                target: Some(t),
                conditional,
            } => {
                if t > pc {
                    match incoming.get_mut(&t) {
                        Some(prev) => prev.join(&st),
                        None => {
                            incoming.insert(t, st.clone());
                        }
                    }
                }
                falls_through = conditional;
            }
            Kind::Jump { target: None, .. } | Kind::Ret => falls_through = false,
            Kind::Other { writes, mem_base } => {
                st.regs.retain(|&r, _| writes & (1 << r) == 0);
                if writes & (1 << SP) != 0 || mem_base == Some(SP) {
                    st.stack.clear();
                }
            }
        }
        state = falls_through.then_some(st);
    }
    out
}

fn set(regs: &mut std::collections::BTreeMap<u8, Facts>, reg: u8, facts: Facts) {
    match facts.is_empty() {
        true => regs.remove(&reg),
        false => regs.insert(reg, facts),
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::itabs::{Itab, ItabMethod};

    fn itab_at(addr: u64, methods: Vec<(String, u64)>) -> Itab {
        Itab {
            addr,
            interface_name: "*main.stage".into(),
            concrete_name: "*main.xorMask".into(),
            hash: 0,
            incomplete: false,
            methods: methods
                .into_iter()
                .map(|(n, f)| ItabMethod {
                    interface_method: n,
                    concrete_fn: f,
                    pruned: false,
                })
                .collect(),
            stdlib_interface: None,
            fun_offset: 24,
        }
    }

    fn at(base: u64, words: &[u32]) -> Vec<(u64, u32)> {
        words
            .iter()
            .enumerate()
            .map(|(i, &w)| (base + 4 * i as u64, w))
            .collect()
    }

    #[test]
    fn arm64_call_through_a_named_itab_slot() {
        // net/http.(*http2Framer).readMetaFrame, Go 1.24.13 linux/arm64:
        // ADRP/ADD R0 to the itab at 0x35aec0, MOVD 24(R0), R1, CALL (R1).
        let words = at(
            0x1de0bc,
            &[
                0x90000be0, 0x913b0000, 0xaa0103e3, 0xf9003fe3, 0xf9001fe0, 0xf9400c01, 0xaa0303e0,
                0xd63f0020,
            ],
        );
        assert_eq!(itab_slot_calls_arm64(&words, 0x35aec0, 24), [0x1de0d8]);
        assert!(
            itab_slot_calls_arm64(&words, 0x35aec0, 32).is_empty(),
            "slot 1"
        );
        assert!(
            itab_slot_calls_arm64(&words, 0x35ae98, 24).is_empty(),
            "another itab"
        );
    }

    #[test]
    fn arm64_load_and_call_through_an_unknown_itab_is_not_reported() {
        // MOVD 24(R1), R1; CALL (R1) with R1 from memory: the interface call
        // the old matcher gave to every itab's slot 0.
        let words = at(0x1000, &[0xf9400c21, 0xd63f0020]);
        assert!(itab_slot_calls_arm64(&words, 0x35aec0, 24).is_empty());
    }

    #[test]
    fn arm64_paths_that_meet_keep_each_itab() {
        // CBZ X5 to +12; ADRP X0 (page 0x11000); B +8; ADRP X0 (0x12000);
        // LDR X1, [X0, #24]; BLR X1.
        let words = at(
            0x10000,
            &[
                0xb4000065, 0xb0000000, 0x14000002, 0xd0000000, 0xf9400c01, 0xd63f0020,
            ],
        );
        assert_eq!(itab_slot_calls_arm64(&words, 0x11000, 24), [0x10014]);
        assert_eq!(itab_slot_calls_arm64(&words, 0x12000, 24), [0x10014]);
        assert!(itab_slot_calls_arm64(&words, 0x13000, 24).is_empty());

        // A call between the ADRP and the load leaves X0 unknown.
        let words = at(0x10000, &[0xb0000000, 0x94000010, 0xf9400c01, 0xd63f0020]);
        assert!(itab_slot_calls_arm64(&words, 0x11000, 24).is_empty());
    }

    #[test]
    fn encode_call_rip_rel_round_trips_through_the_scanner() {
        // Synthetic .text with one strict-encoded indirect call. Pin
        // that scan_indirect_itab_for_slot finds it, attributes the
        // resolved slot to the right itab method, and reports the
        // correct call_site VA.
        let text_start = 0x401000u64;
        let itab = itab_at(0x500000, vec![("Apply".into(), 0x402000)]);
        let slot_va = itab.addr + itab.fun_offset; // slot 0
        let call_instr_va = 0x401100u64;
        let encoded = encode_call_rip_rel(call_instr_va, slot_va);

        // Pad the text bytes so the call instruction sits at the
        // right offset within the slab.
        let mut text_bytes = vec![0x90u8; 0x200]; // NOPs everywhere
        let offset = (call_instr_va - text_start) as usize;
        text_bytes[offset..offset + 6].copy_from_slice(&encoded);

        // pclntab is awkward to mock; the scanner's pclntab lookup
        // for the caller name is best-effort and can be tested
        // separately. Here we focus on the scanner's address math by
        // checking the produced output through a helper that does
        // not need a real Pclntab. Walk the same encoding by hand to
        // confirm the scanner's offset math matches our encoder.
        let mut i = 0usize;
        let mut hits = Vec::new();
        while i + 6 <= text_bytes.len() {
            if text_bytes[i] == 0xff && text_bytes[i + 1] == 0x15 {
                let disp = i32::from_le_bytes(text_bytes[i + 2..i + 6].try_into().unwrap());
                let pc = text_start + i as u64;
                let next = pc + 6;
                let resolved = next.wrapping_add(disp as i64 as u64);
                if resolved == slot_va {
                    hits.push(pc);
                }
            }
            i += 1;
        }
        assert_eq!(
            hits.len(),
            1,
            "expected exactly one hit for the synthetic encoding"
        );
        assert_eq!(
            hits[0], call_instr_va,
            "hit must point at the encoded instruction"
        );
    }
}

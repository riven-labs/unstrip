//! Find every `runtime.newproc` and `runtime.deferproc` call site in
//! `.text` and resolve the function value passed as the first argument.
//!
//! Go's compiler emits a narrow set of code shapes here. On amd64 the
//! typical sequence is:
//!
//! ```text
//!   48 8d 0d xx xx xx xx       LEA rcx, [rip + disp32]    ; load *funcval
//!   ...                                                   ; possibly stack store
//!   e8 xx xx xx xx             CALL runtime.newproc        ; relative call
//! ```
//!
//! The `*funcval` loaded into rcx points at a `funcval` struct whose
//! first uintptr is the actual function entry PC. We resolve the funcval
//! address from the LEA's RIP-relative displacement, dereference the
//! first uintptr, and that's the goroutine entry point.
//!
//! On arm64 the equivalent is `ADRP x0, ...` + `ADD x0, x0, ...`
//! followed by `BL runtime.newproc`.
//!
//! On 386 arguments go on the stack: `LEAL fv, AX; MOVL AX, 0(SP);
//! CALL runtime.newproc`. The funcval is the spawner's last argument (Go
//! 1.17 and earlier pass the argument size before it), so its slot is read
//! from the spawner's argument size in the function table.
//!
//! 32-bit arm and mips pass it the same way, past the saved link register
//! at the bottom of the frame, as do ppc64 before Go 1.18 and riscv64
//! before Go 1.19; from those releases ppc64 and riscv64 pass it in the
//! first argument register. The funcval's address is built as everywhere
//! on those architectures (see [`crate::disasm::risc`]).
//!
//! When pattern matching fails (the LEA isn't where we expect it, the
//! funcval isn't in a section we can read, etc.) we still emit the call
//! site with `target: None` so the analyst sees how many goroutines the
//! binary spawns even if we can't always name them.

use serde::Serialize;

use crate::disasm::{self, arm64, risc, x86, Val};
use crate::error::Error;
use crate::gobin::{Arch, GoBinary, SectionKind};
use crate::pclntab::{Function, PcLocation, Pclntab};
use crate::Result;

#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct GoroutineSpawn {
    /// PC of the CALL instruction in `.text`.
    pub call_site: u64,
    /// The runtime function being called (`runtime.newproc`,
    /// `runtime.deferproc`, ...).
    pub spawner: String,
    /// Address of the resolved target function, if we could decode the
    /// preceding instructions and read the funcval. None when the
    /// pattern didn't match or the funcval address was unmapped.
    pub target_addr: Option<u64>,
    /// Name of the target function from our recovered set. None when
    /// `target_addr` resolved but didn't match any known function.
    pub target_name: Option<String>,
    /// File and line of the call site itself, if the pcln pc-value
    /// table covers it (it usually does).
    pub file: Option<String>,
    pub line: Option<u32>,
    /// Why resolution succeeded or failed. Lets callers separate "we
    /// never found the LEA/ADRP load" from "we found it but the funcval
    /// pointer is outside any mapped section" without re-deriving the
    /// distinction from the Option fields.
    pub resolution: Resolution,
    /// Every frame at the call site, innermost first, from
    /// [`Pclntab::pc_location`]: when the `go` or `defer` statement sits in
    /// inlined code, the functions it was inlined through. The inline tree of
    /// a Go 1.18 or later binary is read only when the [`Pclntab`] passed to
    /// [`find_spawns`] has its gofunc.
    pub location: Option<PcLocation>,
    /// For a target that is a compiler wrapper (`.gowrapN`, `.deferwrapN`),
    /// the function the statement names: the one call the wrapper makes
    /// outside the runtime, or the closure built at the same statement that
    /// the wrapper runs through its context.
    pub wrapped_addr: Option<u64>,
    pub wrapped_name: Option<String>,
}

/// Outcome of attempting to resolve a goroutine spawn's funcval target.
/// Serialized as a kebab-case tag so JSON consumers can filter on it
/// without parsing free-form strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Resolution {
    /// Funcval pointer decoded and its entry PC read successfully.
    /// `target_name` may still be `None` if the entry PC doesn't match
    /// any recovered function (rare but possible).
    Resolved,
    /// No LEA (amd64) or ADRP/ADD (arm64) load was found in the window
    /// preceding the CALL. Either Go used a codegen shape we don't
    /// recognise or the funcval came from a register set further back.
    NoLeaPattern,
    /// The load pattern decoded cleanly but the resulting funcval
    /// pointer is outside any mapped section, so we couldn't read the
    /// entry PC. Usually points at a relocation we didn't apply.
    FuncvalUnmapped,
    /// The funcval is a closure built on the heap, and the code stores the
    /// entry of a closure or wrapper of the spawning function into its first
    /// word before the call: `LEAQ main.f.gowrap1(SB), CX; MOVQ CX, 0(AX)`.
    /// That function's name makes it a child of a function at the call
    /// site, and its first line is the call's line. Go 1.22 and later name
    /// such a wrapper `.gowrapN` or `.deferwrapN`, Go 1.18 to 1.21 `.funcN`
    /// and Go 1.17 `·dwrap·N`.
    Wrapper,
}

impl GoroutineSpawn {
    /// True when the target is known: the funcval's entry PC was read, or
    /// the closure it holds was found ([`Resolution::Wrapper`]). Does not
    /// require `target_name`; an entry PC outside the recovered function set
    /// still counts as resolved.
    pub fn is_resolved(&self) -> bool {
        matches!(self.resolution, Resolution::Resolved | Resolution::Wrapper)
    }
}

/// What the compiler made a closure for, read from the last element of its
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ClosureKind {
    /// A function literal: `.funcN`, or `.N` inside another literal before
    /// Go 1.22. Go 1.18 to 1.21 also wrap a `go` or `defer` call this way.
    Func,
    /// The wrapper of a `go` statement's call, Go 1.22 and later: `.gowrapN`.
    GoWrap,
    /// The wrapper of a `defer` statement's call, Go 1.22 and later:
    /// `.deferwrapN`.
    DeferWrap,
    /// The wrapper of a `go` or `defer` statement's call in Go 1.17:
    /// `·dwrap·N`.
    Dwrap,
}

/// A closure or wrapper and the function that encloses it, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Closure {
    pub addr: u64,
    pub name: String,
    pub kind: ClosureKind,
    /// The enclosing function's name: the closure's name without its last
    /// element.
    pub parent: String,
    /// The enclosing function's entry. None when it was inlined everywhere
    /// and has no body of its own.
    pub parent_addr: Option<u64>,
}

/// The enclosing function's name and the closure's kind, when `name` is the
/// name the compiler gives a closure or a `go`/`defer` wrapper.
pub fn closure_parent(name: &str) -> Option<(&str, ClosureKind)> {
    // Go 1.17 joins the wrapper to its function with a middle dot.
    if let Some((parent, n)) = name.rsplit_once("·dwrap·") {
        let numbered = !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
        return (numbered && !parent.is_empty()).then_some((parent, ClosureKind::Dwrap));
    }
    let (parent, last) = name.rsplit_once('.')?;
    let numbered = |prefix: &str| {
        last.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    let kind = if numbered("gowrap") {
        ClosureKind::GoWrap
    } else if numbered("deferwrap") {
        ClosureKind::DeferWrap
    } else if numbered("func") {
        ClosureKind::Func
    } else if numbered("") && closure_parent(parent).is_some() {
        // `main.f.func1.2`, a literal inside a literal before Go 1.22.
        ClosureKind::Func
    } else {
        return None;
    };
    // The parent must name a function: `main.func1` is package main's
    // function `func1`, and `example.com/x.func1` package x's.
    let last_element = parent.rsplit('/').next().unwrap_or(parent);
    if !last_element.contains('.') {
        return None;
    }
    Some((parent, kind))
}

/// Every closure and wrapper in `functions`, each with the function it is
/// written in, in function table order.
pub fn closures(functions: &[Function]) -> Vec<Closure> {
    let by_name: std::collections::HashMap<&str, u64> = functions
        .iter()
        .map(|f| (f.name.as_str(), f.address))
        .collect();
    functions
        .iter()
        .filter_map(|f| {
            let (parent, kind) = closure_parent(&f.name)?;
            Some(Closure {
                addr: f.address,
                name: f.name.clone(),
                kind,
                parent: parent.to_string(),
                parent_addr: by_name.get(parent).copied(),
            })
        })
        .collect()
}

/// The Go runtime functions we care about, in priority order.
/// `runtime.newproc` spawns a goroutine; `runtime.deferproc` registers
/// a deferred call; `runtime.go` is older. Add others as they show up.
const SPAWNER_NAMES: &[&str] = &[
    "runtime.newproc",
    "runtime.deferproc",
    "runtime.deferprocStack",
];

pub fn find_spawns(bin: &GoBinary, pcln: &Pclntab<'_>) -> Result<Vec<GoroutineSpawn>> {
    if let Some(reason) = disasm::unscanned(bin) {
        return Err(Error::Goroutines(reason));
    }
    let isa = risc::Isa::of(bin.arch);

    let functions = pcln.functions()?;
    let by_addr: std::collections::HashMap<u64, &Function> =
        functions.iter().map(|f| (f.address, f)).collect();

    // Build the spawner address table from our recovered function set.
    // If a spawner isn't recovered (e.g., this binary doesn't link
    // runtime.deferproc), skip it; that's normal.
    let mut spawners: Vec<(u64, &'static str)> = Vec::new();
    for name in SPAWNER_NAMES {
        if let Some(f) = functions.iter().find(|f| &f.name == name) {
            spawners.push((f.address, name));
        }
    }
    if spawners.is_empty() {
        return Ok(Vec::new());
    }
    let spawner_set: std::collections::HashMap<u64, &'static str> =
        spawners.iter().copied().collect();

    let mut out = Vec::new();
    if bin.arch == Arch::X86 {
        scan_386(bin, &spawner_set, &by_addr, pcln, &mut out)?;
        resolve_wrappers(bin, pcln, &functions, &spawner_set, &mut out);
        return Ok(out);
    }
    if let Some(isa) = isa {
        scan_risc(bin, isa, &spawner_set, &by_addr, pcln, &mut out)?;
        resolve_wrappers(bin, pcln, &functions, &spawner_set, &mut out);
        return Ok(out);
    }

    // Pick the actual .text section, not the first executable one.
    // .init and .plt appear before .text in the header table on most
    // ELFs and would shadow it under a naive first-match.
    let text = bin
        .sections
        .iter()
        .find(|s| s.kind == SectionKind::Text && s.name.ends_with(".text"))
        .or_else(|| {
            bin.sections
                .iter()
                .filter(|s| s.kind == SectionKind::Text)
                .max_by_key(|s| s.file_size)
        })
        .ok_or_else(|| Error::Goroutines("no text section".into()))?;
    let text_start_va = text.addr;
    let text_bytes = &bin.bytes[text.file_offset..text.file_offset + text.file_size];

    match bin.arch {
        Arch::X86_64 => scan_amd64(
            bin,
            text_bytes,
            text_start_va,
            &spawner_set,
            &by_addr,
            pcln,
            &mut out,
        )?,
        Arch::Aarch64 => scan_arm64(
            bin,
            text_bytes,
            text_start_va,
            &spawner_set,
            &by_addr,
            pcln,
            &mut out,
        )?,
        _ => unreachable!(),
    }
    resolve_wrappers(bin, pcln, &functions, &spawner_set, &mut out);
    Ok(out)
}

/// amd64 scan: look for `E8 xx xx xx xx` (CALL rel32) where the target
/// is one of our spawner addresses. For each hit, back-track 7 bytes
/// to look for `48 8d 0d xx xx xx xx` (LEA rcx, [rip+disp32]) loading
/// the funcval.
fn scan_amd64(
    bin: &GoBinary,
    text_bytes: &[u8],
    text_start_va: u64,
    spawners: &std::collections::HashMap<u64, &'static str>,
    by_addr: &std::collections::HashMap<u64, &Function>,
    pcln: &Pclntab<'_>,
    out: &mut Vec<GoroutineSpawn>,
) -> Result<()> {
    // Linear scan. Could be smarter (skip non-executable runs, follow
    // function boundaries via the functab) but at sub-100ms on helm the
    // dumb version is fast enough.
    let mut i = 0;
    while i + 5 <= text_bytes.len() {
        if text_bytes[i] == 0xE8 {
            let rel = i32::from_le_bytes(text_bytes[i + 1..i + 5].try_into().unwrap());
            let call_site_va = text_start_va + i as u64;
            let call_next_va = call_site_va + 5;
            let target_va = call_next_va.wrapping_add(rel as i64 as u64);
            if let Some(&spawner_name) = spawners.get(&target_va) {
                let (target_addr, target_name, resolution) =
                    resolve_amd64_target(bin, text_bytes, text_start_va, i, by_addr);
                let (file, line) = pcln.pc_position(call_site_va);
                let location = pcln.pc_location(call_site_va);
                out.push(GoroutineSpawn {
                    call_site: call_site_va,
                    spawner: spawner_name.to_string(),
                    target_addr,
                    target_name,
                    file,
                    line,
                    resolution,
                    location,
                    wrapped_addr: None,
                    wrapped_name: None,
                });
            }
        }
        i += 1;
    }
    Ok(())
}

/// Look at the bytes immediately before a CALL site for a Go-codegen
/// LEA loading a funcval pointer. We check the common pattern
/// `48 8d 0d xx xx xx xx` (REX.W LEA rcx, [rip+disp32]) at offsets
/// 7, 9, 11, 13 bytes before the CALL (Go often emits a few setup
/// instructions between the LEA and the CALL).
fn resolve_amd64_target(
    bin: &GoBinary,
    text_bytes: &[u8],
    text_start_va: u64,
    call_offset: usize,
    by_addr: &std::collections::HashMap<u64, &Function>,
) -> (Option<u64>, Option<String>, Resolution) {
    // Track whether we saw the LEA pattern at all so we can distinguish
    // "no pattern" from "pattern present but funcval pointer unmapped".
    let mut saw_pattern = false;
    for back in [7usize, 9, 11, 13, 16, 19, 22, 25] {
        if call_offset < back {
            continue;
        }
        let pos = call_offset - back;
        if text_bytes.len() < pos + 7 {
            continue;
        }
        // REX.W + LEA r64, [rip+disp32] = 48 8d /r modrm
        // For LEA rcx, [rip+...] the modrm byte is 0x0d (rcx, [rip+disp32])
        // For LEA rax, [rip+...] the modrm byte is 0x05 (rax, ...)
        // Go's newproc takes the funcval in rax (Go's internal calling
        // convention for ABIInternal); older versions used rcx.
        if text_bytes[pos] != 0x48 || text_bytes[pos + 1] != 0x8d {
            continue;
        }
        let modrm = text_bytes[pos + 2];
        if !matches!(modrm, 0x05 | 0x0d | 0x15 | 0x1d | 0x35 | 0x3d) {
            continue;
        }
        saw_pattern = true;
        let disp = i32::from_le_bytes(text_bytes[pos + 3..pos + 7].try_into().unwrap());
        let lea_next_va = text_start_va + (pos + 7) as u64;
        let funcval_va = lea_next_va.wrapping_add(disp as i64 as u64);
        // The address of code is not a funcval: Go 1.17 and later load a
        // wrapper's entry here to store it into a heap closure.
        if by_addr.contains_key(&funcval_va) {
            continue;
        }

        // funcval struct: first uintptr is the function entry PC.
        if let Some(buf) = bin.read_at_addr(funcval_va, 8) {
            let entry_pc = u64::from_le_bytes(buf.try_into().unwrap());
            let name = by_addr.get(&entry_pc).map(|f| f.name.clone());
            return (Some(entry_pc), name, Resolution::Resolved);
        }
    }
    let reason = if saw_pattern {
        Resolution::FuncvalUnmapped
    } else {
        Resolution::NoLeaPattern
    };
    (None, None, reason)
}

/// 386 scan: every function decoded from its entry. Within a basic block,
/// a register loaded by `LEAL fv, r` carries the funcval address to the
/// stack slot it is stored to; at a call to a spawner, the slot of its last
/// argument names the funcval.
fn scan_386(
    bin: &GoBinary,
    spawners: &std::collections::HashMap<u64, &'static str>,
    by_addr: &std::collections::HashMap<u64, &Function>,
    pcln: &Pclntab<'_>,
    out: &mut Vec<GoroutineSpawn>,
) -> Result<()> {
    // The funcval is the last argument: `newproc(fn)` from Go 1.18,
    // `newproc(siz, fn)` before. Without the recorded argument size, the
    // table layout says which.
    let fallback_slot = if pcln.is_go118_or_later() { 0 } else { 4 };
    let slots: std::collections::HashMap<u64, i64> = spawners
        .keys()
        .map(|&addr| {
            let args = pcln
                .func_entry_at(addr)
                .and_then(|entry| pcln.func_fields(&entry))
                .map(|fields| fields.args);
            let slot = match args {
                Some(args) if args >= 4 => i64::from(args) - 4,
                _ => fallback_slot,
            };
            (addr, slot)
        })
        .collect();

    disasm::each_function_386(bin, pcln, |_, _, insns| {
        let entry = insns.first().map_or(0, |&(pc, _)| pc);
        let end = insns.last().map_or(0, |&(pc, insn)| pc + insn.len as u64);
        let labels: std::collections::HashSet<u64> = insns
            .iter()
            .filter_map(|&(_, insn)| match insn.kind {
                x86::Kind::Jump {
                    target: Some(t), ..
                } if entry <= t && t < end => Some(t),
                _ => None,
            })
            .collect();
        // Addresses held in registers and stored to stack words, since the
        // block began.
        let mut regs = [None; 8];
        let mut stack: std::collections::HashMap<i64, u64> = std::collections::HashMap::new();
        for &(pc, insn) in insns {
            if labels.contains(&pc) {
                regs = [None; 8];
                stack.clear();
            }
            match insn.kind {
                x86::Kind::Lea { dst, target } => regs[dst as usize % 8] = Some(target),
                x86::Kind::MovReg { dst, src } => regs[dst as usize % 8] = regs[src as usize % 8],
                x86::Kind::MovImm { dst, .. } => regs[dst as usize % 8] = None,
                x86::Kind::Store {
                    mem:
                        x86::Mem::Base {
                            reg: x86::RSP,
                            index: None,
                            disp,
                        },
                    src,
                    ..
                } => {
                    let val = match src {
                        x86::Src::Reg(r) => regs[r as usize % 8],
                        x86::Src::Imm(_) => None,
                    };
                    match val {
                        Some(addr) => stack.insert(disp, addr),
                        None => stack.remove(&disp),
                    };
                }
                x86::Kind::Store { .. } => (),
                x86::Kind::Call { target } => {
                    if let Some(&spawner_name) = target.and_then(|t| spawners.get(&t)) {
                        let slot = target.and_then(|t| slots.get(&t)).copied();
                        let funcval = slot.and_then(|slot| stack.get(&slot)).copied();
                        let (target_addr, target_name, resolution) = match funcval {
                            None => (None, None, Resolution::NoLeaPattern),
                            Some(funcval) => match bin.read_at_addr(funcval, 4) {
                                Some(buf) => {
                                    let entry_pc =
                                        u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as u64;
                                    let name = by_addr.get(&entry_pc).map(|f| f.name.clone());
                                    (Some(entry_pc), name, Resolution::Resolved)
                                }
                                None => (None, None, Resolution::FuncvalUnmapped),
                            },
                        };
                        let (file, line) = pcln.pc_position(pc);
                        let location = pcln.pc_location(pc);
                        out.push(GoroutineSpawn {
                            call_site: pc,
                            spawner: spawner_name.to_string(),
                            target_addr,
                            target_name,
                            file,
                            line,
                            resolution,
                            location,
                            wrapped_addr: None,
                            wrapped_name: None,
                        });
                    }
                    regs = [None; 8];
                    stack.clear();
                }
                x86::Kind::Jump { .. } | x86::Kind::Ret | x86::Kind::Stop => {
                    regs = [None; 8];
                    stack.clear();
                }
                x86::Kind::Other { writes, mem_write } => {
                    for (r, reg) in regs.iter_mut().enumerate() {
                        if writes & (1 << r) != 0 {
                            *reg = None;
                        }
                    }
                    if mem_write.is_some() {
                        stack.clear();
                    }
                }
            }
        }
    })?;
    Ok(())
}

/// 32-bit arm, mips, ppc64 and riscv64: every function decoded from its
/// entry. The funcval is in the first argument register under the register
/// ABI (ppc64 from Go 1.18, riscv64 from Go 1.19), and otherwise the
/// spawner's last stack argument, read as on 386 past the words the
/// architecture reserves at the bottom of the frame. Within a basic block a
/// register tracks the address `LUI` and `ADDIU`, `ADDIS` and `ADDI`,
/// `AUIPC` and `ADDI`, or an arm literal-pool load builds, and a store to
/// the stack carries it to its slot.
fn scan_risc(
    bin: &GoBinary,
    isa: risc::Isa,
    spawners: &std::collections::HashMap<u64, &'static str>,
    by_addr: &std::collections::HashMap<u64, &Function>,
    pcln: &Pclntab<'_>,
    out: &mut Vec<GoroutineSpawn>,
) -> Result<()> {
    use risc::{Kind, Mem, Src};

    let register_abi = risc::register_abi(bin, pcln, isa);
    let ps = bin.pointer_size() as i64;
    let fixed = isa.fixed_frame();
    let fallback_slot = fixed + if pcln.is_go118_or_later() { 0 } else { ps };
    let slots: std::collections::HashMap<u64, i64> = spawners
        .keys()
        .map(|&addr| {
            let args = pcln
                .func_entry_at(addr)
                .and_then(|entry| pcln.func_fields(&entry))
                .map(|fields| i64::from(fields.args));
            let slot = match args {
                Some(args) if args >= ps => fixed + args - ps,
                _ => fallback_slot,
            };
            (addr, slot)
        })
        .collect();
    let sp = isa.sp();

    risc::each_function(bin, pcln, isa, |func, insns| {
        let start = func.address;
        // The function's whole span, literal pool included.
        let end = start.saturating_add(func.size.unwrap_or(0));
        let labels: std::collections::HashSet<u64> = insns
            .iter()
            .filter_map(|&(_, insn)| match insn.kind {
                Kind::Jump {
                    target: Some(t), ..
                } if start <= t && t < end => Some(t),
                _ => None,
            })
            .collect();
        let mut regs = [Val::Unknown; 32];
        let mut stack: std::collections::HashMap<i64, Val> = std::collections::HashMap::new();
        for &(pc, insn) in insns {
            if labels.contains(&pc) {
                regs = [Val::Unknown; 32];
                stack.clear();
            }
            match insn.kind {
                Kind::Store {
                    base,
                    offset,
                    src,
                    width,
                    writeback,
                } => {
                    if base == sp {
                        let val = match src {
                            Src::Reg(r) => risc::settle(regs[r as usize % 32]),
                            Src::Zero => Val::Imm(0),
                            Src::Unknown => Val::Unknown,
                        };
                        stack.retain(|&slot, _| {
                            slot + ps <= offset || offset + i64::from(width) <= slot
                        });
                        if i64::from(width) == ps {
                            stack.insert(offset, val);
                        }
                    }
                    if writeback {
                        regs[base as usize % 32] = Val::Unknown;
                        if base == sp {
                            stack.clear();
                        }
                    }
                }
                Kind::Call { target } => {
                    if let Some(&spawner_name) = target.and_then(|t| spawners.get(&t)) {
                        let funcval = if register_abi {
                            isa.abi().first().map(|&r| regs[r as usize])
                        } else {
                            target
                                .and_then(|t| slots.get(&t))
                                .and_then(|slot| stack.get(slot))
                                .copied()
                        };
                        let (target_addr, target_name, resolution) = match funcval {
                            Some(Val::Addr {
                                target: funcval, ..
                            }) => match risc::read_word(bin, funcval, ps as usize) {
                                Some(entry_pc) => {
                                    let name = by_addr.get(&entry_pc).map(|f| f.name.clone());
                                    (Some(entry_pc), name, Resolution::Resolved)
                                }
                                None => (None, None, Resolution::FuncvalUnmapped),
                            },
                            _ => (None, None, Resolution::NoLeaPattern),
                        };
                        let (file, line) = pcln.pc_position(pc);
                        let location = pcln.pc_location(pc);
                        out.push(GoroutineSpawn {
                            call_site: pc,
                            spawner: spawner_name.to_string(),
                            target_addr,
                            target_name,
                            file,
                            line,
                            resolution,
                            location,
                            wrapped_addr: None,
                            wrapped_name: None,
                        });
                    }
                    regs = [Val::Unknown; 32];
                    stack.clear();
                }
                Kind::Jump { .. } | Kind::Ret => {
                    regs = [Val::Unknown; 32];
                    stack.clear();
                }
                Kind::Other { writes, mem } => {
                    for (r, reg) in regs.iter_mut().enumerate() {
                        if writes & (1 << r) != 0 {
                            *reg = Val::Unknown;
                        }
                    }
                    if writes & (1 << sp) != 0 || mem == Mem::Unknown || mem == Mem::Base(sp) {
                        stack.clear();
                    }
                }
                Kind::Load {
                    dst,
                    base,
                    writeback,
                    ..
                } => {
                    regs[dst as usize % 32] = Val::Unknown;
                    if writeback {
                        regs[base as usize % 32] = Val::Unknown;
                    }
                }
                kind => {
                    let pool = |addr, width| risc::pool_value(bin, (start, end), addr, width, pc);
                    let read = |r: u8| regs[r as usize % 32];
                    match risc::value(isa, pc, kind, read, pool) {
                        Some((dst, val)) => {
                            if dst == sp {
                                stack.clear();
                            }
                            regs[dst as usize % 32] = val;
                        }
                        None => {
                            for (r, reg) in regs.iter_mut().enumerate() {
                                if kind.writes() & (1 << r) != 0 {
                                    *reg = Val::Unknown;
                                }
                            }
                        }
                    }
                }
            }
        }
    })?;
    Ok(())
}

/// arm64 scan: look for `BL` instructions (top byte 0x94 in little-endian
/// after the rel26 displacement). Encoding: `100101 imm26` where imm26 is
/// a signed 26-bit displacement in 4-byte units.
fn scan_arm64(
    bin: &GoBinary,
    text_bytes: &[u8],
    text_start_va: u64,
    spawners: &std::collections::HashMap<u64, &'static str>,
    by_addr: &std::collections::HashMap<u64, &Function>,
    pcln: &Pclntab<'_>,
    out: &mut Vec<GoroutineSpawn>,
) -> Result<()> {
    // arm64 instructions are 4-byte aligned. Iterate every 4 bytes.
    let mut i = 0;
    while i + 4 <= text_bytes.len() {
        let insn = u32::from_le_bytes(text_bytes[i..i + 4].try_into().unwrap());
        // BL: top 6 bits == 100101 (0x25), 26-bit signed displacement.
        if (insn >> 26) == 0x25 {
            let imm26 = insn & 0x03ff_ffff;
            // Sign-extend imm26 from 26 bits, shift left 2 (instruction units).
            let signed = if imm26 & 0x0200_0000 != 0 {
                (imm26 as i64) | !0x03ff_ffff
            } else {
                imm26 as i64
            };
            let call_site_va = text_start_va + i as u64;
            let target_va = call_site_va.wrapping_add((signed << 2) as u64);
            if let Some(&spawner_name) = spawners.get(&target_va) {
                let (target_addr, target_name, resolution) =
                    resolve_arm64_target(bin, text_bytes, text_start_va, i, by_addr);
                let (file, line) = pcln.pc_position(call_site_va);
                let location = pcln.pc_location(call_site_va);
                out.push(GoroutineSpawn {
                    call_site: call_site_va,
                    spawner: spawner_name.to_string(),
                    target_addr,
                    target_name,
                    file,
                    line,
                    resolution,
                    location,
                    wrapped_addr: None,
                    wrapped_name: None,
                });
            }
        }
        i += 4;
    }
    Ok(())
}

/// Resolve the funcval target for an arm64 BL. The typical Go codegen
/// shape is:
///
/// ```text
///   ADRP x0, page             ; bits [31:12] of page address
///   ADD  x0, x0, #lo12         ; bits [11:0] of address
///   ...
///   BL   runtime.newproc
/// ```
///
/// We scan back 1-8 instructions for an ADRP/ADD pair targeting x0, x1,
/// or x2 (Go's calling convention puts the funcval pointer in one of
/// the first few argument registers).
fn resolve_arm64_target(
    bin: &GoBinary,
    text_bytes: &[u8],
    text_start_va: u64,
    call_offset: usize,
    by_addr: &std::collections::HashMap<u64, &Function>,
) -> (Option<u64>, Option<String>, Resolution) {
    let mut saw_pattern = false;
    // Look backward up to 8 instructions (32 bytes).
    let mut pos = call_offset;
    for _ in 0..8 {
        if pos < 8 {
            break;
        }
        pos -= 4;
        let candidate_adrp = pos;
        if candidate_adrp + 8 > text_bytes.len() {
            continue;
        }
        let adrp = u32::from_le_bytes(
            text_bytes[candidate_adrp..candidate_adrp + 4]
                .try_into()
                .unwrap(),
        );
        let add = u32::from_le_bytes(
            text_bytes[candidate_adrp + 4..candidate_adrp + 8]
                .try_into()
                .unwrap(),
        );

        // ADRP encoding: top byte 0x90 OR 0xb0 (the immlo bits steal
        // the high two bits). Easiest check: bits [31:24] roughly 0x90 to 0xb0.
        if (adrp >> 31) & 1 != 1 {
            continue;
        }
        if ((adrp >> 24) & 0x1f) != 0x10 {
            continue;
        }
        let rd_adrp = adrp & 0x1f;
        if rd_adrp > 2 {
            continue; // not x0/x1/x2; not the function argument
        }
        let immlo = (adrp >> 29) & 0x3;
        let immhi = (adrp >> 5) & 0x7ffff;
        let imm = ((immhi << 2) | immlo) as i64;
        let imm_signed = if imm & (1 << 20) != 0 {
            imm | !0x001f_ffff
        } else {
            imm
        };
        let adrp_va = text_start_va + candidate_adrp as u64;
        let page = (adrp_va & !0xfff).wrapping_add((imm_signed << 12) as u64);

        // ADD (immediate) 64-bit: 100100010 sf imm12 rn rd, where sf bit is set.
        // Pattern bits [31:22] = 1001000100 = 0x244.
        if (add >> 22) & 0x3ff != 0x244 {
            continue;
        }
        let rd_add = add & 0x1f;
        let rn_add = (add >> 5) & 0x1f;
        if rd_add != rd_adrp || rn_add != rd_adrp {
            continue;
        }
        let imm12 = (add >> 10) & 0xfff;
        let funcval_va = page.wrapping_add(imm12 as u64);
        if by_addr.contains_key(&funcval_va) {
            continue;
        }
        saw_pattern = true;

        if let Some(buf) = bin.read_at_addr(funcval_va, 8) {
            let entry_pc = u64::from_le_bytes(buf.try_into().unwrap());
            let name = by_addr.get(&entry_pc).map(|f| f.name.clone());
            return (Some(entry_pc), name, Resolution::Resolved);
        }
    }
    let reason = if saw_pattern {
        Resolution::FuncvalUnmapped
    } else {
        Resolution::NoLeaPattern
    };
    (None, None, reason)
}

/// Names the target of each site the funcval scan left unresolved where the
/// code builds the funcval as a heap closure (see [`Resolution::Wrapper`]).
///
/// A candidate is a closure or wrapper written in a function at the call
/// site, whose first line is the call's line, and whose entry the spawning
/// function stores into the first word of an object. The stores between the
/// previous `go` or `defer` call of the function and this one decide first.
/// The compiler also moves the closure's construction out of line and jumps
/// back to the call; then the whole function's stores decide, when the site
/// is the only one of its kind on its line and exactly one candidate fits.
fn resolve_wrappers(
    bin: &GoBinary,
    pcln: &Pclntab<'_>,
    functions: &[Function],
    spawners: &std::collections::HashMap<u64, &'static str>,
    spawns: &mut [GoroutineSpawn],
) {
    let by_addr: std::collections::HashMap<u64, &Function> =
        functions.iter().map(|f| (f.address, f)).collect();
    let mut sites_by_function: std::collections::BTreeMap<u64, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (idx, site) in spawns.iter().enumerate() {
        if let Some(location) = &site.location {
            sites_by_function
                .entry(location.entry)
                .or_default()
                .push(idx);
        }
    }
    let line_of = |f: &Function| match f.start_line {
        Some(line) => Some(line),
        None => pcln.pc_position(f.address).1,
    };
    let is_wrapper = |kind: ClosureKind| {
        matches!(
            kind,
            ClosureKind::GoWrap | ClosureKind::DeferWrap | ClosureKind::Dwrap
        )
    };
    for (entry, indices) in sites_by_function {
        if indices.iter().all(|&idx| spawns[idx].is_resolved()) {
            continue;
        }
        let Some(func) = by_addr.get(&entry) else {
            continue;
        };
        let stores = closure_stores(bin, func, spawners, &by_addr);
        for &idx in &indices {
            let site = &spawns[idx];
            if site.is_resolved() {
                continue;
            }
            let Some(line) = site.line else {
                continue;
            };
            let frames: Vec<&str> = site
                .location
                .iter()
                .flat_map(|l| l.frames.iter())
                .filter_map(|f| f.function.as_deref())
                .collect();
            let spawns_goroutine = site.spawner == "runtime.newproc";
            let candidates_in = |addrs: &[u64]| -> Vec<(&Function, ClosureKind)> {
                addrs
                    .iter()
                    .filter_map(|addr| by_addr.get(addr).copied())
                    .filter_map(|f| {
                        let (parent, kind) = closure_parent(&f.name)?;
                        let fits = match kind {
                            ClosureKind::GoWrap => spawns_goroutine,
                            ClosureKind::DeferWrap => !spawns_goroutine,
                            _ => true,
                        };
                        let proven = fits && frames.contains(&parent) && line_of(f) == Some(line);
                        proven.then_some((f, kind))
                    })
                    .collect()
            };
            let window = stores.by_call.get(&site.call_site);
            let mut candidates = candidates_in(window.map_or(&[][..], Vec::as_slice));
            // The funcval passed is the last closure built: a wrapper that
            // runs another literal captures it, so that literal comes first.
            let mut target = candidates
                .iter()
                .rev()
                .find(|(_, kind)| is_wrapper(*kind))
                .or_else(|| candidates.last())
                .copied();
            let alone_on_line = indices
                .iter()
                .filter(|&&other| {
                    spawns[other].line == Some(line) && spawns[other].spawner == site.spawner
                })
                .count()
                == 1;
            if target.is_none() && alone_on_line {
                candidates = candidates_in(&stores.all);
                candidates.sort_by_key(|(f, _)| f.address);
                candidates.dedup_by_key(|(f, _)| f.address);
                let wrappers: Vec<&(&Function, ClosureKind)> = candidates
                    .iter()
                    .filter(|(_, kind)| is_wrapper(*kind))
                    .collect();
                target = match (wrappers.as_slice(), candidates.as_slice()) {
                    ([only], _) => Some(**only),
                    ([], [only]) => Some(*only),
                    _ => None,
                };
            }
            let Some((target, kind)) = target else {
                continue;
            };
            let wrapped = match is_wrapper(kind) {
                false => None,
                true => match wrapper_call(bin, pcln, target, &by_addr) {
                    WrapperCall::Direct(f) => Some(f),
                    WrapperCall::Unknown => None,
                    WrapperCall::Indirect => {
                        // `go func(n int) { ... }(3)`: the wrapper calls the
                        // literal through its context, and the literal was
                        // built at this statement too.
                        let literals: Vec<&Function> = candidates
                            .iter()
                            .filter(|(f, kind)| {
                                *kind == ClosureKind::Func && f.address != target.address
                            })
                            .map(|(f, _)| *f)
                            .collect();
                        match literals.as_slice() {
                            [only] => Some(*only),
                            _ => None,
                        }
                    }
                },
            };
            let site = &mut spawns[idx];
            site.target_addr = Some(target.address);
            site.target_name = Some(target.name.clone());
            site.resolution = Resolution::Wrapper;
            site.wrapped_addr = wrapped.map(|f| f.address);
            site.wrapped_name = wrapped.map(|f| f.name.clone());
        }
    }
}

/// The function entries `func` stores into the first word of an object.
struct ClosureStores {
    /// Per call to a spawner, the stores since the previous one, in code
    /// order.
    by_call: std::collections::HashMap<u64, Vec<u64>>,
    /// Every store in the function.
    all: Vec<u64>,
}

fn closure_stores(
    bin: &GoBinary,
    func: &Function,
    spawners: &std::collections::HashMap<u64, &'static str>,
    by_addr: &std::collections::HashMap<u64, &Function>,
) -> ClosureStores {
    let mut res = std::collections::HashMap::new();
    let mut window: Vec<u64> = Vec::new();
    let stored = |addr: Option<u64>, window: &mut Vec<u64>| {
        if let Some(addr) = addr.filter(|a| by_addr.contains_key(a)) {
            window.push(addr);
        }
    };
    match decode_function(bin, func) {
        Decoded::X86(insns) => {
            let mut regs: [Option<u64>; 16] = [None; 16];
            for (pc, insn) in insns {
                match insn.kind {
                    x86::Kind::Lea { dst, target } => regs[dst as usize % 16] = Some(target),
                    x86::Kind::MovImm { dst, value } => {
                        // A 386 `MOVL $fn, r` is an address; on amd64 Go
                        // loads addresses with LEA.
                        let addr = (bin.arch == Arch::X86).then_some(value);
                        regs[dst as usize % 16] = addr;
                    }
                    x86::Kind::MovReg { dst, src } => {
                        regs[dst as usize % 16] = regs[src as usize % 16]
                    }
                    x86::Kind::Store {
                        mem:
                            x86::Mem::Base {
                                reg,
                                index: None,
                                disp: 0,
                            },
                        src: x86::Src::Reg(src),
                        ..
                    } if reg != x86::RSP => stored(regs[src as usize % 16], &mut window),
                    x86::Kind::Store { .. } => (),
                    x86::Kind::Call { target } => {
                        if target.is_some_and(|t| spawners.contains_key(&t)) {
                            res.insert(pc, std::mem::take(&mut window));
                        }
                        regs = [None; 16];
                    }
                    x86::Kind::Jump { .. } | x86::Kind::Ret | x86::Kind::Stop => regs = [None; 16],
                    x86::Kind::Other { writes, .. } => {
                        for (r, reg) in regs.iter_mut().enumerate() {
                            if writes & (1 << r) != 0 {
                                *reg = None;
                            }
                        }
                    }
                }
            }
        }
        Decoded::Arm64(insns) => {
            let mut regs: [Option<u64>; 32] = [None; 32];
            for (pc, kind) in insns {
                match kind {
                    arm64::Kind::Addr { dst, target } => regs[dst as usize % 32] = Some(target),
                    arm64::Kind::AddImm { dst, src, imm } => {
                        regs[dst as usize % 32] =
                            regs[src as usize % 32].map(|v| v.wrapping_add(imm))
                    }
                    arm64::Kind::MovReg { dst, src } => {
                        regs[dst as usize % 32] = regs[src as usize % 32]
                    }
                    arm64::Kind::MovImm { dst, .. }
                    | arm64::Kind::MovK { dst, .. }
                    | arm64::Kind::Load { dst, .. } => regs[dst as usize % 32] = None,
                    arm64::Kind::Store {
                        base,
                        offset: 0,
                        src,
                        width: 8,
                        writeback: false,
                    } if base != arm64::SP && src != arm64::SP => {
                        stored(regs[src as usize % 32], &mut window)
                    }
                    arm64::Kind::Store { .. } | arm64::Kind::StorePair { .. } => (),
                    arm64::Kind::Call { target } => {
                        if target.is_some_and(|t| spawners.contains_key(&t)) {
                            res.insert(pc, std::mem::take(&mut window));
                        }
                        regs = [None; 32];
                    }
                    arm64::Kind::Jump { .. } | arm64::Kind::Ret => regs = [None; 32],
                    arm64::Kind::Other { writes, .. } => {
                        for (r, reg) in regs.iter_mut().enumerate() {
                            if writes & (1 << r) != 0 {
                                *reg = None;
                            }
                        }
                    }
                }
            }
        }
        Decoded::Risc(isa, insns) => {
            use risc::{Kind, Src};

            let span = (
                func.address,
                func.address.saturating_add(func.size.unwrap_or(0)),
            );
            let word = u8::try_from(bin.pointer_size()).unwrap_or(8);
            let sp = isa.sp();
            let mut regs = [Val::Unknown; 32];
            for (pc, insn) in insns {
                match insn.kind {
                    Kind::Store {
                        base,
                        offset: 0,
                        src: Src::Reg(src),
                        width,
                        writeback: false,
                    } if base != sp && width == word => {
                        if let Val::Addr { target, .. } = risc::settle(regs[src as usize % 32]) {
                            stored(Some(target), &mut window);
                        }
                    }
                    Kind::Call { target } => {
                        if target.is_some_and(|t| spawners.contains_key(&t)) {
                            res.insert(pc, std::mem::take(&mut window));
                        }
                        regs = [Val::Unknown; 32];
                    }
                    Kind::Jump { .. } | Kind::Ret => regs = [Val::Unknown; 32],
                    kind => {
                        let pool = |addr, width| risc::pool_value(bin, span, addr, width, pc);
                        let read = |r: u8| regs[r as usize % 32];
                        let set = risc::value(isa, pc, kind, read, pool);
                        for (r, reg) in regs.iter_mut().enumerate() {
                            if kind.writes() & (1 << r) != 0 {
                                *reg = Val::Unknown;
                            }
                        }
                        if let Some((dst, val)) = set {
                            regs[dst as usize % 32] = val;
                        }
                    }
                }
            }
        }
        Decoded::None => (),
    }
    let mut all: Vec<u64> = res.values().flatten().copied().collect();
    all.extend(window);
    ClosureStores { by_call: res, all }
}

/// What the wrapper `func` calls: one function outside the runtime and no
/// function value, or one function value and no function outside the
/// runtime. Every call must sit in the wrapper itself, by its inline tree:
/// when the statement's callee was inlined into the wrapper, the calls left
/// are the callee's own, and none of them is the statement's.
fn wrapper_call<'f>(
    bin: &GoBinary,
    pcln: &Pclntab<'_>,
    func: &Function,
    by_addr: &std::collections::HashMap<u64, &'f Function>,
) -> WrapperCall<'f> {
    let calls: Vec<(u64, Option<u64>)> = match decode_function(bin, func) {
        Decoded::X86(insns) => insns
            .iter()
            .filter_map(|(pc, insn)| match insn.kind {
                x86::Kind::Call { target } => Some((*pc, target)),
                _ => None,
            })
            .collect(),
        Decoded::Arm64(insns) => insns
            .iter()
            .filter_map(|(pc, kind)| match kind {
                arm64::Kind::Call { target } => Some((*pc, *target)),
                _ => None,
            })
            .collect(),
        Decoded::Risc(_, insns) => insns
            .iter()
            .filter_map(|(pc, insn)| match insn.kind {
                risc::Kind::Call { target } => Some((*pc, target)),
                _ => None,
            })
            .collect(),
        Decoded::None => return WrapperCall::Unknown,
    };
    let mut targets = Vec::new();
    let mut indirect = 0usize;
    for (pc, target) in calls {
        let Some(location) = pcln.pc_location(pc) else {
            return WrapperCall::Unknown;
        };
        if location.inlining != crate::pclntab::Inlining::Complete || location.frames.len() != 1 {
            return WrapperCall::Unknown;
        }
        match target {
            Some(target) => targets.push(target),
            None => indirect += 1,
        }
    }
    let mut callees: Vec<&Function> = targets
        .iter()
        .filter_map(|t| by_addr.get(t).copied())
        .filter(|f| !f.name.starts_with("runtime."))
        .collect();
    callees.dedup_by_key(|f| f.address);
    match (callees.as_slice(), indirect) {
        ([only], 0) => WrapperCall::Direct(only),
        ([], 1) => WrapperCall::Indirect,
        _ => WrapperCall::Unknown,
    }
}

/// What a `go` or `defer` wrapper calls.
enum WrapperCall<'f> {
    /// One function outside the runtime, by a direct call.
    Direct(&'f Function),
    /// One function value, through its context: a literal the statement
    /// built.
    Indirect,
    Unknown,
}

enum Decoded {
    X86(Vec<(u64, x86::Insn)>),
    Arm64(Vec<(u64, arm64::Kind)>),
    Risc(risc::Isa, Vec<(u64, risc::Insn)>),
    None,
}

/// `func`'s instructions from its entry, up to the first one the decoder
/// cannot size.
fn decode_function(bin: &GoBinary, func: &Function) -> Decoded {
    let Some(code) = func
        .size
        .and_then(|size| disasm::function_code(bin, func.address, size))
    else {
        return Decoded::None;
    };
    match bin.arch {
        Arch::X86_64 | Arch::X86 => {
            let decode = match bin.arch {
                Arch::X86 => x86::decode32,
                _ => x86::decode,
            };
            let mut insns = Vec::new();
            let mut off = 0usize;
            while off < code.len() {
                let pc = func.address + off as u64;
                let Some(insn) = decode(&code[off..], pc) else {
                    break;
                };
                insns.push((pc, insn));
                off += insn.len;
            }
            Decoded::X86(insns)
        }
        Arch::Aarch64 => {
            let insns = code
                .chunks_exact(4)
                .enumerate()
                .map(|(i, word)| {
                    let pc = func.address + 4 * i as u64;
                    let insn = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
                    (pc, arm64::decode(insn, pc))
                })
                .collect();
            Decoded::Arm64(insns)
        }
        arch => match risc::Isa::of(arch) {
            Some(isa) => Decoded::Risc(isa, risc::decode_function(isa, code, func.address)),
            None => Decoded::None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closure_names_give_their_parent_and_kind() {
        let cases = [
            (
                "main.spawn.gowrap1",
                Some(("main.spawn", ClosureKind::GoWrap)),
            ),
            (
                "main.cleanup.deferwrap12",
                Some(("main.cleanup", ClosureKind::DeferWrap)),
            ),
            (
                "main.(*T).Run.func2",
                Some(("main.(*T).Run", ClosureKind::Func)),
            ),
            ("main.f.func1.2", Some(("main.f.func1", ClosureKind::Func))),
            (
                "main.spawn·dwrap·4",
                Some(("main.spawn", ClosureKind::Dwrap)),
            ),
            (
                "main.F[go.shape.int].func1",
                Some(("main.F[go.shape.int]", ClosureKind::Func)),
            ),
            (
                "example.com/x.f.func1",
                Some(("example.com/x.f", ClosureKind::Func)),
            ),
        ];
        for (name, want) in cases {
            assert_eq!(closure_parent(name), want, "{name}");
        }
        for name in [
            "main.func1",
            "example.com/x.func1",
            "main.gowrap",
            "main.f.funcx",
            "main.f.1",
            "runtime.main",
        ] {
            assert_eq!(closure_parent(name), None, "{name} is not a closure");
        }
    }
}

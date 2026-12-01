//! Build a call graph from a stripped Go binary by scanning `.text`
//! for CALL/BL instructions and resolving each target against the
//! recovered function table.
//!
//! This is a fast static analysis: a linear sweep on amd64 and arm64,
//! every function decoded from its entry on 386, 32-bit arm, mips, ppc64
//! and riscv64, and no taint or alias analysis. CALLs through
//! a register (virtual dispatch, dynamically loaded function pointers)
//! don't show up here; their destinations are in the itab table for
//! interface calls and only at runtime for everything else. Direct
//! CALLs to a fixed PC are what the static pass catches, and on a
//! typical Go binary that's 80-90% of the call sites.
//!
//! For interface dispatch resolution see `--itabs`.

use serde::Serialize;

use crate::disasm::{self, risc, x86};
use crate::error::Error;
use crate::gobin::{Arch, GoBinary, SectionKind};
use crate::pclntab::{Function, Pclntab};
use crate::Result;

/// One edge in the call graph: caller calls callee at this site.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct CallEdge {
    pub call_site: u64,
    pub caller_addr: u64,
    pub caller_name: String,
    pub callee_addr: u64,
    pub callee_name: String,
}

pub fn find_calls(bin: &GoBinary, pcln: &Pclntab<'_>) -> Result<Vec<CallEdge>> {
    if let Some(reason) = disasm::unscanned(bin) {
        return Err(Error::Xrefs(reason));
    }
    if let Some(isa) = risc::Isa::of(bin.arch) {
        let functions = pcln.functions()?;
        let by_addr: std::collections::HashMap<u64, &Function> =
            functions.iter().map(|f| (f.address, f)).collect();
        let mut edges = Vec::new();
        risc::each_function(bin, pcln, isa, |caller, insns| {
            for &(pc, insn) in insns {
                let risc::Kind::Call {
                    target: Some(target),
                } = insn.kind
                else {
                    continue;
                };
                if let Some(callee) = by_addr.get(&target) {
                    edges.push(CallEdge {
                        call_site: pc,
                        caller_addr: caller.address,
                        caller_name: caller.name.clone(),
                        callee_addr: target,
                        callee_name: callee.name.clone(),
                    });
                }
            }
        })?;
        return Ok(edges);
    }
    let functions = pcln.functions()?;
    let by_addr: std::collections::HashMap<u64, &Function> =
        functions.iter().map(|f| (f.address, f)).collect();

    if bin.arch == Arch::X86 {
        let mut edges = Vec::new();
        disasm::each_function_386(bin, pcln, |caller, _, insns| {
            for &(pc, insn) in insns {
                let x86::Kind::Call {
                    target: Some(target),
                } = insn.kind
                else {
                    continue;
                };
                if let Some(callee) = by_addr.get(&target) {
                    edges.push(CallEdge {
                        call_site: pc,
                        caller_addr: caller.address,
                        caller_name: caller.name.clone(),
                        callee_addr: target,
                        callee_name: callee.name.clone(),
                    });
                }
            }
        })?;
        return Ok(edges);
    }

    // Pick the actual .text section, not just the first executable one.
    // On Linux ELF helm-class binaries .init and .plt appear before .text
    // in the section header table and would shadow it under a naive
    // first-match search.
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
        .ok_or_else(|| Error::Xrefs("no text section".into()))?;
    let text_start_va = text.addr;
    let text_bytes = &bin.bytes[text.file_offset..text.file_offset + text.file_size];

    let mut edges = Vec::new();
    match bin.arch {
        Arch::X86_64 => scan_amd64(text_bytes, text_start_va, pcln, &by_addr, &mut edges),
        Arch::Aarch64 => scan_arm64(text_bytes, text_start_va, pcln, &by_addr, &mut edges),
        _ => unreachable!(),
    }
    Ok(edges)
}

fn scan_amd64(
    text_bytes: &[u8],
    text_start_va: u64,
    pcln: &Pclntab<'_>,
    by_addr: &std::collections::HashMap<u64, &Function>,
    out: &mut Vec<CallEdge>,
) {
    let mut i = 0;
    while i + 5 <= text_bytes.len() {
        if text_bytes[i] == 0xE8 {
            let rel = i32::from_le_bytes(text_bytes[i + 1..i + 5].try_into().unwrap());
            let call_site_va = text_start_va + i as u64;
            let call_next_va = call_site_va + 5;
            let target_va = call_next_va.wrapping_add(rel as i64 as u64);

            // Resolve caller by looking up which function contains the
            // call site. Resolve callee by direct address lookup.
            if let Some(callee) = by_addr.get(&target_va) {
                if let Some(caller) = pcln.lookup(call_site_va) {
                    out.push(CallEdge {
                        call_site: call_site_va,
                        caller_addr: caller.address,
                        caller_name: caller.name,
                        callee_addr: target_va,
                        callee_name: callee.name.clone(),
                    });
                }
            }
        }
        i += 1;
    }
}

fn scan_arm64(
    text_bytes: &[u8],
    text_start_va: u64,
    pcln: &Pclntab<'_>,
    by_addr: &std::collections::HashMap<u64, &Function>,
    out: &mut Vec<CallEdge>,
) {
    let mut i = 0;
    while i + 4 <= text_bytes.len() {
        let insn = u32::from_le_bytes(text_bytes[i..i + 4].try_into().unwrap());
        if (insn >> 26) == 0x25 {
            let imm26 = insn & 0x03ff_ffff;
            let signed = if imm26 & 0x0200_0000 != 0 {
                (imm26 as i64) | !0x03ff_ffff
            } else {
                imm26 as i64
            };
            let call_site_va = text_start_va + i as u64;
            let target_va = call_site_va.wrapping_add((signed << 2) as u64);

            if let Some(callee) = by_addr.get(&target_va) {
                if let Some(caller) = pcln.lookup(call_site_va) {
                    out.push(CallEdge {
                        call_site: call_site_va,
                        caller_addr: caller.address,
                        caller_name: caller.name,
                        callee_addr: target_va,
                        callee_name: callee.name.clone(),
                    });
                }
            }
        }
        i += 4;
    }
}

/// Forward callgraph: caller -> callees. One row per (caller, callee)
/// pair, deduplicated (a function calling another function 5 times
/// from 5 different sites still emits one edge).
pub fn forward_graph(edges: &[CallEdge]) -> Vec<(String, String)> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for e in edges {
        if seen.insert((e.caller_name.clone(), e.callee_name.clone())) {
            out.push((e.caller_name.clone(), e.callee_name.clone()));
        }
    }
    out
}

/// One node in a transitive xref traversal. `addr` is filled when the
/// name was observed on at least one edge in the graph; an entry with
/// `addr: None` means the name showed up only as the root or only as a
/// caller/callee on the opposite side of the edge map being walked.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct XrefNode {
    pub name: String,
    pub addr: Option<u64>,
    /// BFS distance from the root passed to `callers_of` / `callees_from`.
    /// Direct callers/callees are depth 1; their callers/callees are
    /// depth 2; and so on up to the requested traversal depth.
    pub depth: usize,
}

/// Result of a transitive xref BFS. `truncated` is true when the BFS
/// stopped because it reached `max_nodes` before exhausting the depth
/// bound. Nodes are sorted by name for stable output.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct XrefResult {
    pub root: String,
    pub direction: &'static str,
    pub depth: usize,
    pub nodes: Vec<XrefNode>,
    pub truncated: bool,
    pub max_nodes: usize,
}

impl XrefResult {
    /// The edges of `edges` this traversal walked: from the root, or from a
    /// node short of the depth bound, to a node it reached. Pass them to
    /// [`to_dot`] to draw the traversal instead of the whole program.
    pub fn walked_edges(&self, edges: &[CallEdge]) -> Vec<CallEdge> {
        let mut depth_of: std::collections::HashMap<&str, usize> = self
            .nodes
            .iter()
            .map(|n| (n.name.as_str(), n.depth))
            .collect();
        // The root is depth 0 even when a cycle reaches it again.
        depth_of.insert(self.root.as_str(), 0);
        let callers = self.direction == "callers";
        edges
            .iter()
            .filter(|e| {
                let (near, far) = if callers {
                    (&e.callee_name, &e.caller_name)
                } else {
                    (&e.caller_name, &e.callee_name)
                };
                let walked_from = matches!(depth_of.get(near.as_str()), Some(&d) if d < self.depth);
                walked_from && depth_of.contains_key(far.as_str())
            })
            .cloned()
            .collect()
    }
}

/// Callers of `target_name`: every function that calls into it,
/// transitively up to `depth` levels. BFS stops early when `max_nodes`
/// distinct callers have been discovered; pass `usize::MAX` to disable.
pub fn callers_of(edges: &[CallEdge], target: &str, depth: usize, max_nodes: usize) -> XrefResult {
    let mut by_callee: std::collections::HashMap<&str, Vec<&str>> =
        std::collections::HashMap::new();
    let mut addr_of: std::collections::HashMap<&str, u64> = std::collections::HashMap::new();
    for e in edges {
        by_callee
            .entry(e.callee_name.as_str())
            .or_default()
            .push(e.caller_name.as_str());
        addr_of
            .entry(e.caller_name.as_str())
            .or_insert(e.caller_addr);
    }
    let mut depth_of: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut truncated = false;
    let mut frontier: Vec<&str> = vec![target];
    'outer: for d in 1..=depth {
        let mut next = Vec::new();
        for f in &frontier {
            if let Some(callers) = by_callee.get(f) {
                for c in callers {
                    if depth_of.contains_key(*c) {
                        continue;
                    }
                    depth_of.insert((*c).to_string(), d);
                    next.push(*c);
                    if depth_of.len() >= max_nodes {
                        truncated = true;
                        break 'outer;
                    }
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    let nodes = depth_of
        .into_iter()
        .map(|(name, d)| {
            let addr = addr_of.get(name.as_str()).copied();
            XrefNode {
                name,
                addr,
                depth: d,
            }
        })
        .collect();
    XrefResult {
        root: target.to_string(),
        direction: "callers",
        depth,
        nodes,
        truncated,
        max_nodes,
    }
}

/// Callees from `caller_name`, transitively up to `depth`. BFS stops
/// early when `max_nodes` distinct callees have been discovered; pass
/// `usize::MAX` to disable.
pub fn callees_from(edges: &[CallEdge], from: &str, depth: usize, max_nodes: usize) -> XrefResult {
    let mut by_caller: std::collections::HashMap<&str, Vec<&str>> =
        std::collections::HashMap::new();
    let mut addr_of: std::collections::HashMap<&str, u64> = std::collections::HashMap::new();
    for e in edges {
        by_caller
            .entry(e.caller_name.as_str())
            .or_default()
            .push(e.callee_name.as_str());
        addr_of
            .entry(e.callee_name.as_str())
            .or_insert(e.callee_addr);
    }
    let mut depth_of: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut truncated = false;
    let mut frontier: Vec<&str> = vec![from];
    'outer: for d in 1..=depth {
        let mut next = Vec::new();
        for f in &frontier {
            if let Some(callees) = by_caller.get(f) {
                for c in callees {
                    if depth_of.contains_key(*c) {
                        continue;
                    }
                    depth_of.insert((*c).to_string(), d);
                    next.push(*c);
                    if depth_of.len() >= max_nodes {
                        truncated = true;
                        break 'outer;
                    }
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    let nodes = depth_of
        .into_iter()
        .map(|(name, d)| {
            let addr = addr_of.get(name.as_str()).copied();
            XrefNode {
                name,
                addr,
                depth: d,
            }
        })
        .collect();
    XrefResult {
        root: from.to_string(),
        direction: "callees",
        depth,
        nodes,
        truncated,
        max_nodes,
    }
}

/// Emit the call graph in Graphviz dot format. Pass through the dot
/// formatter for `dot -Tsvg -o callgraph.svg` rendering.
pub fn to_dot(edges: &[CallEdge]) -> String {
    let mut s = String::from(
        "digraph callgraph {\n  rankdir=LR;\n  node [shape=box, fontname=\"monospace\"];\n",
    );
    let pairs = forward_graph(edges);
    for (caller, callee) in pairs {
        s.push_str(&format!("  {} -> {};\n", quote(&caller), quote(&callee)));
    }
    s.push_str("}\n");
    s
}

fn quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(caller: &str, callee: &str) -> CallEdge {
        CallEdge {
            call_site: 0,
            caller_addr: caller.len() as u64,
            caller_name: caller.to_string(),
            callee_addr: callee.len() as u64,
            callee_name: callee.to_string(),
        }
    }

    fn pairs(edges: &[CallEdge]) -> Vec<(String, String)> {
        let mut pairs = forward_graph(edges);
        pairs.sort();
        pairs
    }

    #[test]
    fn walked_edges_stay_inside_the_traversal() {
        // main -> a -> b -> c, a -> main (a cycle back to the root), and an
        // unrelated x -> y.
        let edges = vec![
            edge("main", "a"),
            edge("a", "b"),
            edge("b", "c"),
            edge("a", "main"),
            edge("x", "y"),
        ];
        let p = |a: &str, b: &str| (a.to_string(), b.to_string());

        let one = callees_from(&edges, "main", 1, usize::MAX);
        assert_eq!(pairs(&one.walked_edges(&edges)), vec![p("main", "a")]);

        let two = callees_from(&edges, "main", 2, usize::MAX);
        assert_eq!(
            pairs(&two.walked_edges(&edges)),
            vec![p("a", "b"), p("a", "main"), p("main", "a")],
            "depth 2 reaches b, not c, and keeps the edge back to the root"
        );

        let up = callers_of(&edges, "c", 2, usize::MAX);
        assert_eq!(
            pairs(&up.walked_edges(&edges)),
            vec![p("a", "b"), p("b", "c")],
            "callers walk the edges in reverse"
        );
    }
}

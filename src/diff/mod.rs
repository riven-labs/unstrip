//! Pair the functions of two builds of a Go program and emit a diff suitable
//! for porting names across rebuilds.
//!
//! The passes run from the strongest evidence to the weakest, each over what
//! the earlier ones left unpaired:
//!
//! 1. **Name.** Same recovered name, unique among the unpaired functions of
//!    both builds. `Identical` at the same address, `Moved` at a new one.
//! 2. **Address.** When the two function tables have the same entries at the
//!    same addresses with the same sizes, the layouts match and a function
//!    pairs with the one at its address, unless its code is one that another
//!    unpaired function shares, since functions with the same code trade
//!    places between garble seeds. When the layouts differ, an address says
//!    nothing and this pass pairs none.
//! 3. **Reflected name.** With garble's reflected-name tables
//!    ([`crate::garble::ReflectNames`]), names that translate to the same
//!    original, unique on both sides.
//! 4. **Code.** The exact code fingerprint (see [`code`]), unique on both
//!    sides: the same instructions with every address-bearing field zeroed.
//!    This is what pairs two garble builds with different seeds, where every
//!    name is a different hash.
//! 5. **Shape.** The opcode fingerprint, unique on both sides: the same code
//!    up to its constants, which is how garble's `-literals` code differs
//!    between seeds when the same obfuscator was picked.
//! 6. **Call graph.** A function pairs with the candidate whose callers and
//!    callees are the partners of its own, when that candidate is the best
//!    match for it and it is the best match for the candidate.
//!
//! The callers and callees include functions whose address the code loads,
//! as a closure or a deferred call is passed. A code, shape or call-graph
//! match is refused when more of the two functions' paired neighbors argue
//! against it than for it, and a shape match waits until a paired neighbor
//! confirms it while any neighbor is still unpaired. Pairing in these passes
//! makes other fingerprints unique and gives the call graph more to go on, so
//! the three repeat until a round pairs nothing.
//!
//! Each pairing carries its [`Method`] and a [`Confidence`]. A fingerprint or
//! call-graph score that more than one function shares is never resolved by
//! guess, and neither is a candidate the neighbors refused: those functions
//! are reported as an [`Ambiguity`] with their candidates. Everything else is
//! `Added` (in new only) or `Removed` (in old only).

pub mod code;

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use serde::Serialize;

use crate::garble::ReflectNames;
use crate::pclntab::Function;

pub use code::{read_code, CodeFacts, FunctionCode};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub enum MatchKind {
    /// Same recovered name, same address. Nothing changed; existing
    /// annotations port directly.
    Identical,
    /// Same recovered name, different address. The rebuild relinked the
    /// function elsewhere. Annotations port to the new address.
    Moved,
    /// Paired, with a different name: a rename, or the same function under
    /// another garble hash. [`Pairing::method`] says what paired it.
    Renamed,
    /// In new, no counterpart in old.
    Added,
    /// In old, no counterpart in new.
    Removed,
}

/// The evidence a pairing rests on.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Method {
    /// The same recovered name.
    Name,
    /// The same address in a matching layout.
    Address,
    /// Names that garble's reflected-name table translates to the same original.
    ReflectedName,
    /// The same code with addresses masked, unique on both sides.
    Code,
    /// The same opcodes with constants masked, unique on both sides.
    Shape,
    /// Callers and callees paired with each other's.
    CallGraph,
}

/// How far a pairing can be trusted.
///
/// `High`: the same name or reflected name, the same address and code in a
/// matching layout, or the same code of at least [`MIN_INSTRUCTIONS`]
/// instructions, found unique or picked out by the call graph. `Medium`: the
/// same address in a matching layout with other code or no code read, shorter
/// code, the same shape of at least [`MIN_INSTRUCTIONS`] instructions, or a
/// call-graph match backed by shorter code, the shape, or three or more paired
/// neighbors.
/// `Low`: a shorter shape, or a call-graph match on two neighbors alone.
/// `--port-symbols` writes `Low` pairings as comments.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// Code shorter than this many instructions is common enough (wrappers,
/// accessors, stubs) that a unique fingerprint is weaker evidence.
pub const MIN_INSTRUCTIONS: usize = 8;

#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Pairing {
    pub kind: MatchKind,
    /// What paired the two functions. None for `Added` and `Removed`.
    pub method: Option<Method>,
    pub confidence: Option<Confidence>,
    pub old_addr: Option<u64>,
    pub new_addr: Option<u64>,
    pub old_name: Option<String>,
    pub new_name: Option<String>,
    /// The old name as garble's reflected-name table translates it, where
    /// the table names a part of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_reflect_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_reflect_name: Option<String>,
}

/// Functions of the two builds that a fingerprint or the call graph links
/// without pairing them: more than one candidate fits equally, so each old one
/// could be any of the new ones, or the one candidate there is has callers and
/// callees that argue against it or have not been paired.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Ambiguity {
    pub method: Method,
    pub old: Vec<FunctionRef>,
    pub new: Vec<FunctionRef>,
}

#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct FunctionRef {
    pub addr: u64,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct DiffReport {
    pub old_total: usize,
    pub new_total: usize,
    pub identical: usize,
    pub moved: usize,
    pub renamed: usize,
    pub added: usize,
    pub removed: usize,
    /// Old functions in an [`Ambiguity`]; they are not counted as removed.
    pub ambiguous_old: usize,
    /// New functions in an [`Ambiguity`]; they are not counted as added.
    pub ambiguous_new: usize,
    /// Whether both builds' code was read, so the address, code, shape and
    /// call-graph passes ran.
    pub code_compared: bool,
    pub pairings: Vec<Pairing>,
    pub ambiguous: Vec<Ambiguity>,
}

/// One side of a diff: its function table and what else is known about it.
#[derive(Debug, Clone, Copy)]
pub struct Build<'a> {
    functions: &'a [Function],
    code: Option<&'a CodeFacts>,
    reflect: Option<&'a ReflectNames>,
}

impl<'a> Build<'a> {
    pub fn new(functions: &'a [Function]) -> Build<'a> {
        Build {
            functions,
            code: None,
            reflect: None,
        }
    }

    /// The build's code, from [`read_code`].
    pub fn with_code(mut self, code: &'a CodeFacts) -> Build<'a> {
        self.code = Some(code);
        self
    }

    /// The build's reflected-name table, from
    /// [`crate::garble::recover_reflect_names`].
    pub fn with_reflect_names(mut self, names: &'a ReflectNames) -> Build<'a> {
        self.reflect = Some(names);
        self
    }
}

/// Pairs the functions of `old` and `new`. See the module docs for the passes.
pub fn pair(old: Build<'_>, new: Build<'_>) -> DiffReport {
    let code_compared = old.code.is_some() && new.code.is_some();
    let reflected = old.reflect.is_some() || new.reflect.is_some();
    let mut ctx = Matcher {
        old: Side::new(old, code_compared),
        new: Side::new(new, code_compared),
        pairs: Vec::new(),
    };
    ctx.pair_identical();
    ctx.pair_by_name();
    ctx.pair_by_address();
    if reflected {
        ctx.pair_by_reflected_name();
    }
    if code_compared {
        loop {
            let mut progress = ctx.pair_by_code();
            progress += ctx.pair_by_shape();
            progress += ctx.pair_by_call_graph();
            if progress == 0 {
                break;
            }
        }
    }
    ctx.report(code_compared)
}

/// Diffs two function sets. `old_sigs` and `new_sigs` map a function's address
/// to a masked-code signature the caller computed; pass `None` to pair by name
/// and address alone. [`pair`] with [`read_code`] reads the code itself.
pub fn compute(
    old: &[Function],
    new: &[Function],
    old_sigs: Option<&HashMap<u64, u64>>,
    new_sigs: Option<&HashMap<u64, u64>>,
) -> DiffReport {
    let facts = |sigs: &HashMap<u64, u64>| CodeFacts {
        functions: sigs
            .iter()
            .map(|(&addr, &sig)| (addr, FunctionCode::from_signature(sig)))
            .collect(),
    };
    match (old_sigs, new_sigs) {
        (Some(old_sigs), Some(new_sigs)) => {
            let (old_facts, new_facts) = (facts(old_sigs), facts(new_sigs));
            pair(
                Build::new(old).with_code(&old_facts),
                Build::new(new).with_code(&new_facts),
            )
        }
        _ => pair(Build::new(old), Build::new(new)),
    }
}

/// A call-graph neighbor with more callers or callees than this on the side
/// being searched says little about which of them is the partner, and
/// walking all of them for every function costs time.
const HUB_DEGREE: usize = 32;

struct Side<'a> {
    funcs: &'a [Function],
    code: Vec<Option<&'a FunctionCode>>,
    /// The name as the reflected-name table translates it, where that changes it.
    reflect: Vec<Option<String>>,
    by_addr: HashMap<u64, usize>,
    callees: Vec<Vec<usize>>,
    callers: Vec<Vec<usize>>,
    partner: Vec<Option<usize>>,
}

impl<'a> Side<'a> {
    fn new(build: Build<'a>, with_code: bool) -> Side<'a> {
        let funcs = build.functions;
        let mut by_addr = HashMap::with_capacity(funcs.len());
        for (idx, f) in funcs.iter().enumerate() {
            by_addr.entry(f.address).or_insert(idx);
        }
        let code: Vec<Option<&FunctionCode>> = funcs
            .iter()
            .map(|f| match (with_code, build.code) {
                (true, Some(facts)) => facts.functions.get(&f.address),
                _ => None,
            })
            .collect();
        let reflect = funcs
            .iter()
            .map(|f| {
                let names = build.reflect?;
                let relabeled = names.relabel(&f.name);
                if relabeled == f.name {
                    return None;
                }
                Some(relabeled)
            })
            .collect();
        let mut callees = vec![Vec::new(); funcs.len()];
        let mut callers = vec![Vec::new(); funcs.len()];
        for (idx, c) in code.iter().enumerate() {
            let Some(c) = c else {
                continue;
            };
            for target in &c.references {
                let Some(&callee) = by_addr.get(target) else {
                    continue;
                };
                if callee == idx {
                    continue;
                }
                callees[idx].push(callee);
                callers[callee].push(idx);
            }
        }
        for list in callers.iter_mut() {
            list.sort_unstable();
            list.dedup();
        }
        Side {
            funcs,
            code,
            reflect,
            by_addr,
            callees,
            callers,
            partner: vec![None; funcs.len()],
        }
    }

    fn unpaired(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.funcs.len()).filter(|&idx| self.partner[idx].is_none())
    }

    fn original_name(&self, idx: usize) -> &str {
        match &self.reflect[idx] {
            Some(name) => name,
            None => &self.funcs[idx].name,
        }
    }

    /// Whether a caller or a callee (other than a hub) is still unpaired.
    fn has_unpaired_neighbor(&self, idx: usize) -> bool {
        let callee_waits = self.callees[idx]
            .iter()
            .any(|&c| self.partner[c].is_none() && self.callers[c].len() <= HUB_DEGREE);
        let caller_waits = self.callers[idx].iter().any(|&c| self.partner[c].is_none());
        callee_waits || caller_waits
    }

    fn instructions(&self, idx: usize) -> usize {
        self.code[idx].map_or(0, |c| c.instructions)
    }

    fn func_ref(&self, idx: usize) -> FunctionRef {
        FunctionRef {
            addr: self.funcs[idx].address,
            name: self.funcs[idx].name.clone(),
        }
    }
}

struct Pair {
    old: usize,
    new: usize,
    method: Method,
    confidence: Confidence,
}

/// The best call-graph candidate for a function.
enum Best {
    None,
    One { idx: usize, score: u32, rank: u8 },
    Tie(Vec<usize>),
}

struct Matcher<'a> {
    old: Side<'a>,
    new: Side<'a>,
    pairs: Vec<Pair>,
}

impl Matcher<'_> {
    fn accept(&mut self, old: usize, new: usize, method: Method, confidence: Confidence) {
        debug_assert!(self.old.partner[old].is_none() && self.new.partner[new].is_none());
        self.old.partner[old] = Some(new);
        self.new.partner[new] = Some(old);
        self.pairs.push(Pair {
            old,
            new,
            method,
            confidence,
        });
    }

    /// Same name at the same address. Keying on the pair, not the name alone,
    /// pairs the functions Go emits under one name (ABI wrappers, type
    /// equality thunks) in a same-layout diff instead of orphaning them.
    fn pair_identical(&mut self) {
        for idx in 0..self.old.funcs.len() {
            let f = &self.old.funcs[idx];
            let Some(&other) = self.new.by_addr.get(&f.address) else {
                continue;
            };
            if self.new.partner[other].is_some() || self.new.funcs[other].name != f.name {
                continue;
            }
            self.accept(idx, other, Method::Name, Confidence::High);
        }
    }

    fn pair_by_name(&mut self) {
        let found = unique_pairs(&self.old, &self.new, |side, idx| {
            Some(side.funcs[idx].name.clone())
        });
        for (old, new) in found {
            self.accept(old, new, Method::Name, Confidence::High);
        }
    }

    /// Pairs by address when the two layouts match. Functions with the same
    /// code (two methods that both `return true`) trade places between garble
    /// seeds (in the beacon fixture, `Timeout` and `Temporary` of several error
    /// types), so a function whose code another unpaired one shares is left to
    /// the later passes.
    fn pair_by_address(&mut self) {
        let same_layout = self.old.funcs.len() == self.new.funcs.len()
            && self
                .old
                .funcs
                .iter()
                .zip(self.new.funcs)
                .all(|(f, g)| f.address == g.address && f.size == g.size);
        if !same_layout {
            return;
        }
        let shared = |side: &Side<'_>| {
            let mut seen: HashMap<u64, usize> = HashMap::new();
            for idx in side.unpaired() {
                if let Some(c) = side.code[idx] {
                    *seen.entry(c.exact).or_insert(0) += 1;
                }
            }
            seen
        };
        let (old_shared, new_shared) = (shared(&self.old), shared(&self.new));
        for idx in 0..self.old.funcs.len() {
            if self.old.partner[idx].is_some() || self.new.partner[idx].is_some() {
                continue;
            }
            let confidence = match (self.old.code[idx], self.new.code[idx]) {
                (Some(a), Some(b)) if a.exact == b.exact => {
                    let twins =
                        old_shared.get(&a.exact) > Some(&1) || new_shared.get(&b.exact) > Some(&1);
                    if twins {
                        continue;
                    }
                    Confidence::High
                }
                // The same place and size with other code (a changed
                // constant), or with no code read.
                _ => Confidence::Medium,
            };
            self.accept(idx, idx, Method::Address, confidence);
        }
    }

    fn pair_by_reflected_name(&mut self) {
        let found = unique_pairs(&self.old, &self.new, |side, idx| {
            Some(side.original_name(idx).to_string())
        });
        for (old, new) in found {
            // Two names that translate the same without the table were equal
            // already, and the name pass found them unique or not.
            if self.old.reflect[old].is_none() && self.new.reflect[new].is_none() {
                continue;
            }
            self.accept(old, new, Method::ReflectedName, Confidence::High);
        }
    }

    fn pair_by_code(&mut self) -> usize {
        let found = unique_pairs(&self.old, &self.new, |side, idx| {
            side.code[idx].map(|c| c.exact)
        });
        let mut n_found = 0;
        for (old, new) in found {
            if self.contradicted(old, new) {
                continue;
            }
            let short = self.old.instructions(old).min(self.new.instructions(new));
            let confidence = if short >= MIN_INSTRUCTIONS {
                Confidence::High
            } else {
                Confidence::Medium
            };
            self.accept(old, new, Method::Code, confidence);
            n_found += 1;
        }
        n_found
    }

    fn pair_by_shape(&mut self) -> usize {
        let found = unique_pairs(&self.old, &self.new, |side, idx| {
            side.code[idx].map(|c| c.shape)
        });
        let mut n_found = 0;
        for (old, new) in found {
            let (agree, disagree) = self.votes(old, new);
            if disagree > agree {
                continue;
            }
            // A shape is weak evidence alone. While a neighbor is unpaired it
            // may yet confirm or contradict the pairing, so wait for it.
            let waiting =
                self.old.has_unpaired_neighbor(old) || self.new.has_unpaired_neighbor(new);
            if agree == 0 && waiting {
                continue;
            }
            let short = self.old.instructions(old).min(self.new.instructions(new));
            let confidence = if short >= MIN_INSTRUCTIONS {
                Confidence::Medium
            } else {
                Confidence::Low
            };
            self.accept(old, new, Method::Shape, confidence);
            n_found += 1;
        }
        n_found
    }

    /// Whether more of the two functions' paired callers and callees argue
    /// against the pairing than for it. A neighbor of one whose partner is not
    /// a neighbor of the other in the same direction argues against. Garble's
    /// `-literals` code makes many small functions look alike, and a unique
    /// fingerprint among them can be chance; the closures' enclosing
    /// functions, paired already, tell those apart.
    fn contradicted(&self, old: usize, new: usize) -> bool {
        let (agree, disagree) = self.votes(old, new);
        disagree > agree
    }

    /// [`support`] counted from both sides.
    fn votes(&self, old: usize, new: usize) -> (usize, usize) {
        let (agree, disagree) = support(&self.old, &self.new, old, new);
        let (agree_back, disagree_back) = support(&self.new, &self.old, new, old);
        (agree + agree_back, disagree + disagree_back)
    }

    /// One round of call-graph pairing. Every proposal is made against the
    /// pairings the round started with, so the order functions are visited in
    /// does not change the result.
    fn pair_by_call_graph(&mut self) -> usize {
        let mut found = Vec::new();
        for idx in self.old.unpaired() {
            let Best::One {
                idx: other,
                score,
                rank,
            } = best_candidate(&self.old, &self.new, idx)
            else {
                continue;
            };
            let enough = match rank {
                0 => score >= 2,
                _ => score >= 1,
            };
            if !enough {
                continue;
            }
            match best_candidate(&self.new, &self.old, other) {
                Best::One { idx: back, .. } if back == idx => (),
                _ => continue,
            }
            let short = self.old.instructions(idx).min(self.new.instructions(other));
            let confidence = match rank {
                2 if short >= MIN_INSTRUCTIONS => Confidence::High,
                1 | 2 => Confidence::Medium,
                _ if score >= 3 => Confidence::Medium,
                _ => Confidence::Low,
            };
            if self.contradicted(idx, other) {
                continue;
            }
            found.push((idx, other, confidence));
        }
        let n_found = found.len();
        for (old, new, confidence) in found {
            self.accept(old, new, Method::CallGraph, confidence);
        }
        n_found
    }

    fn report(self, code_compared: bool) -> DiffReport {
        let old = &self.old;
        let new = &self.new;
        let mut in_group_old: HashSet<usize> = HashSet::new();
        let mut in_group_new: HashSet<usize> = HashSet::new();
        let mut ambiguous = Vec::new();

        // Groups of unpaired functions that share a fingerprint, strongest first.
        for method in [Method::Code, Method::Shape] {
            let fingerprint = |c: &FunctionCode| match method {
                Method::Code => c.exact,
                _ => c.shape,
            };
            let mut groups: HashMap<u64, (Vec<usize>, Vec<usize>)> = HashMap::new();
            for idx in old.unpaired().filter(|i| !in_group_old.contains(i)) {
                if let Some(c) = old.code[idx] {
                    groups.entry(fingerprint(c)).or_default().0.push(idx);
                }
            }
            for idx in new.unpaired().filter(|i| !in_group_new.contains(i)) {
                if let Some(c) = new.code[idx] {
                    groups.entry(fingerprint(c)).or_default().1.push(idx);
                }
            }
            for (olds, news) in groups.into_values() {
                if olds.is_empty() || news.is_empty() {
                    continue;
                }
                in_group_old.extend(&olds);
                in_group_new.extend(&news);
                ambiguous.push(group(old, new, method, &olds, &news));
            }
        }
        if code_compared {
            let left: Vec<usize> = old
                .unpaired()
                .filter(|i| !in_group_old.contains(i))
                .collect();
            for idx in left {
                let Best::Tie(candidates) = best_candidate(old, new, idx) else {
                    continue;
                };
                let free: Vec<usize> = candidates
                    .into_iter()
                    .filter(|c| !in_group_new.contains(c))
                    .collect();
                if free.len() < 2 {
                    continue;
                }
                in_group_old.insert(idx);
                in_group_new.extend(&free);
                ambiguous.push(group(old, new, Method::CallGraph, &[idx], &free));
            }
        }
        ambiguous.sort_by_key(|a: &Ambiguity| a.old.first().map(|f| f.addr));

        let mut pairs = self.pairs;
        pairs.sort_by_key(|p| (old.funcs[p.old].address, p.old));
        let mut pairings = Vec::with_capacity(old.funcs.len().max(new.funcs.len()));
        let (mut identical, mut moved, mut renamed) = (0, 0, 0);
        for p in &pairs {
            let (f, g) = (&old.funcs[p.old], &new.funcs[p.new]);
            let kind = match (f.name == g.name, f.address == g.address) {
                (true, true) => MatchKind::Identical,
                (true, false) => MatchKind::Moved,
                (false, _) => MatchKind::Renamed,
            };
            match kind {
                MatchKind::Identical => identical += 1,
                MatchKind::Moved => moved += 1,
                _ => renamed += 1,
            }
            pairings.push(Pairing {
                kind,
                method: Some(p.method),
                confidence: Some(p.confidence),
                old_addr: Some(f.address),
                new_addr: Some(g.address),
                old_name: Some(f.name.clone()),
                new_name: Some(g.name.clone()),
                old_reflect_name: old.reflect[p.old].clone(),
                new_reflect_name: new.reflect[p.new].clone(),
            });
        }
        let mut removed = 0;
        for idx in old.unpaired().filter(|i| !in_group_old.contains(i)) {
            removed += 1;
            pairings.push(Pairing {
                kind: MatchKind::Removed,
                method: None,
                confidence: None,
                old_addr: Some(old.funcs[idx].address),
                new_addr: None,
                old_name: Some(old.funcs[idx].name.clone()),
                new_name: None,
                old_reflect_name: old.reflect[idx].clone(),
                new_reflect_name: None,
            });
        }
        let mut added = 0;
        for idx in new.unpaired().filter(|i| !in_group_new.contains(i)) {
            added += 1;
            pairings.push(Pairing {
                kind: MatchKind::Added,
                method: None,
                confidence: None,
                old_addr: None,
                new_addr: Some(new.funcs[idx].address),
                old_name: None,
                new_name: Some(new.funcs[idx].name.clone()),
                old_reflect_name: None,
                new_reflect_name: new.reflect[idx].clone(),
            });
        }

        DiffReport {
            old_total: old.funcs.len(),
            new_total: new.funcs.len(),
            identical,
            moved,
            renamed,
            added,
            removed,
            ambiguous_old: in_group_old.len(),
            ambiguous_new: in_group_new.len(),
            code_compared,
            pairings,
            ambiguous,
        }
    }
}

fn group(
    old: &Side<'_>,
    new: &Side<'_>,
    method: Method,
    olds: &[usize],
    news: &[usize],
) -> Ambiguity {
    let mut old_refs: Vec<FunctionRef> = olds.iter().map(|&i| old.func_ref(i)).collect();
    let mut new_refs: Vec<FunctionRef> = news.iter().map(|&i| new.func_ref(i)).collect();
    old_refs.sort_by_key(|f| f.addr);
    new_refs.sort_by_key(|f| f.addr);
    Ambiguity {
        method,
        old: old_refs,
        new: new_refs,
    }
}

/// Pairs of unpaired functions whose key no other unpaired function on
/// either side shares. A key two functions share is dropped, never guessed.
fn unique_pairs<K: Hash + Eq>(
    old: &Side<'_>,
    new: &Side<'_>,
    key: impl Fn(&Side<'_>, usize) -> Option<K>,
) -> Vec<(usize, usize)> {
    // Each key's single holder on a side, or None once a second one appears.
    let index = |side: &Side<'_>| {
        let mut holders: HashMap<K, Option<usize>> = HashMap::new();
        for idx in side.unpaired() {
            let Some(k) = key(side, idx) else {
                continue;
            };
            holders
                .entry(k)
                .and_modify(|holder| *holder = None)
                .or_insert(Some(idx));
        }
        holders
    };
    let old_index = index(old);
    let mut new_index = index(new);
    let mut res = Vec::new();
    for (k, holder) in old_index {
        let (Some(old_idx), Some(Some(new_idx))) = (holder, new_index.remove(&k)) else {
            continue;
        };
        res.push((old_idx, new_idx));
    }
    res.sort_unstable();
    res
}

/// How many of `from[idx]`'s paired callers and callees have their partners
/// among `to[other]`'s callers and callees in the same direction, and how many
/// do not. A callee with more than [`HUB_DEGREE`] callers (`morestack`, the
/// allocator) is left out: it neighbors nearly everything.
fn support(from: &Side<'_>, to: &Side<'_>, idx: usize, other: usize) -> (usize, usize) {
    let (mut agree, mut disagree) = (0, 0);
    for &callee in &from.callees[idx] {
        if from.callers[callee].len() > HUB_DEGREE {
            continue;
        }
        let Some(partner) = from.partner[callee] else {
            continue;
        };
        match to.callees[other].contains(&partner) {
            true => agree += 1,
            false => disagree += 1,
        }
    }
    for &caller in &from.callers[idx] {
        let Some(partner) = from.partner[caller] else {
            continue;
        };
        match to.callers[other].contains(&partner) {
            true => agree += 1,
            false => disagree += 1,
        }
    }
    (agree, disagree)
}

/// Scores every unpaired function of `to` by how many of `from[idx]`'s paired
/// callers and callees are its callers and callees, and returns the best.
/// Candidates with an equal score are ordered by their code: the same exact
/// fingerprint first, then the same shape.
fn best_candidate(from: &Side<'_>, to: &Side<'_>, idx: usize) -> Best {
    let mut scores: HashMap<usize, u32> = HashMap::new();
    let mut add = |neighbors: &[usize]| {
        if neighbors.len() > HUB_DEGREE {
            return;
        }
        for &candidate in neighbors {
            if to.partner[candidate].is_none() {
                *scores.entry(candidate).or_insert(0) += 1;
            }
        }
    };
    for &callee in &from.callees[idx] {
        if let Some(partner) = from.partner[callee] {
            add(&to.callers[partner]);
        }
    }
    for &caller in &from.callers[idx] {
        if let Some(partner) = from.partner[caller] {
            add(&to.callees[partner]);
        }
    }

    let rank = |candidate: usize| -> u8 {
        match (from.code[idx], to.code[candidate]) {
            (Some(a), Some(b)) if a.exact == b.exact => 2,
            (Some(a), Some(b)) if a.shape == b.shape => 1,
            _ => 0,
        }
    };
    let mut best: Option<(u32, u8)> = None;
    let mut holders: Vec<usize> = Vec::new();
    for (candidate, score) in scores {
        let key = (score, rank(candidate));
        match best {
            Some(top) if key < top => (),
            Some(top) if key == top => holders.push(candidate),
            _ => {
                best = Some(key);
                holders.clear();
                holders.push(candidate);
            }
        }
    }
    match (best, holders.len()) {
        (None, _) => Best::None,
        (Some((score, rank)), 1) => Best::One {
            idx: holders[0],
            score,
            rank,
        },
        _ => {
            holders.sort_unstable();
            Best::Tie(holders)
        }
    }
}

/// Emits a port-symbols script for the given target. The script, run inside
/// the target tool, names every paired function of the new binary with the
/// name unstrip recovered for its partner in the old one, translated through
/// garble's reflected-name table where the diff had it. `Low` confidence
/// pairings are written as comments for the analyst to check.
pub fn write_port_script(target: crate::export::Target, report: &DiffReport) -> String {
    let mut s = String::new();
    let header = match target {
        crate::export::Target::Ida => concat!(
            "# unstrip diff: port symbols from old binary to new.\n",
            "import ida_funcs, ida_name\n\n",
            "def _rename(addr, name):\n",
            "    ida_funcs.add_func(addr)\n",
            "    ida_name.set_name(addr, name, ida_name.SN_FORCE | ida_name.SN_NOCHECK)\n\n",
        ),
        crate::export::Target::Ghidra => concat!(
            "# unstrip diff: port symbols from old binary to new.\n",
            "# @category unstrip\n",
            "from ghidra.program.model.symbol.SourceType import USER_DEFINED\n",
            "fm = currentProgram.getFunctionManager()\n",
            "af = currentProgram.getAddressFactory()\n\n",
            "def _rename(addr, name):\n",
            "    a = af.getDefaultAddressSpace().getAddress(addr)\n",
            "    f = fm.getFunctionAt(a)\n",
            "    if f is None:\n",
            "        try: f = fm.createFunction(name, a, None, USER_DEFINED)\n",
            "        except: return\n",
            "    else:\n",
            "        try: f.setName(name, USER_DEFINED)\n",
            "        except: pass\n\n",
        ),
        crate::export::Target::BinaryNinja => concat!(
            "# unstrip diff: port symbols from old binary to new.\n",
            "from binaryninja import Symbol, SymbolType\n\n",
            "def _rename(addr, name):\n",
            "    bv.add_function(addr)\n",
            "    bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, addr, name))\n\n",
        ),
    };
    s.push_str(header);

    let mut ported = 0usize;
    let mut low = 0usize;
    for p in &report.pairings {
        if !matches!(
            p.kind,
            MatchKind::Identical | MatchKind::Moved | MatchKind::Renamed
        ) {
            continue;
        }
        let name = p.old_reflect_name.as_ref().or(p.old_name.as_ref());
        let (Some(addr), Some(name)) = (p.new_addr, name) else {
            continue;
        };
        let line = format!("_rename(0x{addr:x}, {})\n", quote_py(name));
        if p.confidence == Some(Confidence::Low) {
            low += 1;
            s.push_str("# low confidence, ");
            s.push_str(&format!("{:?}: ", p.method.unwrap_or(Method::CallGraph)));
            s.push_str(&line);
        } else {
            ported += 1;
            s.push_str(&line);
        }
    }

    s.push_str(&format!(
        "\nprint('unstrip: ported {ported} symbols ({} unchanged, {} moved, {} renamed, {low} low-confidence left as comments, {} ambiguous, {} added in new, {} removed from old)')\n",
        report.identical,
        report.moved,
        report.renamed,
        report.ambiguous_new,
        report.added,
        report.removed,
    ));
    s
}

fn quote_py(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(addr: u64, name: &str) -> Function {
        Function {
            address: addr,
            name: name.to_string(),
            file: None,
            start_line: None,
            size: None,
        }
    }

    fn sized(addr: u64, size: u64, name: &str) -> Function {
        Function {
            size: Some(size),
            ..f(addr, name)
        }
    }

    fn code(exact: u64, shape: u64, instructions: usize, references: &[u64]) -> FunctionCode {
        FunctionCode {
            exact,
            shape,
            instructions,
            references: references.to_vec(),
        }
    }

    fn facts(entries: &[(u64, FunctionCode)]) -> CodeFacts {
        CodeFacts {
            functions: entries.iter().cloned().collect(),
        }
    }

    fn method_of(r: &DiffReport, old_addr: u64) -> Option<(Method, Option<u64>)> {
        r.pairings
            .iter()
            .find(|p| p.old_addr == Some(old_addr) && p.method.is_some())
            .map(|p| (p.method.unwrap(), p.new_addr))
    }

    #[test]
    fn self_diff_is_all_identical_even_with_duplicate_names() {
        // Two functions share a name (Go does this for type-equality thunks);
        // address disambiguates, so a same-build diff must pair every one as
        // identical, never orphan a duplicate into added/removed.
        let fns = vec![
            f(0x1000, "main.main"),
            f(0x1100, "type..eq.T"),
            f(0x1200, "type..eq.T"),
        ];
        let r = compute(&fns, &fns, None, None);
        assert_eq!(r.identical, 3);
        assert_eq!(r.moved, 0);
        assert_eq!(r.renamed, 0);
        assert_eq!(r.added, 0);
        assert_eq!(r.removed, 0);
    }

    #[test]
    fn a_rebuild_relocates_functions_as_moved_not_renamed() {
        // Same names, every address shifted: the bulk of a version bump. These are
        // moves (the function is unchanged), not renames.
        let old = vec![f(0x1000, "main.a"), f(0x1100, "main.b")];
        let new = vec![f(0x2000, "main.a"), f(0x2100, "main.b")];
        let r = compute(&old, &new, None, None);
        assert_eq!(r.moved, 2);
        assert_eq!(r.identical, 0);
        assert_eq!(r.renamed, 0);
    }

    #[test]
    fn a_real_rename_is_found_by_signature_not_name() {
        // The function moved and was renamed; only its code signature pairs it.
        // With signatures it reads as one rename; without them it falls to
        // added and removed.
        let old = vec![f(0x1000, "main.old")];
        let new = vec![f(0x2000, "main.new")];
        let old_sigs: HashMap<u64, u64> = [(0x1000, 0xABCD)].into_iter().collect();
        let new_sigs: HashMap<u64, u64> = [(0x2000, 0xABCD)].into_iter().collect();

        let r = compute(&old, &new, Some(&old_sigs), Some(&new_sigs));
        assert_eq!(r.renamed, 1);
        assert_eq!(r.added, 0);
        assert_eq!(r.removed, 0);

        let r = compute(&old, &new, None, None);
        assert_eq!(r.renamed, 0);
        assert_eq!(r.added, 1);
        assert_eq!(r.removed, 1);
    }

    #[test]
    fn an_ambiguous_signature_is_reported_not_paired_by_guess() {
        // Two unpaired functions per side share one signature: pairing either
        // way would be a guess, so none are paired and the four form one group.
        let old = vec![f(0x1000, "old.a"), f(0x1100, "old.b")];
        let new = vec![f(0x2000, "new.a"), f(0x2100, "new.b")];
        let sig: u64 = 0x1111;
        let old_sigs: HashMap<u64, u64> = [(0x1000, sig), (0x1100, sig)].into_iter().collect();
        let new_sigs: HashMap<u64, u64> = [(0x2000, sig), (0x2100, sig)].into_iter().collect();
        let r = compute(&old, &new, Some(&old_sigs), Some(&new_sigs));
        assert_eq!(r.renamed, 0);
        assert_eq!(
            (r.added, r.removed),
            (0, 0),
            "grouped, not added or removed"
        );
        assert_eq!((r.ambiguous_old, r.ambiguous_new), (2, 2));
        assert_eq!(r.ambiguous.len(), 1);
        assert_eq!(r.ambiguous[0].method, Method::Code);
    }

    #[test]
    fn added_and_removed_are_reported() {
        let old = vec![f(0x1000, "shared"), f(0x1100, "gone")];
        let new = vec![f(0x1000, "shared"), f(0x1200, "fresh")];
        let r = compute(&old, &new, None, None);
        assert_eq!(r.identical, 1);
        assert_eq!(r.removed, 1);
        assert_eq!(r.added, 1);
    }

    #[test]
    fn a_matching_layout_pairs_hashed_names_by_address() {
        // Two garble seeds that left every function where it was: no name
        // agrees, and with no code read the layout alone pairs them.
        let old = vec![sized(0x1000, 0x40, "a.Xq1"), sized(0x1040, 0x20, "a.Bz9")];
        let new = vec![sized(0x1000, 0x40, "a.Pp0"), sized(0x1040, 0x20, "a.Kk2")];
        let r = pair(Build::new(&old), Build::new(&new));
        assert_eq!(r.renamed, 2);
        assert_eq!(method_of(&r, 0x1040), Some((Method::Address, Some(0x1040))));
        let confidence = r.pairings[0].confidence;
        assert_eq!(
            confidence,
            Some(Confidence::Medium),
            "no code to confirm it"
        );
    }

    #[test]
    fn twins_in_a_matching_layout_are_not_paired_by_address() {
        // Two methods with the same code that the linker ordered by their
        // hashed names, which put them the other way round in the new build.
        let old = vec![sized(0x1000, 0x20, "t.Ab"), sized(0x1020, 0x20, "t.Cd")];
        let new = vec![sized(0x1000, 0x20, "t.Ef"), sized(0x1020, 0x20, "t.Gh")];
        let twin = code(5, 5, 2, &[]);
        let old_code = facts(&[(0x1000, twin.clone()), (0x1020, twin.clone())]);
        let new_code = facts(&[(0x1000, twin.clone()), (0x1020, twin)]);
        let r = pair(
            Build::new(&old).with_code(&old_code),
            Build::new(&new).with_code(&new_code),
        );
        assert_eq!(r.renamed, 0, "a guess either way");
        assert_eq!((r.ambiguous_old, r.ambiguous_new), (2, 2));
    }

    #[test]
    fn a_shifted_layout_does_not_pair_by_address() {
        // The tables differ in length, so the layout does not match. The
        // function at 0x1000 pairs by its code, the one at 0x1040 has other
        // code and stays unpaired although it sits at the same address.
        let old = vec![sized(0x1000, 0x40, "a.X"), sized(0x1040, 0x20, "a.Y")];
        let new = vec![
            sized(0x1000, 0x40, "a.P"),
            sized(0x1040, 0x20, "a.Q"),
            sized(0x1060, 0x20, "a.R"),
        ];
        let old_code = facts(&[(0x1000, code(1, 1, 20, &[])), (0x1040, code(2, 2, 9, &[]))]);
        let new_code = facts(&[
            (0x1000, code(1, 1, 20, &[])),
            (0x1040, code(3, 3, 9, &[])),
            (0x1060, code(4, 4, 9, &[])),
        ]);
        let r = pair(
            Build::new(&old).with_code(&old_code),
            Build::new(&new).with_code(&new_code),
        );
        assert_eq!(method_of(&r, 0x1000), Some((Method::Code, Some(0x1000))));
        assert_eq!(method_of(&r, 0x1040), None, "different code, no evidence");
        assert_eq!((r.removed, r.added), (1, 2));
    }

    #[test]
    fn code_pairs_across_a_relink_and_rates_short_code_lower() {
        let old = vec![f(0x1000, "a.X"), f(0x1100, "a.Y")];
        let new = vec![f(0x5000, "a.P"), f(0x5200, "a.Q")];
        let old_code = facts(&[(0x1000, code(7, 7, 40, &[])), (0x1100, code(8, 8, 3, &[]))]);
        let new_code = facts(&[(0x5200, code(7, 7, 40, &[])), (0x5000, code(8, 8, 3, &[]))]);
        let r = pair(
            Build::new(&old).with_code(&old_code),
            Build::new(&new).with_code(&new_code),
        );
        let conf = |addr: u64| {
            r.pairings
                .iter()
                .find(|p| p.old_addr == Some(addr))
                .and_then(|p| p.confidence)
        };
        assert_eq!(method_of(&r, 0x1000), Some((Method::Code, Some(0x5200))));
        assert_eq!(conf(0x1000), Some(Confidence::High));
        assert_eq!(conf(0x1100), Some(Confidence::Medium), "three instructions");
    }

    #[test]
    fn a_unique_fingerprint_its_callers_contradict_is_not_paired() {
        // P pairs with P' by code. c's code is unique and matches only q's, but
        // c is called by P and q is not called by P', so the code match is
        // chance (as garble's literal code makes it) and is left unpaired.
        let old = vec![f(0x1000, "P"), f(0x1100, "c")];
        let new = vec![f(0x2000, "P2"), f(0x2100, "c2"), f(0x2200, "q")];
        let old_code = facts(&[
            (0x1000, code(1, 1, 30, &[0x1100])),
            (0x1100, code(7, 7, 20, &[])),
        ]);
        let new_code = facts(&[
            (0x2000, code(1, 1, 30, &[0x2100])),
            (0x2100, code(8, 8, 20, &[])),
            (0x2200, code(7, 7, 20, &[])),
        ]);
        let r = pair(
            Build::new(&old).with_code(&old_code),
            Build::new(&new).with_code(&new_code),
        );
        assert_eq!(method_of(&r, 0x1000), Some((Method::Code, Some(0x2000))));
        assert_eq!(method_of(&r, 0x1100), None);
        assert_eq!(
            r.ambiguous.len(),
            1,
            "the unconfirmed candidate is reported"
        );
    }

    #[test]
    fn call_graph_tells_apart_twins_the_code_cannot() {
        // Two wrappers with the same code call different, uniquely coded
        // functions. The callees pair by code, and each wrapper then pairs
        // with the one that calls its callee's partner.
        let old = vec![
            f(0x1000, "w1"),
            f(0x1100, "w2"),
            f(0x1200, "t1"),
            f(0x1300, "t2"),
        ];
        let new = vec![
            f(0x2000, "W1"),
            f(0x2100, "W2"),
            f(0x2200, "T1"),
            f(0x2300, "T2"),
        ];
        let old_code = facts(&[
            (0x1000, code(9, 9, 4, &[0x1200])),
            (0x1100, code(9, 9, 4, &[0x1300])),
            (0x1200, code(1, 1, 30, &[])),
            (0x1300, code(2, 2, 30, &[])),
        ]);
        let new_code = facts(&[
            (0x2000, code(9, 9, 4, &[0x2300])),
            (0x2100, code(9, 9, 4, &[0x2200])),
            (0x2200, code(1, 1, 30, &[])),
            (0x2300, code(2, 2, 30, &[])),
        ]);
        let r = pair(
            Build::new(&old).with_code(&old_code),
            Build::new(&new).with_code(&new_code),
        );
        assert_eq!(
            method_of(&r, 0x1000),
            Some((Method::CallGraph, Some(0x2100)))
        );
        assert_eq!(
            method_of(&r, 0x1100),
            Some((Method::CallGraph, Some(0x2000)))
        );
        assert!(r.ambiguous.is_empty());
    }

    #[test]
    fn a_call_graph_tie_is_reported_as_ambiguous() {
        // One old function, two new ones with the same callee and different
        // code: the call graph fits both equally.
        let old = vec![f(0x1000, "x"), f(0x1100, "t")];
        let new = vec![f(0x2000, "p"), f(0x2080, "q"), f(0x2100, "T")];
        let old_code = facts(&[
            (0x1000, code(5, 5, 20, &[0x1100])),
            (0x1100, code(1, 1, 30, &[])),
        ]);
        let new_code = facts(&[
            (0x2000, code(6, 6, 20, &[0x2100])),
            (0x2080, code(7, 7, 20, &[0x2100])),
            (0x2100, code(1, 1, 30, &[])),
        ]);
        let r = pair(
            Build::new(&old).with_code(&old_code),
            Build::new(&new).with_code(&new_code),
        );
        assert_eq!(r.ambiguous.len(), 1);
        assert_eq!(r.ambiguous[0].method, Method::CallGraph);
        assert_eq!(r.ambiguous[0].new.len(), 2);
        assert_eq!((r.added, r.removed), (0, 0));
    }

    #[test]
    fn port_script_writes_low_confidence_pairings_as_comments() {
        let old = vec![f(0x1000, "main.keep")];
        let new = vec![f(0x2000, "x.Hash")];
        let mut r = compute(&old, &new, None, None);
        r.pairings = vec![Pairing {
            kind: MatchKind::Renamed,
            method: Some(Method::CallGraph),
            confidence: Some(Confidence::Low),
            old_addr: Some(0x1000),
            new_addr: Some(0x2000),
            old_name: Some("main.keep".into()),
            new_name: Some("x.Hash".into()),
            old_reflect_name: None,
            new_reflect_name: None,
        }];
        let script = write_port_script(crate::export::Target::Ida, &r);
        assert!(script.contains("# low confidence, CallGraph: _rename(0x2000, 'main.keep')"));
        assert!(!script.contains("\n_rename(0x2000"));
    }
}

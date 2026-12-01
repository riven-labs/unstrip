//! Evaluating rules over facts.

use std::collections::{BTreeSet, HashMap};

use crate::origin::{is_std_package, package_of};

use super::facts::{Facts, ItabFact};
use super::rule::{is_exported, Block, Condition, Rule};
use super::{Capability, HitScope, Unevaluated};

/// Evidence kept per hit.
const MAX_EVIDENCE: usize = 5;

/// What the facts give every rule, computed once per evaluation.
pub(super) struct Index<'a> {
    facts: &'a Facts,
    packages: BTreeSet<String>,
    qualified: HashMap<&'a str, Vec<(String, &'a str)>>,
}

impl<'a> Index<'a> {
    pub(super) fn new(facts: &'a Facts) -> Index<'a> {
        Index {
            facts,
            packages: facts.packages(),
            qualified: facts.qualified_names(),
        }
    }

    /// Whether code in `package` counts as the program's: a package outside
    /// the standard library, or one the program calls into directly.
    fn package_direct(&self, package: &str) -> bool {
        match &self.facts.calls {
            None => true,
            Some(calls) => !is_std_package(package) || calls.packages.contains(package),
        }
    }

    fn function_direct(&self, name: &str) -> bool {
        match &self.facts.calls {
            None => true,
            Some(calls) => !is_std_package(package_of(name)) || calls.functions.contains(name),
        }
    }

    /// The qualified names and packages a printed type name stands for:
    /// `*os.File` gives `os.File` in `os`. A name no named type has stands
    /// for itself, with no package.
    fn resolve(&self, printed: &str) -> Vec<(String, Option<&str>)> {
        let bare = printed.trim_start_matches('*');
        match self.qualified.get(bare) {
            Some(list) => list.iter().map(|(q, p)| (q.clone(), Some(*p))).collect(),
            None => vec![(bare.to_string(), None)],
        }
    }
}

/// Evidence for one condition or one block.
#[derive(Default)]
struct Found {
    direct: Vec<String>,
    linked: Vec<String>,
    count: usize,
}

impl Found {
    fn push(&mut self, text: String, direct: bool) {
        self.count += 1;
        let list = if direct {
            &mut self.direct
        } else {
            &mut self.linked
        };
        if list.len() < MAX_EVIDENCE && !list.contains(&text) {
            list.push(text);
        }
    }

    fn extend(&mut self, other: Found) {
        self.count += other.count;
        for text in other.direct {
            if self.direct.len() < MAX_EVIDENCE && !self.direct.contains(&text) {
                self.direct.push(text);
            }
        }
        for text in other.linked {
            if self.linked.len() < MAX_EVIDENCE && !self.linked.contains(&text) {
                self.linked.push(text);
            }
        }
    }

    fn holds(&self) -> bool {
        self.count > 0
    }

    fn is_direct(&self) -> bool {
        !self.direct.is_empty()
    }

    /// Direct evidence first, then linked, at most [`MAX_EVIDENCE`].
    fn into_evidence(self) -> Vec<String> {
        let mut out = self.direct;
        out.extend(self.linked);
        out.truncate(MAX_EVIDENCE);
        out
    }
}

pub(super) enum Outcome {
    Hit(Capability),
    /// No block unstrip can read held, and these blocks need relift.
    Unevaluated(Unevaluated),
    Miss,
}

pub(super) fn rule(index: &Index<'_>, rule: &Rule) -> Outcome {
    let mut best: Option<(usize, Found)> = None;
    let mut skipped = Vec::new();
    let mut needs: BTreeSet<&'static str> = BTreeSet::new();
    for (i, b) in rule.blocks.iter().enumerate() {
        let keys = b.relift_keys();
        if !keys.is_empty() {
            skipped.push(i + 1);
            needs.extend(keys);
            continue;
        }
        let Some(found) = block(index, b) else {
            continue;
        };
        let better = match &best {
            None => true,
            Some((_, prev)) => found.is_direct() && !prev.is_direct(),
        };
        if better {
            let direct = found.is_direct();
            best = Some((i + 1, found));
            if direct {
                break;
            }
        }
    }
    match best {
        Some((block, found)) => Outcome::Hit(Capability {
            rule_id: rule.id.clone(),
            name: rule.name.clone(),
            category: rule.category.clone(),
            revision: rule.revision,
            source: rule.source.to_string(),
            scope: if found.is_direct() {
                HitScope::Direct
            } else {
                HitScope::Linked
            },
            attack: rule.attack.clone(),
            mbc: rule.mbc.clone(),
            block,
            evidence: found.into_evidence(),
        }),
        None if !skipped.is_empty() => Outcome::Unevaluated(Unevaluated {
            rule_id: rule.id.clone(),
            blocks: skipped,
            needs: needs.into_iter().collect(),
        }),
        None => Outcome::Miss,
    }
}

fn block(index: &Index<'_>, b: &Block) -> Option<Found> {
    let mut found = Found::default();
    for c in &b.all {
        let it = condition(index, c);
        if !it.holds() {
            return None;
        }
        found.extend(it);
    }
    if !b.any.is_empty() {
        let mut any = false;
        for c in &b.any {
            let it = condition(index, c);
            if it.holds() {
                any = true;
                found.extend(it);
            }
        }
        if !any {
            return None;
        }
    }
    if b.none.iter().any(|c| condition(index, c).holds()) {
        return None;
    }
    Some(found)
}

fn condition(index: &Index<'_>, c: &Condition) -> Found {
    let facts = index.facts;
    let mut found = Found::default();
    match c {
        Condition::Module { path, version } => {
            for m in &facts.modules {
                let in_range = version.as_ref().is_none_or(|r| r.contains(&m.version));
                if path.matches(&m.path) && in_range {
                    found.push(format!("{} {}", m.path, m.version), true);
                }
            }
        }
        Condition::MainModule(glob) => {
            if let Some(main) = facts.main_module.as_deref().filter(|m| glob.matches(m)) {
                found.push(format!("main module {main}"), true);
            }
        }
        Condition::Package(glob) => {
            for p in index.packages.iter().filter(|p| glob.matches(p)) {
                found.push(p.clone(), index.package_direct(p));
            }
        }
        Condition::Function(glob) => {
            let matched: Vec<&String> =
                facts.functions.iter().filter(|f| glob.matches(f)).collect();
            // A closure or a defer wrapper says no more than the function it
            // is in, so it is evidence only when that function is not there.
            let plain = matched.iter().any(|f| !is_closure(f));
            for f in matched {
                if plain && is_closure(f) {
                    continue;
                }
                found.push(f.clone(), index.function_direct(f));
            }
        }
        Condition::Type(glob) => {
            for t in &facts.types {
                let qualified = t.qualified();
                if glob.matches(&qualified) {
                    found.push(qualified, index.package_direct(&t.package));
                }
            }
        }
        Condition::Itab {
            interface,
            concrete,
            methods,
        } => {
            for it in &facts.itabs {
                if let Some(direct) = itab(
                    index,
                    it,
                    interface.as_ref(),
                    concrete.as_ref(),
                    methods.as_deref(),
                ) {
                    found.push(format!("{}, {}", it.interface, it.concrete), direct);
                }
            }
        }
        Condition::MethodSet(names) => {
            for t in &facts.types {
                if names.iter().all(|n| t.methods.binary_search(n).is_ok()) {
                    found.push(
                        format!("methods of {}", t.qualified()),
                        index.package_direct(&t.package),
                    );
                }
            }
        }
        Condition::String(regex) => {
            for s in facts.strings.iter().filter(|s| regex.is_match(&s.text)) {
                let direct =
                    s.functions.is_empty() || s.functions.iter().any(|f| index.function_direct(f));
                found.push(quote(&s.text), direct);
            }
        }
        Condition::BuildSetting { key, value } => {
            for (k, v) in &facts.build_settings {
                if key.matches(k) && value.as_ref().is_none_or(|r| r.is_match(v)) {
                    found.push(format!("build setting {k}={v}"), true);
                }
            }
        }
        Condition::Garbled(want) => {
            if facts.garbled == *want {
                let text = if *want {
                    "garbled build"
                } else {
                    "not garbled"
                };
                found.push(text.to_string(), true);
            }
        }
        Condition::Decoded(_)
        | Condition::Winapi(_)
        | Condition::Calls { .. }
        | Condition::Data(_) => {}
    }
    found
}

/// Whether the itab matches, and if so whether it is the program's.
fn itab(
    index: &Index<'_>,
    it: &ItabFact,
    interface: Option<&super::Glob>,
    concrete: Option<&super::Glob>,
    methods: Option<&[String]>,
) -> Option<bool> {
    if let Some(glob) = interface {
        if !index
            .resolve(&it.interface)
            .iter()
            .any(|(q, _)| glob.matches(q))
        {
            return None;
        }
    }
    let concrete_names = index.resolve(&it.concrete);
    if let Some(glob) = concrete {
        if !concrete_names.iter().any(|(q, _)| glob.matches(q)) {
            return None;
        }
    }
    if let Some(methods) = methods {
        // The whole method set, so a superset carrying more (possibly hashed)
        // methods is a different interface.
        let all_exported = it.methods.iter().all(|m| is_exported(m));
        if !all_exported || it.methods.as_slice() != methods {
            return None;
        }
    }
    let direct = concrete_names
        .iter()
        .any(|(_, package)| package.is_none_or(|p| index.package_direct(p)));
    Some(direct)
}

/// `F.func1`, `F.deferwrap1`, `F.gowrap2`: code the compiler split out of `F`.
fn is_closure(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or(name);
    ["func", "deferwrap", "gowrap"].iter().any(|prefix| {
        last.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    })
}

fn quote(text: &str) -> String {
    const MAX: usize = 80;
    if text.chars().count() <= MAX {
        return format!("{text:?}");
    }
    let head: String = text.chars().take(MAX).collect();
    format!("{head:?}...")
}

//! What a binary can do, from rules over the names, modules, types, itabs and
//! strings unstrip recovers.
//!
//! The rules are data: one TOML file each under `rules/` in the source tree,
//! built into the crate, with more loaded from directories at run time.
//! `rules/FORMAT.md` is the reference for the format. A hit says which rule
//! fired, from where, on what evidence, and whether that evidence is the
//! program's own use or only linked: present because another part of the
//! standard library uses it, as `crypto/tls` brings `crypto/rsa`.
//!
//! Some conditions read facts only relift has (decoded literals, resolved
//! Windows APIs, calls with constant arguments, data regions, own-code and
//! reachability scopes). unstrip skips a block that holds one and lists the
//! rule as [`Unevaluated`] when nothing else made it fire.

mod eval;
mod facts;
mod rule;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use serde::Serialize;

pub use facts::{Calls, Facts, ItabFact, ModuleFact, StringFact, TypeFact, FACTS_SCHEMA};
pub use rule::{
    parse, Block, Condition, Garble, Glob, Rule, RuleError, Scope, Source, VersionRange,
    CATEGORIES, SCHEMA,
};

mod builtin {
    include!(concat!(env!("OUT_DIR"), "/builtin_rules.rs"));
}

/// One rule that fired.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Capability {
    /// Stable dot-separated id of the rule. Treat as a public contract: a
    /// name may change, an id never does.
    pub rule_id: String,
    pub name: String,
    pub category: String,
    pub revision: u32,
    /// `builtin`, or the path of the rule file.
    pub source: String,
    pub scope: HitScope,
    pub attack: Vec<String>,
    pub mbc: Vec<String>,
    /// The `[[match]]` block that held, counted from 1.
    #[serde(rename = "match")]
    pub block: usize,
    /// What fired it: names, modules, quoted strings. The program's own
    /// evidence comes first. At most five.
    pub evidence: Vec<String>,
}

/// Whether a hit rests on the program's own use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum HitScope {
    /// Some evidence is outside the standard library, or a standard library
    /// function or package the code outside it calls directly.
    Direct,
    /// All the evidence is standard library code that only the standard
    /// library calls: `crypto/rsa` in a program that dials TLS.
    Linked,
}

/// A rule with blocks unstrip did not evaluate, none of its other blocks
/// having held.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Unevaluated {
    pub rule_id: String,
    /// The skipped `[[match]]` blocks, counted from 1.
    pub blocks: Vec<usize>,
    /// The keys only relift evaluates that the blocks hold.
    pub needs: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct CapabilityReport {
    /// Ordered by category, then rule id.
    pub capabilities: Vec<Capability>,
    pub unevaluated: Vec<Unevaluated>,
}

impl CapabilityReport {
    /// The hits that rest on the program's own use.
    pub fn direct(&self) -> impl Iterator<Item = &Capability> {
        self.capabilities
            .iter()
            .filter(|c| c.scope == HitScope::Direct)
    }

    /// The hits whose evidence the standard library alone uses.
    pub fn linked(&self) -> impl Iterator<Item = &Capability> {
        self.capabilities
            .iter()
            .filter(|c| c.scope == HitScope::Linked)
    }
}

/// A set of rules, at most one per id.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

impl RuleSet {
    /// The rules built into unstrip.
    pub fn builtin() -> RuleSet {
        static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
        let rules = RULES.get_or_init(|| {
            builtin::BUILTIN
                .iter()
                .map(|(file, text)| {
                    let stem = file_stem(Path::new(file));
                    // SAFETY: the built-in rules are checked by the tests in
                    // tests/rules.rs, so a release cannot carry one that fails.
                    parse(file, stem.as_deref(), text, Source::Builtin)
                        .unwrap_or_else(|error| panic!("built-in rule does not read: {error}"))
                })
                .collect()
        });
        RuleSet {
            rules: rules.clone(),
        }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn get(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }

    /// Adds a rule, in place of any rule with the same id.
    pub fn insert(&mut self, rule: Rule) {
        match self.rules.iter_mut().find(|r| r.id == rule.id) {
            Some(slot) => *slot = rule,
            None => self.rules.push(rule),
        }
    }

    /// Reads every `*.toml` file under `dir`, recursively, leaving out a
    /// `tests` directory at its top, and adds each rule in place of any with
    /// the same id. Stops at the first file that does not read. Returns how
    /// many rules were read.
    pub fn load_dir(&mut self, dir: &Path) -> Result<usize, RuleError> {
        let mut files = Vec::new();
        rule_files(dir, true, &mut files)?;
        files.sort();
        let count = files.len();
        for path in files {
            let shown = path.display().to_string();
            let text = match fs::read_to_string(&path) {
                Ok(it) => it,
                Err(error) => return Err(io_error(&shown, &error)),
            };
            let stem = file_stem(&path);
            let rule = parse(&shown, stem.as_deref(), &text, Source::File(path.clone()))?;
            self.insert(rule);
        }
        Ok(count)
    }

    /// Runs every rule over the facts.
    pub fn evaluate(&self, facts: &Facts) -> CapabilityReport {
        let index = eval::Index::new(facts);
        let mut capabilities = Vec::new();
        let mut unevaluated = Vec::new();
        for rule in &self.rules {
            match eval::rule(&index, rule) {
                eval::Outcome::Hit(hit) => capabilities.push(hit),
                eval::Outcome::Unevaluated(it) => unevaluated.push(it),
                eval::Outcome::Miss => {}
            }
        }
        capabilities.sort_by(|a, b| {
            (a.category.as_str(), a.rule_id.as_str())
                .cmp(&(b.category.as_str(), b.rule_id.as_str()))
        });
        unevaluated.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
        CapabilityReport {
            capabilities,
            unevaluated,
        }
    }
}

/// Runs the built-in rules over the facts.
pub fn compute(facts: &Facts) -> CapabilityReport {
    RuleSet::builtin().evaluate(facts)
}

fn file_stem(path: &Path) -> Option<String> {
    path.file_stem().map(|s| s.to_string_lossy().into_owned())
}

fn rule_files(dir: &Path, top: bool, out: &mut Vec<PathBuf>) -> Result<(), RuleError> {
    let shown = dir.display().to_string();
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(error) => return Err(io_error(&shown, &error)),
    };
    for entry in entries {
        let entry = match entry {
            Ok(it) => it,
            Err(error) => return Err(io_error(&shown, &error)),
        };
        let path = entry.path();
        if path.is_dir() {
            if top && entry.file_name() == "tests" {
                continue;
            }
            rule_files(&path, false, out)?;
        } else if path.extension().is_some_and(|e| e == "toml") {
            out.push(path);
        }
    }
    Ok(())
}

fn io_error(file: &str, error: &std::io::Error) -> RuleError {
    RuleError {
        file: file.to_string(),
        line: 0,
        message: error.to_string(),
    }
}

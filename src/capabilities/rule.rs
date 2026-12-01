//! Reading and checking capability rule files.
//!
//! A rule is one TOML file: metadata, then one or more `[[match]]` blocks of
//! conditions. `rules/FORMAT.md` is the reference. Every error names the file
//! and the line, and keys the format does not know are errors, so a typo
//! cannot turn a condition off.

use std::{fmt, path::PathBuf};

use regex::Regex;
use serde::Deserialize;
use toml::Spanned;

/// The `schema` this unstrip reads.
pub const SCHEMA: i64 = 1;

/// The categories a rule may name.
pub const CATEGORIES: &[&str] = &[
    "c2",
    "cloud",
    "collection",
    "containers",
    "credentials",
    "crypto",
    "database",
    "discovery",
    "evasion",
    "execution",
    "filesystem",
    "interaction",
    "network",
    "persistence",
    "process",
    "serialization",
];

/// One capability rule.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Rule {
    /// Stable dot-separated id (`net.http.client`). A public contract: a rule
    /// is never renamed, a replacement gets a new id.
    pub id: String,
    /// Bumped on every change that can change what the rule matches.
    pub revision: u32,
    pub name: String,
    pub category: String,
    pub description: String,
    /// MITRE ATT&CK technique ids (`T1113`, `T1555.003`).
    pub attack: Vec<String>,
    /// Malware Behavior Catalog ids (`C0002`, `E1113`).
    pub mbc: Vec<String>,
    pub references: Vec<String>,
    pub authors: Vec<String>,
    /// Whether the rule still fires on a garbled build of a program it fires
    /// on, as its fixtures show.
    pub garble: Garble,
    pub source: Source,
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Garble {
    Survives,
    No,
}

/// Where a rule was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Source {
    /// The set built into unstrip, from `rules/` in its source tree.
    Builtin,
    /// A file `--rules` or [`super::RuleSet::load_dir`] read.
    File(PathBuf),
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::Builtin => f.write_str("builtin"),
            Source::File(path) => write!(f, "{}", path.display()),
        }
    }
}

/// One `[[match]]` block. It holds when every `all` condition holds, at least
/// one `any` condition holds (when there are any), and no `none` condition
/// holds.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Block {
    pub all: Vec<Condition>,
    pub any: Vec<Condition>,
    pub none: Vec<Condition>,
    /// Where relift looks for the evidence: `own` code or code `reached` from
    /// `main`. unstrip does not scope hits this way and skips such a block.
    pub scope: Option<Scope>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Scope {
    Own,
    Reached,
}

impl Block {
    /// The keys in this block that unstrip cannot evaluate, sorted and unique.
    /// A block with any is skipped by unstrip and left to relift.
    pub fn relift_keys(&self) -> Vec<&'static str> {
        let mut keys: Vec<&'static str> = self
            .all
            .iter()
            .chain(&self.any)
            .chain(&self.none)
            .filter(|it| it.relift_only())
            .map(|it| it.key())
            .collect();
        if self.scope.is_some() {
            keys.push("scope");
        }
        keys.sort_unstable();
        keys.dedup();
        keys
    }
}

/// One condition: an inline table with one key that says what it tests.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Condition {
    /// A dependency module in the build info, optionally in a version range.
    Module {
        path: Glob,
        version: Option<VersionRange>,
    },
    MainModule(Glob),
    /// A package some function or named type belongs to.
    Package(Glob),
    Function(Glob),
    /// A named type, by package path and name (`net/http.Server`).
    Type(Glob),
    /// An interface table. `methods` is the exact set of the itab's method
    /// names, all exported.
    Itab {
        interface: Option<Glob>,
        concrete: Option<Glob>,
        methods: Option<Vec<String>>,
    },
    /// A named type whose exported methods include every listed name. Method
    /// names survive garble.
    MethodSet(Vec<String>),
    /// A string literal the code is proven to use.
    String(Regex),
    BuildSetting {
        key: Glob,
        value: Option<Regex>,
    },
    Garbled(bool),
    /// A literal relift decodes from code that builds it at run time.
    Decoded(Regex),
    /// A Windows API the program resolves, by name.
    Winapi(Glob),
    /// A direct call from the program's own code, optionally with a constant
    /// argument.
    Calls {
        function: Glob,
        arg: Option<Regex>,
    },
    /// A data region, by the keys of relift's data facts.
    Data(toml::Table),
}

impl Condition {
    pub fn key(&self) -> &'static str {
        match self {
            Condition::Module { .. } => "module",
            Condition::MainModule(_) => "main_module",
            Condition::Package(_) => "package",
            Condition::Function(_) => "function",
            Condition::Type(_) => "type",
            Condition::Itab { .. } => "itab",
            Condition::MethodSet(_) => "method_set",
            Condition::String(_) => "string",
            Condition::BuildSetting { .. } => "build_setting",
            Condition::Garbled(_) => "garbled",
            Condition::Decoded(_) => "decoded",
            Condition::Winapi(_) => "winapi",
            Condition::Calls { .. } => "calls",
            Condition::Data(_) => "data",
        }
    }

    /// Whether only relift has the facts this condition reads.
    pub fn relift_only(&self) -> bool {
        matches!(
            self,
            Condition::Decoded(_)
                | Condition::Winapi(_)
                | Condition::Calls { .. }
                | Condition::Data(_)
        )
    }
}

/// A name pattern: `*` matches any run of characters, `/` and `.` included,
/// and every other character matches itself. The same globs as the match
/// rules of relift-extractors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Glob {
    pattern: String,
}

impl Glob {
    pub fn new(pattern: impl Into<String>) -> Glob {
        Glob {
            pattern: pattern.into(),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    pub fn matches(&self, text: &str) -> bool {
        let mut parts = self.pattern.split('*');
        // SAFETY: `split` always yields at least one item.
        let first = parts.next().unwrap();
        let Some(mut rest) = text.strip_prefix(first) else {
            return false;
        };
        let parts: Vec<&str> = parts.collect();
        let Some((last, middle)) = parts.split_last() else {
            return rest.is_empty();
        };
        for part in middle {
            match rest.find(part) {
                Some(idx) => rest = &rest[idx + part.len()..],
                None => return false,
            }
        }
        rest.len() >= last.len() && rest.ends_with(last)
    }
}

impl fmt::Display for Glob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.pattern)
    }
}

/// A module version range: comparisons joined by commas, all of which must
/// hold (`>=1.2.0, <2`). A version is compared by its numbers; a prerelease
/// or pseudo-version sorts before the release it precedes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRange {
    text: String,
    bounds: Vec<(Op, Version)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Version {
    numbers: [u64; 3],
    /// A release sorts after its prereleases: `None` is the release.
    pre: Option<String>,
}

impl Version {
    fn parse(text: &str) -> Option<Version> {
        let text = text.trim().trim_start_matches('v');
        let text = text.split('+').next().unwrap_or(text);
        let (release, pre) = match text.split_once('-') {
            Some((release, pre)) => (release, Some(pre.to_string())),
            None => (text, None),
        };
        let mut numbers = [0u64; 3];
        let mut count = 0;
        for (slot, part) in numbers.iter_mut().zip(release.split('.')) {
            *slot = part.parse().ok()?;
            count += 1;
        }
        if count == 0 || release.split('.').count() > 3 {
            return None;
        }
        Some(Version { numbers, pre })
    }

    fn compare(&self, other: &Version) -> std::cmp::Ordering {
        self.numbers
            .cmp(&other.numbers)
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl VersionRange {
    pub fn parse(text: &str) -> Result<VersionRange, String> {
        let mut bounds = Vec::new();
        for part in text.split(',') {
            let part = part.trim();
            let (op, rest) = if let Some(rest) = part.strip_prefix(">=") {
                (Op::Ge, rest)
            } else if let Some(rest) = part.strip_prefix("<=") {
                (Op::Le, rest)
            } else if let Some(rest) = part.strip_prefix('>') {
                (Op::Gt, rest)
            } else if let Some(rest) = part.strip_prefix('<') {
                (Op::Lt, rest)
            } else if let Some(rest) = part.strip_prefix('=') {
                (Op::Eq, rest)
            } else {
                return Err(format!(
                    "`{part}` needs one of >=, >, <=, < or = before the version"
                ));
            };
            let Some(version) = Version::parse(rest) else {
                return Err(format!("`{}` is not a version like v1.2.3", rest.trim()));
            };
            bounds.push((op, version));
        }
        Ok(VersionRange {
            text: text.to_string(),
            bounds,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether `version` is in the range. A version that does not read
    /// (`(devel)`) is in no range.
    pub fn contains(&self, version: &str) -> bool {
        let Some(version) = Version::parse(version) else {
            return false;
        };
        self.bounds.iter().all(|(op, bound)| {
            let ord = version.compare(bound);
            match op {
                Op::Lt => ord.is_lt(),
                Op::Le => ord.is_le(),
                Op::Gt => ord.is_gt(),
                Op::Ge => ord.is_ge(),
                Op::Eq => ord.is_eq(),
            }
        })
    }
}

/// A rule that does not read, with where.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuleError {
    pub file: String,
    /// Counted from 1. 0 when the file or directory did not open.
    pub line: usize,
    pub message: String,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            0 => write!(f, "{}: {}", self.file, self.message),
            line => write!(f, "{}:{line}: {}", self.file, self.message),
        }
    }
}

impl std::error::Error for RuleError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    schema: Spanned<i64>,
    id: Spanned<String>,
    revision: Spanned<i64>,
    name: String,
    category: Spanned<String>,
    description: String,
    #[serde(default)]
    attack: Vec<Spanned<String>>,
    #[serde(default)]
    mbc: Vec<Spanned<String>>,
    #[serde(default)]
    references: Vec<String>,
    #[serde(default)]
    authors: Vec<String>,
    garble: Spanned<String>,
    #[serde(rename = "match")]
    blocks: Spanned<Vec<Spanned<RawBlock>>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBlock {
    #[serde(default)]
    all: Vec<Spanned<RawCondition>>,
    #[serde(default)]
    any: Vec<Spanned<RawCondition>>,
    #[serde(default)]
    none: Vec<Spanned<RawCondition>>,
    scope: Option<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCondition {
    module: Option<String>,
    version: Option<String>,
    main_module: Option<String>,
    package: Option<String>,
    function: Option<String>,
    #[serde(rename = "type")]
    type_: Option<String>,
    itab: Option<RawItab>,
    method_set: Option<Vec<String>>,
    string: Option<String>,
    build_setting: Option<String>,
    value: Option<String>,
    garbled: Option<bool>,
    decoded: Option<String>,
    winapi: Option<String>,
    calls: Option<RawCalls>,
    data: Option<RawData>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawItab {
    interface: Option<String>,
    concrete: Option<String>,
    methods: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCalls {
    function: String,
    arg: Option<String>,
}

/// The keys of relift's data facts. unstrip checks the names only.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawData {
    address: Option<toml::Value>,
    symbol: Option<toml::Value>,
    referenced_by: Option<toml::Value>,
    section: Option<toml::Value>,
    min_size: Option<toml::Value>,
    max_size: Option<toml::Value>,
    min_entropy: Option<toml::Value>,
}

/// Parses and checks one rule file. `file` names it in errors. A rule read
/// from a file must have an `id` equal to the file's stem; `stem` is that
/// stem, or None to skip the check.
pub fn parse(
    file: &str,
    stem: Option<&str>,
    text: &str,
    source: Source,
) -> Result<Rule, RuleError> {
    let ctx = Ctx { file, text };
    let raw: RawRule = match toml::from_str(text) {
        Ok(it) => it,
        Err(error) => {
            let line = error.span().map_or(1, |span| ctx.line(span.start));
            return Err(ctx.error_at(line, error.message().trim_end()));
        }
    };

    if *raw.schema.get_ref() != SCHEMA {
        let message = format!(
            "schema {} is not one this unstrip reads ({SCHEMA})",
            raw.schema.get_ref()
        );
        return Err(ctx.error(&raw.schema, message));
    }
    let id = raw.id.get_ref();
    if !is_rule_id(id) {
        let message = "use lowercase dot-separated parts of letters, digits and hyphens, like `net.http.client`";
        return Err(ctx.error(&raw.id, message));
    }
    if let Some(stem) = stem {
        if stem != id {
            return Err(ctx.error(
                &raw.id,
                format!("id `{id}` must equal the file name `{stem}`"),
            ));
        }
    }
    let revision = match u32::try_from(*raw.revision.get_ref()) {
        Ok(it) if it >= 1 => it,
        _ => return Err(ctx.error(&raw.revision, "expected an integer of at least 1")),
    };
    if !CATEGORIES.contains(&raw.category.get_ref().as_str()) {
        let message = format!(
            "unknown category, expected one of: {}",
            CATEGORIES.join(", ")
        );
        return Err(ctx.error(&raw.category, message));
    }
    for it in &raw.attack {
        if !is_technique(it.get_ref(), 'T') {
            return Err(ctx.error(
                it,
                "expected an ATT&CK technique id like `T1113` or `T1555.003`",
            ));
        }
    }
    for it in &raw.mbc {
        let text = it.get_ref();
        if !"BCEF".chars().any(|prefix| is_technique(text, prefix)) {
            return Err(ctx.error(
                it,
                "expected an MBC id like `C0002`, `B0009` or `E1113.m01`",
            ));
        }
    }
    let garble = match raw.garble.get_ref().as_str() {
        "survives" => Garble::Survives,
        "no" => Garble::No,
        _ => return Err(ctx.error(&raw.garble, "expected `survives` or `no`")),
    };
    if raw.blocks.get_ref().is_empty() {
        return Err(ctx.error(&raw.blocks, "a rule needs at least one [[match]] block"));
    }

    let mut blocks = Vec::new();
    for block in raw.blocks.into_inner() {
        blocks.push(ctx.block(block)?);
    }
    Ok(Rule {
        id: id.clone(),
        revision,
        name: raw.name,
        category: raw.category.into_inner(),
        description: raw.description.trim().to_string(),
        attack: raw.attack.into_iter().map(Spanned::into_inner).collect(),
        mbc: raw.mbc.into_iter().map(Spanned::into_inner).collect(),
        references: raw.references,
        authors: raw.authors,
        garble,
        source,
        blocks,
    })
}

struct Ctx<'a> {
    file: &'a str,
    text: &'a str,
}

impl Ctx<'_> {
    fn line(&self, offset: usize) -> usize {
        let offset = offset.min(self.text.len());
        self.text[..offset].matches('\n').count() + 1
    }

    fn error<T>(&self, at: &Spanned<T>, message: impl Into<String>) -> RuleError {
        self.error_at(self.line(at.span().start), message)
    }

    fn error_at(&self, line: usize, message: impl Into<String>) -> RuleError {
        RuleError {
            file: self.file.to_string(),
            line,
            message: message.into(),
        }
    }

    fn block(&self, raw: Spanned<RawBlock>) -> Result<Block, RuleError> {
        let line = self.line(raw.span().start);
        let raw = raw.into_inner();
        if raw.all.is_empty() && raw.any.is_empty() {
            let message =
                "a [[match]] block needs a condition in `all` or `any`, or it matches every binary";
            return Err(self.error_at(line, message));
        }
        let scope = match raw.scope {
            None => None,
            Some(scope) => match scope.get_ref().as_str() {
                "own" => Some(Scope::Own),
                "reached" => Some(Scope::Reached),
                _ => return Err(self.error(&scope, "expected `own` or `reached`")),
            },
        };
        let conditions = |list: Vec<Spanned<RawCondition>>| -> Result<Vec<Condition>, RuleError> {
            list.into_iter().map(|it| self.condition(it)).collect()
        };
        Ok(Block {
            all: conditions(raw.all)?,
            any: conditions(raw.any)?,
            none: conditions(raw.none)?,
            scope,
        })
    }

    fn condition(&self, raw: Spanned<RawCondition>) -> Result<Condition, RuleError> {
        let line = self.line(raw.span().start);
        let err = |message: String| self.error_at(line, message);
        let raw = raw.into_inner();

        let mut keys = Vec::new();
        let present: [(&str, bool); 15] = [
            ("module", raw.module.is_some()),
            ("main_module", raw.main_module.is_some()),
            ("package", raw.package.is_some()),
            ("function", raw.function.is_some()),
            ("type", raw.type_.is_some()),
            ("itab", raw.itab.is_some()),
            ("method_set", raw.method_set.is_some()),
            ("string", raw.string.is_some()),
            ("build_setting", raw.build_setting.is_some()),
            ("garbled", raw.garbled.is_some()),
            ("decoded", raw.decoded.is_some()),
            ("winapi", raw.winapi.is_some()),
            ("calls", raw.calls.is_some()),
            ("data", raw.data.is_some()),
            ("version", false),
        ];
        for (key, is) in present {
            if is {
                keys.push(key);
            }
        }
        match keys.as_slice() {
            [_] => {}
            [] => {
                return Err(err(
                    "a condition needs one key that says what it tests".into()
                ))
            }
            [a, b, ..] => {
                return Err(err(format!("has {a} and {b}, a condition tests one thing")));
            }
        }
        if raw.version.is_some() && raw.module.is_none() {
            return Err(err("`version` goes with `module` only".into()));
        }
        if raw.value.is_some() && raw.build_setting.is_none() {
            return Err(err("`value` goes with `build_setting` only".into()));
        }

        let glob = |pattern: String, key: &str| -> Result<Glob, RuleError> {
            if pattern.is_empty() {
                return Err(err(format!("`{key}` needs a non-empty pattern")));
            }
            Ok(Glob::new(pattern))
        };
        let regex = |pattern: &str, key: &str| -> Result<Regex, RuleError> {
            match Regex::new(pattern) {
                Ok(it) => Ok(it),
                Err(error) => Err(err(format!("`{key}`: bad regex: {error}"))),
            }
        };
        let names = |list: Vec<String>, key: &str| -> Result<Vec<String>, RuleError> {
            if list.is_empty() || list.iter().any(|it| it.is_empty()) {
                return Err(err(format!("`{key}` needs one or more method names")));
            }
            let mut list = list;
            list.sort_unstable();
            list.dedup();
            Ok(list)
        };

        if let Some(path) = raw.module {
            let version = match raw.version {
                None => None,
                Some(text) => match VersionRange::parse(&text) {
                    Ok(it) => Some(it),
                    Err(message) => return Err(err(format!("`version`: {message}"))),
                },
            };
            return Ok(Condition::Module {
                path: glob(path, "module")?,
                version,
            });
        }
        if let Some(it) = raw.main_module {
            return Ok(Condition::MainModule(glob(it, "main_module")?));
        }
        if let Some(it) = raw.package {
            return Ok(Condition::Package(glob(it, "package")?));
        }
        if let Some(it) = raw.function {
            if it.starts_with("func@") {
                return Err(err("a `func@` name is relift's name for a function without one; it differs per build".into()));
            }
            return Ok(Condition::Function(glob(it, "function")?));
        }
        if let Some(it) = raw.type_ {
            return Ok(Condition::Type(glob(it, "type")?));
        }
        if let Some(itab) = raw.itab {
            if itab.interface.is_none() && itab.concrete.is_none() && itab.methods.is_none() {
                return Err(err(
                    "`itab` needs `interface`, `concrete` or `methods`".into()
                ));
            }
            let methods = match itab.methods {
                None => None,
                Some(list) => {
                    let list = names(list, "itab.methods")?;
                    if list.iter().any(|it| !is_exported(it)) {
                        return Err(err("`itab.methods` lists exported names only".into()));
                    }
                    Some(list)
                }
            };
            return Ok(Condition::Itab {
                interface: itab
                    .interface
                    .map(|it| glob(it, "itab.interface"))
                    .transpose()?,
                concrete: itab
                    .concrete
                    .map(|it| glob(it, "itab.concrete"))
                    .transpose()?,
                methods,
            });
        }
        if let Some(list) = raw.method_set {
            let list = names(list, "method_set")?;
            if list.iter().any(|it| !is_exported(it)) {
                return Err(err(
                    "`method_set` lists exported names only: garble hashes the rest".into(),
                ));
            }
            return Ok(Condition::MethodSet(list));
        }
        if let Some(it) = raw.string {
            return Ok(Condition::String(regex(&it, "string")?));
        }
        if let Some(key) = raw.build_setting {
            let value = raw.value.map(|it| regex(&it, "value")).transpose()?;
            return Ok(Condition::BuildSetting {
                key: glob(key, "build_setting")?,
                value,
            });
        }
        if let Some(it) = raw.garbled {
            return Ok(Condition::Garbled(it));
        }
        if let Some(it) = raw.decoded {
            return Ok(Condition::Decoded(regex(&it, "decoded")?));
        }
        if let Some(it) = raw.winapi {
            return Ok(Condition::Winapi(glob(it, "winapi")?));
        }
        if let Some(calls) = raw.calls {
            return Ok(Condition::Calls {
                function: glob(calls.function, "calls.function")?,
                arg: calls.arg.map(|it| regex(&it, "calls.arg")).transpose()?,
            });
        }
        if let Some(data) = raw.data {
            let mut table = toml::Table::new();
            let fields = [
                ("address", data.address),
                ("symbol", data.symbol),
                ("referenced_by", data.referenced_by),
                ("section", data.section),
                ("min_size", data.min_size),
                ("max_size", data.max_size),
                ("min_entropy", data.min_entropy),
            ];
            for (key, value) in fields {
                if let Some(value) = value {
                    table.insert(key.to_string(), value);
                }
            }
            if table.is_empty() {
                return Err(err("`data` needs at least one key".into()));
            }
            return Ok(Condition::Data(table));
        }
        // SAFETY: exactly one key was present, and every key returned above.
        unreachable!("condition key handled above")
    }
}

fn is_rule_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split('.').collect();
    parts.len() >= 2
        && parts.iter().all(|part| {
            !part.is_empty()
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

/// `T1113`, `T1555.003`, `C0002`, and MBC's `E1113.m01` method suffixes.
fn is_technique(text: &str, prefix: char) -> bool {
    let Some(rest) = text.strip_prefix(prefix) else {
        return false;
    };
    let (number, sub) = match rest.split_once('.') {
        Some((number, sub)) => (number, Some(sub)),
        None => (rest, None),
    };
    let number_ok = number.len() == 4 && number.chars().all(|c| c.is_ascii_digit());
    let sub_ok = match sub {
        None => true,
        Some(sub) => {
            (sub.len() == 3 && sub.chars().all(|c| c.is_ascii_digit()))
                || (sub.len() == 3
                    && (sub.starts_with('m') || sub.starts_with('e'))
                    && sub[1..].chars().all(|c| c.is_ascii_digit()))
        }
    };
    number_ok && sub_ok
}

pub(crate) fn is_exported(name: &str) -> bool {
    name.chars().next().is_some_and(|c| c.is_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"schema = 1
id = "demo.rule"
revision = 2
name = "demo"
category = "network"
description = "A demo rule."
attack = ["T1071.001"]
mbc = ["C0002"]
garble = "no"

[[match]]
all = [{ package = "net/http" }]
any = [{ function = "net/http.Get" }, { module = "github.com/a/b", version = ">=1.2.0, <2" }]
none = [{ garbled = true }]

[[match]]
all = [{ winapi = "BitBlt" }]
scope = "own"
"#;

    fn error_of(text: &str) -> String {
        parse(
            "rules/demo/demo.rule.toml",
            Some("demo.rule"),
            text,
            Source::Builtin,
        )
        .unwrap_err()
        .to_string()
    }

    #[test]
    fn parses_a_complete_rule() {
        let rule = parse("demo.toml", Some("demo.rule"), GOOD, Source::Builtin).unwrap();
        assert_eq!(rule.id, "demo.rule");
        assert_eq!(rule.revision, 2);
        assert_eq!(rule.blocks.len(), 2);
        assert!(rule.blocks[0].relift_keys().is_empty());
        assert_eq!(rule.blocks[1].relift_keys(), ["scope", "winapi"]);
    }

    #[test]
    fn errors_carry_the_file_and_line() {
        let error = error_of(&GOOD.replace("revision = 2", "revison = 2"));
        assert!(
            error.starts_with("rules/demo/demo.rule.toml:3: unknown field `revison`"),
            "{error}"
        );
        let error = error_of(&GOOD.replace(
            r#"{ package = "net/http" }"#,
            r#"{ package = "a", function = "b" }"#,
        ));
        assert_eq!(
            error,
            "rules/demo/demo.rule.toml:12: has package and function, a condition tests one thing"
        );
        let error = error_of(&GOOD.replace(r#"function = "net/http.Get""#, r#"string = "(""#));
        assert!(
            error.starts_with("rules/demo/demo.rule.toml:13: `string`: bad regex"),
            "{error}"
        );
        let error = error_of(&GOOD.replace(r#"{ garbled = true }"#, r#"{ garbeld = true }"#));
        assert!(
            error.starts_with("rules/demo/demo.rule.toml:14: unknown field `garbeld`"),
            "{error}"
        );
        let error = error_of(&GOOD.replace(r#"category = "network""#, r#"category = "offensive""#));
        assert!(
            error.starts_with("rules/demo/demo.rule.toml:5: unknown category"),
            "{error}"
        );
        let error = error_of(&GOOD.replace("T1071.001", "T171"));
        assert!(
            error.starts_with("rules/demo/demo.rule.toml:7: expected an ATT&CK"),
            "{error}"
        );
    }

    #[test]
    fn id_must_equal_the_file_stem() {
        let error = error_of(&GOOD.replace(r#"id = "demo.rule""#, r#"id = "demo.other""#));
        assert_eq!(
            error,
            "rules/demo/demo.rule.toml:2: id `demo.other` must equal the file name `demo.rule`"
        );
    }

    #[test]
    fn a_block_without_all_or_any_is_refused() {
        let text = GOOD.replace(
            "all = [{ winapi = \"BitBlt\" }]\nscope = \"own\"",
            "none = [{ garbled = true }]",
        );
        assert!(error_of(&text).contains("matches every binary"));
    }

    #[test]
    fn globs_cross_separators_and_anchor_both_ends() {
        assert!(Glob::new("net/http.*").matches("net/http.(*Client).Do"));
        assert!(!Glob::new("net/http.Get").matches("net/http.Get.func1"));
        assert!(Glob::new("*.init.*").matches("main.init.0"));
        assert!(!Glob::new("ab*ba").matches("aba"));
    }

    #[test]
    fn version_ranges_order_prereleases_before_releases() {
        let range = VersionRange::parse(">=1.2.0, <2").unwrap();
        assert!(range.contains("v1.2.0"));
        assert!(range.contains("v1.9.3+incompatible"));
        assert!(!range.contains("v1.2.0-rc.1"));
        assert!(!range.contains("v2.0.0"));
        assert!(!range.contains("(devel)"));
        assert!(VersionRange::parse("<v0.1.0")
            .unwrap()
            .contains("v0.0.0-20240101000000-abcdef"));
        assert!(VersionRange::parse("1.2").is_err());
    }
}

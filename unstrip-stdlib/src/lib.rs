//! Signatures of Go standard library functions, by linker name and Go
//! release, for [unstrip](https://github.com/riven-labs/unstrip).
//!
//! A stripped Go binary keeps a method signature only where the linker kept
//! the receiver's type record; free functions keep none. The standard
//! library's signatures are public, so a table of them names the parameters
//! and results of `os.Open`, `net/http.(*Client).Do` or `runtime.makeslice`
//! in any binary whose Go release is known.
//!
//! The table (`signatures.txt`) is derived from the Go API snapshots Ghidra
//! 12.2 ships under the Apache License 2.0
//! (`Ghidra/Features/Base/data/typeinfo/golang`): one per minor release from
//! go1.15.0 to go1.26.0, and one per patch release Ghidra has a diff for
//! (go1.15.1 to go1.24.6), 135 releases in all. unstrip's `tools/stdlib-sigs`
//! generates it. See NOTICE.
//!
//! A lookup answers only when the table is sure:
//!
//! - The release is the nearest table release at or before the binary's
//!   (go1.22.5 uses go1.22.5, go1.24.13 uses go1.24.6, go1.27.1 uses
//!   go1.26.0); nothing before go1.15. [`Signature::release`] says which was
//!   used. A function a later patch release changed keeps the declaration of
//!   the release used.
//! - The name must be listed exactly. Generic functions, their
//!   instantiations, functions that take or return a generic type and
//!   interface methods are not in the table.
//! - Where the declaration differs by platform, every platform the binary
//!   could be built for must agree. An unknown or uncovered GOOS, GOARCH or
//!   cgo setting matches every platform key in the table.
//! - Every type must parse. Ghidra's data spells a func type's results
//!   without parentheses (`func(string) bool, error`); where that leaves the
//!   type ambiguous, or the data says `invalid type`, there is no answer.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// The generated table, with its provenance header.
const TABLE: &str = include_str!("../signatures.txt");

/// A release the table has data for: `go1.N.0`, or a patch release
/// `go1.N.P` Ghidra has a diff for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Release {
    idx: usize,
}

impl Release {
    /// `go1.22.0`.
    pub fn name(self) -> &'static str {
        table().releases[self.idx].0
    }
}

/// The platform a binary was built for, as far as it is known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Platform {
    pub goos: Option<String>,
    pub goarch: Option<String>,
    /// The `CGO_ENABLED` build setting.
    pub cgo: Option<bool>,
}

/// A function's declaration from the table.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Signature {
    /// The table release the declaration came from, `go1.22.0`.
    pub release: &'static str,
    /// A method's receiver, its first argument.
    pub receiver: Option<Param>,
    pub params: Vec<Param>,
    pub results: Vec<Param>,
    /// The last parameter is `...T`.
    pub variadic: bool,
    /// The snapshot marks the function as not returning.
    pub no_return: bool,
}

/// A parameter or result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Param {
    /// Empty when the declaration names none.
    pub name: String,
    /// The type as Go source writes it outside the package, package names
    /// qualifying named types (`*http.Request`). A variadic parameter is
    /// `...T`.
    pub go_type: String,
    /// The type with import paths qualifying named types
    /// (`*net/http.Request`), the variadic parameter as `[]T`: the type the
    /// function receives.
    pub path_type: String,
}

impl Signature {
    /// Parameters and results in Go syntax, without the receiver and the
    /// `func` keyword: `(p []byte) (n int, err error)`.
    pub fn go_syntax(&self) -> String {
        let mut res = String::from("(");
        res.push_str(&param_list(&self.params));
        res.push(')');
        let unnamed = self.results.iter().all(|r| r.name.is_empty());
        match self.results.as_slice() {
            [] => (),
            [single] if unnamed => {
                res.push(' ');
                res.push_str(&single.go_type);
            }
            results => {
                res.push_str(" (");
                res.push_str(&param_list(results));
                res.push(')');
            }
        }
        res
    }
}

/// The table release a binary built with `go_version` (`go1.22.5`,
/// `go1.23rc1`) is read with: the nearest one at or before it. A release
/// candidate or beta precedes its `.0`. None for a version before go1.15 or
/// one that does not parse (`devel` builds).
pub fn release_for(go_version: &str) -> Option<Release> {
    let rest = go_version.strip_prefix("go1.")?;
    let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
    let n = digits(rest);
    let minor: u32 = rest[..n].parse().ok()?;
    let tail = &rest[n..];
    let target = if tail.starts_with("rc") || tail.starts_with("beta") {
        (minor.checked_sub(1)?, u32::MAX)
    } else if tail.is_empty() {
        (minor, 0)
    } else {
        let patch = tail.strip_prefix('.')?;
        if patch.is_empty() || digits(patch) != patch.len() {
            return None;
        }
        (minor, patch.parse().ok()?)
    };
    let releases = &table().releases;
    let idx = releases
        .iter()
        .rposition(|(_, release)| release.is_some_and(|r| r <= target))?;
    Some(Release { idx })
}

/// The declaration of the function the Go linker names `name`
/// (`bytes.(*Buffer).Write`) in `release`, for a binary built for
/// `platform`. None when the table does not list it in that release, the
/// platforms it could be built for disagree, or a type does not parse.
pub fn lookup(name: &str, release: Release, platform: &Platform) -> Option<Signature> {
    let table = table();
    let entries = table.functions.get(name)?;
    let mut found: Option<&Entry> = None;
    for entry in entries {
        let listed = entry
            .releases
            .iter()
            .any(|(first, last)| *first as usize <= release.idx && release.idx <= *last as usize);
        if !listed {
            continue;
        }
        let applies = entry
            .keys
            .iter()
            .any(|key| key_applies(&table.keys[*key as usize], platform, table));
        if !applies {
            continue;
        }
        match found {
            None => found = Some(entry),
            Some(prev) if prev.signature == entry.signature => (),
            Some(_) => return None,
        }
    }
    let entry = found?;
    decode(entry, table.releases[release.idx].0)
}

/// Whether Ghidra lists `name` among the Go functions that do not return
/// (`GolangFunctionsThatDoNotReturn`): `runtime.throw`, `runtime.gopanic`,
/// `os.Exit` and the like, with `.abi0` names for the assembly ones.
pub fn does_not_return(name: &str) -> bool {
    table().no_return.contains(name)
}

/// `path_type` as `reflect.Type.String()` writes it (`[]uint8` for
/// `[]byte`, `*http.Request` for `*net/http.Request`), with every named type
/// it mentions as (import path, `reflect` name). None when it does not
/// parse.
pub fn reflect_name(path_type: &str) -> Option<(String, Vec<(String, String)>)> {
    let ty = parse_type(path_type)?;
    let mut named = Vec::new();
    collect_named(&ty, &mut named);
    Some((render_reflect(&ty), named))
}

/// The parsed table.
struct Table {
    /// (`go1.N.P`, (N, P)), in order. A name that does not parse keeps its
    /// place, so the release numbers in the entries stay right.
    releases: Vec<(&'static str, Option<(u32, u32)>)>,
    keys: Vec<Key>,
    /// The GOOS and GOARCH values some key names.
    covered_os: HashSet<&'static str>,
    covered_arch: HashSet<&'static str>,
    functions: HashMap<String, Vec<Entry>>,
    no_return: HashSet<&'static str>,
}

/// A platform key of the snapshot (`linux-amd64-cgo`), split into parts.
struct Key {
    os: Option<&'static str>,
    arch: Option<&'static str>,
    unix: bool,
    cgo: bool,
    /// A part that is none of the above. Such a key matches every platform,
    /// so it can only take an answer away.
    unknown: bool,
}

struct Entry {
    package: &'static str,
    /// The name after the package: `(*Buffer).Write`.
    rest: &'static str,
    /// Ranges of release numbers, both ends included.
    releases: Vec<(u16, u16)>,
    keys: Vec<u8>,
    /// `<flags>\t<n_params>\t<name>:<type>...`, as generated.
    signature: &'static str,
}

const FLAG_VARIADIC: u32 = 1;
const FLAG_METHOD: u32 = 4;
const FLAG_NO_RETURN: u32 = 8;

const GOOS: [&str; 18] = [
    "aix",
    "android",
    "darwin",
    "dragonfly",
    "freebsd",
    "hurd",
    "illumos",
    "ios",
    "js",
    "linux",
    "netbsd",
    "openbsd",
    "plan9",
    "solaris",
    "wasip1",
    "windows",
    "zos",
    "nacl",
];

/// The systems Ghidra's `unix` key covers (`GoApiSnapshot.IS_GOOS_UNIX`).
const UNIX: [&str; 12] = [
    "aix",
    "android",
    "darwin",
    "dragonfly",
    "freebsd",
    "hurd",
    "illumos",
    "ios",
    "linux",
    "netbsd",
    "openbsd",
    "solaris",
];

const GOARCH: [&str; 15] = [
    "386", "amd64", "arm", "arm64", "loong64", "mips", "mipsle", "mips64", "mips64le", "ppc64",
    "ppc64le", "riscv64", "s390x", "wasm", "sparc64",
];

fn table() -> &'static Table {
    static TABLE_CELL: OnceLock<Table> = OnceLock::new();
    TABLE_CELL.get_or_init(|| parse_table(TABLE))
}

/// Reads the generated text. A line that does not read is skipped, which
/// can only lose answers; the generator test pins the text.
fn parse_table(text: &'static str) -> Table {
    let mut table = Table {
        releases: Vec::new(),
        keys: Vec::new(),
        covered_os: HashSet::new(),
        covered_arch: HashSet::new(),
        functions: HashMap::new(),
        no_return: HashSet::new(),
    };
    let mut package = "";
    // The function a `+` line continues: its package and the rest of its name.
    let mut current: Option<(&'static str, &'static str)> = None;
    for line in text.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let (tag, rest) = line.split_at(1);
        let rest = rest.strip_prefix([' ', '\t']).unwrap_or(rest);
        match tag {
            "r" => {
                for name in rest.split(' ') {
                    let release = name
                        .strip_prefix("go1.")
                        .and_then(|r| r.split_once('.'))
                        .and_then(|(minor, patch)| {
                            Some((minor.parse().ok()?, patch.parse().ok()?))
                        });
                    table.releases.push((name, release));
                }
            }
            "k" => {
                for name in rest.split(' ') {
                    let key = parse_key(name);
                    table.covered_os.extend(key.os);
                    table.covered_arch.extend(key.arch);
                    table.keys.push(key);
                }
            }
            "p" => package = rest,
            "n" => {
                table.no_return.insert(rest);
            }
            "f" | "+" => {
                let fields = if tag == "f" {
                    let Some((name_rest, fields)) = rest.split_once('\t') else {
                        continue;
                    };
                    current = Some((package, name_rest));
                    fields
                } else {
                    rest
                };
                let Some((entry_package, entry_rest)) = current else {
                    continue;
                };
                let mut fields = fields.splitn(3, '\t');
                let (Some(releases), Some(keys), Some(signature)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    continue;
                };
                let entry = Entry {
                    package: entry_package,
                    rest: entry_rest,
                    releases: parse_ranges(releases),
                    keys: keys.split(',').filter_map(|k| k.parse().ok()).collect(),
                    signature,
                };
                let name = format!("{entry_package}.{entry_rest}");
                table.functions.entry(name).or_default().push(entry);
            }
            _ => (),
        }
    }
    table
}

fn parse_key(name: &'static str) -> Key {
    let mut key = Key {
        os: None,
        arch: None,
        unix: false,
        cgo: false,
        unknown: false,
    };
    if name == "all" {
        return key;
    }
    for part in name.split('-') {
        match part {
            "cgo" => key.cgo = true,
            "unix" => key.unix = true,
            _ if GOOS.contains(&part) && key.os.is_none() => key.os = Some(part),
            _ if GOARCH.contains(&part) && key.arch.is_none() => key.arch = Some(part),
            _ => key.unknown = true,
        }
    }
    key
}

/// `0-2,5` as the ranges (0, 2) and (5, 5).
fn parse_ranges(field: &str) -> Vec<(u16, u16)> {
    let mut res = Vec::new();
    for range in field.split(',') {
        let (start, end) = match range.split_once('-') {
            Some((start, end)) => (start.parse(), end.parse()),
            None => (range.parse(), range.parse()),
        };
        if let (Ok(start), Ok(end)) = (start, end) {
            res.push((start, end));
        }
    }
    res
}

/// Whether a build for `platform` takes the declarations under `key`. A
/// part of the platform that is unknown, or that no key in the table
/// names, matches every key.
fn key_applies(key: &Key, platform: &Platform, table: &Table) -> bool {
    if key.unknown {
        return true;
    }
    let goos = platform
        .goos
        .as_deref()
        .filter(|os| table.covered_os.contains(os));
    let goarch = platform
        .goarch
        .as_deref()
        .filter(|arch| table.covered_arch.contains(arch));
    if let (Some(want), Some(os)) = (key.os, goos) {
        if want != os {
            return false;
        }
    }
    if let (true, Some(os)) = (key.unix, goos) {
        if !UNIX.contains(&os) {
            return false;
        }
    }
    if let (Some(want), Some(arch)) = (key.arch, goarch) {
        if want != arch {
            return false;
        }
    }
    !(key.cgo && platform.cgo == Some(false))
}

fn decode(entry: &Entry, release: &'static str) -> Option<Signature> {
    let mut fields = entry.signature.split('\t');
    let flags: u32 = fields.next()?.parse().ok()?;
    let n_params: usize = fields.next()?.parse().ok()?;
    let method = flags & FLAG_METHOD != 0;
    let variadic = flags & FLAG_VARIADIC != 0;
    let receiver_type = if method {
        Some(receiver_type(entry.package, entry.rest)?)
    } else {
        None
    };

    let mut params = Vec::new();
    let mut results = Vec::new();
    for (i, field) in fields.enumerate() {
        let (param_name, encoded) = field.split_once(':')?;
        let path_type = match (i, &receiver_type) {
            (0, Some(receiver)) if encoded == "^" => receiver.clone(),
            _ => encoded.replace('@', &format!("{}.", entry.package)),
        };
        let parsed = parse_type(&path_type)?;
        let param = Param {
            name: param_name.to_string(),
            go_type: render(&parsed),
            path_type,
        };
        if i < n_params {
            params.push(param);
        } else {
            results.push(param);
        }
    }
    if params.len() != n_params {
        return None;
    }
    let receiver = if method {
        if params.is_empty() {
            return None;
        }
        Some(params.remove(0))
    } else {
        None
    };
    if variadic {
        let last = params.last_mut()?;
        let elem = last.go_type.strip_prefix("[]")?.to_string();
        last.go_type = format!("...{elem}");
    }
    Some(Signature {
        release,
        receiver,
        params,
        results,
        variadic,
        no_return: flags & FLAG_NO_RETURN != 0,
    })
}

/// The receiver type a method's linker name gives: `*bytes.Buffer` for
/// `(*Buffer).Write` in `bytes`, `time.Time` for `Time.String` in `time`.
fn receiver_type(package: &str, rest: &str) -> Option<String> {
    if let Some(pointer) = rest.strip_prefix("(*") {
        let type_name = &pointer[..pointer.find(')')?];
        return Some(format!("*{package}.{type_name}"));
    }
    let type_name = &rest[..rest.find('.')?];
    Some(format!("{package}.{type_name}"))
}

/// `name type, name type`, or the types alone when none is named. An
/// unnamed parameter among named ones is `_`.
fn param_list(params: &[Param]) -> String {
    let named = params.iter().any(|p| !p.name.is_empty());
    let items: Vec<String> = params
        .iter()
        .map(|p| match (named, p.name.is_empty()) {
            (false, _) => p.go_type.clone(),
            (true, true) => format!("_ {}", p.go_type),
            (true, false) => format!("{} {}", p.name, p.go_type),
        })
        .collect();
    items.join(", ")
}

/// A type as the snapshot spells it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ty {
    /// A predeclared type (`path` empty) or a named one.
    Named {
        path: String,
        name: String,
    },
    Pointer(Box<Ty>),
    Slice(Box<Ty>),
    Array(String, Box<Ty>),
    Map(Box<Ty>, Box<Ty>),
    Chan(&'static str, Box<Ty>),
    Func(Vec<Ty>, Vec<Ty>),
    /// Fields: name (empty when embedded) and type.
    Struct(Vec<(String, Ty)>),
    /// Methods: name (empty for an embedded interface), parameters,
    /// results; an embedded interface keeps its type as the one result.
    Interface(Vec<(String, Vec<Ty>, Vec<Ty>)>),
}

const PREDECLARED: [&str; 22] = [
    "bool",
    "byte",
    "rune",
    "int",
    "int8",
    "int16",
    "int32",
    "int64",
    "uint",
    "uint8",
    "uint16",
    "uint32",
    "uint64",
    "uintptr",
    "float32",
    "float64",
    "complex64",
    "complex128",
    "string",
    "error",
    "any",
    "comparable",
];

/// Where a type sits, which decides where it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Context {
    /// The whole string.
    Top,
    /// An element of a `,` separated list, or a map key.
    List,
    /// A struct field or interface method, ended by `;` or ` }`.
    Members,
}

fn parse_type(text: &str) -> Option<Ty> {
    let mut parser = Parser { text, pos: 0 };
    let ty = parser.ty(Context::Top)?;
    if parser.pos != text.len() {
        return None;
    }
    Some(ty)
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
}

impl Parser<'_> {
    fn rest(&self) -> &str {
        &self.text[self.pos..]
    }

    fn eat(&mut self, token: &str) -> bool {
        if self.rest().starts_with(token) {
            self.pos += token.len();
            return true;
        }
        false
    }

    fn ty(&mut self, ctx: Context) -> Option<Ty> {
        if self.eat("*") {
            return Some(Ty::Pointer(Box::new(self.ty(ctx)?)));
        }
        if self.eat("[]") {
            return Some(Ty::Slice(Box::new(self.ty(ctx)?)));
        }
        if self.eat("[") {
            let len: String = self
                .rest()
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if len.is_empty() {
                return None;
            }
            self.pos += len.len();
            if !self.eat("]") {
                return None;
            }
            return Some(Ty::Array(len, Box::new(self.ty(ctx)?)));
        }
        if self.eat("map[") {
            let key = self.ty(Context::List)?;
            if !self.eat("]") {
                return None;
            }
            return Some(Ty::Map(Box::new(key), Box::new(self.ty(ctx)?)));
        }
        for (token, dir) in [
            ("chan<- ", "chan<- "),
            ("<-chan ", "<-chan "),
            ("chan ", "chan "),
        ] {
            if self.eat(token) {
                return Some(Ty::Chan(dir, Box::new(self.ty(ctx)?)));
            }
        }
        if self.eat("func(") {
            let (params, results) = self.signature(ctx)?;
            return Some(Ty::Func(params, results));
        }
        if self.eat("struct {") {
            return self.struct_body();
        }
        if self.eat("interface {") {
            return self.interface_body();
        }
        let (path, name) = self.qualified()?;
        if path.is_empty() && !PREDECLARED.contains(&name.as_str()) {
            return None;
        }
        Some(Ty::Named { path, name })
    }

    /// After `func(` or `Method(`: the parameters, `)`, and the results.
    fn signature(&mut self, ctx: Context) -> Option<(Vec<Ty>, Vec<Ty>)> {
        let params = self.list(")")?;
        if !self.eat(" ") {
            return Some((params, Vec::new()));
        }
        if self.eat("(") {
            let results = self.list(")")?;
            return Some((params, results));
        }
        // Results without parentheses. In a list the comma after the first
        // could end the results or the enclosing element: no answer.
        let first = self.ty(Context::List)?;
        let mut results = vec![first];
        if ctx == Context::List {
            if self.rest().starts_with(',') {
                return None;
            }
            return Some((params, results));
        }
        while self.eat(", ") {
            results.push(self.ty(Context::List)?);
        }
        Some((params, results))
    }

    /// Types separated by `, ` up to and including `close`.
    fn list(&mut self, close: &str) -> Option<Vec<Ty>> {
        let mut items = Vec::new();
        if self.eat(close) {
            return Some(items);
        }
        loop {
            items.push(self.ty(Context::List)?);
            if self.eat(close) {
                return Some(items);
            }
            if !self.eat(", ") {
                return None;
            }
        }
    }

    fn struct_body(&mut self) -> Option<Ty> {
        let mut fields = Vec::new();
        if self.eat("}") {
            return Some(Ty::Struct(fields));
        }
        loop {
            if !self.eat(" ") {
                return None;
            }
            let start = self.pos;
            let (path, name) = self.qualified()?;
            let field = match (path.is_empty(), self.eat(" ")) {
                (true, true) => (name, self.ty(Context::Members)?),
                _ => {
                    // An embedded field: its type alone.
                    self.pos = start;
                    (String::new(), self.ty(Context::Members)?)
                }
            };
            fields.push(field);
            if self.eat(" }") {
                return Some(Ty::Struct(fields));
            }
            if !self.eat(";") {
                return None;
            }
        }
    }

    fn interface_body(&mut self) -> Option<Ty> {
        let mut methods = Vec::new();
        if self.eat("}") {
            return Some(Ty::Interface(methods));
        }
        loop {
            if !self.eat(" ") {
                return None;
            }
            let start = self.pos;
            let (path, name) = self.qualified()?;
            let method = match (path.is_empty(), self.eat("(")) {
                (true, true) => {
                    let (params, results) = self.signature(Context::Members)?;
                    (name, params, results)
                }
                _ => {
                    self.pos = start;
                    (String::new(), Vec::new(), vec![self.ty(Context::Members)?])
                }
            };
            methods.push(method);
            if self.eat(" }") {
                return Some(Ty::Interface(methods));
            }
            if !self.eat(";") {
                return None;
            }
        }
    }

    /// An identifier, or an import path, `.` and an identifier.
    fn qualified(&mut self) -> Option<(String, String)> {
        let word: String = self
            .rest()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || "_./-".contains(*c))
            .collect();
        if word.is_empty() || word.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        self.pos += word.len();
        let (path, name) = match word.rsplit_once('.') {
            Some((path, name)) => (path.to_string(), name.to_string()),
            None => (String::new(), word),
        };
        let ident = |s: &str| {
            !s.is_empty()
                && !s.starts_with(|c: char| c.is_ascii_digit())
                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        };
        if !ident(&name) {
            return None;
        }
        Some((path, name))
    }
}

/// The type in Go syntax, named types qualified by their package name.
fn render(ty: &Ty) -> String {
    render_as(ty, Spelling::Source)
}

/// The type as `reflect.Type.String()` writes it: `uint8` for `byte`,
/// `int32` for `rune`, `interface {}` for `any`.
fn render_reflect(ty: &Ty) -> String {
    render_as(ty, Spelling::Reflect)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spelling {
    Source,
    Reflect,
}

fn render_as(ty: &Ty, spelling: Spelling) -> String {
    let r = |ty: &Ty| render_as(ty, spelling);
    match ty {
        Ty::Named { path, name } if path.is_empty() => match (spelling, name.as_str()) {
            (Spelling::Reflect, "byte") => "uint8".to_string(),
            (Spelling::Reflect, "rune") => "int32".to_string(),
            (Spelling::Reflect, "any") => "interface {}".to_string(),
            _ => name.clone(),
        },
        Ty::Named { path, name } => format!("{}.{name}", package_name(path)),
        Ty::Pointer(elem) => format!("*{}", r(elem)),
        Ty::Slice(elem) => format!("[]{}", r(elem)),
        Ty::Array(len, elem) => format!("[{len}]{}", r(elem)),
        Ty::Map(key, value) => format!("map[{}]{}", r(key), r(value)),
        Ty::Chan(dir, elem) => format!("{dir}{}", r(elem)),
        Ty::Func(params, results) => format!("func{}", render_signature(params, results, spelling)),
        Ty::Struct(fields) if fields.is_empty() => "struct {}".to_string(),
        Ty::Struct(fields) => {
            let fields: Vec<String> = fields
                .iter()
                .map(|(name, ty)| {
                    if name.is_empty() {
                        r(ty)
                    } else {
                        format!("{name} {}", r(ty))
                    }
                })
                .collect();
            format!("struct {{ {} }}", fields.join("; "))
        }
        Ty::Interface(methods) if methods.is_empty() => "interface {}".to_string(),
        Ty::Interface(methods) => {
            let methods: Vec<String> = methods
                .iter()
                .map(|(name, params, results)| {
                    if name.is_empty() {
                        results.iter().map(r).collect()
                    } else {
                        format!("{name}{}", render_signature(params, results, spelling))
                    }
                })
                .collect();
            format!("interface {{ {} }}", methods.join("; "))
        }
    }
}

fn render_signature(params: &[Ty], results: &[Ty], spelling: Spelling) -> String {
    let params: Vec<String> = params.iter().map(|ty| render_as(ty, spelling)).collect();
    let results: Vec<String> = results.iter().map(|ty| render_as(ty, spelling)).collect();
    match results.as_slice() {
        [] => format!("({})", params.join(", ")),
        [single] => format!("({}) {single}", params.join(", ")),
        _ => format!("({}) ({})", params.join(", "), results.join(", ")),
    }
}

/// Every named type `ty` mentions, as (import path, `reflect` name).
fn collect_named(ty: &Ty, out: &mut Vec<(String, String)>) {
    match ty {
        Ty::Named { path, name } if !path.is_empty() => {
            out.push((path.clone(), format!("{}.{name}", package_name(path))));
        }
        Ty::Named { .. } => (),
        Ty::Pointer(elem) | Ty::Slice(elem) | Ty::Array(_, elem) | Ty::Chan(_, elem) => {
            collect_named(elem, out);
        }
        Ty::Map(key, value) => {
            collect_named(key, out);
            collect_named(value, out);
        }
        Ty::Func(params, results) => {
            for ty in params.iter().chain(results) {
                collect_named(ty, out);
            }
        }
        Ty::Struct(fields) => {
            for (_, ty) in fields {
                collect_named(ty, out);
            }
        }
        Ty::Interface(methods) => {
            for (_, params, results) in methods {
                for ty in params.iter().chain(results) {
                    collect_named(ty, out);
                }
            }
        }
    }
}

/// The name a package is referred to by: the last element of its import
/// path, or the one before a major version suffix (`math/rand/v2`).
fn package_name(path: &str) -> &str {
    let mut elements = path.rsplit('/');
    let last = elements.next().unwrap_or(path);
    let is_version =
        last.len() > 1 && last.starts_with('v') && last[1..].bytes().all(|b| b.is_ascii_digit());
    match (is_version, elements.next()) {
        (true, Some(previous)) => previous,
        _ => last,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linux_amd64() -> Platform {
        Platform {
            goos: Some("linux".to_string()),
            goarch: Some("amd64".to_string()),
            cgo: Some(false),
        }
    }

    fn rendered(name: &str, version: &str, platform: &Platform) -> Option<String> {
        let release = release_for(version)?;
        lookup(name, release, platform).map(|s| s.go_syntax())
    }

    #[test]
    fn a_release_reads_with_the_nearest_table_release_before_it() {
        let name = |v: &str| release_for(v).map(Release::name);
        assert_eq!(name("go1.22.0"), Some("go1.22.0"));
        assert_eq!(name("go1.22.5"), Some("go1.22.5"));
        assert_eq!(
            name("go1.22.15"),
            Some("go1.22.12"),
            "past the last patch diff"
        );
        assert_eq!(
            name("go1.25.4"),
            Some("go1.25.0"),
            "no patch diffs for go1.25"
        );
        assert_eq!(name("go1.27.1"), Some("go1.26.0"), "newer than the table");
        assert_eq!(
            name("go1.23rc1"),
            Some("go1.22.12"),
            "an rc precedes its .0"
        );
        assert_eq!(name("go1.22.5x"), None);
        assert_eq!(name("go1.15"), Some("go1.15.0"));
        assert_eq!(name("go1.14.15"), None, "older than the table");
        assert_eq!(name("devel go1.23-abc"), None);
        assert_eq!(name("go1.22x"), None);
    }

    #[test]
    fn free_functions_and_methods_render_as_go_declares_them() {
        let platform = linux_amd64();
        assert_eq!(
            rendered("os.Open", "go1.22.3", &platform).as_deref(),
            Some("(name string) (*os.File, error)")
        );
        assert_eq!(
            rendered("bytes.(*Buffer).Write", "go1.22.3", &platform).as_deref(),
            Some("(p []byte) (n int, err error)"),
            "the receiver is not a parameter"
        );
        assert_eq!(
            rendered("fmt.Printf", "go1.20.1", &platform).as_deref(),
            Some("(format string, a ...any) (n int, err error)")
        );
        assert_eq!(
            rendered("net/http.(*Client).Do", "go1.26.8", &platform).as_deref(),
            Some("(req *http.Request) (*http.Response, error)")
        );
        let signature = lookup(
            "net/http.(*Client).Do",
            release_for("go1.26.8").unwrap(),
            &platform,
        )
        .unwrap();
        assert_eq!(signature.release, "go1.26.0");
        assert_eq!(
            signature.receiver.map(|r| r.path_type).as_deref(),
            Some("*net/http.Client")
        );
    }

    #[test]
    fn a_patch_release_reads_its_own_declarations() {
        let platform = linux_amd64();
        let name = "net/textproto.(*Reader).readLineSlice";
        assert_eq!(
            rendered(name, "go1.22.0", &platform).as_deref(),
            Some("() ([]byte, error)")
        );
        assert_eq!(
            rendered(name, "go1.22.12", &platform).as_deref(),
            Some("(lim int64) ([]byte, error)"),
            "go1.22.1 added the limit"
        );
    }

    #[test]
    fn a_platform_specific_declaration_needs_the_platform() {
        let windows = Platform {
            goos: Some("windows".to_string()),
            goarch: Some("amd64".to_string()),
            cgo: None,
        };
        let linux = rendered("syscall.Syscall", "go1.22.0", &linux_amd64());
        let windows = rendered("syscall.Syscall", "go1.22.0", &windows);
        assert_eq!(
            linux.as_deref(),
            Some("(trap uintptr, a1 uintptr, a2 uintptr, a3 uintptr) (r1 uintptr, r2 uintptr, err syscall.Errno)")
        );
        assert_eq!(
            windows.as_deref(),
            Some("(trap uintptr, nargs uintptr, a1 uintptr, a2 uintptr, a3 uintptr) (r1 uintptr, r2 uintptr, err syscall.Errno)")
        );
        assert_eq!(
            rendered("syscall.Syscall", "go1.22.0", &Platform::default()),
            None,
            "linux and windows disagree, so an unknown platform gets no answer"
        );
    }

    #[test]
    fn names_the_table_does_not_list_get_no_answer() {
        let platform = linux_amd64();
        assert_eq!(
            rendered("slices.Index", "go1.22.0", &platform),
            None,
            "generic"
        );
        assert_eq!(
            rendered("slices.Index[go.shape.int]", "go1.22.0", &platform),
            None
        );
        assert_eq!(rendered("main.main", "go1.22.0", &platform), None);
        assert_eq!(rendered("os.Open.func1", "go1.22.0", &platform), None);
        assert_eq!(
            rendered("time.(*Time).String", "go1.22.0", &platform),
            None,
            "the pointer wrapper of a value method is not listed"
        );
    }

    #[test]
    fn func_results_without_parentheses_parse_only_where_unambiguous() {
        let go = |text: &str| parse_type(text).map(|t| render(&t));
        assert_eq!(
            go("func(string, string) bool, error").as_deref(),
            Some("func(string, string) (bool, error)")
        );
        assert_eq!(
            go("[]func(go/types.envSet) *go/types.Value, go/types.envSet").as_deref(),
            Some("[]func(types.envSet) (*types.Value, types.envSet)")
        );
        assert_eq!(
            go("interface { Read([]byte) int, error; ReadByte() byte, error }").as_deref(),
            Some("interface { Read([]byte) (int, error); ReadByte() (byte, error) }")
        );
        assert_eq!(
            go("func(func() int, string)"),
            None,
            "the comma could end the inner results or the parameter"
        );
        assert_eq!(
            go("func(string) func()").as_deref(),
            Some("func(string) func()")
        );
        assert_eq!(go("invalid type"), None);
        assert_eq!(go("T"), None, "a type parameter");
        assert_eq!(
            go("map[string]*math/rand/v2.Rand").as_deref(),
            Some("map[string]*rand.Rand")
        );
        assert_eq!(go("<-chan struct {}").as_deref(), Some("<-chan struct {}"));
        assert_eq!(
            go("*struct { cstr *byte }").as_deref(),
            Some("*struct { cstr *byte }")
        );
    }

    #[test]
    fn the_no_return_list_is_ghidras() {
        assert!(does_not_return("runtime.throw"));
        assert!(does_not_return("runtime.abort.abi0"));
        assert!(!does_not_return("runtime.mallocgc"));
    }

    #[test]
    fn every_listed_function_has_one_package_and_name() {
        let table = table();
        assert_eq!(
            table.releases.len(),
            135,
            "go1.15.0 to go1.26.0 and the patch releases Ghidra has diffs for"
        );
        assert!(table.releases.iter().all(|(_, release)| release.is_some()));
        assert!(table.functions.len() > 20_000);
        for (name, entries) in &table.functions {
            for entry in entries {
                assert_eq!(
                    format!("{}.{}", entry.package, entry.rest),
                    *name,
                    "an entry's package and rest spell its name"
                );
            }
        }
    }
}

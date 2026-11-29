//! Rebuilds `unstrip-stdlib/signatures.txt`, unstrip's table of Go standard
//! library function signatures, from the Go API snapshots Ghidra ships under
//! the Apache License 2.0.
//!
//! The inputs sit in a Ghidra installation:
//!
//! - `Ghidra/Features/Base/data/typeinfo/golang/go1.N.0.json`, one per Go
//!   minor release, written by Ghidra's go-api-parser. Each maps a platform
//!   key (`all`, `linux`, `linux-amd64`, `windows-386-cgo`, `unix`, ...) to
//!   the functions whose declaration is specific to it.
//! - `typeinfo/golang/patchverdiffs/go1.N.P.json.diff`: the change from
//!   `go1.N.0.json` to patch release `go1.N.P`, in the jd format Ghidra's
//!   `JsonPatchApplier` applies. Each one becomes a release of its own.
//! - `Ghidra/Features/Base/data/GolangFunctionsThatDoNotReturn`.
//!
//! Functions of packages outside the standard library (the snapshots include
//! the tools the Go toolchain vendors, `golang.org/x/tools` and
//! `github.com/mmcloughlin/avo`) are left out, as are generic functions and
//! interface methods, which have no single body in a binary, and functions
//! whose types name a generic type, which the snapshots write without its
//! type arguments.
//!
//! The output is line oriented. `#` lines are the header: provenance, the
//! licence notice, the digest of every input and of the body. Body lines:
//!
//! - `r <release>...`: the releases in order, numbered from 0.
//! - `k <key>...`: the platform keys, numbered from 0.
//! - `p <package>`: the import path of the functions that follow.
//! - `f <rest>\t<releases>\t<keys>\t<signature>`: a function, `<rest>` being
//!   its name after the package as the Go linker writes it
//!   (`(*Buffer).Write`). `<releases>` is a list of ranges (`0-11,13`),
//!   `<keys>` a list of key numbers. A `+\t<releases>\t<keys>\t<signature>`
//!   line after it is another declaration of the same function.
//! - `n <name>`: a function that does not return.
//!
//! A signature is `<flags>\t<n_params>\t<name>:<type>...`, parameters then
//! results, a method's receiver first. Flags: 1 variadic, 4 method, 8 does
//! not return. In a type, `@` stands for the function's package and a
//! method's receiver is `^` when it is the type its name gives.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Every function seen in every release, with platform keys and signatures
/// interned: a function's entry is a (release, key, signature) triple, so
/// 135 releases of the standard library fit in a few tens of megabytes.
#[derive(Default)]
struct Functions {
    /// (package, rest of the linker name) -> its entries.
    entries: BTreeMap<(String, String), Vec<Entry>>,
    keys: Interner,
    signatures: Interner,
}

/// (release, platform key, signature), the last two interned.
type Entry = (u16, u16, u32);

#[derive(Default)]
struct Interner {
    strings: Vec<String>,
    ids: HashMap<String, u32>,
}

impl Functions {
    fn entry_mut(&mut self, package: String, rest: String) -> &mut Vec<Entry> {
        self.entries.entry((package, rest)).or_default()
    }
}

impl Interner {
    fn id(&mut self, s: &str) -> u32 {
        if let Some(id) = self.ids.get(s) {
            return *id;
        }
        let id = self.strings.len() as u32;
        self.strings.push(s.to_string());
        self.ids.insert(s.to_string(), id);
        id
    }
}

/// Where the generated table goes, relative to the unstrip checkout.
pub const OUTPUT: &str = "unstrip-stdlib/signatures.txt";

/// Flags kept from go-api-parser's `FuncFlags`.
const FLAG_VARIADIC: u32 = 1;
const FLAG_GENERIC: u32 = 2;
const FLAG_METHOD: u32 = 4;
const FLAG_NO_RETURN: u32 = 8;
const FLAG_INTERFACE: u32 = 16;

/// The files the table is built from.
#[derive(Debug, Clone)]
pub struct Inputs {
    /// `application.version` of the Ghidra installation.
    pub ghidra_version: String,
    /// `go1.N.0.json`, ordered by release.
    pub snapshots: Vec<PathBuf>,
    /// `patchverdiffs/go1.N.P.json.diff`, ordered by release: each one is
    /// the change from `go1.N.0.json` to release `go1.N.P`.
    pub patches: Vec<PathBuf>,
    pub no_return: PathBuf,
}

/// Finds the inputs in a Ghidra installation directory.
pub fn inputs(ghidra_install: &Path) -> io::Result<Inputs> {
    let base = ghidra_install.join("Ghidra");
    let properties = fs::read_to_string(base.join("application.properties"))?;
    let ghidra_version = properties
        .lines()
        .find_map(|line| line.strip_prefix("application.version="))
        .map(|v| v.trim().to_string())
        .ok_or_else(|| invalid("application.properties has no application.version"))?;

    let data = base.join("Features/Base/data");
    let golang = data.join("typeinfo/golang");
    let mut snapshots = files_by_release(&golang, ".json")?;
    snapshots.retain(|(release, _)| release.1 == 0);
    if snapshots.is_empty() {
        return Err(invalid("no go1.N.0.json snapshots in typeinfo/golang"));
    }
    let mut patches = files_by_release(&golang.join("patchverdiffs"), ".json.diff")?;
    patches.retain(|(release, _)| release.1 > 0);
    Ok(Inputs {
        ghidra_version,
        snapshots: snapshots.into_iter().map(|(_, path)| path).collect(),
        patches: patches.into_iter().map(|(_, path)| path).collect(),
        no_return: data.join("GolangFunctionsThatDoNotReturn"),
    })
}

/// The `go1.N.P<suffix>` files in `dir`, ordered by (N, P).
fn files_by_release(dir: &Path, suffix: &str) -> io::Result<Vec<((u32, u32), PathBuf)>> {
    let mut res = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(release) = file_name.strip_suffix(suffix).and_then(parse_release) else {
            continue;
        };
        res.push((release, path));
    }
    res.sort();
    Ok(res)
}

/// Builds the table text from `inputs`.
pub fn generate(inputs: &Inputs) -> io::Result<String> {
    let mut functions = Functions::default();
    let mut releases = Vec::new();
    let mut digests = Vec::new();
    let mut patch_digest = Sha256::new();
    for path in &inputs.snapshots {
        let bytes = fs::read(path)?;
        let snapshot_name = file_name(path)?;
        digests.push((snapshot_name.to_string(), hex(&Sha256::digest(&bytes))));
        let mut base: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| invalid(&format!("{snapshot_name}: {e}")))?;
        drop(bytes);
        trim(&mut base);
        let release = snapshot_name.trim_end_matches(".json");
        add_release(&mut functions, releases.len(), &base, release)?;
        releases.push(release.to_string());

        let minor = parse_release(release).map(|(minor, _)| minor);
        for patch_path in &inputs.patches {
            let patch_name = file_name(patch_path)?;
            let patch_release = patch_name.trim_end_matches(".json.diff");
            if parse_release(patch_release).map(|(minor, _)| minor) != minor {
                continue;
            }
            let text = fs::read_to_string(patch_path)?;
            patch_digest.update(patch_name.as_bytes());
            patch_digest.update(text.as_bytes());
            let mut patched = base.clone();
            apply_patch(&mut patched, &text).map_err(|e| invalid(&format!("{patch_name}: {e}")))?;
            add_release(&mut functions, releases.len(), &patched, patch_release)?;
            releases.push(patch_release.to_string());
        }
    }
    digests.push((
        format!("patchverdiffs/*.json.diff ({} files)", inputs.patches.len()),
        hex(&patch_digest.finalize()),
    ));

    let no_return_bytes = fs::read(&inputs.no_return)?;
    digests.push((
        file_name(&inputs.no_return)?.to_string(),
        hex(&Sha256::digest(&no_return_bytes)),
    ));
    let no_return_text =
        String::from_utf8(no_return_bytes).map_err(|_| invalid("no-return list is not UTF-8"))?;
    let no_return: BTreeSet<&str> = no_return_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();

    // Keys are numbered in name order.
    let mut key_order: Vec<u32> = (0..functions.keys.strings.len() as u32).collect();
    key_order.sort_by(|a, b| {
        functions.keys.strings[*a as usize].cmp(&functions.keys.strings[*b as usize])
    });
    let mut key_idx = vec![0usize; key_order.len()];
    for (idx, id) in key_order.iter().enumerate() {
        key_idx[*id as usize] = idx;
    }
    let key_name = |id: u16| functions.keys.strings[id as usize].as_str();
    let sig_text = |id: u32| functions.signatures.strings[id as usize].as_str();

    let mut body = String::new();
    let _ = writeln!(body, "r {}", releases.join(" "));
    let keys: Vec<&str> = key_order
        .iter()
        .map(|id| functions.keys.strings[*id as usize].as_str())
        .collect();
    let _ = writeln!(body, "k {}", keys.join(" "));
    let mut current_package = "";
    for ((package, rest), triples) in &functions.entries {
        if package != current_package {
            let _ = writeln!(body, "p {package}");
            current_package = package;
        }
        // (signature, key) -> releases, after dropping the entries a less
        // specific key of the same release already gives.
        let mut by_sig_key: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
        for release in triples.chunk_by(|a, b| a.0 == b.0) {
            for (release_idx, key, signature) in release {
                let redundant = release.iter().any(|(_, other, other_sig)| {
                    other != key
                        && other_sig == signature
                        && implies(key_name(*key), key_name(*other))
                });
                if !redundant {
                    by_sig_key
                        .entry((sig_text(*signature), key_name(*key)))
                        .or_default()
                        .push(*release_idx as usize);
                }
            }
        }
        // (signature, releases) -> keys, so a signature that several keys
        // share over the same releases is one line.
        let mut lines: BTreeMap<(String, &str), Vec<usize>> = BTreeMap::new();
        for ((signature, key), release_list) in by_sig_key {
            let id = functions.keys.ids[key];
            lines
                .entry((ranges(&release_list), signature))
                .or_default()
                .push(key_idx[id as usize]);
        }
        let mut first = true;
        for ((release_ranges, signature), key_list) in lines {
            let key_list: Vec<String> = key_list.iter().map(usize::to_string).collect();
            let lead = if first {
                format!("f {rest}")
            } else {
                "+".to_string()
            };
            first = false;
            let _ = writeln!(
                body,
                "{lead}\t{release_ranges}\t{}\t{signature}",
                key_list.join(",")
            );
        }
    }
    for name in &no_return {
        let _ = writeln!(body, "n {name}");
    }

    let mut out = HEADER.replace("{ghidra}", &inputs.ghidra_version);
    for (name, digest) in &digests {
        let _ = writeln!(out, "# input {name} sha256 {digest}");
    }
    let _ = writeln!(
        out,
        "# body sha256 {}",
        hex(&Sha256::digest(body.as_bytes()))
    );
    out.push_str(&body);
    Ok(out)
}

/// The provenance and licence lines at the top of the table.
const HEADER: &str = "\
# Go standard library function signatures, per Go release, for unstrip.
#
# Generated by tools/stdlib-sigs from the Go API snapshots and the list of
# functions that do not return in Ghidra {ghidra} (Ghidra/Features/Base/data/
# typeinfo/golang/go1.N.0.json, the patchverdiffs/ diffs applied to them, and
# GolangFunctionsThatDoNotReturn). The functions were renamed to the Go
# linker's spelling. Dropped: source
# positions, types, generic functions and functions that name a generic
# type, interface methods, and packages outside the standard library.
# Do not edit: rerun the generator (see unstrip's CONTRIBUTING.md).
#
# Ghidra is developed at the National Security Agency (https://www.nsa.gov)
# and released under the Apache License, Version 2.0. This file is derived
# from Ghidra's data and is under the same licence: see LICENSE-APACHE for
# its text and NOTICE for Ghidra's notice.
#
";

/// Checks that the `# body sha256` line of a generated table matches its
/// body, so a hand edit shows up without the Ghidra inputs at hand.
pub fn body_digest_matches(table: &str) -> bool {
    let mut recorded = None;
    let mut body = String::new();
    for line in table.lines() {
        match line.strip_prefix('#') {
            Some(header) => {
                if let Some(digest) = header.trim().strip_prefix("body sha256 ") {
                    recorded = Some(digest.to_string());
                }
            }
            None => {
                body.push_str(line);
                body.push('\n');
            }
        }
    }
    recorded == Some(hex(&Sha256::digest(body.as_bytes())))
}

#[derive(Deserialize)]
struct Platform {
    #[serde(rename = "Funcs", default)]
    funcs: BTreeMap<String, FuncDef>,
    #[serde(rename = "Types", default)]
    types: BTreeMap<String, TypeDef>,
}

#[derive(Deserialize)]
struct TypeDef {
    #[serde(rename = "TypeParams", default)]
    type_params: Vec<String>,
}

#[derive(Deserialize)]
struct FuncDef {
    #[serde(rename = "Params", default)]
    params: Vec<Pair>,
    #[serde(rename = "Results", default)]
    results: Vec<Pair>,
    #[serde(rename = "TypeParams", default)]
    type_params: Vec<String>,
    #[serde(rename = "Flags", default)]
    flags: u32,
}

#[derive(Deserialize)]
struct Pair {
    #[serde(rename = "Name", default)]
    name: Option<String>,
    #[serde(rename = "DataType", default)]
    data_type: Option<String>,
}

/// `<flags>\t<n_params>\t<name>:<type>...`, parameters then results. Two
/// spellings shorten the types: `^` is a method's receiver when it is the
/// type the name gives (`b:^` for `bytes.(*Buffer).Write`), and `@` is the
/// function's own package (`@Request` in `net/http`).
fn encode(def: &FuncDef, package: &str, rest: &str) -> String {
    let flags = def.flags & (FLAG_VARIADIC | FLAG_METHOD | FLAG_NO_RETURN);
    let receiver = match flags & FLAG_METHOD {
        0 => None,
        _ => receiver_type(package, rest),
    };
    let mut res = format!("{flags}\t{}", def.params.len());
    for (i, pair) in def.params.iter().chain(&def.results).enumerate() {
        let name = pair.name.as_deref().unwrap_or("");
        let data_type = pair.data_type.as_deref().unwrap_or("");
        // Tabs and newlines would break the line format; Go types have none.
        let name = name.replace(['\t', '\n', '\r'], " ");
        let data_type = data_type.replace(['\t', '\n', '\r'], " ");
        let data_type = match (i, &receiver) {
            (0, Some(receiver)) if *receiver == data_type => "^".to_string(),
            _ => own_package(&data_type, package),
        };
        let _ = write!(res, "\t{name}:{data_type}");
    }
    res
}

/// Adds the functions of one release's snapshot to `functions`.
fn add_release(
    functions: &mut Functions,
    release_idx: usize,
    snapshot: &serde_json::Value,
    release: &str,
) -> io::Result<()> {
    let snapshot = BTreeMap::<String, Platform>::deserialize(snapshot)
        .map_err(|e| invalid(&format!("{release}: {e}")))?;
    // The snapshot writes an instantiated generic type without its type
    // arguments (`*crypto/ecdsa.nistCurve` for `nistCurve[*P224Point]`), so
    // a function that mentions one is left out.
    let generic: BTreeSet<&str> = snapshot
        .values()
        .flat_map(|platform| platform.types.iter())
        .filter(|(_, def)| !def.type_params.is_empty())
        .map(|(name, _)| name.as_str())
        .collect();
    for (key, platform) in &snapshot {
        for (name, def) in &platform.funcs {
            let skip = def.flags & (FLAG_GENERIC | FLAG_INTERFACE) != 0
                || !def.type_params.is_empty()
                || mentions_any(def, &generic);
            if skip {
                continue;
            }
            let Some((package, rest)) = linker_name(name) else {
                continue;
            };
            let signature = encode(def, &package, &rest);
            let key = functions.keys.id(key) as u16;
            let signature = functions.signatures.id(&signature);
            functions
                .entry_mut(package, rest)
                .push((release_idx as u16, key, signature));
        }
    }
    Ok(())
}

/// Drops what the table does not read from a snapshot, so a release and its
/// patched copies stay small in memory: source positions, and every part of
/// a type but its type parameters.
fn trim(snapshot: &mut serde_json::Value) {
    let Some(platforms) = snapshot.as_object_mut() else {
        return;
    };
    for platform in platforms.values_mut() {
        if let Some(funcs) = platform.get_mut("Funcs").and_then(|f| f.as_object_mut()) {
            for def in funcs.values_mut() {
                if let Some(def) = def.as_object_mut() {
                    def.remove("Position");
                }
            }
        }
        if let Some(types) = platform.get_mut("Types").and_then(|t| t.as_object_mut()) {
            for def in types.values_mut() {
                if let Some(def) = def.as_object_mut() {
                    def.retain(|key, _| key == "TypeParams");
                }
            }
        }
    }
}

/// Whether a patch section at `path` changes something [`trim`] keeps.
fn reads(path: &[serde_json::Value]) -> bool {
    let step = |i: usize| path.get(i).and_then(|v| v.as_str());
    match (step(1), path.len()) {
        // A function's position.
        (Some("Funcs"), 4) if step(3) == Some("Position") => false,
        // A whole type, or its type parameters.
        (Some("Types"), n) if n > 3 => step(3) == Some("TypeParams"),
        _ => true,
    }
}

/// Applies a diff in the jd format Ghidra's `JsonPatch` reads: sections
/// that start with `@ <json path>`, then `-` lines (remove the value at the
/// path) and `+ <json>` lines (add a value there). Other lines are context.
/// The removes and adds follow `JsonPatchApplier`: at an object key, remove
/// the key and then set it; at an array index, remove an element per `-`
/// and insert the `+` values in order.
fn apply_patch(root: &mut serde_json::Value, text: &str) -> Result<(), String> {
    use serde_json::Value;

    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim().is_empty() {
            continue;
        }
        let Some(path) = line.strip_prefix("@ ") else {
            return Err(format!("bad start of patch section: {line}"));
        };
        let path: Vec<Value> = serde_json::from_str(path).map_err(|e| e.to_string())?;
        // None for a remove, the value for an add.
        let mut ops: Vec<Option<Value>> = Vec::new();
        while let Some(next) = lines.next_if(|l| !l.starts_with('@')) {
            if next.len() < 3 {
                continue;
            }
            match next.as_bytes()[0] {
                b'+' => ops.push(Some(
                    serde_json::from_str(&next[2..]).map_err(|e| e.to_string())?,
                )),
                b'-' => ops.push(None),
                _ => (),
            }
        }
        if !reads(&path) {
            continue;
        }
        let Some((target, parents)) = path.split_last() else {
            return Err("empty patch path".to_string());
        };
        let mut parent = &mut *root;
        for step in parents {
            let next = match step {
                Value::String(key) => parent.get_mut(key.as_str()),
                Value::Number(n) => n.as_u64().and_then(|i| parent.get_mut(i as usize)),
                _ => None,
            };
            parent = next.ok_or_else(|| format!("no element at {step} in {path:?}"))?;
        }
        let mut ops = ops.into_iter().peekable();
        match (target, parent) {
            (Value::String(key), Value::Object(object)) => {
                if ops.next_if(Option::is_none).is_some() {
                    object.remove(key);
                }
                if let Some(Some(value)) = ops.next() {
                    object.insert(key.clone(), value);
                }
            }
            (Value::Number(n), Value::Array(array)) => {
                let mut idx = n.as_u64().ok_or("bad array index")? as usize;
                while ops.next_if(Option::is_none).is_some() {
                    if idx >= array.len() {
                        return Err(format!("remove past the end in {path:?}"));
                    }
                    array.remove(idx);
                }
                while let Some(Some(value)) = ops.next() {
                    if idx > array.len() {
                        return Err(format!("insert past the end in {path:?}"));
                    }
                    array.insert(idx, value);
                    idx += 1;
                }
            }
            _ => return Err(format!("unsupported patch section {path:?}")),
        }
    }
    Ok(())
}

/// Whether a parameter or result type of `def` names one of `types`
/// (import-path qualified, as the snapshot writes them).
fn mentions_any(def: &FuncDef, types: &BTreeSet<&str>) -> bool {
    def.params.iter().chain(&def.results).any(|pair| {
        let data_type = pair.data_type.as_deref().unwrap_or("");
        data_type
            .split(|c: char| !(c.is_alphanumeric() || "_./-".contains(c)))
            .any(|word| types.contains(word))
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

/// `data_type` with every `<package>.` that starts a qualified name written
/// `@`. A match inside a longer path (`path.` in `path/filepath.`) is left.
fn own_package(data_type: &str, package: &str) -> String {
    let prefix = format!("{package}.");
    let mut res = String::with_capacity(data_type.len());
    let mut rest = data_type;
    while let Some(i) = rest.find(&prefix) {
        let before = rest[..i].chars().next_back().or(res.chars().next_back());
        let in_path = before.is_some_and(|c| c.is_alphanumeric() || "_./-".contains(c));
        res.push_str(&rest[..i]);
        if in_path {
            res.push_str(&prefix);
        } else {
            res.push('@');
        }
        rest = &rest[i + prefix.len()..];
    }
    res.push_str(rest);
    res
}

/// The snapshot names a method's receiver with its import path
/// (`net/http.(*net/http.Client).Do`); the linker writes the type alone
/// (`net/http.(*Client).Do`). Returns the package and the rest of the
/// linker's name (`(*Client).Do`). None for a name outside the standard
/// library or one whose receiver does not belong to the function's package.
fn linker_name(name: &str) -> Option<(String, String)> {
    if name.starts_with('(') {
        return None;
    }
    let (package, rest) = match name.find(".(") {
        Some(i) => (&name[..i], &name[i + 1..]),
        None => {
            let last_slash = name.rfind('/').map_or(0, |i| i + 1);
            let dot = last_slash + name[last_slash..].find('.')?;
            (&name[..dot], &name[dot + 1..])
        }
    };
    // Standard library import paths have no dot in their first element; the
    // packages the Go tree vendors keep a `vendor/` prefix in a binary.
    let first = package.split('/').next().unwrap_or("");
    if first.contains('.') || package.is_empty() || rest.is_empty() {
        return None;
    }
    let Some(receiver) = rest.strip_prefix("(*") else {
        return Some((package.to_string(), rest.to_string()));
    };
    let close = receiver.find(')')?;
    let type_name = receiver[..close].strip_prefix(package)?.strip_prefix('.')?;
    if type_name.contains(['.', '/', '[']) {
        return None;
    }
    let rest = format!("(*{type_name}){}", &receiver[close + 1..]);
    Some((package.to_string(), rest))
}

/// Whether platform key `other` applies to every build `key` applies to, so
/// an entry under `key` with the same signature says nothing more. A key is
/// its `-` separated parts (`linux-amd64-cgo`); `all` has none, and `unix`
/// covers the unix-like systems.
fn implies(key: &str, other: &str) -> bool {
    fn parts(k: &str) -> Vec<&str> {
        match k {
            "all" => Vec::new(),
            _ => k.split('-').collect(),
        }
    }
    let key_parts = parts(key);
    parts(other).iter().all(|part| {
        key_parts.contains(part) || (*part == "unix" && key_parts.iter().any(|p| UNIX.contains(p)))
    })
}

/// The GOOS values Ghidra's `unix` key covers (`GoApiSnapshot.IS_GOOS_UNIX`).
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

/// `[0, 1, 2, 5]` as `0-2,5`.
fn ranges(indices: &[usize]) -> String {
    let mut res = String::new();
    let mut i = 0;
    while i < indices.len() {
        let start = indices[i];
        let mut end = start;
        while i + 1 < indices.len() && indices[i + 1] == end + 1 {
            i += 1;
            end = indices[i];
        }
        if !res.is_empty() {
            res.push(',');
        }
        if start == end {
            let _ = write!(res, "{start}");
        } else {
            let _ = write!(res, "{start}-{end}");
        }
        i += 1;
    }
    res
}

/// `go1.22.5` -> (22, 5).
fn parse_release(release: &str) -> Option<(u32, u32)> {
    let (minor, patch) = release.strip_prefix("go1.")?.split_once('.')?;
    let number = |s: &str| -> Option<u32> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    Some((number(minor)?, number(patch)?))
}

fn file_name(path: &Path) -> io::Result<&str> {
    path.file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("input path has no UTF-8 file name"))
}

fn hex(bytes: &[u8]) -> String {
    let mut res = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(res, "{b:02x}");
    }
    res
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn joined(name: &str) -> Option<String> {
        linker_name(name).map(|(package, rest)| format!("{package}.{rest}"))
    }

    #[test]
    fn method_receivers_take_the_linker_spelling() {
        assert_eq!(
            joined("net/http.(*net/http.Client).Do").as_deref(),
            Some("net/http.(*Client).Do")
        );
        assert_eq!(
            joined("time.Time.String").as_deref(),
            Some("time.Time.String"),
            "a value receiver is already unqualified"
        );
        assert_eq!(
            joined("vendor/golang.org/x/net/idna.(*vendor/golang.org/x/net/idna.Profile).ToASCII")
                .as_deref(),
            Some("vendor/golang.org/x/net/idna.(*Profile).ToASCII"),
            "vendored packages keep their vendor/ path"
        );
        assert_eq!(joined("github.com/mmcloughlin/avo/x86.VPCONFLICTQ"), None);
        assert_eq!(joined("golang.org/x/mod/semver.Compare"), None);
        assert_eq!(joined("(error).Error"), None);
    }

    #[test]
    fn a_less_specific_key_covers_a_more_specific_one() {
        assert!(implies("linux-amd64-cgo", "linux-amd64"));
        assert!(implies("linux-amd64", "all"));
        assert!(implies("darwin-arm64", "unix"));
        assert!(implies("windows-386", "386"));
        assert!(
            !implies("windows-amd64", "unix"),
            "windows is not unix-like"
        );
        assert!(!implies("linux-amd64", "linux-amd64-cgo"));
        assert!(!implies("all", "linux"));
    }

    #[test]
    fn release_lists_collapse_to_ranges() {
        assert_eq!(ranges(&[0, 1, 2, 5]), "0-2,5");
        assert_eq!(ranges(&[3]), "3");
        assert_eq!(ranges(&[0, 2, 3, 4, 11]), "0,2-4,11");
    }

    #[test]
    fn releases_parse_from_file_names() {
        assert_eq!(parse_release("go1.22.0"), Some((22, 0)));
        assert_eq!(parse_release("go1.22.12"), Some((22, 12)));
        assert_eq!(parse_release("go1.22"), None);
        assert_eq!(parse_release("golang_1.22_anybit_any.gdt"), None);
    }

    #[test]
    fn patches_remove_and_add_like_ghidra() {
        let mut json: serde_json::Value = serde_json::from_str(
            r#"{"all":{"Funcs":{"f":{"Params":[{"Name":"r"}],"Flags":4,"Position":"a.go:1:6"}}}}"#,
        )
        .unwrap();
        let diff = r#"@ ["all","Funcs","f","Params",1]
  {"Name":"r"}
+ {"Name":"lim","DataType":"int64"}
]
@ ["all","Funcs","f","Flags"]
- 4
+ 12
@ ["all","Funcs","f","Position"]
- "a.go:1:6"
+ "a.go:4:6"
@ ["all","Funcs","g"]
+ {"Flags":8}
"#;
        apply_patch(&mut json, diff).unwrap();
        assert_eq!(
            json.to_string(),
            r#"{"all":{"Funcs":{"f":{"Flags":12,"Params":[{"Name":"r"},{"DataType":"int64","Name":"lim"}],"Position":"a.go:1:6"},"g":{"Flags":8}}}}"#,
            "an array insert, an object replace and an object add; positions are not read"
        );
        let removal = "@ [\"all\",\"Funcs\",\"f\",\"Params\",0]\n- {\"Name\":\"r\"}\n";
        apply_patch(&mut json, removal).unwrap();
        assert_eq!(
            json["all"]["Funcs"]["f"]["Params"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
}

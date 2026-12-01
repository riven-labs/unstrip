use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::buildinfo::BuildInfo;
use crate::gobin::GoBinary;
use crate::itabs::Itab;
use crate::moduledata::ModuleData;
use crate::pclntab::{Function, Pclntab};
use crate::types::Type;
use crate::Result;

/// A stable hash over the structural identity of a Go binary's recovered
/// metadata, the names of user-package functions, types, interface bindings,
/// and module dependencies. Two builds of the same source produce the same
/// fingerprint even with different `-trimpath`/`-buildvcs` flags, different
/// host machines, or different ldflags-injected variables.
///
/// Use case: clustering malware families across recompiles, identifying
/// "this binary is built from xyz fork of cobra at commit abc". Not a hash
/// of the file bytes, that changes every build.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Fingerprint {
    pub sha256: String,
    pub function_count: usize,
    pub type_count: usize,
    pub itab_count: usize,
    pub dep_count: usize,
    /// What contributed to the hash, for transparency.
    pub components: Components,
}

#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Components {
    pub main_module_path: Option<String>,
    pub user_function_count: usize,
    pub user_type_count: usize,
    pub deps: Vec<String>,
}

/// Compute the fingerprint by extracting all the structural identity bits
/// and hashing them in a canonical order.
pub fn compute(bin: &GoBinary, pcln: &Pclntab<'_>) -> Result<Fingerprint> {
    let functions = pcln.functions().unwrap_or_default();
    let buildinfo = BuildInfo::parse(bin).ok();
    let md = ModuleData::locate(bin).ok();
    let types = md
        .as_ref()
        .and_then(|m| crate::types::recover_all(bin, m).ok())
        .unwrap_or_default();
    let itabs = md
        .as_ref()
        .and_then(|m| crate::itabs::recover_all(bin, m).ok())
        .unwrap_or_default();

    Ok(compute_from(&functions, &types, &itabs, buildinfo.as_ref()))
}

/// Compute a behavioral fingerprint: a SHA-256 over the stdlib-interface
/// implementation-count vector.
///
/// Two binaries with the same behavioral surface (same set of stdlib
/// interfaces implemented the same number of times) hash identically.
/// This is much coarser than the regular fingerprint: it identifies
/// "shape" rather than "source." Two unrelated tools that happen to
/// implement `io.Writer` and `net.Conn` the same number of times will
/// collide. Use it as a clustering signal, not a unique ID.
///
/// Garble caveat: garble v0.13+ also rewrites stdlib interface type names
/// (e.g. `io.Writer` becomes `vGj9_a_I.GzonM4C`), so a garbled rebuild
/// does NOT produce the same behavioral hash as its un-garbled source. The
/// behavioral fingerprint clusters within obfuscation cohorts (all
/// non-garbled builds of one family, or all garbled builds of one family),
/// not across them.
pub fn compute_behavioral(bin: &GoBinary) -> Result<BehavioralFingerprint> {
    let md = ModuleData::locate(bin).ok();
    let itabs = md
        .as_ref()
        .and_then(|m| crate::itabs::recover_all(bin, m).ok())
        .unwrap_or_default();
    Ok(compute_behavioral_from(&itabs))
}

pub fn compute_behavioral_from(itabs: &[Itab]) -> BehavioralFingerprint {
    let counts = crate::stdlib::classify_itabs(itabs);
    let mut hasher = Sha256::new();
    hasher.update(b"behavioral-v1:\n");
    for (name, count) in &counts {
        hasher.update(name.as_bytes());
        hasher.update(b"=");
        hasher.update(count.to_string().as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    let sha256 = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    BehavioralFingerprint {
        sha256,
        interface_count: counts.len(),
        total_implementations: counts.iter().map(|(_, c)| c).sum(),
        counts: counts
            .into_iter()
            .map(|(n, c)| (n.to_string(), c))
            .collect(),
    }
}

#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct BehavioralFingerprint {
    pub sha256: String,
    pub interface_count: usize,
    pub total_implementations: usize,
    pub counts: Vec<(String, usize)>,
}

pub fn compute_from(
    functions: &[Function],
    types: &[Type],
    itabs: &[Itab],
    buildinfo: Option<&BuildInfo>,
) -> Fingerprint {
    let mut hasher = Sha256::new();

    // 1. Main module path. Stable across rebuilds; identifies the project.
    let main_module = buildinfo.and_then(|b| b.main.as_ref().map(|m| m.path.clone()));
    if let Some(path) = &main_module {
        hasher.update(b"main:");
        hasher.update(path.as_bytes());
        hasher.update(b"\n");
    }

    // 2. Dependency set: (path, version) sorted. Version may change between
    // builds with different lockfiles; we still include it because the
    // fingerprint should distinguish "same source, different dep versions".
    let mut deps: Vec<String> = buildinfo
        .map(|b| {
            b.deps
                .iter()
                .map(|m| format!("{}@{}", m.path, m.version))
                .collect()
        })
        .unwrap_or_default();
    deps.sort();
    hasher.update(b"deps:\n");
    for d in &deps {
        hasher.update(d.as_bytes());
        hasher.update(b"\n");
    }

    // 3. User-package function names. Filter out runtime/std-library functions
    // which are toolchain-dependent and noisy.
    let mut user_fns: Vec<&str> = functions
        .iter()
        .map(|f| f.name.as_str())
        .filter(|n| is_user_symbol(n))
        .collect();
    user_fns.sort_unstable();
    user_fns.dedup();
    hasher.update(b"functions:\n");
    for n in &user_fns {
        hasher.update(n.as_bytes());
        hasher.update(b"\n");
    }

    // 4. User type names. Same filter rationale.
    let mut user_types: Vec<&str> = types
        .iter()
        .map(|t| t.name.as_str())
        .filter(|n| is_user_symbol(n))
        .collect();
    user_types.sort_unstable();
    user_types.dedup();
    hasher.update(b"types:\n");
    for n in &user_types {
        hasher.update(n.as_bytes());
        hasher.update(b"\n");
    }

    // 5. Itab bindings: (interface, concrete) name pairs sorted. Encodes the
    // actual interface dispatch graph the program uses.
    let mut bindings: Vec<String> = itabs
        .iter()
        .filter(|i| is_user_symbol(&i.concrete_name) || is_user_symbol(&i.interface_name))
        .map(|i| format!("{} => {}", i.interface_name, i.concrete_name))
        .collect();
    bindings.sort();
    bindings.dedup();
    hasher.update(b"itabs:\n");
    for b in &bindings {
        hasher.update(b.as_bytes());
        hasher.update(b"\n");
    }

    let digest = hasher.finalize();
    let sha256 = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    Fingerprint {
        sha256,
        function_count: functions.len(),
        type_count: types.len(),
        itab_count: itabs.len(),
        dep_count: deps.len(),
        components: Components {
            main_module_path: main_module,
            user_function_count: user_fns.len(),
            user_type_count: user_types.len(),
            deps,
        },
    }
}

/// A hash of what a Go program's own source fixes, whatever it was built
/// for: equal for the same source built for amd64, arm64, 386 or any other
/// architecture and OS, with or without `-s -w`, `-trimpath` or PIE.
///
/// What goes in, each list sorted and deduplicated, one line per item:
///
/// - the main module path and each dependency module as `path@version`,
///   from the build info;
/// - the name of every function of the program's own code (package `main`
///   and the main module's packages, see [`crate::origin`]), closures and
///   compiler wrappers of its methods included;
/// - the shape of every named type of the program's own code: its name, its
///   kind, each field's name, Go type and tag, each interface method with its
///   signature, and the names of its methods; sizes and offsets are left
///   out, since `int` and pointers differ in width between targets;
/// - every itab whose interface or concrete type is the program's own, as
///   `interface => concrete`.
///
/// Addresses, sizes, file paths, the Go release, the standard library and
/// the dependencies' code stay out. A change to the program's function,
/// type or method names, to a field, to an interface it implements, or to
/// a module version changes the hash. So does a different Go release when it
/// names compiler-generated code differently: Go 1.22 named the wrappers of
/// `go` and `defer` statements `.gowrapN` and `.deferwrapN`, which Go 1.21
/// called `.funcN`. Code built only for some targets (a file with a build
/// constraint, a dependency imported on one OS) makes those targets differ.
/// garble renames the program's packages, functions and types with a hash
/// of the seed, so two garble builds hash alike only with the same seed.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Portable {
    pub sha256: String,
    /// `portable-v1`: the definition above. Another definition gets another
    /// name, and a hash is compared only with hashes of the same scheme.
    pub scheme: &'static str,
    pub main_module: Option<String>,
    /// How the program's own code was told apart: by the main module, or by
    /// package `main` alone when the build info names none.
    pub basis: crate::origin::Basis,
    pub modules: Vec<String>,
    pub functions: usize,
    pub types: usize,
    pub itabs: usize,
    /// A hash of the program's own string literals: every literal a function
    /// of its own uses, by its text. Not part of `sha256`: the literal scanner
    /// does not read every architecture's code (s390x, loong64), and finds a
    /// few percent more or fewer literals on one than on another. None where
    /// the code was not scanned.
    pub literals_sha256: Option<String>,
    pub literals: usize,
}

/// The [`Portable`] fingerprint of a binary.
pub fn portable(bin: &GoBinary, pcln: &Pclntab<'_>) -> Result<Portable> {
    let functions = pcln.functions()?;
    let buildinfo = BuildInfo::parse(bin).ok();
    let md = ModuleData::locate(bin).ok();
    let types = md
        .as_ref()
        .and_then(|m| crate::types::recover_all(bin, m).ok())
        .unwrap_or_default();
    let itabs = md
        .as_ref()
        .and_then(|m| crate::itabs::recover_all(bin, m).ok())
        .unwrap_or_default();
    let literals = crate::strings::literals(bin, pcln)
        .ok()
        .filter(|l| l.code_scanned);
    Ok(portable_from(
        &functions,
        &types,
        &itabs,
        buildinfo.as_ref(),
        literals.as_ref().map(|l| l.literals.as_slice()),
    ))
}

/// [`portable`] over what was already recovered.
pub fn portable_from(
    functions: &[Function],
    types: &[Type],
    itabs: &[Itab],
    buildinfo: Option<&BuildInfo>,
    literals: Option<&[crate::strings::Literal]>,
) -> Portable {
    use crate::origin::{Origin, OriginIndex};

    let index = OriginIndex::new(buildinfo);
    let own = |name: &str| index.of_symbol(name) == Origin::Own;
    let mut lines: Vec<String> = Vec::new();

    let main_module = buildinfo
        .and_then(|b| b.main.as_ref())
        .map(|m| m.path.clone())
        .filter(|p| !p.is_empty());
    let mut modules: Vec<String> = buildinfo
        .map(|b| {
            b.deps
                .iter()
                .map(|m| format!("{}@{}", m.path, m.version))
                .collect()
        })
        .unwrap_or_default();
    modules.sort();
    modules.dedup();

    let mut function_names: Vec<&str> = functions
        .iter()
        .map(|f| f.name.as_str())
        .filter(|n| own(n))
        .collect();
    function_names.sort_unstable();
    function_names.dedup();

    let names = crate::types::TypeNames::new(types);
    let by_addr: std::collections::HashMap<u64, &Type> =
        types.iter().map(|t| (t.addr, t)).collect();
    let mut shapes: Vec<String> = types
        .iter()
        .filter(|t| t.named && index.of_type(t, &by_addr) == Origin::Own)
        .map(|t| type_shape(t, &names))
        .collect();
    shapes.sort();
    shapes.dedup();

    // An itab names its types as reflect prints them: `*main.T`.
    let own_type = |name: &str| own(name.trim_start_matches('*'));
    let mut bindings: Vec<String> = itabs
        .iter()
        .filter(|i| own_type(&i.interface_name) || own_type(&i.concrete_name))
        .map(|i| format!("{} => {}", i.interface_name, i.concrete_name))
        .collect();
    bindings.sort();
    bindings.dedup();

    lines.push("unstrip-portable-v1".to_string());
    if let Some(path) = &main_module {
        lines.push(format!("main {path}"));
    }
    lines.extend(modules.iter().map(|m| format!("dep {m}")));
    lines.extend(function_names.iter().map(|n| format!("func {n}")));
    lines.extend(shapes.iter().map(|s| format!("type {s}")));
    lines.extend(bindings.iter().map(|b| format!("itab {b}")));

    let (literals_sha256, n_literals) = match literals {
        None => (None, 0),
        Some(literals) => {
            let mut texts: Vec<String> = literals
                .iter()
                .filter(|l| {
                    l.uses
                        .iter()
                        .any(|u| u.function.as_deref().is_some_and(own))
                })
                .map(|l| match (&l.text, &l.hex) {
                    (Some(text), _) => format!("text {text:?}"),
                    (None, Some(hex)) => format!("hex {hex}"),
                    (None, None) => String::new(),
                })
                .collect();
            texts.sort();
            texts.dedup();
            (Some(sha256_lines(&texts)), texts.len())
        }
    };

    Portable {
        sha256: sha256_lines(&lines),
        scheme: "portable-v1",
        main_module,
        basis: index.basis(),
        modules,
        functions: function_names.len(),
        types: shapes.len(),
        itabs: bindings.len(),
        literals_sha256,
        literals: n_literals,
    }
}

/// A named type's name, kind, fields or interface methods, and method names,
/// on one line, without sizes or offsets.
fn type_shape(t: &Type, names: &crate::types::TypeNames<'_>) -> String {
    let mut res = format!("{} {}", names.name(t.addr), t.kind.as_str());
    match &t.kind_data {
        crate::types::KindData::Struct { fields } => {
            let fields: Vec<String> = fields.iter().map(|f| names.field(f)).collect();
            res.push_str(&format!(" {{ {} }}", fields.join("; ")));
        }
        crate::types::KindData::Interface { methods } => {
            let methods: Vec<String> = methods
                .iter()
                .map(|m| format!("{}{}", m.name, names.signature(m.typ)))
                .collect();
            res.push_str(&format!(" {{ {} }}", methods.join("; ")));
        }
        _ => (),
    }
    let mut methods: Vec<&str> = t.methods.iter().map(|m| m.name.as_str()).collect();
    methods.sort_unstable();
    if !methods.is_empty() {
        res.push_str(&format!(" methods {}", methods.join(" ")));
    }
    res
}

fn sha256_lines(lines: &[String]) -> String {
    let mut hasher = Sha256::new();
    for line in lines {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// True if a symbol name is from user/application code, not the Go runtime
/// or standard library. The fingerprint hashes only user symbols so it
/// doesn't change when the Go toolchain updates.
fn is_user_symbol(name: &str) -> bool {
    // Runtime and stdlib prefixes. Exhaustive enough that fingerprints stay
    // stable across Go minor versions while still including app code.
    const STDLIB_PREFIXES: &[&str] = &[
        "runtime.",
        "runtime/",
        "internal/",
        "sync.",
        "sync/",
        "syscall.",
        "syscall/",
        "reflect.",
        "reflect/",
        "fmt.",
        "fmt/",
        "io.",
        "io/",
        "os.",
        "os/",
        "errors.",
        "strconv.",
        "strings.",
        "strings/",
        "bytes.",
        "bytes/",
        "encoding/",
        "crypto/",
        "math.",
        "math/",
        "sort.",
        "sort/",
        "time.",
        "time/",
        "context.",
        "context/",
        "bufio.",
        "bufio/",
        "regexp.",
        "regexp/",
        "path.",
        "path/",
        "net.",
        "net/",
        "hash.",
        "hash/",
        "html.",
        "html/",
        "log.",
        "log/",
        "unicode.",
        "unicode/",
        "compress/",
        "container/",
        "database/",
        "debug/",
        "image.",
        "image/",
        "mime.",
        "mime/",
        "plugin.",
        "runtime_",
        "text.",
        "text/",
        "vendor/",
        "cmd/",
        "type:",
        "type.",
        "go:",
        "go.",
        "_cgo_",
        "x_cgo_",
    ];
    !STDLIB_PREFIXES.iter().any(|p| name.starts_with(p))
}

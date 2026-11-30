//! Which code a symbol belongs to: the program's own, a dependency module,
//! the standard library, or the toolchain.
//!
//! The build info decides it. A Go binary built in module mode records its
//! main module and every dependency module, and a package belongs to the
//! module whose path is the longest prefix of its own path. The program's own
//! code is the `main` package and the packages of the main module; a package
//! under a dependency module is that dependency's; a package whose first path
//! element is a directory of the Go source tree is the standard library's.
//!
//! What the build info cannot place stays [`Origin::Undecided`]: on a binary
//! without a module list (Go 1.12 and older, a GOPATH build, a build info that
//! was wiped) any package outside `main` and the standard library, and on a
//! garbled binary every hashed package path, which can be the program's or a
//! dependency's. Nothing is guessed from the shape of a path.

use serde::Serialize;

use crate::buildinfo::BuildInfo;
use crate::types::{KindData, Type};

/// Where a symbol's code comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Origin {
    /// The `main` package and the packages of the main module.
    Own,
    /// A package of a dependency module the build info lists.
    Dependency,
    /// The Go standard library and runtime.
    Stdlib,
    /// Emitted by the compiler or linker under no package (`type:.eq.T`,
    /// `go:buildid`, assembly entry points such as `_rt0_amd64_linux`).
    Generated,
    /// A package the build info does not place: no module list, or a
    /// garbled path.
    Undecided,
}

/// What the program's own code was told apart by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Basis {
    /// The build info named the main module, and listed the dependencies.
    ModuleList,
    /// No main module is known: only the `main` package is the program's own,
    /// and other packages outside the standard library are undecided.
    MainPackageOnly,
}

/// The per-binary lookup that places packages, built once from the build
/// info.
#[derive(Debug, Clone)]
pub struct OriginIndex {
    own: Vec<String>,
    deps: Vec<String>,
    basis: Basis,
}

impl OriginIndex {
    /// From the binary's build info, None when it has none. A main module path
    /// of `command-line-arguments` (a file built outside its module) names no
    /// module; a dependency recorded as `(devel)` is the main module.
    pub fn new(buildinfo: Option<&BuildInfo>) -> OriginIndex {
        let mut own: Vec<String> = Vec::new();
        let mut deps: Vec<String> = Vec::new();
        let usable = |p: &str| !p.is_empty() && p != "command-line-arguments";
        if let Some(bi) = buildinfo {
            let main = bi.main.as_ref().map(|m| m.path.as_str());
            for path in main.into_iter().chain(bi.path.as_deref()) {
                if usable(path) && !own.iter().any(|o| o == path) {
                    own.push(path.to_string());
                }
            }
            for m in &bi.deps {
                if !usable(&m.path) {
                    continue;
                }
                match m.version.contains("devel") {
                    true => own.push(m.path.clone()),
                    false => deps.push(m.path.clone()),
                }
            }
        }
        let basis = match own.is_empty() {
            true => Basis::MainPackageOnly,
            false => Basis::ModuleList,
        };
        OriginIndex { own, deps, basis }
    }

    pub fn basis(&self) -> Basis {
        self.basis
    }

    /// The main module's paths.
    pub fn own_modules(&self) -> &[String] {
        &self.own
    }

    /// The origin of a symbol by its full name: a function, method or
    /// closure (`main.(*Beacon).Run.func1`), or a named type
    /// (`cobra.Command` has no path; see [`OriginIndex::of_type`]).
    pub fn of_symbol(&self, symbol: &str) -> Origin {
        // Up to Go 1.19 the compiler's symbols read `type..eq.net/http.T` and
        // `go.itab.*T,I`, whose package would split at the path's last slash;
        // `_` starts the linker's and cgo's (`__x86.get_pc_thunk.cx`,
        // `_cgo_init`).
        let compiler = ["type.", "go.", "_"].iter().any(|p| symbol.starts_with(p));
        if compiler {
            return Origin::Generated;
        }
        self.of_package(package_of(symbol))
    }

    /// The origin of a package by its import path, as a symbol spells it
    /// (the linker's `%2e` escapes are undone).
    pub fn of_package(&self, package: &str) -> Origin {
        let toolchain = package == "type" || package == "go" || package.starts_with("go.");
        if package.is_empty() || package.contains(':') || toolchain {
            return Origin::Generated;
        }
        if package == "main" {
            return Origin::Own;
        }
        let package = unescape(package);
        let longest = |modules: &[String]| {
            modules
                .iter()
                .filter(|m| under_module(&package, m))
                .map(|m| m.len())
                .max()
        };
        match (longest(&self.own), longest(&self.deps)) {
            (Some(own), Some(dep)) if dep > own => Origin::Dependency,
            (Some(_), _) => Origin::Own,
            (None, Some(_)) => Origin::Dependency,
            (None, None) if is_std_package(&package) => Origin::Stdlib,
            (None, None) => Origin::Undecided,
        }
    }

    /// The origin of a type: a named type's by its package path; an unnamed
    /// one (`[]*main.Item`, `map[string]main.T`, `struct { ... }`) is the
    /// program's own when a type it is built from is, and otherwise takes the
    /// first origin of those that is not the standard library's.
    pub fn of_type(&self, t: &Type, by_addr: &std::collections::HashMap<u64, &Type>) -> Origin {
        self.of_type_at_depth(t, by_addr, 0)
    }

    fn of_type_at_depth(
        &self,
        t: &Type,
        by_addr: &std::collections::HashMap<u64, &Type>,
        depth: usize,
    ) -> Origin {
        if t.named || !t.pkg_path.is_empty() {
            return match t.pkg_path.is_empty() {
                // A predeclared type (`int`, `error`) has no package path.
                true => Origin::Stdlib,
                false => self.of_package(&t.pkg_path),
            };
        }
        // Nested composite types run a few levels deep in real code; past
        // that a type graph is not worth following.
        if depth >= 4 {
            return Origin::Stdlib;
        }
        let parts: Vec<u64> = match &t.kind_data {
            KindData::Pointer { elem }
            | KindData::Slice { elem }
            | KindData::Array { elem, .. }
            | KindData::Chan { elem, .. } => vec![*elem],
            KindData::Map { key, elem, .. } => vec![*key, *elem],
            KindData::Struct { fields } => fields.iter().map(|f| f.typ).collect(),
            KindData::Func {
                in_types,
                out_types,
                ..
            } => in_types.iter().chain(out_types).copied().collect(),
            KindData::Interface { methods } => methods.iter().map(|m| m.typ).collect(),
            _ => Vec::new(),
        };
        let origins: Vec<Origin> = parts
            .iter()
            .filter_map(|addr| by_addr.get(addr))
            .map(|part| self.of_type_at_depth(part, by_addr, depth + 1))
            .collect();
        if origins.contains(&Origin::Own) {
            return Origin::Own;
        }
        origins
            .into_iter()
            .find(|o| !matches!(o, Origin::Stdlib | Origin::Generated))
            .unwrap_or(Origin::Stdlib)
    }
}

/// The package of a symbol: the name without type arguments, up to the first
/// dot after the last slash, as `debug/gosym` splits it. Empty for a symbol
/// with no dot there (`_rt0_amd64_linux`).
pub fn package_of(symbol: &str) -> &str {
    let head = &symbol[..symbol.find('[').unwrap_or(symbol.len())];
    let slash = head.rfind('/').map_or(0, |i| i + 1);
    match head[slash..].find('.') {
        Some(dot) => &symbol[..slash + dot],
        None => "",
    }
}

/// Whether a package belongs to the Go distribution: its first path element
/// is one of the standard library's top-level directories. A garbled package
/// name matches none.
pub fn is_std_package(package: &str) -> bool {
    // The top-level directories of `$GOROOT/src` that hold packages, Go 1.2
    // to 1.27. `vendor` holds the copies of golang.org/x the library uses.
    const STD_ROOTS: &[&str] = &[
        "archive",
        "bufio",
        "bytes",
        "cmp",
        "compress",
        "container",
        "context",
        "crypto",
        "database",
        "debug",
        "embed",
        "encoding",
        "errors",
        "expvar",
        "flag",
        "fmt",
        "go",
        "hash",
        "html",
        "image",
        "index",
        "internal",
        "io",
        "iter",
        "log",
        "maps",
        "math",
        "mime",
        "net",
        "os",
        "path",
        "plugin",
        "reflect",
        "regexp",
        "runtime",
        "slices",
        "sort",
        "strconv",
        "strings",
        "structs",
        "sync",
        "syscall",
        "testing",
        "text",
        "time",
        "unicode",
        "unique",
        "unsafe",
        "vendor",
        "weak",
    ];
    if package.is_empty() {
        return true;
    }
    let first = package.split('/').next().unwrap_or(package);
    STD_ROOTS.contains(&first)
}

/// Whether `package` is the module path `module` or a package under it, on a
/// path segment boundary: `github.com/a/b` holds `github.com/a/b/x` but not
/// `github.com/a/bc`.
fn under_module(package: &str, module: &str) -> bool {
    package
        .strip_prefix(module)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Undoes the linker's `%xx` escapes in a symbol's package path
/// (`gopkg.in/yaml%2ev3`). A malformed escape stays as written.
fn unescape(package: &str) -> String {
    if !package.contains('%') {
        return package.to_string();
    }
    let bytes = package.as_bytes();
    let mut res = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[i], hex) {
            (b'%', Some(v)) => {
                res.push(v);
                i += 3;
            }
            (b, _) => {
                res.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&res).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buildinfo::Module;

    fn module(path: &str, version: &str) -> Module {
        Module {
            path: path.to_string(),
            version: version.to_string(),
            sum: None,
        }
    }

    fn index(main: Option<&str>, deps: &[(&str, &str)]) -> OriginIndex {
        let bi = BuildInfo {
            go_version: "go1.26.8".to_string(),
            path: main.map(str::to_string),
            main: main.map(|m| module(m, "(devel)")),
            deps: deps.iter().map(|(p, v)| module(p, v)).collect(),
            replaces: Vec::new(),
            settings: Vec::new(),
        };
        OriginIndex::new(Some(&bi))
    }

    #[test]
    fn packages_go_to_the_longest_module_that_holds_them() {
        let index = index(
            Some("example.com/app"),
            &[
                ("github.com/spf13/cobra", "v1.8.0"),
                ("example.com/app/plugins", "v0.1.0"),
                ("gopkg.in/yaml.v3", "v3.0.1"),
            ],
        );
        let cases = [
            ("main.main", Origin::Own),
            ("main.(*Beacon).Run.func1", Origin::Own),
            ("example.com/app/internal/cfg.Load", Origin::Own),
            ("example.com/app/plugins.Register", Origin::Dependency),
            ("example.com/apples.F", Origin::Undecided),
            (
                "github.com/spf13/cobra.(*Command).Execute",
                Origin::Dependency,
            ),
            ("gopkg.in/yaml%2ev3.Unmarshal", Origin::Dependency),
            ("fmt.Println", Origin::Stdlib),
            ("internal/runtime/sys.Bswap64", Origin::Stdlib),
            (
                "vendor/golang.org/x/net/dns/dnsmessage.(*Parser).Start",
                Origin::Stdlib,
            ),
            ("type:.eq.main.Config", Origin::Generated),
            ("go:buildid", Origin::Generated),
            ("go.shape.int.F", Origin::Generated),
            ("type..eq.net/http.Header", Origin::Generated),
            ("go.itab.*main.T,error", Origin::Generated),
            ("__x86.get_pc_thunk.cx", Origin::Generated),
            ("_rt0_amd64_linux", Origin::Generated),
            ("main.Map[go.shape.int,go.shape.string]", Origin::Own),
            ("iz6vkWmjF.ZpQ3", Origin::Undecided),
        ];
        for (symbol, want) in cases {
            assert_eq!(index.of_symbol(symbol), want, "{symbol}");
        }
        assert_eq!(index.basis(), Basis::ModuleList);
    }

    #[test]
    fn without_a_module_list_only_main_is_own() {
        for index in [
            OriginIndex::new(None),
            index(Some("command-line-arguments"), &[]),
        ] {
            assert_eq!(index.basis(), Basis::MainPackageOnly);
            assert_eq!(index.of_symbol("main.main"), Origin::Own);
            assert_eq!(index.of_symbol("github.com/x/y.F"), Origin::Undecided);
            assert_eq!(index.of_symbol("net/http.Get"), Origin::Stdlib);
        }
    }
}

//! The facts capability rules read, gathered from a binary once.
//!
//! The facts are plain names and strings, so they serialize: `unstrip --facts`
//! writes them, rule tests evaluate recorded facts without the binary, and
//! relift builds them from its own views of a program.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::buildinfo::BuildInfo;
use crate::gobin::GoBinary;
use crate::itabs::Itab;
use crate::moduledata::ModuleData;
use crate::origin::{is_std_package, package_of};
use crate::pclntab::{Function, Pclntab};
use crate::strings::Origin;
use crate::types::{KindData, Type};
use crate::xrefs::CallEdge;

/// The `schema` of a serialized [`Facts`].
pub const FACTS_SCHEMA: &str = "unstrip/facts/1";

/// Everything the rules match on. Every list is sorted, so the same binary
/// gives byte-identical JSON.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Facts {
    pub schema: String,
    /// Function names, as the function table gives them.
    pub functions: Vec<String>,
    /// Named types.
    pub types: Vec<TypeFact>,
    pub itabs: Vec<ItabFact>,
    /// Dependency modules from the build info.
    pub modules: Vec<ModuleFact>,
    pub main_module: Option<String>,
    pub build_settings: BTreeMap<String, String>,
    /// String literals the code is proven to use, with the functions that
    /// use them. Literals that are not UTF-8 text are left out.
    pub strings: Vec<StringFact>,
    pub garbled: bool,
    /// What code outside the standard library calls in it directly. None when
    /// the call graph is not known (an architecture the code scan does not
    /// read): then every hit counts as the program's own.
    pub calls: Option<Calls>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TypeFact {
    /// As `reflect.Type.String()` gives it: `http.Server`.
    pub name: String,
    /// Import path of the defining package: `net/http`.
    pub package: String,
    /// Exported method names, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
}

impl TypeFact {
    /// The package path and the name: `net/http.Server`.
    pub fn qualified(&self) -> String {
        qualify(&self.package, &self.name)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ItabFact {
    pub interface: String,
    pub concrete: String,
    /// Every method name of the itab, unexported ones included, sorted.
    pub methods: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ModuleFact {
    pub path: String,
    pub version: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StringFact {
    pub text: String,
    /// Names of the functions that use it. Empty when only data refers to it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<String>,
}

/// The standard library functions and packages that code outside the
/// standard library calls directly. A hit whose evidence is all in the
/// standard library and outside these is linked: some other package of the
/// standard library uses it, as `crypto/tls` uses `crypto/rsa`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Calls {
    pub functions: BTreeSet<String>,
    pub packages: BTreeSet<String>,
}

impl Calls {
    /// From the call graph's direct edges.
    pub fn from_edges(edges: &[CallEdge]) -> Calls {
        let mut calls = Calls::default();
        for edge in edges {
            if !is_program_symbol(&edge.caller_name) {
                continue;
            }
            let package = package_of(&edge.callee_name);
            if !is_std_package(package) {
                continue;
            }
            calls.functions.insert(edge.callee_name.clone());
            calls.packages.insert(package.to_string());
        }
        calls
    }
}

impl Facts {
    /// Facts from the three symbol tables alone: no build info, strings or
    /// call graph. Set the other fields to add them.
    pub fn from_symbols(functions: &[Function], types: &[Type], itabs: &[Itab]) -> Facts {
        let mut names: Vec<String> = functions.iter().map(|f| f.name.clone()).collect();
        names.sort_unstable();
        names.dedup();

        // A method with a pointer receiver is in the method table of `*T`,
        // which is not a named type: give it to `T`.
        let mut pointer_methods: HashMap<u64, Vec<&str>> = HashMap::new();
        for t in types {
            if let KindData::Pointer { elem } = t.kind_data {
                let names = t.methods.iter().map(|m| m.name.as_str());
                pointer_methods.entry(elem).or_default().extend(names);
            }
        }
        let mut type_facts: Vec<TypeFact> = types
            .iter()
            .filter(|t| t.named && !t.pkg_path.is_empty())
            .map(|t| {
                let own = t.methods.iter().map(|m| m.name.as_str());
                let through_pointer = pointer_methods.get(&t.addr).into_iter().flatten().copied();
                let mut methods: Vec<String> = own
                    .chain(through_pointer)
                    .filter(|m| super::rule::is_exported(m))
                    .map(str::to_string)
                    .collect();
                methods.sort_unstable();
                methods.dedup();
                TypeFact {
                    name: t.name.clone(),
                    package: t.pkg_path.clone(),
                    methods,
                }
            })
            .collect();
        type_facts.sort_unstable();
        type_facts.dedup();

        let mut itab_facts: Vec<ItabFact> = itabs
            .iter()
            .map(|it| {
                let mut methods: Vec<String> = it
                    .methods
                    .iter()
                    .map(|m| m.interface_method.clone())
                    .collect();
                methods.sort_unstable();
                ItabFact {
                    interface: it.interface_name.clone(),
                    concrete: it.concrete_name.clone(),
                    methods,
                }
            })
            .collect();
        itab_facts.sort_unstable();
        itab_facts.dedup();

        Facts {
            schema: FACTS_SCHEMA.to_string(),
            functions: names,
            types: type_facts,
            itabs: itab_facts,
            ..Facts::default()
        }
    }

    /// Every fact unstrip can read from a binary: the symbol tables, the
    /// build info, the proven string literals, the garble verdict and the
    /// direct calls. A part that does not read is left empty.
    pub fn from_binary(bin: &GoBinary) -> crate::Result<Facts> {
        let pcln = Pclntab::parse(bin)?;
        let functions = pcln.functions()?;
        let (types, itabs) = match ModuleData::locate(bin) {
            Ok(md) => (
                crate::types::recover_all(bin, &md).unwrap_or_default(),
                crate::itabs::recover_all(bin, &md).unwrap_or_default(),
            ),
            Err(_) => (Vec::new(), Vec::new()),
        };
        let mut facts = Facts::from_symbols(&functions, &types, &itabs);

        let info = BuildInfo::parse(bin).ok();
        if let Some(info) = &info {
            facts.set_build_info(info);
        }
        let go_version = crate::output::go_version_from(info.as_ref(), bin);
        facts.garbled =
            crate::garble::assess(&functions, go_version.as_deref(), pcln.magic_is_official())
                .is_garbled();

        if let Ok(literals) = crate::strings::literals(bin, &pcln) {
            let mut by_text: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for literal in literals.literals {
                if literal.origin != Origin::Literal {
                    continue;
                }
                let Some(text) = literal.text else {
                    continue;
                };
                let users = by_text.entry(text).or_default();
                users.extend(literal.uses.into_iter().filter_map(|u| u.function));
            }
            facts.strings = by_text
                .into_iter()
                .map(|(text, functions)| StringFact {
                    text,
                    functions: functions.into_iter().collect(),
                })
                .collect();
        }

        facts.calls = match crate::xrefs::find_calls(bin, &pcln) {
            Ok(edges) => Some(Calls::from_edges(&edges)),
            Err(_) => None,
        };
        Ok(facts)
    }

    /// Sets the modules, main module and build settings from build info.
    pub fn set_build_info(&mut self, info: &BuildInfo) {
        let mut modules: Vec<ModuleFact> = info
            .deps
            .iter()
            .map(|m| ModuleFact {
                path: m.path.clone(),
                version: m.version.clone(),
            })
            .collect();
        modules.sort_unstable();
        modules.dedup();
        self.modules = modules;
        self.main_module = info
            .main
            .as_ref()
            .map(|m| m.path.clone())
            .filter(|p| !p.is_empty());
        self.build_settings = info
            .settings
            .iter()
            .map(|s| (s.key.clone(), s.value.clone()))
            .collect();
    }

    /// Every package a function or a named type belongs to.
    pub fn packages(&self) -> BTreeSet<String> {
        let mut packages: BTreeSet<String> = self
            .functions
            .iter()
            .map(|f| package_of(f))
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect();
        packages.extend(self.types.iter().map(|t| t.package.clone()));
        packages
    }

    /// The qualified names a type name printed with its short package name
    /// can stand for: `*os.File` gives `os.File`.
    pub(crate) fn qualified_names(&self) -> HashMap<&str, Vec<(String, &str)>> {
        let mut map: HashMap<&str, Vec<(String, &str)>> = HashMap::new();
        for t in &self.types {
            map.entry(t.name.as_str())
                .or_default()
                .push((t.qualified(), t.package.as_str()));
        }
        map
    }
}

/// `net/http` and `http.Server` give `net/http.Server`.
fn qualify(package: &str, name: &str) -> String {
    let head = &name[..name.find('[').unwrap_or(name.len())];
    match head.find('.') {
        Some(dot) => format!("{package}{}", &name[dot..]),
        None => format!("{package}.{name}"),
    }
}

/// A function of the program or a dependency: not the standard library, and
/// not a compiler-generated helper (`type:.eq.*`, `go:*`).
pub(crate) fn is_program_symbol(name: &str) -> bool {
    if name.starts_with("type:") || name.starts_with("type.") || name.starts_with("go:") {
        return false;
    }
    let package = package_of(name);
    !package.is_empty() && !is_std_package(package)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualify_keeps_the_type_arguments() {
        assert_eq!(qualify("net/http", "http.Server"), "net/http.Server");
        assert_eq!(
            qualify("example.com/m/p", "p.List[int]"),
            "example.com/m/p.List[int]"
        );
    }

    #[test]
    fn std_callees_of_program_code_are_direct() {
        let edge = |caller: &str, callee: &str| CallEdge {
            call_site: 0,
            caller_addr: 0,
            caller_name: caller.into(),
            callee_addr: 0,
            callee_name: callee.into(),
        };
        let calls = Calls::from_edges(&[
            edge("main.main", "crypto/aes.NewCipher"),
            edge("crypto/tls.(*Conn).Handshake", "crypto/rsa.VerifyPKCS1v15"),
            edge("type:.eq.main.T", "runtime.memequal"),
            edge("github.com/x/y.F", "net.Dial"),
        ]);
        assert!(calls.functions.contains("crypto/aes.NewCipher"));
        assert!(calls.functions.contains("net.Dial"));
        assert!(
            !calls.packages.contains("crypto/rsa"),
            "only the standard library calls it"
        );
        assert!(
            !calls.packages.contains("runtime"),
            "a generated helper is not the program"
        );
    }
}

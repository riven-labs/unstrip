//! Python bindings for unstrip. `unstrip.open(path)` reads a Go binary; its
//! methods return what the CLI's modes print, as plain objects.

mod objects;
mod repr;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::PyDict;

use unstrip::funcsig::FunctionSignature;
use unstrip::moduledata::ModuleData;
use unstrip::stdlib::signatures as stdsigs;
use unstrip::{GoBinary, Pclntab};

use crate::objects::{
    BuildInfo, DiffReport, Function, GarbleAssessment, Info, Itab, Literal, Location, Type,
};

create_exception!(
    unstrip,
    UnstripError,
    PyException,
    "A file that does not read as a Go binary, or a part of one that does not read."
);

/// A Go binary, read once. Every method reads its part of the binary again on
/// each call; keep the results rather than calling twice.
#[pyclass(frozen, module = "unstrip")]
struct Binary {
    bin: GoBinary,
    /// Located on first use: types, itabs, signatures and the inline tree
    /// need it, the function table does not.
    moduledata: OnceLock<Result<ModuleData, String>>,
}

#[pymethods]
impl Binary {
    /// `ELF`, `PE` or `Mach-O`.
    #[getter]
    fn container(&self) -> &'static str {
        self.bin.container.as_str()
    }

    /// `amd64`, `arm64`, `386`, `arm` or `other`.
    #[getter]
    fn arch(&self) -> &'static str {
        self.bin.arch.as_str()
    }

    #[getter]
    fn pointer_size(&self) -> usize {
        self.bin.pointer_size()
    }

    #[getter]
    fn little_endian(&self) -> bool {
        self.bin.little_endian
    }

    /// Where the program was read, None for the input file itself:
    /// `{"kind": "embedded", "offset", "len"}` for a program inside the file,
    /// `{"kind": "memory", "base", "base_from", "headers", "module"}` for a
    /// memory image.
    #[getter]
    fn image<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        let dict = PyDict::new(py);
        match &self.bin.source {
            unstrip::gobin::Source::Embedded { offset, len } => {
                dict.set_item("kind", "embedded")?;
                dict.set_item("offset", offset)?;
                dict.set_item("len", len)?;
            }
            unstrip::gobin::Source::Mapped(mapped) => {
                dict.set_item("kind", "memory")?;
                dict.set_item("base", mapped.base)?;
                dict.set_item("base_from", mapped.base_from.as_str())?;
                dict.set_item("headers", mapped.headers.map(|c| c.as_str()))?;
                dict.set_item("module", mapped.module.as_deref())?;
            }
            _ => return Ok(None),
        }
        Ok(Some(dict))
    }

    /// The Go release the build info records (`go1.22.0`), or the runtime's
    /// version string when there is no build info.
    #[getter]
    fn go_version(&self) -> Option<String> {
        unstrip::output::go_version(&self.bin)
    }

    /// Every function in the function table, in address order. With
    /// `signatures`, a method gets the signature its func type in the binary
    /// gives, and a standard library function the one its Go release declares.
    #[pyo3(signature = (*, signatures = true))]
    fn functions(&self, py: Python<'_>, signatures: bool) -> PyResult<Vec<Function>> {
        let res = py.detach(|| -> unstrip::Result<Vec<Function>> {
            let pcln = Pclntab::parse(&self.bin)?;
            let functions = pcln.functions()?;
            let by_pc = match signatures {
                true => compute_signatures(&self.bin, self.moduledata().ok(), &functions),
                false => HashMap::new(),
            };
            let res = functions
                .into_iter()
                .map(|f| {
                    let signature = by_pc.get(&f.address);
                    Function::new(f, signature)
                })
                .collect();
            Ok(res)
        });
        res.map_err(to_py_err)
    }

    /// The frames at `pc`, innermost first, the physical function last. None
    /// when no function covers `pc`.
    fn pc_location(&self, pc: u64) -> PyResult<Option<Location>> {
        let pcln = Pclntab::parse(&self.bin).map_err(to_py_err)?;
        let pcln = match self.moduledata() {
            Ok(md) => pcln.with_gofunc(md.gofunc),
            Err(_) => pcln,
        };
        Ok(pcln.pc_location(pc).map(Location::new))
    }

    /// The type descriptors reachable from the linker's type list. With
    /// `full`, also those a scan of the types region finds.
    #[pyo3(signature = (*, full = false))]
    fn types(&self, py: Python<'_>, full: bool) -> PyResult<Vec<Type>> {
        let md = self.require_moduledata()?;
        let mode = match full {
            true => unstrip::types::Mode::Full,
            false => unstrip::types::Mode::Focused,
        };
        let res = py.detach(|| -> unstrip::Result<Vec<Type>> {
            let all = unstrip::types::recover_with_mode(&self.bin, md, mode)?;
            let names = unstrip::types::TypeNames::new(&all);
            Ok(all.iter().map(|t| Type::new(t, &names)).collect())
        });
        res.map_err(to_py_err)
    }

    /// Every (interface, concrete type) pair the binary dispatches through.
    fn itabs(&self, py: Python<'_>) -> PyResult<Vec<Itab>> {
        let md = self.require_moduledata()?;
        let res = py.detach(|| unstrip::itabs::recover_all(&self.bin, md));
        let itabs = res.map_err(to_py_err)?;
        Ok(itabs.into_iter().map(Itab::new).collect())
    }

    /// The module information `go version -m` prints. When the binary has
    /// none, the Go release the pclntab's magic implies, marked `~` as
    /// inferred, as `unstrip --buildinfo` gives it.
    fn buildinfo(&self) -> PyResult<BuildInfo> {
        let info = match unstrip::BuildInfo::parse(&self.bin) {
            Ok(info) => info,
            Err(err) => {
                let pcln = Pclntab::parse(&self.bin).map_err(to_py_err)?;
                match unstrip::BuildInfo::from_pclntab_magic(pcln.magic()) {
                    Some(info) => info,
                    None => return Err(to_py_err(err)),
                }
            }
        };
        Ok(BuildInfo::new(info))
    }

    /// The triage summary `unstrip --info` prints.
    fn info(&self, py: Python<'_>) -> PyResult<Info> {
        let res = py.detach(|| -> unstrip::Result<Info> {
            let pcln = Pclntab::parse(&self.bin)?;
            let functions = pcln.functions().unwrap_or_default();
            let triage = unstrip::triage::triage(&self.bin, &pcln, &functions);
            let stdlib_interfaces = match self.moduledata() {
                Ok(md) => unstrip::itabs::recover_all(&self.bin, md)
                    .map(|itabs| unstrip::stdlib::classify_itabs(&itabs))
                    .unwrap_or_default(),
                Err(_) => Vec::new(),
            };
            Ok(Info::new(&self.bin, &pcln, triage, stdlib_interfaces))
        });
        res.map_err(to_py_err)
    }

    /// The string literals the code uses, in address order, each with the
    /// instructions that use it.
    fn strings(&self, py: Python<'_>) -> PyResult<Vec<Literal>> {
        let res = py.detach(|| -> unstrip::Result<unstrip::strings::Literals> {
            let pcln = Pclntab::parse(&self.bin)?;
            unstrip::strings::literals(&self.bin, &pcln)
        });
        let report = res.map_err(to_py_err)?;
        if !report.code_scanned {
            let message = format!(
                "no instruction scanner for {}, so no literal is proven",
                self.bin.arch.as_str()
            );
            return Err(UnstripError::new_err(message));
        }
        Ok(report.literals.into_iter().map(Literal::new).collect())
    }

    /// Whether the binary was obfuscated with garble, and the signals that
    /// decided it.
    fn garble(&self, py: Python<'_>) -> PyResult<GarbleAssessment> {
        let res = py.detach(|| -> unstrip::Result<unstrip::garble::GarbleAssessment> {
            let pcln = Pclntab::parse(&self.bin)?;
            let functions = pcln.functions().unwrap_or_default();
            let version = unstrip::output::go_version(&self.bin);
            let assessment =
                unstrip::garble::assess(&functions, version.as_deref(), pcln.magic_is_official());
            Ok(assessment)
        });
        res.map(GarbleAssessment::new).map_err(to_py_err)
    }

    /// Where the code of `symbol` (a function or method name) comes from, by
    /// the build info: `own` (package main and the main module), `dependency`,
    /// `stdlib`, `generated` (compiler and linker symbols) or `undecided`
    /// (a package the build info does not place, such as a garbled path).
    fn origin(&self, symbol: &str) -> &'static str {
        let buildinfo = unstrip::BuildInfo::parse(&self.bin).ok();
        let index = unstrip::origin::OriginIndex::new(buildinfo.as_ref());
        match index.of_symbol(symbol) {
            unstrip::origin::Origin::Own => "own",
            unstrip::origin::Origin::Dependency => "dependency",
            unstrip::origin::Origin::Stdlib => "stdlib",
            unstrip::origin::Origin::Generated => "generated",
            _ => "undecided",
        }
    }

    /// garble's table of obfuscated names to the original ones reflection
    /// needs, sorted by obfuscated name. Empty when the binary carries none.
    fn reflect_names<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let names = py.detach(|| unstrip::garble::recover_reflect_names(&self.bin));
        let dict = PyDict::new(py);
        let Some(names) = names else {
            return Ok(dict);
        };
        let mut pairs: Vec<(&str, &str)> = names.iter().collect();
        pairs.sort();
        for (obfuscated, original) in pairs {
            dict.set_item(obfuscated, original)?;
        }
        Ok(dict)
    }

    fn __repr__(&self) -> String {
        let version = unstrip::output::go_version(&self.bin);
        format!(
            "<unstrip.Binary {} {} {}>",
            self.bin.container.as_str(),
            self.bin.arch.as_str(),
            version.as_deref().unwrap_or("(go version unknown)")
        )
    }
}

impl Binary {
    fn new(bin: GoBinary) -> PyResult<Binary> {
        // A file whose pclntab does not parse is refused here, as the CLI
        // refuses it, so every method has a function table to read.
        if let Err(err) = Pclntab::parse(&bin) {
            return Err(unreadable(&bin.bytes, err));
        }
        Ok(Binary {
            bin,
            moduledata: OnceLock::new(),
        })
    }

    fn moduledata(&self) -> Result<&ModuleData, &str> {
        let located = self
            .moduledata
            .get_or_init(|| ModuleData::locate(&self.bin).map_err(|err| err.to_string()));
        located.as_ref().map_err(String::as_str)
    }

    /// The moduledata for a method that reads nothing without it.
    fn require_moduledata(&self) -> PyResult<&ModuleData> {
        self.moduledata()
            .map_err(|message| UnstripError::new_err(message.to_string()))
    }
}

/// Reads the Go binary at `path`. With nothing selected, a program the file
/// carries is read when the file has none of its own, and a minidump gives its
/// one Go module. `image` picks the Nth Go program the file carries (0 is the
/// file itself) or the Nth Go module of a minidump, `offset` the program whose
/// header starts there, and `base` reads the input as memory mapped at that
/// address.
#[pyfunction]
#[pyo3(signature = (path, *, image = None, offset = None, base = None))]
fn open(
    py: Python<'_>,
    path: PathBuf,
    image: Option<usize>,
    offset: Option<usize>,
    base: Option<u64>,
) -> PyResult<Binary> {
    let select = unstrip::gobin::Select {
        image,
        offset,
        base,
    };
    let res = py.detach(|| GoBinary::open_with(&path, &select));
    match res {
        Ok(bin) => Binary::new(bin),
        Err(unstrip::Error::Io(err)) => Err(err.into()),
        Err(err) => {
            // The parse consumed the bytes; the diagnosis reads them again,
            // as the CLI does.
            let bytes = std::fs::read(&path).unwrap_or_default();
            Err(unreadable(&bytes, err))
        }
    }
}

/// Reads a Go binary from its bytes, as `open` does.
#[pyfunction]
#[pyo3(signature = (data, *, image = None, offset = None, base = None))]
fn parse(
    py: Python<'_>,
    data: &[u8],
    image: Option<usize>,
    offset: Option<usize>,
    base: Option<u64>,
) -> PyResult<Binary> {
    let select = unstrip::gobin::Select {
        image,
        offset,
        base,
    };
    let res = py.detach(|| GoBinary::load(data.to_vec(), &select));
    match res {
        Ok(bin) => Binary::new(bin),
        Err(err) => Err(unreadable(data, err)),
    }
}

/// Pairs the functions of `old` with those of `new`: by name, then by address,
/// code, code shape and call graph, so two garble seeds of one build pair too.
/// With `reflect_names`, names garble's reflection table translates to the
/// same original pair as well.
#[pyfunction]
#[pyo3(signature = (old, new, *, reflect_names = false))]
fn diff(py: Python<'_>, old: &Binary, new: &Binary, reflect_names: bool) -> PyResult<DiffReport> {
    let res = py.detach(|| -> unstrip::Result<unstrip::diff::DiffReport> {
        let old_pcln = Pclntab::parse(&old.bin)?;
        let new_pcln = Pclntab::parse(&new.bin)?;
        let old_funcs = old_pcln.functions()?;
        let new_funcs = new_pcln.functions()?;
        // A build whose code is not read (an architecture without a scanner)
        // pairs by name and address; the report says so in code_compared.
        let code = match (
            unstrip::diff::read_code(&old.bin, &old_pcln),
            unstrip::diff::read_code(&new.bin, &new_pcln),
        ) {
            (Ok(old_code), Ok(new_code)) => Some((old_code, new_code)),
            _ => None,
        };
        let (old_names, new_names) = match reflect_names {
            true => (
                unstrip::garble::recover_reflect_names(&old.bin),
                unstrip::garble::recover_reflect_names(&new.bin),
            ),
            false => (None, None),
        };
        let mut old_build = unstrip::diff::Build::new(&old_funcs);
        let mut new_build = unstrip::diff::Build::new(&new_funcs);
        if let Some((old_code, new_code)) = &code {
            old_build = old_build.with_code(old_code);
            new_build = new_build.with_code(new_code);
        }
        if let Some(names) = &old_names {
            old_build = old_build.with_reflect_names(names);
        }
        if let Some(names) = &new_names {
            new_build = new_build.with_reflect_names(names);
        }
        Ok(unstrip::diff::pair(old_build, new_build))
    });
    res.map(DiffReport::new).map_err(to_py_err)
}

/// The error for a file that gave no Go metadata, with the reason the CLI
/// prints for it.
fn unreadable(bytes: &[u8], err: unstrip::Error) -> PyErr {
    match unstrip::triage::diagnose(bytes, &err) {
        Some(why) => UnstripError::new_err(why.detail),
        None => to_py_err(err),
    }
}

fn to_py_err(err: unstrip::Error) -> PyErr {
    match err {
        unstrip::Error::Io(err) => err.into(),
        other => UnstripError::new_err(other.to_string()),
    }
}

/// Signatures by entry PC, as the CLI's function listing attaches them: the
/// methods the type and itab tables give, then the standard library functions
/// the table lists. A part that does not read adds nothing.
fn compute_signatures(
    bin: &GoBinary,
    md: Option<&ModuleData>,
    functions: &[unstrip::Function],
) -> HashMap<u64, FunctionSignature> {
    let reflection = match md {
        Some(md) => {
            // The full scan finds types the typelinks walk misses, and their
            // method tables with them.
            let types = unstrip::types::recover_with_mode(bin, md, unstrip::types::Mode::Full)
                .unwrap_or_default();
            let itabs = unstrip::itabs::recover_all(bin, md).unwrap_or_default();
            let from_types = unstrip::funcsig::recover_methods_from_types(bin, md, &types);
            let from_itabs = unstrip::funcsig::recover_methods_from_itabs(&types, &itabs);
            let methods = unstrip::funcsig::merge_methods(from_types, from_itabs);
            let mut cache = unstrip::funcsig::TypeCache::new(bin, md);
            cache.seed_from(&types);
            unstrip::funcsig::signatures_by_pc(&methods, &mut cache)
        }
        None => HashMap::new(),
    };
    let stdlib = match stdsigs::context(bin, functions) {
        Some(context) => stdsigs::by_pc(functions, &context),
        None => HashMap::new(),
    };
    unstrip::funcsig::with_sources(reflection, &stdlib)
}

/// Recover symbols, types, and method signatures from stripped Go binaries.
#[pymodule(name = "_unstrip")]
mod module {
    use pyo3::prelude::*;

    #[pymodule_export]
    use super::{diff, open, parse, Binary, UnstripError};

    #[pymodule_export]
    use crate::objects::{
        Ambiguity, BuildInfo, DiffReport, Field, Frame, Function, FunctionRef, GarbleAssessment,
        Info, Itab, ItabMethod, Literal, LiteralHeader, LiteralUse, Location, Method, Module,
        Pairing, Replace, Signal, Type, Vcs,
    };

    #[pymodule_init]
    fn init(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add("__version__", env!("CARGO_PKG_VERSION"))
    }
}

//! The plain objects the module returns. Each is frozen data: every field a
//! read-only attribute, `==` by value, and a `repr` that lists the fields.

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

use unstrip::funcsig::{FunctionSignature, SignatureSource};
use unstrip::types::{KindData, TypeNames};

use crate::repr::impl_repr;

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Function {
    name: String,
    entry: u64,
    end: Option<u64>,
    file: Option<String>,
    line: Option<u32>,
    signature: Option<String>,
    signature_source: Option<&'static str>,
    signature_release: Option<&'static str>,
}
impl_repr!(Function {
    name,
    entry,
    end,
    file,
    line,
    signature,
    signature_source,
    signature_release,
});

impl Function {
    pub(crate) fn new(function: unstrip::Function, signature: Option<&FunctionSignature>) -> Self {
        let (signature_source, signature_release) = match signature.map(|s| s.source) {
            Some(SignatureSource::Stdlib(release)) => (Some("stdlib"), Some(release)),
            Some(_) => (Some("reflection"), None),
            None => (None, None),
        };
        Function {
            end: function.size.map(|size| function.address + size),
            entry: function.address,
            name: function.name,
            file: function.file,
            line: function.start_line,
            signature: signature.map(|s| s.text.clone()),
            signature_source,
            signature_release,
        }
    }
}

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Frame {
    function: Option<String>,
    file: Option<String>,
    line: Option<u32>,
    pc: u64,
    inlined: bool,
}
impl_repr!(Frame {
    function,
    file,
    line,
    pc,
    inlined
});

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Location {
    pc: u64,
    entry: u64,
    frames: Vec<Frame>,
    inlining: &'static str,
}
impl_repr!(Location {
    pc,
    entry,
    frames,
    inlining
});

impl Location {
    pub(crate) fn new(location: unstrip::pclntab::PcLocation) -> Self {
        let frames = location
            .frames
            .into_iter()
            .map(|f| Frame {
                function: f.function,
                file: f.file,
                line: f.line,
                pc: f.pc,
                inlined: f.inlined,
            })
            .collect();
        let inlining = match location.inlining {
            unstrip::pclntab::Inlining::Complete => "complete",
            _ => "unread",
        };
        Location {
            pc: location.pc,
            entry: location.entry,
            frames,
            inlining,
        }
    }
}

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Type {
    addr: u64,
    name: String,
    kind: &'static str,
    size: usize,
    pkg_path: String,
    named: bool,
    fields: Vec<Field>,
    methods: Vec<Method>,
}
impl_repr!(Type {
    addr,
    name,
    kind,
    size,
    pkg_path,
    named,
    fields,
    methods,
});

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Field {
    name: String,
    r#type: String,
    offset: u64,
    embedded: bool,
    tag: String,
}
impl_repr!(Field {
    name,
    r#type,
    offset,
    embedded,
    tag
});

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Method {
    name: String,
    signature: Option<String>,
    pkg_path: String,
    ifn: Option<u64>,
    tfn: Option<u64>,
}
impl_repr!(Method {
    name,
    signature,
    pkg_path,
    ifn,
    tfn
});

impl Type {
    /// `names` is built over the whole set `t` came from, so references to
    /// the other types in it render in Go syntax.
    pub(crate) fn new(t: &unstrip::Type, names: &TypeNames<'_>) -> Self {
        let fields = match &t.kind_data {
            KindData::Struct { fields } => fields
                .iter()
                .map(|f| Field {
                    name: f.name.clone(),
                    r#type: names.name(f.typ),
                    offset: f.offset,
                    embedded: f.embedded,
                    tag: f.tag.clone(),
                })
                .collect(),
            _ => Vec::new(),
        };
        // An interface's methods are the ones it declares; every other type's
        // are its method table.
        let methods = match &t.kind_data {
            KindData::Interface { methods } => methods
                .iter()
                .map(|m| Method {
                    name: m.name.clone(),
                    signature: Some(names.signature(m.typ)),
                    pkg_path: m.pkg_path.clone(),
                    ifn: None,
                    tfn: None,
                })
                .collect(),
            _ => t
                .methods
                .iter()
                .map(|m| Method {
                    name: m.name.clone(),
                    signature: m.typ.map(|typ| names.signature(typ)),
                    pkg_path: String::new(),
                    ifn: m.ifn,
                    tfn: m.tfn,
                })
                .collect(),
        };
        Type {
            addr: t.addr,
            name: names.name(t.addr),
            kind: t.kind.as_str(),
            size: usize::try_from(t.size).unwrap_or(usize::MAX),
            pkg_path: t.pkg_path.clone(),
            named: t.named,
            fields,
            methods,
        }
    }
}

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Itab {
    addr: u64,
    interface: String,
    concrete: String,
    methods: Vec<ItabMethod>,
    incomplete: bool,
}
impl_repr!(Itab {
    addr,
    interface,
    concrete,
    methods,
    incomplete
});

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct ItabMethod {
    name: String,
    entry: u64,
    pruned: bool,
}
impl_repr!(ItabMethod {
    name,
    entry,
    pruned
});

impl Itab {
    pub(crate) fn new(itab: unstrip::Itab) -> Self {
        Itab {
            addr: itab.addr,
            interface: itab.interface_name,
            concrete: itab.concrete_name,
            methods: itab
                .methods
                .into_iter()
                .map(|m| ItabMethod {
                    name: m.interface_method,
                    entry: m.concrete_fn,
                    pruned: m.pruned,
                })
                .collect(),
            incomplete: itab.incomplete,
        }
    }
}

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Module {
    path: String,
    version: String,
    sum: Option<String>,
}
impl_repr!(Module { path, version, sum });

impl Module {
    pub(crate) fn new(module: unstrip::Module) -> Self {
        Module {
            path: module.path,
            version: module.version,
            sum: module.sum,
        }
    }
}

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Replace {
    old: Module,
    new: Module,
}
impl_repr!(Replace { old, new });

#[pyclass(frozen, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct BuildInfo {
    #[pyo3(get)]
    go_version: String,
    #[pyo3(get)]
    path: Option<String>,
    #[pyo3(get)]
    main: Option<Module>,
    #[pyo3(get)]
    deps: Vec<Module>,
    #[pyo3(get)]
    replaces: Vec<Replace>,
    settings: Vec<(String, String)>,
}
impl_repr!(BuildInfo {
    go_version,
    path,
    main,
    deps,
    replaces,
    settings,
});

#[pymethods]
impl BuildInfo {
    /// The `build` lines in the order `go build` wrote them.
    #[getter]
    fn settings<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        ordered_dict(py, &self.settings)
    }

    fn __repr__(&self, py: Python<'_>) -> String {
        self.repr_string(py)
    }
}

impl BuildInfo {
    pub(crate) fn new(info: unstrip::BuildInfo) -> Self {
        BuildInfo {
            go_version: info.go_version,
            path: info.path,
            main: info.main.map(Module::new),
            deps: info.deps.into_iter().map(Module::new).collect(),
            replaces: info
                .replaces
                .into_iter()
                .map(|r| Replace {
                    old: Module::new(r.from),
                    new: Module::new(r.to),
                })
                .collect(),
            settings: info
                .settings
                .into_iter()
                .map(|s| (s.key, s.value))
                .collect(),
        }
    }
}

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Signal {
    id: &'static str,
    fired: bool,
    detail: String,
}
impl_repr!(Signal { id, fired, detail });

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct GarbleAssessment {
    verdict: &'static str,
    confidence: f64,
    signals: Vec<Signal>,
}
impl_repr!(GarbleAssessment {
    verdict,
    confidence,
    signals
});

impl GarbleAssessment {
    pub(crate) fn new(assessment: unstrip::garble::GarbleAssessment) -> Self {
        let verdict = match assessment.verdict {
            unstrip::garble::Verdict::Garbled => "garbled",
            unstrip::garble::Verdict::Clean => "clean",
            _ => "indeterminate",
        };
        // Through the shortest decimal text of the f32, so 0.85 reads 0.85 in
        // Python and not 0.8500000238418579.
        let confidence = assessment
            .confidence
            .to_string()
            .parse()
            .unwrap_or(f64::from(assessment.confidence));
        GarbleAssessment {
            verdict,
            confidence,
            signals: assessment
                .signals
                .into_iter()
                .map(|s| Signal {
                    id: s.id,
                    fired: s.fired,
                    detail: s.detail,
                })
                .collect(),
        }
    }
}

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Vcs {
    system: Option<String>,
    revision: Option<String>,
    time: Option<String>,
    modified: Option<bool>,
}
impl_repr!(Vcs {
    system,
    revision,
    time,
    modified
});

/// What `unstrip --info` prints.
#[pyclass(frozen, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Info {
    #[pyo3(get)]
    go_version: Option<String>,
    #[pyo3(get)]
    build_id: Option<String>,
    #[pyo3(get)]
    main_module: Option<Module>,
    #[pyo3(get)]
    goos: Option<String>,
    #[pyo3(get)]
    goarch: Option<String>,
    #[pyo3(get)]
    platform_from: &'static str,
    #[pyo3(get)]
    cgo_enabled: Option<bool>,
    #[pyo3(get)]
    vcs: Option<Vcs>,
    #[pyo3(get)]
    garble: GarbleAssessment,
    #[pyo3(get)]
    container: &'static str,
    #[pyo3(get)]
    arch: &'static str,
    #[pyo3(get)]
    little_endian: bool,
    #[pyo3(get)]
    pointer_size: usize,
    #[pyo3(get)]
    pclntab_offset: usize,
    #[pyo3(get)]
    pclntab_size: usize,
    #[pyo3(get)]
    pclntab_addr: u64,
    #[pyo3(get)]
    text_start: Option<u64>,
    #[pyo3(get)]
    quantum: usize,
    #[pyo3(get)]
    function_count: usize,
    #[pyo3(get)]
    magic_is_official: bool,
    stdlib_interfaces: Vec<(String, usize)>,
}
impl_repr!(Info {
    go_version,
    build_id,
    main_module,
    goos,
    goarch,
    platform_from,
    cgo_enabled,
    vcs,
    garble,
    container,
    arch,
    little_endian,
    pointer_size,
    pclntab_offset,
    pclntab_size,
    pclntab_addr,
    text_start,
    quantum,
    function_count,
    magic_is_official,
    stdlib_interfaces,
});

#[pymethods]
impl Info {
    /// Standard library interfaces the binary's itabs implement, with how many
    /// concrete types implement each, most first.
    #[getter]
    fn stdlib_interfaces<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        ordered_dict(py, &self.stdlib_interfaces)
    }

    fn __repr__(&self, py: Python<'_>) -> String {
        self.repr_string(py)
    }
}

impl Info {
    pub(crate) fn new(
        bin: &unstrip::GoBinary,
        pcln: &unstrip::Pclntab<'_>,
        triage: unstrip::triage::Triage,
        stdlib_interfaces: Vec<(&'static str, usize)>,
    ) -> Self {
        let platform_from = match triage.platform_from {
            unstrip::triage::PlatformSource::BuildInfo => "build_info",
            unstrip::triage::PlatformSource::EntryPoint => "entry_point",
            _ => "container",
        };
        let vcs = triage.vcs.map(|v| Vcs {
            system: v.system,
            revision: v.revision,
            time: v.time,
            modified: v.modified,
        });
        Info {
            go_version: triage.go_version,
            build_id: triage.build_id,
            main_module: triage.main_module.map(Module::new),
            goos: triage.goos,
            goarch: triage.goarch,
            platform_from,
            cgo_enabled: triage.cgo_enabled,
            vcs,
            garble: GarbleAssessment::new(triage.garble),
            container: bin.container.as_str(),
            arch: bin.arch.as_str(),
            little_endian: bin.little_endian,
            pointer_size: bin.pointer_size(),
            pclntab_offset: bin.pclntab_offset,
            pclntab_size: bin.pclntab_size,
            pclntab_addr: bin.pclntab_addr,
            text_start: pcln.text_base(),
            quantum: usize::from(pcln.quantum()),
            function_count: pcln.nfunc() as usize,
            magic_is_official: pcln.magic_is_official(),
            stdlib_interfaces: stdlib_interfaces
                .into_iter()
                .map(|(name, count)| (name.to_string(), count))
                .collect(),
        }
    }
}

#[pyclass(frozen, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Literal {
    #[pyo3(get)]
    addr: u64,
    #[pyo3(get)]
    length: usize,
    data: Vec<u8>,
    #[pyo3(get)]
    text: Option<String>,
    #[pyo3(get)]
    origin: &'static str,
    #[pyo3(get)]
    uses: Vec<LiteralUse>,
    #[pyo3(get)]
    headers: Vec<LiteralHeader>,
}
impl_repr!(Literal {
    addr,
    length,
    text,
    origin,
    uses,
    headers
});

#[pymethods]
impl Literal {
    /// The literal's bytes, valid UTF-8 or not.
    #[getter]
    fn data<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.data)
    }

    fn __repr__(&self, py: Python<'_>) -> String {
        self.repr_string(py)
    }
}

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct LiteralUse {
    pc: u64,
    function: Option<String>,
    function_entry: u64,
    site: &'static str,
}
impl_repr!(LiteralUse {
    pc,
    function,
    function_entry,
    site
});

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct LiteralHeader {
    addr: u64,
    section: String,
}
impl_repr!(LiteralHeader { addr, section });

impl Literal {
    pub(crate) fn new(literal: unstrip::strings::Literal) -> Self {
        let origin = match literal.origin {
            unstrip::strings::Origin::BuildInfo => "buildinfo",
            _ => "literal",
        };
        let uses = literal
            .uses
            .into_iter()
            .map(|u| {
                let site = match u.site {
                    unstrip::strings::Site::Registers => "registers",
                    unstrip::strings::Site::Store => "store",
                    _ => "header",
                };
                LiteralUse {
                    pc: u.pc,
                    function: u.function,
                    function_entry: u.function_addr,
                    site,
                }
            })
            .collect();
        let headers = literal
            .headers
            .into_iter()
            .map(|h| LiteralHeader {
                addr: h.addr,
                section: h.section,
            })
            .collect();
        Literal {
            addr: literal.addr,
            length: usize::try_from(literal.len).unwrap_or(usize::MAX),
            data: literal.bytes,
            text: literal.text,
            origin,
            uses,
            headers,
        }
    }
}

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct DiffReport {
    old_total: usize,
    new_total: usize,
    identical: usize,
    moved: usize,
    renamed: usize,
    added: usize,
    removed: usize,
    ambiguous_old: usize,
    ambiguous_new: usize,
    code_compared: bool,
    pairings: Vec<Pairing>,
    ambiguous: Vec<Ambiguity>,
}
impl_repr!(DiffReport {
    old_total,
    new_total,
    identical,
    moved,
    renamed,
    added,
    removed,
    ambiguous_old,
    ambiguous_new,
    code_compared,
    pairings,
    ambiguous,
});

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Pairing {
    kind: &'static str,
    method: Option<&'static str>,
    confidence: Option<&'static str>,
    old_addr: Option<u64>,
    new_addr: Option<u64>,
    old_name: Option<String>,
    new_name: Option<String>,
    old_reflect_name: Option<String>,
    new_reflect_name: Option<String>,
}
impl_repr!(Pairing {
    kind,
    method,
    confidence,
    old_addr,
    new_addr,
    old_name,
    new_name,
    old_reflect_name,
    new_reflect_name,
});

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct Ambiguity {
    method: &'static str,
    old: Vec<FunctionRef>,
    new: Vec<FunctionRef>,
}
impl_repr!(Ambiguity { method, old, new });

#[pyclass(frozen, get_all, eq, module = "unstrip")]
#[derive(Clone, PartialEq)]
pub(crate) struct FunctionRef {
    addr: u64,
    name: String,
}
impl_repr!(FunctionRef { addr, name });

impl DiffReport {
    pub(crate) fn new(report: unstrip::diff::DiffReport) -> Self {
        use unstrip::diff::MatchKind;
        let function_refs = |refs: Vec<unstrip::diff::FunctionRef>| -> Vec<FunctionRef> {
            refs.into_iter()
                .map(|f| FunctionRef {
                    addr: f.addr,
                    name: f.name,
                })
                .collect()
        };
        let pairings = report
            .pairings
            .into_iter()
            .map(|p| {
                let kind = match p.kind {
                    MatchKind::Identical => "identical",
                    MatchKind::Moved => "moved",
                    MatchKind::Renamed => "renamed",
                    MatchKind::Added => "added",
                    _ => "removed",
                };
                Pairing {
                    kind,
                    method: p.method.map(method_name),
                    confidence: p.confidence.map(confidence_name),
                    old_addr: p.old_addr,
                    new_addr: p.new_addr,
                    old_name: p.old_name,
                    new_name: p.new_name,
                    old_reflect_name: p.old_reflect_name,
                    new_reflect_name: p.new_reflect_name,
                }
            })
            .collect();
        let ambiguous = report
            .ambiguous
            .into_iter()
            .map(|a| Ambiguity {
                method: method_name(a.method),
                old: function_refs(a.old),
                new: function_refs(a.new),
            })
            .collect();
        DiffReport {
            old_total: report.old_total,
            new_total: report.new_total,
            identical: report.identical,
            moved: report.moved,
            renamed: report.renamed,
            added: report.added,
            removed: report.removed,
            ambiguous_old: report.ambiguous_old,
            ambiguous_new: report.ambiguous_new,
            code_compared: report.code_compared,
            pairings,
            ambiguous,
        }
    }
}

fn method_name(method: unstrip::diff::Method) -> &'static str {
    use unstrip::diff::Method;
    match method {
        Method::Name => "name",
        Method::Address => "address",
        Method::ReflectedName => "reflected_name",
        Method::Code => "code",
        Method::Shape => "shape",
        _ => "call_graph",
    }
}

fn confidence_name(confidence: unstrip::diff::Confidence) -> &'static str {
    use unstrip::diff::Confidence;
    match confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        _ => "low",
    }
}

fn ordered_dict<'py, V>(py: Python<'py>, pairs: &[(String, V)]) -> PyResult<Bound<'py, PyDict>>
where
    V: Clone + IntoPyObject<'py>,
{
    let dict = PyDict::new(py);
    for (key, value) in pairs {
        dict.set_item(key, value.clone())?;
    }
    Ok(dict)
}

/// The `__repr__` of every class whose fields are all plain attributes.
macro_rules! plain_repr {
    ($($name:ident),* $(,)?) => {
        $(
            #[pymethods]
            impl $name {
                fn __repr__(&self, py: Python<'_>) -> String {
                    self.repr_string(py)
                }
            }
        )*
    };
}
plain_repr!(
    Function,
    Frame,
    Location,
    Type,
    Field,
    Method,
    Itab,
    ItabMethod,
    Module,
    Replace,
    Signal,
    GarbleAssessment,
    Vcs,
    LiteralUse,
    LiteralHeader,
    DiffReport,
    Pairing,
    Ambiguity,
    FunctionRef,
);

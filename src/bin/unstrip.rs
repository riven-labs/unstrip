use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};

use unstrip::buildinfo::BuildInfo;
use unstrip::export;
use unstrip::funcsig::{FunctionSignature, SignatureSource};
use unstrip::gobin::GoBinary;
use unstrip::itabs;
use unstrip::moduledata::ModuleData;
use unstrip::output::{go_version, write_function_list, write_triage, Format};
use unstrip::pclntab::Pclntab;
#[cfg(feature = "stdlib-signatures")]
use unstrip::stdlib::signatures as stdsigs;
use unstrip::types;

#[derive(Parser)]
#[command(
    name = "unstrip",
    version,
    about = "Recover symbols from stripped Go binaries.",
    long_about = "Recover symbols from stripped Go binaries.\n\nReference: https://github.com/riven-labs/unstrip/blob/main/docs/USAGE.md"
)]
struct Args {
    /// Path to the binary to analyze. Omit when using --install-plugin.
    binary: Option<PathBuf>,

    // ----- Input -----
    /// List the Go programs the input holds: the file itself and those it
    /// carries with their own header, or a minidump's Go modules.
    #[arg(long, help_heading = "Input")]
    images: bool,

    /// Read the Nth Go program --images lists; 0 is the file itself.
    #[arg(long, value_name = "N", help_heading = "Input")]
    image: Option<usize>,

    /// Read the Go program whose ELF, PE or Mach-O header starts at this file
    /// offset.
    #[arg(long, value_name = "OFFSET", help_heading = "Input")]
    offset: Option<String>,

    /// Read the input as memory in its mapped layout, its first byte mapped
    /// at this address; in a minidump, the module at it. Without it a memory
    /// image's base is read from its moduledata.
    #[arg(long, value_name = "ADDR", help_heading = "Input")]
    base: Option<String>,

    /// Write the bytes of the program read (one carried inside the file, or a
    /// minidump module's mapped image) to PATH.
    #[arg(long, value_name = "PATH", help_heading = "Input")]
    carve: Option<PathBuf>,

    // ----- Analysis modes -----
    /// Go version, build ID, main module, platform, cgo, VCS stamp, garble
    /// verdict, then the container and sections. Says why when the file has
    /// no Go metadata.
    #[arg(long, help_heading = "Analysis modes")]
    info: bool,

    /// Module dep tree and build settings.
    #[arg(long, help_heading = "Analysis modes")]
    buildinfo: bool,

    /// Recover Go type names, kinds, sizes, struct fields.
    #[arg(long, help_heading = "Analysis modes")]
    types: bool,

    /// Recover (interface, concrete) pairs from runtime.itablinks.
    #[arg(long, help_heading = "Analysis modes")]
    itabs: bool,

    /// Exact string literals (address, length) and the functions that use them.
    #[arg(long, help_heading = "Analysis modes")]
    strings: bool,

    /// What the binary can do: the capability rules over its names, modules,
    /// types, itabs and string literals. Hits the standard library alone
    /// brings in are listed apart as linked.
    #[arg(long, visible_alias = "caps", help_heading = "Analysis modes")]
    capabilities: bool,

    /// The facts the capability rules read, as JSON: functions, named types,
    /// itabs, modules, build settings, string literals, the garble verdict
    /// and the standard library calls of the program's code.
    #[arg(long, help_heading = "Analysis modes")]
    facts: bool,

    /// With --caps: read the capability rules in DIR too (every *.toml under
    /// it, apart from a top-level tests/). A rule replaces a built-in one with
    /// the same id. Repeatable.
    #[arg(long, value_name = "DIR", help_heading = "Modifiers")]
    rules: Vec<PathBuf>,

    /// Recover garble's obfuscated-to-original reflected-name dictionary.
    #[arg(long, help_heading = "Analysis modes")]
    reflect_names: bool,

    /// A hash of the program's own names, type shapes and modules, equal for
    /// the same source built for any architecture.
    #[arg(long, help_heading = "Analysis modes")]
    fingerprint: bool,

    /// List runtime.newproc / runtime.deferproc call sites.
    #[arg(long, help_heading = "Analysis modes")]
    goroutines: bool,

    /// Static call graph from direct CALL/BL scans.
    #[arg(long, help_heading = "Analysis modes")]
    xrefs: bool,

    /// Every call site targeting the given symbol (name or 0xADDR). amd64, arm64, 386, arm, mips, ppc64 and riscv64.
    #[arg(long, value_name = "SYMBOL", help_heading = "Analysis modes")]
    xref: Option<String>,

    /// Every .text instruction READING the given data address. amd64, arm64, 386, arm, mips, ppc64 and riscv64.
    #[arg(long, value_name = "ADDR", help_heading = "Analysis modes")]
    xref_readers: Option<String>,

    /// Every .text instruction WRITING the given data address. amd64, arm64, 386, arm, mips, ppc64 and riscv64.
    #[arg(long, value_name = "ADDR", help_heading = "Analysis modes")]
    xref_writers: Option<String>,

    /// Inspect bytes at a data address with optional symbolic interpretation.
    #[arg(long, value_name = "ADDR", help_heading = "Analysis modes")]
    data_at: Option<String>,

    /// PC -> function, file, line, inline stack.
    #[arg(long, value_name = "PC", help_heading = "Analysis modes")]
    addr: Option<String>,

    /// Batch PC lookup; one PC per line. Use `-` for stdin.
    #[arg(long, value_name = "PATH", help_heading = "Analysis modes")]
    addr_file: Option<String>,

    /// Pair functions with an older build, across garble seeds too; report how.
    #[arg(long, value_name = "OLD_BINARY", help_heading = "Analysis modes")]
    diff: Option<PathBuf>,

    /// Garble verdict. Since 2.2.0 exits 0 clean, 1 garbled, 2 indeterminate, 3 error.
    #[arg(long, help_heading = "Analysis modes")]
    detect_garble: bool,

    // ----- Mode modifiers -----
    /// Relabel hashed names that garble's reflection table holds (see
    /// --reflect-names): mostly types, struct fields and methods reflection
    /// reaches. Hashed function names of user code and libraries are not in
    /// it and stay hashed; relift (https://www.riven-labs.com/relift)
    /// recovers those. Applies to function, type, itab and --diff output.
    #[arg(long, help_heading = "Mode modifiers")]
    reflect_relabel: bool,

    /// The old name of --reflect-relabel, kept for one release.
    #[arg(long, hide = true)]
    degarble: bool,

    /// With --types: also scan the types region for descriptors the walk missed.
    #[arg(long, help_heading = "Mode modifiers")]
    types_full: bool,

    /// With --fingerprint: hash only the stdlib-interface count vector.
    #[arg(long, help_heading = "Mode modifiers")]
    behavioral: bool,

    /// With --addr: subtract this offset (use for runtime PCs from ASLR processes).
    #[arg(long, value_name = "DELTA", help_heading = "Mode modifiers")]
    rebase: Option<String>,

    /// With --data-at: interpretation.
    #[arg(long, value_enum, default_value_t = DataAs::Bytes,
          value_name = "bytes|qwords|ptrs|ifaces|slice-header|string",
          help_heading = "Mode modifiers")]
    data_as: DataAs,

    /// With --data-at: bytes to read. Mutually exclusive with --data-count.
    #[arg(
        long,
        value_name = "N",
        conflicts_with = "data_count",
        help_heading = "Mode modifiers"
    )]
    data_len: Option<usize>,

    /// With --data-at: records to read. Mutually exclusive with --data-len.
    #[arg(
        long,
        value_name = "N",
        conflicts_with = "data_len",
        help_heading = "Mode modifiers"
    )]
    data_count: Option<usize>,

    /// With --strings: print printable runs of read-only data instead of
    /// literals (the output of 2.1 and earlier).
    #[arg(long, help_heading = "Mode modifiers")]
    strings_runs: bool,

    /// With --strings: minimum length in bytes. Default 1, or 8 with --strings-runs.
    #[arg(long, value_name = "N", help_heading = "Mode modifiers")]
    strings_min: Option<usize>,

    /// With --strings: cap emitted strings. Default unlimited.
    #[arg(long, value_name = "N", help_heading = "Mode modifiers")]
    strings_max: Option<usize>,

    /// With --xrefs: filter to callers/callees reachable from this function.
    #[arg(long, value_name = "FUNCNAME", help_heading = "Mode modifiers")]
    from: Option<String>,

    /// With --xrefs: filter to functions that call this one.
    #[arg(long, value_name = "FUNCNAME", help_heading = "Mode modifiers")]
    to: Option<String>,

    /// With --xrefs --from/--to: transitive depth.
    #[arg(long, default_value_t = 1, help_heading = "Mode modifiers")]
    depth: usize,

    /// With --xrefs --from/--to: BFS node cap. Output flags truncation when hit.
    #[arg(
        long,
        default_value_t = 5000,
        value_name = "N",
        help_heading = "Mode modifiers"
    )]
    max_nodes: usize,

    /// With --xrefs: emit Graphviz dot format.
    #[arg(long, help_heading = "Mode modifiers")]
    callgraph: bool,

    /// With --goroutines: restrict by resolution state.
    #[arg(long, requires = "goroutines", value_enum, default_value_t = GoroutinesShow::All,
          help_heading = "Mode modifiers")]
    goroutines_show: GoroutinesShow,

    /// With --itabs: skip the (reachable)/(unreachable) annotation.
    #[arg(long, help_heading = "Mode modifiers")]
    no_itab_reachability: bool,

    // ----- Output -----
    /// Output format. `goresym` prints the whole binary as GoReSym's JSON
    /// (`GoReSym -t -d -p`; add --strings for its `Strings`); `c` the struct
    /// types as a C header.
    #[arg(short, long, value_enum, default_value_t = OutFormat::Text, help_heading = "Output")]
    format: OutFormat,

    /// Substring filter; applies to types, itabs, functions.
    #[arg(long, help_heading = "Output")]
    filter: Option<String>,

    /// Hide or show the compiler-generated (*T).M wrappers (both|value|pointer).
    #[arg(long, value_enum, default_value_t = MethodShow::Both, value_name = "value|pointer|both",
          help_heading = "Output")]
    show: MethodShow,

    /// Suppress the auto garble warning on --info / --buildinfo.
    #[arg(long, help_heading = "Output")]
    no_garble_warning: bool,

    /// Skip signature recovery. Default lists every method with its
    /// Go-syntax signature appended (parameters and return types recovered
    /// from the type tables), and every standard library function the Go
    /// release's table lists with its declared signature, marked
    /// `(stdlib go1.N.P)`; this flag drops back to bare function names.
    #[arg(long, help_heading = "Output")]
    no_signatures: bool,

    /// Keep only the program's own code: the main package and the main
    /// module's packages, as the build info places them. Applies to the
    /// function listing, --types, --strings and --format c. What the build
    /// info cannot place (no module list, garbled paths) is left out and
    /// counted on stderr.
    #[arg(long, help_heading = "Output")]
    own: bool,

    // ----- Rewrite the binary -----
    /// Write a new binary with a populated symbol table, in the input's own
    /// format (ELF or PE; a different name gets a note on stderr).
    #[arg(long, value_name = "elf|pe|macho", help_heading = "Rewrite the binary")]
    symbols_as: Option<String>,

    /// With --symbols-as: output path. Default: <input>.symbols.
    #[arg(
        long,
        short = 'o',
        value_name = "PATH",
        help_heading = "Rewrite the binary"
    )]
    output: Option<PathBuf>,

    /// With --symbols-as: overwrite the input. Requires --yes.
    #[arg(long, help_heading = "Rewrite the binary")]
    in_place: bool,

    /// Confirm a destructive operation.
    #[arg(long, help_heading = "Rewrite the binary")]
    yes: bool,

    // ----- RE-tool integration -----
    /// Drop a wrapper plugin into the RE tool's plugin directory.
    #[arg(
        long,
        value_name = "ida|ghidra|binja",
        help_heading = "RE-tool integration"
    )]
    install_plugin: Option<String>,

    /// Emit a Ghidra script that resolves itab dispatch at a call site.
    #[arg(long, value_name = "ghidra", help_heading = "RE-tool integration")]
    dispatch_resolver: Option<String>,

    /// With --diff: emit a script that renames functions to the OLD names.
    #[arg(
        long,
        value_name = "ida|ghidra|binja",
        help_heading = "RE-tool integration"
    )]
    port_symbols: Option<String>,
}

#[derive(Copy, Clone, ValueEnum, PartialEq, Eq, Debug)]
enum GoroutinesShow {
    All,
    Resolved,
    Unresolved,
}

#[derive(Copy, Clone, ValueEnum, PartialEq, Eq, Debug)]
enum DataAs {
    Bytes,
    Qwords,
    Ptrs,
    Ifaces,
    SliceHeader,
    String,
}

impl DataAs {
    fn to_module(self) -> unstrip::dataview::As {
        match self {
            DataAs::Bytes => unstrip::dataview::As::Bytes,
            DataAs::Qwords => unstrip::dataview::As::Qwords,
            DataAs::Ptrs => unstrip::dataview::As::Ptrs,
            DataAs::Ifaces => unstrip::dataview::As::Ifaces,
            DataAs::SliceHeader => unstrip::dataview::As::SliceHeader,
            DataAs::String => unstrip::dataview::As::String,
        }
    }

    /// `ps` is the binary's pointer size: the Go-structure views read
    /// pointer-sized words (`qwords` stays 8 bytes).
    fn default_len(self, ps: usize) -> usize {
        match self {
            DataAs::Bytes | DataAs::Qwords | DataAs::Ptrs => 64,
            DataAs::Ifaces | DataAs::String => 2 * ps,
            DataAs::SliceHeader => 3 * ps,
        }
    }

    /// Byte size of one record under this presentation. Drives the
    /// `--data-count N` conversion to a byte length so an operator
    /// can ask for "7 ifaces" without computing 16 * 7 themselves.
    fn record_size(self, ps: usize) -> usize {
        match self {
            DataAs::Bytes => 16,
            DataAs::Qwords => 8,
            DataAs::Ptrs => ps,
            DataAs::Ifaces | DataAs::String => 2 * ps,
            DataAs::SliceHeader => 3 * ps,
        }
    }
}

#[derive(Copy, Clone, ValueEnum, PartialEq, Eq, Debug)]
enum MethodShow {
    /// Show every recovered function. Default.
    Both,
    /// Hide the `pkg.(*T).M` wrappers the compiler generates so `*T` has the
    /// methods `T` declares with a value receiver. Methods declared on `*T`
    /// stay.
    Value,
    /// Only those wrappers.
    Pointer,
}

impl MethodShow {
    /// Whether an entry stays, given whether it is one of the compiler's
    /// `(*T).M` wrappers (see [`pointer_wrappers`]).
    fn keeps(self, wrapper: bool) -> bool {
        match self {
            MethodShow::Both => true,
            MethodShow::Value => !wrapper,
            MethodShow::Pointer => wrapper,
        }
    }
}

/// Entry addresses of the `pkg.(*T).M` wrappers the compiler generates for
/// value-receiver methods. The name alone does not tell: a method declared
/// on `*T` has the same shape. The binary records which is which, as the
/// FuncIDWrapper funcID and the `<autogenerated>` file name.
fn pointer_wrappers(pcln: &Pclntab<'_>) -> std::collections::HashSet<u64> {
    // `pkg.(*T).M` with M a method name. Other wrappers carry a suffix after
    // the method: deferwrapN closures (`.doSlow.deferwrap1`) and method values
    // (`.M-fm`).
    let is_pointer_method = |name: &str| match name.rsplit_once(").") {
        Some((recv, method)) => {
            recv.contains(".(*") && method.chars().all(|c| c.is_alphanumeric() || c == '_')
        }
        None => false,
    };
    let entries = pcln.functions_with_offsets().unwrap_or_default();
    entries
        .iter()
        .filter(|e| is_pointer_method(&e.name))
        .filter(|e| match pcln.is_wrapper(e) {
            Some(wrapper) => wrapper,
            None => {
                let file = pcln.lookup(e.address).and_then(|f| f.file);
                file.as_deref() == Some("<autogenerated>")
            }
        })
        .map(|e| e.address)
        .collect()
}

#[derive(Copy, Clone, ValueEnum, PartialEq, Eq, Debug)]
enum OutFormat {
    Text,
    Json,
    Ida,
    Ghidra,
    Binja,
    Goresym,
    /// C declarations of the binary's Go types.
    C,
}

impl OutFormat {
    fn as_plain(self) -> Option<Format> {
        match self {
            OutFormat::Text => Some(Format::Text),
            OutFormat::Json => Some(Format::Json),
            _ => None,
        }
    }
}

const SHORT_HELP: &str = concat!(
    "unstrip ",
    env!("CARGO_PKG_VERSION"),
    "
Recover symbols from stripped Go binaries.

Usage
  unstrip <BINARY> [OPTIONS]

Examples
  unstrip <bin> --info                 what is this binary?
  unstrip <bin> --types                type catalog
  unstrip <bin> --itabs                interface dispatch table
  unstrip <bin> --format ghidra > apply.py
  unstrip <bin> --format goresym > out.json  GoReSym's JSON schema
  unstrip <bin> --format c > types.h     C header of the struct types
  unstrip <bin> --addr 0x4a3c40        PC -> function:file:line
  unstrip <bin> --strings --filter http  string literals and the code using them
  unstrip <bin> --data-at 0x520180 --data-as ifaces --data-count 4
  unstrip <bin> --symbols-as elf -o named.bin
  unstrip <new> --diff <old> --port-symbols ghidra > port.py
  unstrip <file> --images              Go programs inside a file or a minidump
  unstrip <dump> --base 0x140000000    a module dumped from memory

Analysis modes  --info --buildinfo --types --itabs --strings --caps --facts
                --fingerprint --goroutines --xrefs --xref --xref-readers
                --xref-writers --data-at --addr --addr-file --diff
                --detect-garble --reflect-names
Modifiers       --reflect-relabel --types-full --behavioral --show --from --to
                --depth --strings-runs --strings-min --strings-max --own
                --rules DIR
Rewrite         --symbols-as <elf|pe>  [-o PATH | --in-place --yes]
Input           --images --image N --offset OFF --base ADDR --carve PATH
Integration     --install-plugin <ida|ghidra|binja>
                --dispatch-resolver ghidra
                --port-symbols <ida|ghidra|binja>

See `unstrip --help` for the full flag reference, modifiers, and notes.
Reference: https://github.com/riven-labs/unstrip/blob/main/docs/USAGE.md
"
);

fn main() -> ExitCode {
    // Hand-written `-h` cheat sheet; long `--help` stays clap-generated and
    // grouped via help_heading. Pattern: short form is one screen of examples,
    // long form is the full reference. Matches the git/cargo split.
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let has_short = argv.iter().any(|a| a == "-h");
    let has_long = argv.iter().any(|a| a == "--help");
    if has_short && !has_long {
        let _ = io::stdout().write_all(SHORT_HELP.as_bytes());
        return ExitCode::SUCCESS;
    }

    let mut args = Args::parse();
    if args.degarble {
        eprintln!(
            "unstrip: --degarble is deprecated and goes in the next release; use --reflect-relabel"
        );
        args.reflect_relabel = true;
    }
    // --detect-garble gives 1 to a garbled binary, so its errors need their
    // own code for a CI gate to tell the two apart.
    let error_code = if args.detect_garble {
        ExitCode::from(3)
    } else {
        ExitCode::FAILURE
    };
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        // The reader went away (`unstrip x | head`): stop quietly, as a
        // program killed by SIGPIPE does, with nothing on stderr.
        Err(e) if is_broken_pipe(&*e) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("unstrip: {e}");
            error_code
        }
    }
}

fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    // --install-plugin doesn't need a binary; handle it first.
    if let Some(target) = &args.install_plugin {
        let t = match target.as_str() {
            "ida" => export::Target::Ida,
            "ghidra" => export::Target::Ghidra,
            "binja" | "binaryninja" => export::Target::BinaryNinja,
            other => {
                return Err(format!(
                    "--install-plugin must be ida, ghidra, or binja (got {other:?})"
                )
                .into())
            }
        };
        let report = unstrip::plugin::install(t)?;
        let stdout = io::stdout();
        let mut out = stdout.lock();
        writeln!(out, "installed: {}", report.installed_at.display())?;
        writeln!(out, "{}", report.activation_step)?;
        return Ok(());
    }

    let binary_path = args.binary.as_ref().ok_or_else(|| {
        "missing binary path (or use --install-plugin to install a wrapper)".to_string()
    })?;
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());

    let select = unstrip::gobin::Select {
        image: args.image,
        offset: match &args.offset {
            Some(text) => Some(parse_number("--offset", text)? as usize),
            None => None,
        },
        base: match &args.base {
            Some(text) => Some(parse_number("--base", text)?),
            None => None,
        },
    };
    if args.images {
        let bytes = std::fs::read(binary_path)?;
        list_images(&mut out, args.format, &bytes)?;
        out.flush()?;
        return Ok(());
    }
    let bin = match GoBinary::open_with(binary_path, &select) {
        Ok(bin) => bin,
        Err(err) => {
            let bytes = std::fs::read(binary_path).unwrap_or_default();
            return Err(unreadable(&mut out, &args, &bytes, err));
        }
    };
    if let Some(line) = unstrip::output::image_line(&bin.source) {
        eprintln!("unstrip: reading {line}");
    }
    let _ = IMAGE.set(unstrip::output::image_json(&bin.source));

    if let Some(path) = &args.carve {
        let what = match &bin.source {
            unstrip::gobin::Source::Embedded { offset, .. } => {
                format!("the Go program at file offset 0x{offset:x}")
            }
            unstrip::gobin::Source::Mapped(mapped)
                if mapped.module.is_some() || is_minidump(binary_path) =>
            {
                format!("the mapped image at 0x{:x}", mapped.base)
            }
            _ => {
                return Err(
                    "--carve writes a Go program carried inside a file or a module of a \
                            minidump, and this input is read as the program itself (--images \
                            lists what it holds)"
                        .into(),
                )
            }
        };
        if same_file(path, binary_path) {
            return Err("--carve would overwrite the input; give another path".into());
        }
        std::fs::write(path, &bin.bytes)?;
        writeln!(
            out,
            "wrote {} bytes ({what}) to {}",
            bin.bytes.len(),
            path.display()
        )?;
        out.flush()?;
        return Ok(());
    }
    let pcln = match Pclntab::parse(&bin) {
        Ok(pcln) => pcln,
        Err(err) => return Err(unreadable(&mut out, &args, &bin.bytes, err)),
    };

    if let Some(target) = &args.symbols_as {
        if bin.source != unstrip::gobin::Source::File {
            return Err(
                "--symbols-as rewrites the input file, and the program read is not the \
                        file itself; write it out with --carve and rewrite that file"
                    .into(),
            );
        }
        let asked = match target.as_str() {
            "elf" => unstrip::gobin::Container::Elf,
            "pe" => unstrip::gobin::Container::Pe,
            "macho" => unstrip::gobin::Container::MachO,
            _ => {
                return Err(
                    format!("--symbols-as takes `elf`, `pe` or `macho`, got {target:?}").into(),
                )
            }
        };
        // The symbol table can only be the input's own format: write that one,
        // and say so when it is not the one named.
        let writable = matches!(
            bin.container,
            unstrip::gobin::Container::Elf | unstrip::gobin::Container::Pe
        );
        if writable && asked != bin.container {
            eprintln!(
                "unstrip: the input is {}, not {}; the symbol table is written as {}",
                bin.container.as_str(),
                asked.as_str(),
                bin.container.as_str()
            );
        }
        let functions = pcln.functions()?;
        let out_path = match (&args.output, args.in_place) {
            (Some(_), true) => return Err("--output and --in-place are mutually exclusive".into()),
            (Some(p), false) => p.clone(),
            (None, true) => {
                if !args.yes {
                    return Err("--in-place rewrites the input file; pass --yes to confirm".into());
                }
                binary_path.clone()
            }
            (None, false) => {
                let mut p = binary_path.clone();
                let mut fname = p.file_name().map(|f| f.to_os_string()).unwrap_or_default();
                fname.push(".symbols");
                p.set_file_name(fname);
                p
            }
        };
        let n = match bin.container {
            unstrip::gobin::Container::Elf => unstrip::rewrite::write_symbols_as_elf(
                &bin,
                &functions,
                &out_path,
                Some(binary_path),
            )?,
            unstrip::gobin::Container::Pe => unstrip::rewrite::write_symbols_as_pe(
                &bin,
                &functions,
                &out_path,
                Some(binary_path),
            )?,
            other => {
                return Err(format!(
                    "the input is {}, and --symbols-as writes ELF and PE symbol tables only",
                    other.as_str()
                )
                .into())
            }
        };
        writeln!(out, "wrote {} symbols to {}", n, out_path.display())?;
        out.flush()?;
        return Ok(());
    }

    // `--format goresym` and `--format c` are documents of the whole binary,
    // not the output of one mode.
    let modes = [
        ("--info", args.info),
        ("--buildinfo", args.buildinfo),
        ("--types", args.types),
        ("--itabs", args.itabs),
        ("--capabilities", args.capabilities),
        ("--facts", args.facts),
        ("--reflect-names", args.reflect_names),
        ("--fingerprint", args.fingerprint),
        ("--goroutines", args.goroutines),
        ("--xrefs", args.xrefs),
        ("--xref", args.xref.is_some()),
        ("--xref-readers", args.xref_readers.is_some()),
        ("--xref-writers", args.xref_writers.is_some()),
        ("--data-at", args.data_at.is_some()),
        ("--addr", args.addr.is_some()),
        ("--addr-file", args.addr_file.is_some()),
        ("--diff", args.diff.is_some()),
        ("--detect-garble", args.detect_garble),
        ("--dispatch-resolver", args.dispatch_resolver.is_some()),
    ];
    let mode = modes.iter().find(|(_, set)| *set).map(|(flag, _)| *flag);
    if !args.rules.is_empty() && !args.capabilities {
        return Err("--rules applies to --caps".into());
    }

    // --own keeps the program's own code where a mode lists code or types.
    let own = match args.own {
        false => None,
        true => {
            let kept = [None, Some("--types")];
            let applies = kept.contains(&mode) && args.format != OutFormat::Goresym;
            if !applies {
                let flag = mode.unwrap_or("--format goresym");
                return Err(format!(
                    "--own applies to the function listing, --types, --strings and --format c, \
                     not {flag}"
                )
                .into());
            }
            Some(OwnFilter {
                index: unstrip::origin::OriginIndex::new(BuildInfo::parse(&bin).ok().as_ref()),
                garbled: !pcln.magic_is_official(),
            })
        }
    };

    if args.format == OutFormat::C {
        if let Some(flag) = mode.or(args.strings.then_some("--strings")) {
            return Err(format!(
                "--format c declares the binary's types; {flag} does not apply (--filter, \
                 --types-full and --reflect-relabel do)"
            )
            .into());
        }
        let md = ModuleData::locate(&bin)?;
        let mode = match args.types_full {
            true => types::Mode::Full,
            false => types::Mode::Focused,
        };
        let mut all = types::recover_with_mode(&bin, &md, mode)?;
        if args.reflect_relabel {
            if let Some(names) = unstrip::garble::recover_reflect_names(&bin) {
                names.relabel_types(&mut all);
            }
        }
        let names = types::TypeNames::new(&all);
        let own_types = own.as_ref().map(|own| own.own_types(&all));
        let declare: Vec<u64> = all
            .iter()
            .filter(|t| matches!(t.kind_data, types::KindData::Struct { .. }))
            .filter(|t| own_types.as_ref().is_none_or(|own| own.contains(&t.addr)))
            .filter(|t| match &args.filter {
                Some(needle) => t.name.contains(needle) || names.name(t.addr).contains(needle),
                None => true,
            })
            .map(|t| t.addr)
            .collect();
        let source = binary_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        export::write_c_header(&mut out, &all, &declare, bin.pointer_size() as u64, &source)?;
        out.flush()?;
        return Ok(());
    }

    if args.format == OutFormat::Goresym {
        let flag = mode.or(args.reflect_relabel.then_some("--reflect-relabel"));
        if let Some(flag) = flag {
            return Err(format!(
                "--format goresym is a document of the whole binary; {flag} does not apply \
                 (--strings adds its Strings)"
            )
            .into());
        }
        let config = unstrip::goresym::Config {
            strings: args.strings,
            ..Default::default()
        };
        let doc = unstrip::goresym::document(&bin, &pcln, config);
        // GoReSym indents with four spaces.
        let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
        let mut ser = serde_json::Serializer::with_formatter(&mut out, formatter);
        serde::Serialize::serialize(&doc, &mut ser)?;
        writeln!(out)?;
        out.flush()?;
        return Ok(());
    }

    if args.detect_garble {
        let funcs = pcln.functions().unwrap_or_default();
        let version = go_version(&bin);
        let assessment =
            unstrip::garble::assess(&funcs, version.as_deref(), pcln.magic_is_official());
        match args.format {
            OutFormat::Json => {
                write_json(&mut out, &assessment)?;
            }
            OutFormat::Text => {
                writeln!(
                    out,
                    "verdict: {:?}  confidence: {:.2}",
                    assessment.verdict, assessment.confidence
                )?;
                for s in &assessment.signals {
                    writeln!(
                        out,
                        "  [{}] {} -- {}",
                        if s.fired { "x" } else { " " },
                        s.id,
                        s.detail
                    )?;
                }
            }
            f => return Err(format!("--detect-garble does not support --format {:?}", f).into()),
        }
        out.flush()?;
        // Exit-code contract for --detect-garble (public, CI gating):
        //   0 = clean, 1 = garbled, 2 = indeterminate, 3 = error (see main).
        // Bypass the run/main success path so the code lands on the
        // wire verbatim; no other handler needs custom exit semantics.
        std::process::exit(assessment.exit_code());
    }

    if args.info {
        let funcs = pcln.functions().unwrap_or_default();
        let triage = unstrip::triage::triage(&bin, &pcln, &funcs);
        maybe_warn_garbled(&triage.garble, args.no_garble_warning);

        // Behavioral classification: classify itabs against the curated
        // stdlib interface list. Failure is non-fatal (no moduledata, etc.).
        let stdlib_counts: Vec<(&'static str, usize)> = ModuleData::locate(&bin)
            .ok()
            .and_then(|md| itabs::recover_all(&bin, &md).ok())
            .map(|itabs| unstrip::stdlib::classify_itabs(&itabs))
            .unwrap_or_default();

        match args.format {
            OutFormat::Json => {
                let payload = serde_json::json!({
                    "go_version": triage.go_version,
                    "build_id": triage.build_id,
                    "main_module": triage.main_module,
                    "goos": triage.goos,
                    "goarch": triage.goarch,
                    "platform_from": triage.platform_from,
                    "cgo_enabled": triage.cgo_enabled,
                    "vcs": triage.vcs,
                    "garble": triage.garble,
                    "container": bin.container.as_str(),
                    "arch": bin.arch.as_str(),
                    "little_endian": bin.little_endian,
                    "pclntab_offset": bin.pclntab_offset,
                    "pclntab_size": bin.pclntab_size,
                    "pclntab_addr": bin.pclntab_addr,
                    "text_start": pcln.text_base(),
                    "ptr_size": pcln.ptrsize(),
                    "quantum": pcln.quantum(),
                    "functions": pcln.nfunc(),
                    "magic_is_official": pcln.magic_is_official(),
                    "stdlib_interfaces": stdlib_counts.iter().map(|(name, count)| {
                        serde_json::json!({ "interface": name, "implementations": count })
                    }).collect::<Vec<_>>(),
                });
                write_json(&mut out, &payload)?;
            }
            OutFormat::Text => {
                write_triage(&mut out, &triage, &bin, &pcln)?;
                if !stdlib_counts.is_empty() {
                    writeln!(out)?;
                    writeln!(out, "stdlib interface implementations:")?;
                    let col = stdlib_counts
                        .iter()
                        .map(|(n, _)| n.len())
                        .max()
                        .unwrap_or(0);
                    for (name, count) in &stdlib_counts {
                        writeln!(out, "  {:<col$}  {}", name, count, col = col)?;
                    }
                }
            }
            f => return Err(format!("--info does not support --format {:?}", f).into()),
        }
        out.flush()?;
        return Ok(());
    }

    if let Some(path) = &args.addr_file {
        let raw = if path == "-" {
            let mut s = String::new();
            io::Read::read_to_string(&mut io::stdin(), &mut s)?;
            s
        } else {
            std::fs::read_to_string(path)?
        };
        let pcln_with_inline = match ModuleData::locate(&bin) {
            Ok(md) => pcln.with_gofunc(md.gofunc),
            Err(_) => pcln,
        };
        let rebase_delta = match &args.rebase {
            Some(s) => Some(parse_pc(s)?),
            None => None,
        };
        let json = matches!(args.format, OutFormat::Json);
        let mut entries: Vec<AddrEntry> = Vec::new();
        for (lineno, line) in raw.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let raw_pc = match parse_pc(line) {
                Ok(v) => v,
                Err(e) => {
                    if json {
                        entries.push(AddrEntry::Unparsed {
                            line: lineno + 1,
                            error: e.to_string(),
                        });
                    } else {
                        writeln!(out, "# line {}: {}", lineno + 1, e)?;
                    }
                    continue;
                }
            };
            let pc = match rebase_delta {
                Some(d) => match raw_pc.checked_sub(d) {
                    Some(v) => v,
                    None => {
                        if json {
                            entries.push(AddrEntry::Missing {
                                pc: raw_pc,
                                error: "underflow vs --rebase",
                            });
                        } else {
                            writeln!(out, "0x{raw_pc:016x}  (underflow vs --rebase)")?;
                        }
                        continue;
                    }
                },
                None => raw_pc,
            };
            let location = pcln_with_inline.pc_location(pc);
            match (location, json) {
                (Some(location), true) => entries.push(AddrEntry::Found {
                    location,
                    signature: None,
                    signature_source: None,
                    signature_release: None,
                }),
                (Some(location), false) => write_location(&mut out, &location, "")?,
                (None, true) => entries.push(AddrEntry::Missing {
                    pc,
                    error: NO_FUNCTION,
                }),
                (None, false) => writeln!(out, "0x{pc:016x}  (no function)")?,
            }
        }
        if json {
            write_json_list(&mut out, "entries", &entries)?;
        }
        out.flush()?;
        return Ok(());
    }

    if let Some(addr_str) = &args.addr {
        let raw_pc = parse_pc(addr_str)?;
        let pc = if let Some(rebase_str) = &args.rebase {
            let delta = parse_pc(rebase_str)?;
            raw_pc
                .checked_sub(delta)
                .ok_or_else(|| format!("--rebase {delta:#x} is larger than --addr {raw_pc:#x}"))?
        } else {
            raw_pc
        };

        // Try to enrich with the inline tree if moduledata is locatable.
        let md_opt = ModuleData::locate(&bin).ok();
        let pcln_with_inline = match &md_opt {
            Some(md) => pcln.with_gofunc(md.gofunc),
            None => pcln,
        };
        let Some(location) = pcln_with_inline.pc_location(pc) else {
            if matches!(args.format, OutFormat::Json) {
                let entry = AddrEntry::Missing {
                    pc,
                    error: NO_FUNCTION,
                };
                write_json(&mut out, &entry)?;
            } else {
                writeln!(out, "0x{pc:016x}  (no function covers this PC)")?;
            }
            out.flush()?;
            return Ok(());
        };

        // Resolve the physical frame's signature when signatures are on.
        // The signature attaches to the bottom-most (physical) frame;
        // inlined frames above carry only file:line.
        let signatures = if args.no_signatures {
            None
        } else {
            let functions = pcln_with_inline.functions().unwrap_or_default();
            Some(compute_signatures(&bin, md_opt.as_ref(), &functions))
        };
        let physical = signatures.as_ref().and_then(|s| s.get(&location.entry));
        let physical_sig = physical.map(signature_suffix).unwrap_or_default();

        if matches!(args.format, OutFormat::Json) {
            let (signature_source, signature_release) = signature_source(physical);
            let entry = AddrEntry::Found {
                signature: physical.map(|s| s.text.as_str()),
                signature_source,
                signature_release,
                location,
            };
            write_json(&mut out, &entry)?;
        } else {
            write_location(&mut out, &location, &physical_sig)?;
        }
        out.flush()?;
        return Ok(());
    }

    if args.fingerprint {
        if args.behavioral {
            let fp = unstrip::fingerprint::compute_behavioral(&bin)?;
            match args.format {
                OutFormat::Json => {
                    write_json(&mut out, &fp)?;
                }
                OutFormat::Text => {
                    writeln!(out, "{}", fp.sha256)?;
                    writeln!(out, "  stdlib interfaces:    {}", fp.interface_count)?;
                    writeln!(out, "  total implementations: {}", fp.total_implementations)?;
                    for (name, count) in &fp.counts {
                        writeln!(out, "  {:<30}  {}", name, count)?;
                    }
                }
                f => return Err(format!("--fingerprint does not support --format {:?}", f).into()),
            }
        } else {
            let fp = unstrip::fingerprint::portable(&bin, &pcln)?;
            match args.format {
                OutFormat::Json => {
                    write_json(&mut out, &fp)?;
                }
                OutFormat::Text => {
                    let basis = match fp.basis {
                        unstrip::origin::Basis::ModuleList => "the main module",
                        _ => "package main (no main module in the build info)",
                    };
                    writeln!(out, "{}", fp.sha256)?;
                    writeln!(out, "  scheme:         {}", fp.scheme)?;
                    writeln!(
                        out,
                        "  main module:    {}",
                        fp.main_module.as_deref().unwrap_or("(none)")
                    )?;
                    writeln!(out, "  own code:       {basis}")?;
                    writeln!(out, "  modules:        {}", fp.modules.len())?;
                    writeln!(out, "  functions:      {}", fp.functions)?;
                    writeln!(out, "  types:          {}", fp.types)?;
                    writeln!(out, "  itabs:          {}", fp.itabs)?;
                    match &fp.literals_sha256 {
                        Some(hash) => writeln!(
                            out,
                            "  literals:       {} ({hash}, not in the hash above)",
                            fp.literals
                        )?,
                        None => {
                            writeln!(out, "  literals:       not scanned on this architecture")?
                        }
                    }
                }
                f => return Err(format!("--fingerprint does not support --format {:?}", f).into()),
            }
        }
        out.flush()?;
        return Ok(());
    }

    if let Some(addr_str) = &args.data_at {
        let addr = parse_pc(addr_str)?;
        // Resolve length from --data-count (records) or --data-len
        // (bytes); the clap conflict declaration guarantees at most
        // one is set. Records-mode multiplies by the per-mode record
        // size so 7 ifaces = 7 * 16 = 112 bytes without the operator
        // doing the math.
        let ps = if bin.pointer_size() == 4 { 4 } else { 8 };
        let len = match (args.data_count, args.data_len) {
            (Some(n), _) => n.saturating_mul(args.data_as.record_size(ps)),
            (None, Some(n)) => n,
            (None, None) => args.data_as.default_len(ps),
        };
        let mode = args.data_as.to_module();
        // Lazily pull itabs + functions for symbolization. Failures
        // here degrade gracefully: ptrs/ifaces still render the raw
        // hex via the Unmapped/Scalar fallback. We do not propagate.
        let functions = pcln.functions().unwrap_or_default();
        let itabs_v = match ModuleData::locate(&bin) {
            Ok(md) => itabs::recover_all(&bin, &md).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        let rows = unstrip::dataview::inspect(&bin, &pcln, &itabs_v, &functions, addr, len, mode)?;
        match args.format {
            OutFormat::Json => {
                write_json_list(&mut out, "rows", &rows)?;
            }
            OutFormat::Text => {
                for r in &rows {
                    writeln!(out, "0x{:016x}  {}", r.addr, r.rendering)?;
                }
            }
            f => return Err(format!("--data-at does not support --format {f:?}").into()),
        }
        out.flush()?;
        return Ok(());
    }

    if let Some(symbol) = &args.xref {
        // Accept either a hex address (`0x...`) or a function name.
        // The parser tries address first because it's an unambiguous
        // prefix; anything else falls through to the pclntab lookup.
        let target = if symbol.starts_with("0x") || symbol.starts_with("0X") {
            unstrip::callsites::Target::Address(parse_pc(symbol)?)
        } else {
            unstrip::callsites::Target::Function(symbol.clone())
        };
        // Itabs feed Scanner 2 (indirect-itab dispatch sites). If
        // moduledata recovery fails we pass an empty slice; Scanner
        // 1's direct-call results still ship.
        let itabs_v = match ModuleData::locate(&bin) {
            Ok(md) => itabs::recover_all(&bin, &md).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        let hits = unstrip::callsites::find(&bin, &pcln, &itabs_v, &target)?;
        match args.format {
            OutFormat::Json => {
                write_json_list(&mut out, "call_sites", &hits)?;
            }
            OutFormat::Text => {
                if hits.is_empty() {
                    writeln!(out, "No call sites found for {symbol}")?;
                } else {
                    // Group by caller so the listing reads the way a
                    // human reverse engineer reads xrefs: one header
                    // per containing function, call sites underneath.
                    let mut by_caller: std::collections::BTreeMap<
                        (Option<u64>, Option<String>),
                        Vec<&unstrip::callsites::CallSite>,
                    > = std::collections::BTreeMap::new();
                    for h in &hits {
                        by_caller
                            .entry((h.caller_addr, h.caller_name.clone()))
                            .or_default()
                            .push(h);
                    }
                    for ((caller_addr, caller_name), sites) in &by_caller {
                        let header = match (caller_addr, caller_name) {
                            (Some(addr), Some(name)) => {
                                format!("{name} @ 0x{addr:016x}:")
                            }
                            _ => "(no containing function):".to_string(),
                        };
                        writeln!(out, "{header}")?;
                        for s in sites {
                            let kind = match &s.kind {
                                unstrip::callsites::CallKind::Direct => "direct".to_string(),
                                unstrip::callsites::CallKind::IndirectItab {
                                    method_name,
                                    method_index,
                                    ..
                                } => match method_name {
                                    Some(n) => {
                                        format!("indirect-itab .{n}() [slot {method_index}]")
                                    }
                                    None => format!("indirect-itab [slot {method_index}]"),
                                },
                                _ => "other".to_string(),
                            };
                            writeln!(out, "  0x{:016x}  {kind}", s.call_site)?;
                        }
                    }
                }
            }
            f => return Err(format!("--xref does not support --format {f:?}").into()),
        }
        out.flush()?;
        return Ok(());
    }

    if args.xref_readers.is_some() || args.xref_writers.is_some() {
        let direction = match (args.xref_readers.is_some(), args.xref_writers.is_some()) {
            (true, true) => unstrip::dataxref::Direction::Both,
            (true, false) => unstrip::dataxref::Direction::Readers,
            (false, true) => unstrip::dataxref::Direction::Writers,
            (false, false) => unreachable!(),
        };
        let target_str = args
            .xref_readers
            .as_deref()
            .or(args.xref_writers.as_deref())
            .unwrap();
        let target = parse_pc(target_str)?;
        let hits = unstrip::dataxref::find_refs(&bin, &pcln, target, direction)?;
        match args.format {
            OutFormat::Json => {
                write_json_list(&mut out, "references", &hits)?;
            }
            OutFormat::Text => {
                if hits.is_empty() {
                    writeln!(
                        out,
                        "# 0 hits for {} reference(s) to 0x{:x}",
                        match direction {
                            unstrip::dataxref::Direction::Readers => "reader",
                            unstrip::dataxref::Direction::Writers => "writer",
                            unstrip::dataxref::Direction::Both => "reader/writer",
                        },
                        target,
                    )?;
                } else {
                    for h in &hits {
                        let kind = match h.kind {
                            unstrip::dataxref::Kind::Lea => "lea",
                            unstrip::dataxref::Kind::MovLoad => "mov-load",
                            unstrip::dataxref::Kind::MovStore => "mov-store",
                            unstrip::dataxref::Kind::Cmp => "cmp",
                            unstrip::dataxref::Kind::CallIndirect => "call-indirect",
                            _ => "other",
                        };
                        let fname = h.function_name.as_deref().unwrap_or("(no function)");
                        writeln!(out, "0x{:016x}  {:<14}  {}", h.instruction_pc, kind, fname,)?;
                    }
                }
            }
            f => {
                return Err(format!(
                    "--xref-readers/--xref-writers does not support --format {f:?}"
                )
                .into())
            }
        }
        out.flush()?;
        return Ok(());
    }

    if args.strings && args.strings_runs {
        if own.is_some() {
            return Err(
                "--own needs literals with the code that uses them, not --strings-runs".into(),
            );
        }
        let opts = unstrip::strings::Options {
            min_len: args.strings_min.unwrap_or(8),
            max: args.strings_max,
            filter: args.filter.clone(),
        };
        let recovered = unstrip::strings::extract(&bin, &opts);
        if recovered.is_empty() && opts.filter.is_none() {
            eprintln!("unstrip: no printable run found in the binary's read-only data");
        }
        match args.format {
            OutFormat::Json => {
                write_json_list(&mut out, "runs", &recovered)?;
            }
            OutFormat::Text => {
                for s in &recovered {
                    writeln!(out, "0x{:016x}  {:<14}  {}", s.addr, s.section, s.text)?;
                }
            }
            f => return Err(format!("--strings does not support --format {:?}", f).into()),
        }
        out.flush()?;
        return Ok(());
    }

    if args.strings {
        let mut report = unstrip::strings::literals(&bin, &pcln)?;
        if !report.code_scanned {
            eprintln!(
                "unstrip: no instruction scanner for {} yet, so no literal is proven; \
                 --strings-runs prints the printable runs",
                bin.arch.as_str()
            );
        } else if report.literals.is_empty() {
            eprintln!(
                "unstrip: the code pairs no pointer with a length in read-only data, so no \
                 literal is proven; --strings-runs prints the printable runs"
            );
        }
        let min_len = args.strings_min.unwrap_or(1) as u64;
        report.literals.retain(|l| {
            let wanted = match (&args.filter, &l.text) {
                (None, _) => true,
                (Some(needle), Some(text)) => text.contains(needle.as_str()),
                (Some(_), None) => false,
            };
            l.len >= min_len && wanted
        });
        if let Some(own) = &own {
            own.retain_literals(&mut report.literals);
        }
        if let Some(cap) = args.strings_max {
            report.literals.truncate(cap);
        }
        match args.format {
            OutFormat::Json => {
                write_json(&mut out, &report)?;
            }
            OutFormat::Text => write_literals(&mut out, &report.literals)?,
            f => return Err(format!("--strings does not support --format {:?}", f).into()),
        }
        out.flush()?;
        return Ok(());
    }

    if args.facts || args.capabilities {
        let facts = unstrip::capabilities::Facts::from_binary(&bin)?;
        if args.facts {
            match args.format {
                OutFormat::Json | OutFormat::Text => write_json(&mut out, &facts)?,
                f => return Err(format!("--facts writes JSON, not --format {:?}", f).into()),
            }
            out.flush()?;
            return Ok(());
        }
        let mut rules = unstrip::capabilities::RuleSet::builtin();
        for dir in &args.rules {
            rules.load_dir(dir)?;
        }
        let report = rules.evaluate(&facts);
        note_capability_limits(&facts, &report);
        match args.format {
            OutFormat::Json => {
                write_json(&mut out, &report)?;
            }
            OutFormat::Text => write_capabilities(&mut out, &report)?,
            f => return Err(format!("--capabilities does not support --format {:?}", f).into()),
        }
        out.flush()?;
        return Ok(());
    }

    if args.reflect_names {
        match unstrip::garble::recover_reflect_names(&bin) {
            Some(names) => {
                let mut pairs: Vec<(&str, &str)> = names.iter().collect();
                pairs.sort();
                match args.format {
                    OutFormat::Json => {
                        let map: std::collections::BTreeMap<&str, &str> =
                            pairs.iter().copied().collect();
                        write_json_list(&mut out, "names", &map)?;
                    }
                    OutFormat::Text => {
                        writeln!(
                            out,
                            "recovered {} reflected names (obfuscated -> original)",
                            pairs.len()
                        )?;
                        for (obf, orig) in pairs {
                            writeln!(out, "  {obf}  ->  {orig}")?;
                        }
                    }
                    f => {
                        return Err(
                            format!("--reflect-names does not support --format {:?}", f).into()
                        )
                    }
                }
            }
            None => match args.format {
                OutFormat::Json => write_json_list(&mut out, "names", &serde_json::Map::new())?,
                _ => writeln!(
                    out,
                    "no reflected-name table found (not garbled, or it carries none)"
                )?,
            },
        }
        out.flush()?;
        return Ok(());
    }

    if let Some(target) = &args.dispatch_resolver {
        let md = ModuleData::locate(&bin)?;
        let itabs_v = itabs::recover_all(&bin, &md)?;
        let script = match target.as_str() {
            "ghidra" => unstrip::dispatch::write_ghidra(&itabs_v),
            other => {
                return Err(format!(
                    "--dispatch-resolver does not support '{}' yet (try 'ghidra')",
                    other
                )
                .into())
            }
        };
        out.write_all(script.as_bytes())?;
        out.flush()?;
        return Ok(());
    }

    if let Some(old_path) = &args.diff {
        let old_bin = GoBinary::open_with(old_path, &Default::default())?;
        let old_pcln = Pclntab::parse(&old_bin)?;
        let old_funcs = old_pcln.functions()?;
        let new_funcs = pcln.functions()?;
        // The code passes need both sides read; a build whose code is not
        // read (an architecture without a scanner) pairs by name and address.
        let code = match (
            unstrip::diff::read_code(&old_bin, &old_pcln),
            unstrip::diff::read_code(&bin, &pcln),
        ) {
            (Ok(old_code), Ok(new_code)) => Some((old_code, new_code)),
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("unstrip: {e}; pairing by name and address only");
                None
            }
        };
        let reflect = match args.reflect_relabel {
            true => (
                unstrip::garble::recover_reflect_names(&old_bin),
                unstrip::garble::recover_reflect_names(&bin),
            ),
            false => (None, None),
        };
        let mut old_build = unstrip::diff::Build::new(&old_funcs);
        let mut new_build = unstrip::diff::Build::new(&new_funcs);
        if let Some((old_code, new_code)) = &code {
            old_build = old_build.with_code(old_code);
            new_build = new_build.with_code(new_code);
        }
        if let Some(names) = &reflect.0 {
            old_build = old_build.with_reflect_names(names);
        }
        if let Some(names) = &reflect.1 {
            new_build = new_build.with_reflect_names(names);
        }
        let report = unstrip::diff::pair(old_build, new_build);

        if let Some(target) = &args.port_symbols {
            let t = match target.as_str() {
                "ida" => unstrip::export::Target::Ida,
                "ghidra" => unstrip::export::Target::Ghidra,
                "binja" | "binaryninja" => unstrip::export::Target::BinaryNinja,
                other => {
                    return Err(format!(
                        "--port-symbols must be ida, ghidra, or binja (got {other:?})"
                    )
                    .into());
                }
            };
            let script = unstrip::diff::write_port_script(t, &report);
            out.write_all(script.as_bytes())?;
            out.flush()?;
            return Ok(());
        }

        match args.format {
            OutFormat::Json => {
                write_json(&mut out, &report)?;
            }
            OutFormat::Text => write_diff(&mut out, &report, args.filter.as_deref())?,
            f => return Err(format!("--diff does not support --format {:?}", f).into()),
        }
        out.flush()?;
        return Ok(());
    }

    if args.xrefs {
        let edges = unstrip::xrefs::find_calls(&bin, &pcln)?;
        let wrappers = match args.show {
            MethodShow::Both => std::collections::HashSet::new(),
            _ => pointer_wrappers(&pcln),
        };
        let shown = |addr: u64| args.show.keeps(wrappers.contains(&addr));

        if args.callgraph {
            // dot output: the whole graph, or with --from/--to the edges the
            // traversal walked to --depth.
            let result = match (&args.from, &args.to) {
                (Some(from), None) => Some(unstrip::xrefs::callees_from(
                    &edges,
                    from,
                    args.depth,
                    args.max_nodes,
                )),
                (None, Some(to)) => Some(unstrip::xrefs::callers_of(
                    &edges,
                    to,
                    args.depth,
                    args.max_nodes,
                )),
                (Some(_), Some(_)) => return Err("--from and --to are mutually exclusive".into()),
                (None, None) => None,
            };
            let walked = match &result {
                Some(result) => result.walked_edges(&edges),
                None => edges.clone(),
            };
            let shown_edges: Vec<unstrip::xrefs::CallEdge> = walked
                .into_iter()
                .filter(|e| shown(e.caller_addr) && shown(e.callee_addr))
                .collect();
            out.write_all(unstrip::xrefs::to_dot(&shown_edges).as_bytes())?;
            out.flush()?;
            if result.is_some_and(|r| r.truncated) {
                // stdout is the dot file, so the warning goes to stderr.
                eprintln!(
                    "unstrip: graph truncated at {} nodes; raise --max-nodes",
                    args.max_nodes
                );
            }
            return Ok(());
        }

        if !matches!(args.format, OutFormat::Text | OutFormat::Json) {
            return Err(format!("--xrefs does not support --format {:?}", args.format).into());
        }

        // Signatures: best-effort, default-on. We only need them for the
        // text path; JSON output omits the signature on xref nodes today.
        let xref_signatures = if args.no_signatures {
            std::collections::HashMap::new()
        } else {
            let md = ModuleData::locate(&bin).ok();
            let functions = pcln.functions().unwrap_or_default();
            compute_signatures(&bin, md.as_ref(), &functions)
        };
        let sig_for_node = |n: &unstrip::xrefs::XrefNode| -> String {
            n.addr
                .and_then(|a| xref_signatures.get(&a))
                .map(signature_suffix)
                .unwrap_or_default()
        };

        match (&args.from, &args.to) {
            (Some(from), None) => {
                let result = unstrip::xrefs::callees_from(&edges, from, args.depth, args.max_nodes);
                if matches!(args.format, OutFormat::Json) {
                    write_json(&mut out, &result)?;
                } else {
                    // Sort by depth so the BFS layering is visible at
                    // the top of the output; ties broken by name for
                    // stable ordering. Indent encodes depth from root.
                    let mut sorted: Vec<&unstrip::xrefs::XrefNode> = result
                        .nodes
                        .iter()
                        .filter(|n| n.addr.is_none_or(shown))
                        .collect();
                    sorted.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.name.cmp(&b.name)));
                    writeln!(out, "{}", from)?;
                    for node in sorted {
                        let sig = sig_for_node(node);
                        writeln!(out, "{}{}{sig}", "  ".repeat(node.depth), node.name)?;
                    }
                    if result.truncated {
                        // Truncation footer goes to STDOUT (same stream
                        // as the graph) so piping to `less` does not
                        // hide it. The whole point of the cap is that
                        // the operator must know they got truncated.
                        writeln!(
                            out,
                            "... (truncated at {} nodes; raise --max-nodes)",
                            result.max_nodes
                        )?;
                    }
                }
            }
            (None, Some(to)) => {
                let result = unstrip::xrefs::callers_of(&edges, to, args.depth, args.max_nodes);
                if matches!(args.format, OutFormat::Json) {
                    write_json(&mut out, &result)?;
                } else {
                    let mut sorted: Vec<&unstrip::xrefs::XrefNode> = result
                        .nodes
                        .iter()
                        .filter(|n| n.addr.is_none_or(shown))
                        .collect();
                    sorted.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.name.cmp(&b.name)));
                    writeln!(out, "{}", to)?;
                    for node in sorted {
                        let sig = sig_for_node(node);
                        writeln!(out, "{}{}{sig}", "  ".repeat(node.depth), node.name)?;
                    }
                    if result.truncated {
                        writeln!(
                            out,
                            "... (truncated at {} nodes; raise --max-nodes)",
                            result.max_nodes
                        )?;
                    }
                }
            }
            (Some(_), Some(_)) => {
                return Err("--from and --to are mutually exclusive".into());
            }
            (None, None) => {
                let shown_edges: Vec<unstrip::xrefs::CallEdge> = edges
                    .iter()
                    .filter(|e| shown(e.caller_addr) && shown(e.callee_addr))
                    .cloned()
                    .collect();
                let pairs = unstrip::xrefs::forward_graph(&shown_edges);
                if matches!(args.format, OutFormat::Json) {
                    write_json_list(&mut out, "edges", &edges)?;
                } else {
                    for (caller, callee) in pairs {
                        writeln!(out, "{} -> {}", caller, callee)?;
                    }
                }
            }
        }
        out.flush()?;
        return Ok(());
    }

    if args.goroutines {
        // The gofunc lets the call sites' inline frames be read on Go 1.18+.
        let pcln = match ModuleData::locate(&bin) {
            Ok(md) => pcln.clone().with_gofunc(md.gofunc),
            Err(_) => pcln.clone(),
        };
        let spawns = unstrip::goroutines::find_spawns(&bin, &pcln)?;
        let filtered: Vec<&unstrip::goroutines::GoroutineSpawn> = spawns
            .iter()
            .filter(|s| match args.goroutines_show {
                GoroutinesShow::All => true,
                GoroutinesShow::Resolved => s.is_resolved(),
                GoroutinesShow::Unresolved => !s.is_resolved(),
            })
            .filter(|s| match &args.filter {
                Some(needle) => {
                    s.spawner.contains(needle)
                        || s.target_name
                            .as_deref()
                            .map(|n| n.contains(needle))
                            .unwrap_or(false)
                }
                None => true,
            })
            .collect();
        match args.format {
            OutFormat::Json => {
                write_json_list(&mut out, "sites", &filtered)?;
            }
            OutFormat::Text => {
                write_goroutines(&mut out, &filtered)?;
                if matches!(args.goroutines_show, GoroutinesShow::All) {
                    let mut resolved = 0usize;
                    let mut wrapped = 0usize;
                    let mut no_lea = 0usize;
                    let mut unmapped = 0usize;
                    for s in &filtered {
                        match s.resolution {
                            unstrip::goroutines::Resolution::Resolved => resolved += 1,
                            unstrip::goroutines::Resolution::Wrapper => {
                                resolved += 1;
                                wrapped += 1;
                            }
                            unstrip::goroutines::Resolution::NoLeaPattern => no_lea += 1,
                            unstrip::goroutines::Resolution::FuncvalUnmapped => unmapped += 1,
                            _ => {}
                        }
                    }
                    let unresolved = no_lea + unmapped;
                    if resolved + unresolved > 0 {
                        writeln!(
                            out,
                            "{resolved} resolved ({wrapped} through a closure or wrapper), {unresolved} unresolved ({no_lea} no-lea, {unmapped} unmapped)"
                        )?;
                    }
                }
            }
            f => return Err(format!("--goroutines does not support --format {:?}", f).into()),
        }
        out.flush()?;
        return Ok(());
    }

    if args.itabs {
        let md = ModuleData::locate(&bin)?;
        let mut all = itabs::recover_all(&bin, &md)?;
        if args.reflect_relabel {
            if let Some(names) = unstrip::garble::recover_reflect_names(&bin) {
                names.relabel_itabs(&mut all);
            }
        }
        if let Some(needle) = &args.filter {
            // Match interface name, concrete name, OR any recovered
            // interface-method name. On garble-default binaries the
            // type columns are hashed but the method names survive
            // (garble can't rewrite a method that satisfies a stdlib
            // interface without breaking dispatch), so the method
            // column is the actual signal-bearing surface.
            all.retain(|it| {
                it.interface_name.contains(needle)
                    || it.concrete_name.contains(needle)
                    || it
                        .methods
                        .iter()
                        .any(|m| m.interface_method.contains(needle))
            });
        }
        if args.show != MethodShow::Both {
            // An itab for `*T` whose every slot is a compiler wrapper dispatches
            // to `T`'s value methods; one with a method declared on `*T` does not.
            let wrappers = pointer_wrappers(&pcln);
            all.retain(|it| {
                let wrapped = !it.methods.is_empty()
                    && it.methods.iter().all(|m| wrappers.contains(&m.concrete_fn));
                args.show.keeps(wrapped)
            });
        }
        // An itab is `(reachable)` when an instruction names an address in
        // it or a data word other than the linker's `itablinks` points at
        // it. The linker drops itabs nothing refers to, so on a well-formed
        // binary every itab is reachable: the marker confirms, it does not
        // find dead code. Where no scanner reads the code every itab is
        // marked unknown, and stderr says why.
        let reachable_set = if args.no_itab_reachability || args.format != OutFormat::Text {
            None
        } else {
            match unstrip::dataxref::referenced_itabs(&bin, &md, &all) {
                Ok(set) => Some(Some(set)),
                Err(e) => {
                    eprintln!("unstrip: itab reachability unknown: {e}");
                    Some(None)
                }
            }
        };
        match args.format {
            OutFormat::Json => {
                write_json_list(&mut out, "itabs", &all)?;
            }
            OutFormat::Text => {
                write_itabs(&mut out, &all, reachable_set.as_ref().map(Option::as_ref))?
            }
            f => return Err(format!("--itabs does not support --format {:?}", f).into()),
        }
        out.flush()?;
        return Ok(());
    }

    if args.types {
        let md = ModuleData::locate(&bin)?;
        let mode = if args.types_full {
            types::Mode::Full
        } else {
            types::Mode::Focused
        };
        let mut all = types::recover_with_mode(&bin, &md, mode)?;
        if args.reflect_relabel {
            if let Some(names) = unstrip::garble::recover_reflect_names(&bin) {
                names.relabel_types(&mut all);
            }
        }
        let names = types::TypeNames::new(&all);
        let own_types = own.as_ref().map(|own| own.own_types(&all));
        let shown: Vec<&types::Type> = all
            .iter()
            .filter(|t| match &args.filter {
                Some(needle) => t.name.contains(needle) || names.name(t.addr).contains(needle),
                None => true,
            })
            .filter(|t| own_types.as_ref().is_none_or(|own| own.contains(&t.addr)))
            .collect();
        match args.format {
            OutFormat::Json => {
                write_json_list(&mut out, "types", &shown)?;
            }
            OutFormat::Text => write_types(&mut out, &shown, &names)?,
            f => return Err(format!("--types does not support --format {:?}", f).into()),
        }
        out.flush()?;
        return Ok(());
    }

    if args.buildinfo {
        let funcs_for_warn = pcln.functions().unwrap_or_default();
        let version_for_warn = go_version(&bin);
        let assessment = unstrip::garble::assess(
            &funcs_for_warn,
            version_for_warn.as_deref(),
            pcln.magic_is_official(),
        );
        maybe_warn_garbled(&assessment, args.no_garble_warning);
        // When the modinfo blob has been stripped (garble's default
        // mode does this), fall back to the pclntab magic as a coarse
        // Go-version proxy. We deliberately encode "this is inferred,
        // not authoritative" INSIDE the value of go_version itself
        // (prefix `~`, suffix `(inferred from ...; modinfo wiped)`)
        // rather than as a sibling field, so downstream graders that
        // grep `go_version:` cannot mistake the guess for ground
        // truth. If the pclntab magic is also rewritten (garble does
        // this too), we propagate the original parse error rather
        // than inventing a guess from a hostile artifact.
        let info = match BuildInfo::parse(&bin) {
            Ok(info) => info,
            Err(orig) => match BuildInfo::from_pclntab_magic(pcln.magic()) {
                Some(info) => info,
                None => return Err(Box::new(orig)),
            },
        };
        match args.format {
            OutFormat::Json => {
                write_json(&mut out, &info)?;
            }
            OutFormat::Text => write_buildinfo(&mut out, &info)?,
            f => return Err(format!("--buildinfo does not support --format {:?}", f).into()),
        }
        out.flush()?;
        return Ok(());
    }

    let mut functions = pcln.functions()?;
    if args.reflect_relabel {
        if let Some(names) = unstrip::garble::recover_reflect_names(&bin) {
            names.relabel_functions(&mut functions);
        }
    }
    if let Some(needle) = &args.filter {
        functions.retain(|f| f.name.contains(needle));
    }

    // Compute moduledata once and reuse for itab-thunk discovery, type
    // recovery, and signature recovery. If any step fails (no
    // moduledata, pre-1.18 layout, etc.) we still print the function
    // listing without the enrichment.
    let md_opt = ModuleData::locate(&bin).ok();
    let recovered_types = md_opt
        .as_ref()
        .and_then(|md| types::recover_all(&bin, md).ok())
        .unwrap_or_default();
    let recovered_itabs = md_opt
        .as_ref()
        .and_then(|md| itabs::recover_all(&bin, md).ok())
        .unwrap_or_default();

    // Itab thunks: the compiler's `(*T).M` wrappers that an itab dispatches
    // through. Used for two related things below: (a) when --show value
    // would hide a wrapper row, keep it alive if an itab actually dispatches
    // there, and (b) annotate every kept one with `(itab thunk)` so the
    // operator sees which wrappers are live dispatch targets.
    let wrappers = pointer_wrappers(&pcln);
    let itab_thunks: std::collections::HashSet<u64> = recovered_itabs
        .iter()
        .flat_map(|it| it.methods.iter().map(|m| m.concrete_fn))
        .filter(|addr| wrappers.contains(addr))
        .collect();

    // Method-signature recovery. Default-on; --no-signatures opts out
    // (useful for diff-friendly listings or when the operator wants the
    // smallest text-column width). The signature map is keyed by
    // function entry PC; the writer looks up each function and appends
    // its rendered Go-syntax signature when found. Standard library
    // functions take theirs from the table, which needs no moduledata.
    let signatures = match args.no_signatures {
        false => Some(compute_signatures(&bin, md_opt.as_ref(), &functions)),
        true => None,
    };
    // The prototypes judge a name by every function that carries it, so they
    // are built before --show drops any.
    let exporting = matches!(
        args.format,
        OutFormat::Ida | OutFormat::Ghidra | OutFormat::Binja
    );
    let prototypes = match &md_opt {
        Some(md) if exporting && !args.no_signatures => {
            Some(compute_prototypes(&bin, md, &functions))
        }
        _ => None,
    };

    functions.retain(|f| {
        args.show.keeps(wrappers.contains(&f.address)) || itab_thunks.contains(&f.address)
    });
    if let Some(own) = &own {
        own.retain_functions(&mut functions);
    }

    match args.format {
        OutFormat::Ida | OutFormat::Ghidra | OutFormat::Binja => {
            let target = match args.format {
                OutFormat::Ida => export::Target::Ida,
                OutFormat::Ghidra => export::Target::Ghidra,
                OutFormat::Binja => export::Target::BinaryNinja,
                _ => unreachable!(),
            };
            let (prototypes, export_types) = match prototypes {
                Some(computed) => computed,
                None => (std::collections::HashMap::new(), recovered_types.clone()),
            };
            let mut export = export::Export::new(&functions, "unstrip");
            export.types = &export_types;
            export.signatures = signatures.as_ref();
            export.prototypes = Some(&prototypes);
            export.abi = export_abi(&bin, &pcln);
            export.itabs = &recovered_itabs;
            export.moduledata = md_opt.as_ref().map(|md| md.addr);
            export.pointer_size = bin.pointer_size() as u64;
            export.linker_names = match pcln.magic() {
                unstrip::pclntab::MAGIC_1_20 => export::LinkerNames::Go120,
                _ if !pcln.magic_is_official() => export::LinkerNames::Go120,
                _ => export::LinkerNames::Legacy,
            };
            export::write(&mut out, target, &export)?;
        }
        plain => {
            write_function_list(
                &mut out,
                &bin,
                &pcln,
                &functions,
                plain.as_plain().unwrap(),
                Some(&itab_thunks),
                signatures.as_ref(),
            )?;
        }
    }
    out.flush()?;
    Ok(())
}

/// `--own`: the program's own code, by the build info.
struct OwnFilter {
    index: unstrip::origin::OriginIndex,
    garbled: bool,
}

impl OwnFilter {
    /// Says on stderr how many `what` were left out because the build info
    /// does not place them, and why.
    fn note_undecided(&self, undecided: usize, what: &str) {
        if undecided == 0 {
            return;
        }
        let why = match (self.garbled, self.index.basis()) {
            (true, _) => {
                "the binary looks garbled, and a hashed package path can be the program's or a \
                 dependency's"
            }
            (false, unstrip::origin::Basis::MainPackageOnly) => {
                "the build info names no main module, so only package main is known to be the \
                 program's own"
            }
            _ => "their packages are under no module the build info lists",
        };
        eprintln!(
            "unstrip: --own left out {undecided} {what} whose origin cannot be decided: {why}"
        );
    }

    /// The entries of the types that are the program's own; stderr counts the
    /// undecided ones.
    fn own_types(&self, all: &[types::Type]) -> std::collections::HashSet<u64> {
        let by_addr: std::collections::HashMap<u64, &types::Type> =
            all.iter().map(|t| (t.addr, t)).collect();
        let mut own = std::collections::HashSet::new();
        let mut undecided = 0usize;
        for t in all {
            match self.index.of_type(t, &by_addr) {
                unstrip::origin::Origin::Own => {
                    own.insert(t.addr);
                }
                unstrip::origin::Origin::Undecided => undecided += 1,
                _ => (),
            }
        }
        self.note_undecided(undecided, "types");
        own
    }

    /// Keeps the functions that are the program's own; stderr counts the
    /// undecided ones.
    fn retain_functions(&self, functions: &mut Vec<unstrip::Function>) {
        let mut undecided = 0usize;
        functions.retain(|f| match self.index.of_symbol(&f.name) {
            unstrip::origin::Origin::Own => true,
            unstrip::origin::Origin::Undecided => {
                undecided += 1;
                false
            }
            _ => false,
        });
        self.note_undecided(undecided, "functions");
    }

    /// Keeps the literals a function of the program's own uses; stderr counts
    /// those used only by functions whose origin is undecided.
    fn retain_literals(&self, literals: &mut Vec<unstrip::strings::Literal>) {
        let mut undecided = 0usize;
        literals.retain(|l| {
            let origins: Vec<unstrip::origin::Origin> = l
                .uses
                .iter()
                .filter_map(|u| u.function.as_deref())
                .map(|name| self.index.of_symbol(name))
                .collect();
            if origins.contains(&unstrip::origin::Origin::Own) {
                return true;
            }
            if origins.contains(&unstrip::origin::Origin::Undecided) {
                undecided += 1;
            }
            false
        });
        self.note_undecided(undecided, "literals");
    }
}

/// The `image` object of every JSON document, set once the program is read:
/// None when it is the input file itself.
static IMAGE: std::sync::OnceLock<Option<serde_json::Value>> = std::sync::OnceLock::new();

fn image_json() -> Option<&'static serde_json::Value> {
    IMAGE.get().and_then(Option::as_ref)
}

/// Writes a JSON document whose body is an object: `schema_version` first,
/// then the body's own fields.
fn write_json<W: Write, T: serde::Serialize + ?Sized>(w: &mut W, body: &T) -> io::Result<()> {
    #[derive(serde::Serialize)]
    struct Document<'a, T: ?Sized> {
        schema_version: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        image: Option<&'a serde_json::Value>,
        #[serde(flatten)]
        body: &'a T,
    }
    let document = Document {
        schema_version: unstrip::output::SCHEMA_VERSION,
        image: image_json(),
        body,
    };
    serde_json::to_writer_pretty(&mut *w, &document)?;
    writeln!(w)
}

/// Writes a JSON document whose body is a list or a map keyed by data (names,
/// say), so it sits under `key`, next to `schema_version`.
fn write_json_list<W: Write, T: serde::Serialize + ?Sized>(
    w: &mut W,
    key: &'static str,
    body: &T,
) -> io::Result<()> {
    struct Document<'a, T: ?Sized> {
        key: &'static str,
        body: &'a T,
    }
    impl<T: serde::Serialize + ?Sized> serde::Serialize for Document<'_, T> {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeMap;
            let mut map = s.serialize_map(None)?;
            map.serialize_entry("schema_version", &unstrip::output::SCHEMA_VERSION)?;
            if let Some(image) = image_json() {
                map.serialize_entry("image", image)?;
            }
            map.serialize_entry(self.key, self.body)?;
            map.end()
        }
    }
    serde_json::to_writer_pretty(&mut *w, &Document { key, body })?;
    writeln!(w)
}

/// Whether `err` is a write to a pipe whose reader has closed it, directly or
/// inside a JSON serializer's error. Windows reports it as ERROR_NO_DATA
/// ("The pipe is being closed"), which the standard library maps to
/// `BrokenPipe` like EPIPE.
fn is_broken_pipe(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut source = Some(err);
    while let Some(err) = source {
        if let Some(io) = err.downcast_ref::<io::Error>() {
            if io.kind() == io::ErrorKind::BrokenPipe {
                return true;
            }
            // An error wrapped with `io::Error::other` is its payload, not
            // its source.
            if let Some(inner) = io.get_ref() {
                if is_broken_pipe(inner) {
                    return true;
                }
            }
        }
        if let Some(json) = err.downcast_ref::<serde_json::Error>() {
            if json.io_error_kind() == Some(io::ErrorKind::BrokenPipe) {
                return true;
            }
        }
        source = err.source();
    }
    false
}

/// Fire a one-line stderr warning when the garble assessment, the one
/// `--detect-garble` prints, is `Garbled`. Gated behind `--no-garble-warning`.
fn maybe_warn_garbled(assessment: &unstrip::garble::GarbleAssessment, suppressed: bool) {
    if suppressed {
        return;
    }
    if assessment.is_garbled() && assessment.confidence >= 0.75 {
        eprintln!(
            "warning: this binary appears to be obfuscated with garble \
             (confidence {:.2}); reported symbols and build metadata are \
             not authoritative",
            assessment.confidence
        );
    }
}

/// The error for a file that gave no Go metadata, with the probe's reason in
/// it. `--info` also prints the reason and what the probe saw on stdout, in
/// the format asked for, and `--format goresym` prints GoReSym's
/// `{"error": ...}` object.
fn unreadable<W: Write>(
    out: &mut W,
    args: &Args,
    bytes: &[u8],
    err: unstrip::Error,
) -> Box<dyn std::error::Error> {
    let why = unstrip::triage::diagnose(bytes, &err);
    let detail = match &why {
        Some(why) => why.detail.clone(),
        None => err.to_string(),
    };
    let res = match (&why, args.info, args.format) {
        (Some(why), true, OutFormat::Json) => write_json(out, why),
        (Some(why), true, _) => write_unreadable(out, why),
        (_, false, OutFormat::Goresym) => {
            let error = serde_json::json!({ "error": format!("Failed to parse file: {detail}") });
            writeln!(out, "{error}")
        }
        _ => Ok(()),
    };
    if let Err(e) = res.and_then(|()| out.flush()) {
        return Box::new(e);
    }
    match why {
        Some(_) => detail.into(),
        None => Box::new(err),
    }
}

fn write_unreadable<W: Write>(w: &mut W, why: &unstrip::triage::Unreadable) -> io::Result<()> {
    writeln!(w, "go metadata:   none")?;
    writeln!(w, "reason:        {}", why.detail)?;
    let container = match (&why.container, &why.arch) {
        (Some(container), Some(arch)) => format!("{container} ({arch})"),
        _ => "(not recognised)".to_string(),
    };
    writeln!(w, "container:     {container}")?;
    writeln!(
        w,
        "file:          {} bytes, entropy {:.2} bits/byte",
        why.file_size, why.file_entropy
    )
}

/// Build a PC -> signature map for the whole binary: the methods the type
/// and itab tables give (when moduledata reads), then the standard library
/// functions the table lists ([`stdlib_signatures`]). Best-effort: a part
/// that does not read adds nothing. Callers should pre-check
/// `args.no_signatures` and skip this call entirely when the operator opted
/// out.
///
/// Uses `Mode::Full` for type recovery rather than `Mode::Focused`. The
/// focused walk follows typelinks and child references, which misses
/// types whose `_type` record was emitted into the typeinfo region but
/// not registered in `typelinks` (a real population in real binaries).
/// The linear scan in `Full` mode finds those extras and unlocks their
/// uncommon-table methods.
///
/// Note: there is a fundamental ceiling here. Go's linker omits the
/// `_type` record entirely for a struct that no runtime path needs
/// (never stored as `any`, never reflected on, never used as an
/// interface value). Methods on such types appear in pclntab (so the
/// function listing names them) but have no `_type.uncommon().methods`
/// entry, so outside the standard library their signatures are
/// unrecoverable from a stripped binary without DWARF.
fn compute_signatures(
    bin: &GoBinary,
    md: Option<&ModuleData>,
    functions: &[unstrip::Function],
) -> std::collections::HashMap<u64, FunctionSignature> {
    let reflection = match md {
        Some(md) => {
            let (methods, mut cache, _) = recover_methods(bin, md);
            unstrip::funcsig::signatures_by_pc(&methods, &mut cache)
        }
        None => std::collections::HashMap::new(),
    };
    join_stdlib_signatures(bin, functions, reflection)
}

/// The method-table signatures joined with the standard library table's.
#[cfg(feature = "stdlib-signatures")]
fn join_stdlib_signatures(
    bin: &GoBinary,
    functions: &[unstrip::Function],
    reflection: std::collections::HashMap<u64, String>,
) -> std::collections::HashMap<u64, FunctionSignature> {
    unstrip::funcsig::with_sources(reflection, &stdlib_signatures(bin, functions))
}

/// Built without the `stdlib-signatures` feature: the method tables only.
#[cfg(not(feature = "stdlib-signatures"))]
fn join_stdlib_signatures(
    _bin: &GoBinary,
    _functions: &[unstrip::Function],
    reflection: std::collections::HashMap<u64, String>,
) -> std::collections::HashMap<u64, FunctionSignature> {
    unstrip::funcsig::from_reflection(reflection)
}

/// The standard library table's declarations for the functions it lists, at
/// the release the build info records. Empty when the build info does not
/// read or names a release before go1.15.
#[cfg(feature = "stdlib-signatures")]
fn stdlib_signatures(
    bin: &GoBinary,
    functions: &[unstrip::Function],
) -> std::collections::HashMap<u64, stdsigs::Signature> {
    let Some(context) = stdsigs::context(bin, functions) else {
        return std::collections::HashMap::new();
    };
    // The script exporters read the table twice; say it once.
    static NOTED: std::sync::Once = std::sync::Once::new();
    if context.newer_than_table {
        NOTED.call_once(|| {
            eprintln!(
                "unstrip: {} is newer than the standard library table (up to {}): only exported \
             functions and methods outside internal packages, whose signatures the Go 1 \
             compatibility promise keeps, get a table signature",
                context.go_version,
                context.release.name()
            )
        });
    }
    stdsigs::by_pc(functions, &context)
}

/// The signature as the text outputs append it to a name: a standard
/// library one is followed by `  (stdlib go1.N.0)`.
fn signature_suffix(signature: &FunctionSignature) -> String {
    match signature.source {
        SignatureSource::Stdlib(release) => format!("{}  (stdlib {release})", signature.text),
        _ => signature.text.clone(),
    }
}

/// `signature_source` and `signature_release` for the JSON outputs.
fn signature_source(
    signature: Option<&FunctionSignature>,
) -> (Option<&'static str>, Option<&'static str>) {
    match signature.map(|s| s.source) {
        Some(SignatureSource::Stdlib(release)) => (Some("stdlib"), Some(release)),
        Some(_) => (Some("reflection"), None),
        None => (None, None),
    }
}

/// Every method from the type and itab tables, a type cache seeded with
/// the types they came from, and those types.
fn recover_methods<'a>(
    bin: &'a GoBinary,
    md: &'a ModuleData,
) -> (
    Vec<unstrip::funcsig::RecoveredMethod>,
    unstrip::funcsig::TypeCache<'a>,
    Vec<types::Type>,
) {
    let recovered_types = types::recover_with_mode(bin, md, types::Mode::Full).unwrap_or_default();
    let recovered_itabs = itabs::recover_all(bin, md).unwrap_or_default();
    let from_types = unstrip::funcsig::recover_methods_from_types(bin, md, &recovered_types);
    let from_itabs =
        unstrip::funcsig::recover_methods_from_itabs(&recovered_types, &recovered_itabs);
    let merged = unstrip::funcsig::merge_methods(from_types, from_itabs);
    let mut cache = unstrip::funcsig::TypeCache::new(bin, md);
    cache.seed_from(&recovered_types);
    (merged, cache, recovered_types)
}

/// Typed prototypes for the RE-tool scripts, and the types the scripts
/// declare: the linked ones plus every type a prototype refers to, which
/// typelinks does not always reach. Methods take theirs from the binary's
/// method tables; standard library functions the table lists, where the
/// binary has every type they name, from the table.
fn compute_prototypes(
    bin: &GoBinary,
    md: &ModuleData,
    functions: &[unstrip::Function],
) -> (
    std::collections::HashMap<u64, unstrip::funcsig::Prototype>,
    Vec<types::Type>,
) {
    let (methods, mut cache, recovered_types) = recover_methods(bin, md);
    let mut prototypes = unstrip::funcsig::prototypes_by_pc(&methods, &mut cache);
    add_stdlib_prototypes(bin, functions, &recovered_types, &mut prototypes);
    let roots: Vec<u64> = prototypes
        .values()
        .flat_map(|p| {
            let args = p.params.iter().chain(&p.results).copied();
            p.receiver.type_addr().into_iter().chain(args)
        })
        .collect();
    let types =
        types::recover_with_roots(bin, md, types::Mode::Focused, &roots).unwrap_or_default();
    (prototypes, types)
}

/// Adds the standard library table's prototypes for the PCs the method
/// tables gave none.
#[cfg(feature = "stdlib-signatures")]
fn add_stdlib_prototypes(
    bin: &GoBinary,
    functions: &[unstrip::Function],
    types: &[types::Type],
    prototypes: &mut std::collections::HashMap<u64, unstrip::funcsig::Prototype>,
) {
    let stdlib = stdlib_signatures(bin, functions);
    for (pc, prototype) in unstrip::funcsig::stdlib_prototypes(functions, &stdlib, types) {
        prototypes.entry(pc).or_insert(prototype);
    }
}

/// Built without the `stdlib-signatures` feature: nothing to add.
#[cfg(not(feature = "stdlib-signatures"))]
fn add_stdlib_prototypes(
    _bin: &GoBinary,
    _functions: &[unstrip::Function],
    _types: &[types::Type],
    _prototypes: &mut std::collections::HashMap<u64, unstrip::funcsig::Prototype>,
) {
}

/// The convention the binary's Go code was compiled for. amd64 moved to
/// registers in Go 1.17, which shares its pclntab magic with 1.16, so that
/// pair needs the buildinfo version. A garbled binary's rewritten magic
/// says nothing.
fn export_abi(bin: &GoBinary, pcln: &Pclntab<'_>) -> export::Abi {
    use unstrip::gobin::Arch;
    use unstrip::pclntab::{MAGIC_1_16, MAGIC_1_18, MAGIC_1_2, MAGIC_1_20};
    match bin.arch {
        Arch::X86 => export::Abi::Stack,
        Arch::X86_64 if !pcln.magic_is_official() => export::Abi::Unknown,
        Arch::X86_64 => match pcln.magic() {
            MAGIC_1_18 | MAGIC_1_20 => export::Abi::Amd64Register,
            MAGIC_1_2 => export::Abi::Stack,
            MAGIC_1_16 => {
                let version = BuildInfo::parse(bin).ok().map(|b| b.go_version);
                match version.as_deref() {
                    Some(v) if v.starts_with("go1.16") => export::Abi::Stack,
                    Some(v) if v.starts_with("go1.17") => export::Abi::Amd64Register,
                    _ => export::Abi::Unknown,
                }
            }
            _ => export::Abi::Unknown,
        },
        _ => export::Abi::Unknown,
    }
}

/// A number given to `flag`, hexadecimal with a `0x` prefix or decimal.
fn parse_number(flag: &str, text: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let trimmed = text.trim();
    let parsed = match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => trimmed.parse(),
    };
    parsed
        .map_err(|e| format!("{flag} takes a number such as 0x140000000, not {text:?}: {e}").into())
}

fn is_minidump(path: &std::path::Path) -> bool {
    let mut head = [0u8; 4];
    std::fs::File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head))
        .is_ok_and(|()| unstrip::gobin::minidump::is_minidump(&head))
}

fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// One row of `--images`.
#[derive(serde::Serialize)]
struct ImageRow {
    index: usize,
    /// `file` (the input itself), `embedded` or `module` (a minidump's).
    kind: &'static str,
    offset: Option<usize>,
    base: Option<u64>,
    len: u64,
    module: Option<String>,
    container: Option<&'static str>,
    goos: Option<String>,
    goarch: Option<String>,
    go_version: Option<String>,
    /// Whether the image reads as a Go program. False on row 0 when the file
    /// has no Go metadata of its own.
    go: bool,
}

fn image_row(index: usize, kind: &'static str, bin: Option<&GoBinary>) -> ImageRow {
    let triage = bin.and_then(|bin| {
        let pcln = Pclntab::parse(bin).ok()?;
        let funcs = pcln.functions().unwrap_or_default();
        Some(unstrip::triage::triage(bin, &pcln, &funcs))
    });
    ImageRow {
        index,
        kind,
        offset: None,
        base: None,
        len: bin.map_or(0, |bin| bin.bytes.len() as u64),
        module: None,
        container: bin.map(|bin| bin.container.as_str()),
        goos: triage.as_ref().and_then(|t| t.goos.clone()),
        goarch: triage.as_ref().and_then(|t| t.goarch.clone()),
        go_version: triage.as_ref().and_then(|t| t.go_version.clone()),
        go: triage.is_some(),
    }
}

/// `--images`: the file itself and the Go programs it carries, or a
/// minidump's modules that hold a Go program.
fn list_images<W: Write>(
    out: &mut W,
    format: OutFormat,
    bytes: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut rows = Vec::new();
    let minidump = unstrip::gobin::minidump::is_minidump(bytes);
    if minidump {
        let dump = unstrip::gobin::minidump::Minidump::parse(bytes)?;
        for module in dump.go_modules() {
            let bin = dump.read_module(module).ok();
            let mut row = image_row(rows.len() + 1, "module", bin.as_ref());
            row.base = Some(module.base);
            row.len = module.size;
            row.module = Some(module.name.clone());
            rows.push(row);
        }
    } else {
        let own = GoBinary::parse(bytes.to_vec()).ok();
        let mut row = image_row(0, "file", own.as_ref());
        row.offset = Some(0);
        row.len = bytes.len() as u64;
        rows.push(row);
        for image in unstrip::gobin::embedded_images(bytes) {
            let bin = GoBinary::parse_embedded(bytes, image.offset).ok();
            let mut row = image_row(rows.len(), "embedded", bin.as_ref());
            row.offset = Some(image.offset);
            row.len = image.len as u64;
            rows.push(row);
        }
    }
    match format {
        OutFormat::Json => write_json_list(out, "images", &rows)?,
        OutFormat::Text => {
            let platform = |row: &ImageRow| match (&row.goos, &row.goarch) {
                (Some(goos), Some(goarch)) => format!("{goos}/{goarch}"),
                (None, Some(goarch)) => format!("?/{goarch}"),
                _ => "?".to_string(),
            };
            match minidump {
                true => writeln!(
                    out,
                    "{:<5}  {:<18}  {:>10}  {:<14}  {:<10}  module",
                    "image", "base", "size", "platform", "go"
                )?,
                false => writeln!(
                    out,
                    "{:<5}  {:<10}  {:>10}  {:<9}  {:<14}  go",
                    "image", "offset", "length", "container", "platform"
                )?,
            }
            for row in &rows {
                let version = row.go_version.as_deref().unwrap_or("?");
                match (minidump, row.go) {
                    (true, _) => writeln!(
                        out,
                        "{:<5}  0x{:016x}  {:>10}  {:<14}  {:<10}  {}",
                        row.index,
                        row.base.unwrap_or(0),
                        row.len,
                        platform(row),
                        version,
                        row.module.as_deref().unwrap_or("")
                    )?,
                    (false, true) => writeln!(
                        out,
                        "{:<5}  0x{:<8x}  {:>10}  {:<9}  {:<14}  {version}{}",
                        row.index,
                        row.offset.unwrap_or(0),
                        row.len,
                        row.container.unwrap_or("?"),
                        platform(row),
                        if row.kind == "file" {
                            "  (the file itself)"
                        } else {
                            ""
                        }
                    )?,
                    (false, false) => writeln!(
                        out,
                        "{:<5}  0x{:<8x}  {:>10}  {}",
                        row.index,
                        row.offset.unwrap_or(0),
                        row.len,
                        match row.kind {
                            "file" => "(the file itself: no Go metadata of its own)",
                            _ => "(its Go metadata does not read)",
                        }
                    )?,
                }
            }
        }
        f => return Err(format!("--images does not support --format {f:?}").into()),
    }
    Ok(())
}

fn parse_pc(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let trimmed = s.trim();
    let (radix, body) = if let Some(rest) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        (16, rest)
    } else {
        (10, trimmed)
    };
    let v =
        u64::from_str_radix(body, radix).map_err(|e| format!("could not parse PC '{s}': {e}"))?;
    Ok(v)
}

fn write_diff<W: Write>(
    w: &mut W,
    report: &unstrip::diff::DiffReport,
    filter: Option<&str>,
) -> io::Result<()> {
    use std::collections::BTreeMap;
    use unstrip::diff::{Confidence, Method};

    writeln!(w, "old:        {} functions", report.old_total)?;
    writeln!(w, "new:        {} functions", report.new_total)?;
    writeln!(w)?;
    writeln!(w, "identical:  {}", report.identical)?;
    writeln!(w, "moved:      {} (same name, new address)", report.moved)?;
    writeln!(w, "renamed:    {} (paired, different name)", report.renamed)?;
    writeln!(
        w,
        "ambiguous:  {} old, {} new (more than one candidate fits)",
        report.ambiguous_old, report.ambiguous_new
    )?;
    writeln!(w, "added:      {} (in new, not in old)", report.added)?;
    writeln!(w, "removed:    {} (in old, not in new)", report.removed)?;
    writeln!(w)?;

    let mut by_method: BTreeMap<Method, usize> = BTreeMap::new();
    let mut by_confidence: BTreeMap<Confidence, usize> = BTreeMap::new();
    for p in &report.pairings {
        if let Some(method) = p.method {
            *by_method.entry(method).or_insert(0) += 1;
        }
        if let Some(confidence) = p.confidence {
            *by_confidence.entry(confidence).or_insert(0) += 1;
        }
    }
    let methods: Vec<String> = by_method
        .iter()
        .map(|(m, n)| format!("{} {n}", method_label(*m)))
        .collect();
    writeln!(w, "paired by:  {}", methods.join(", "))?;
    let confidences: Vec<String> = by_confidence
        .iter()
        .rev()
        .map(|(c, n)| format!("{} {n}", confidence_label(*c)))
        .collect();
    writeln!(w, "confidence: {}", confidences.join(", "))?;
    if !report.code_compared {
        writeln!(
            w,
            "code:       not compared; paired by name and address only"
        )?;
    }

    let Some(needle) = filter else {
        return Ok(());
    };
    writeln!(w)?;
    writeln!(w, "matching filter '{needle}':")?;
    for p in &report.pairings {
        let names = [
            p.old_name.as_deref(),
            p.new_name.as_deref(),
            p.old_reflect_name.as_deref(),
            p.new_reflect_name.as_deref(),
        ];
        if names.iter().flatten().any(|n| n.contains(needle)) {
            print_pairing(w, p)?;
        }
    }
    for group in &report.ambiguous {
        let hit = group
            .old
            .iter()
            .chain(&group.new)
            .any(|f| f.name.contains(needle));
        if !hit {
            continue;
        }
        writeln!(
            w,
            "  ?  {} old, {} new ({})",
            group.old.len(),
            group.new.len(),
            method_label(group.method)
        )?;
        for f in &group.old {
            writeln!(w, "       old 0x{:x}  {}", f.addr, f.name)?;
        }
        for f in &group.new {
            writeln!(w, "       new 0x{:x}  {}", f.addr, f.name)?;
        }
    }
    Ok(())
}

fn method_label(method: unstrip::diff::Method) -> &'static str {
    use unstrip::diff::Method;
    match method {
        Method::Name => "name",
        Method::Address => "address",
        Method::ReflectedName => "reflected name",
        Method::Code => "code",
        Method::Shape => "shape",
        Method::CallGraph => "call graph",
        _ => "other",
    }
}

fn confidence_label(confidence: unstrip::diff::Confidence) -> &'static str {
    use unstrip::diff::Confidence;
    match confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
        _ => "other",
    }
}

fn print_pairing<W: Write>(w: &mut W, p: &unstrip::diff::Pairing) -> io::Result<()> {
    use unstrip::diff::MatchKind;
    let name = |name: Option<&str>, reflect: Option<&str>| match (name, reflect) {
        (Some(name), Some(reflect)) => format!("{name} [{reflect}]"),
        (Some(name), None) => name.to_string(),
        _ => "?".to_string(),
    };
    let old_name = name(p.old_name.as_deref(), p.old_reflect_name.as_deref());
    let new_name = name(p.new_name.as_deref(), p.new_reflect_name.as_deref());
    let evidence = match (p.method, p.confidence) {
        (Some(method), Some(confidence)) => format!(
            "  ({}, {})",
            method_label(method),
            confidence_label(confidence)
        ),
        _ => String::new(),
    };
    let old_addr = p.old_addr.unwrap_or(0);
    let new_addr = p.new_addr.unwrap_or(0);
    match p.kind {
        MatchKind::Identical => writeln!(w, "  =  0x{old_addr:x}  {old_name}{evidence}"),
        MatchKind::Moved => {
            writeln!(
                w,
                "  M  0x{old_addr:x} -> 0x{new_addr:x}  {old_name}{evidence}"
            )
        }
        MatchKind::Renamed => writeln!(
            w,
            "  R  0x{old_addr:x} -> 0x{new_addr:x}  {old_name}  ->  {new_name}{evidence}"
        ),
        MatchKind::Added => writeln!(w, "  +  0x{new_addr:x}  {new_name}"),
        MatchKind::Removed => writeln!(w, "  -  0x{old_addr:x}  {old_name}"),
        _ => writeln!(
            w,
            "  ?  {}",
            p.old_name
                .as_deref()
                .or(p.new_name.as_deref())
                .unwrap_or("?")
        ),
    }
}

fn write_goroutines<W: Write>(
    w: &mut W,
    all: &[&unstrip::goroutines::GoroutineSpawn],
) -> io::Result<()> {
    if all.is_empty() {
        writeln!(w, "no goroutine spawn or defer call sites found")?;
        return Ok(());
    }
    let spawner_w = all
        .iter()
        .map(|s| s.spawner.len())
        .max()
        .unwrap_or(20)
        .min(30);
    for s in all {
        let target = match (&s.target_name, s.target_addr) {
            (Some(n), Some(addr)) => match (&s.wrapped_name, s.wrapped_addr) {
                (Some(w), Some(waddr)) => format!("{n} (0x{addr:x}) calls {w} (0x{waddr:x})"),
                _ => format!("{n} (0x{addr:x})"),
            },
            (None, Some(addr)) => format!("(unnamed @ 0x{addr:x})"),
            (None, None) => {
                let reason = match s.resolution {
                    unstrip::goroutines::Resolution::NoLeaPattern => "no-lea-pattern",
                    unstrip::goroutines::Resolution::FuncvalUnmapped => "funcval-unmapped",
                    _ => "unknown",
                };
                format!("(unresolved: {reason})")
            }
            (Some(n), None) => n.clone(),
        };
        let loc = match (&s.file, s.line) {
            (Some(f), Some(l)) => format!(" {f}:{l}"),
            (Some(f), None) => format!(" {f}"),
            _ => String::new(),
        };
        writeln!(
            w,
            "0x{:016x}  {:<spawner_w$}  -> {}{}",
            s.call_site,
            s.spawner,
            target,
            loc,
            spawner_w = spawner_w,
        )?;
        // The frames at the call site, one indented line each: the function
        // holding the call, and when the call is in inlined code, the
        // functions it was inlined through.
        if let Some(location) = &s.location {
            for line in frame_lines(location, "") {
                writeln!(w, "    {line}")?;
            }
        }
    }
    Ok(())
}

/// Writes the frames at one PC. A PC outside inlined code is one line: the
/// PC, its function and its position. A PC in inlined code is a line with the
/// PC and its offset in the physical function, then a line per frame,
/// innermost first. `signature` is appended to the physical function's name.
fn write_location<W: Write>(
    w: &mut W,
    location: &unstrip::pclntab::PcLocation,
    signature: &str,
) -> io::Result<()> {
    let pc = location.pc;
    let physical = location.frames.last().and_then(|f| f.function.as_deref());
    if location.frames.len() == 1 {
        let f = &location.frames[0];
        let position = position_text(f);
        writeln!(
            w,
            "0x{pc:016x}  {}{signature}  {position}",
            physical.unwrap_or("")
        )?;
    } else {
        let offset = pc - location.entry;
        writeln!(w, "0x{pc:016x}  {}+0x{offset:x}", physical.unwrap_or(""))?;
        for line in frame_lines(location, signature) {
            writeln!(w, "{line}")?;
        }
    }
    if location.inlining == unstrip::pclntab::Inlining::Unread {
        writeln!(
            w,
            "  (inline tree not read: frames inlined at this PC, if any, are not listed)"
        )?;
    }
    Ok(())
}

/// One `(inlined)` or `(physical)` line per frame, innermost first.
fn frame_lines(location: &unstrip::pclntab::PcLocation, signature: &str) -> Vec<String> {
    let last = location.frames.len().saturating_sub(1);
    let mut lines = Vec::with_capacity(location.frames.len());
    for (i, f) in location.frames.iter().enumerate() {
        let position = position_text(f);
        let line = if i == last {
            let name = f.function.as_deref().unwrap_or("");
            format!("(physical) {name}{signature}  {position}")
        } else {
            let name = match &f.function {
                Some(name) => name.clone(),
                None => format!("inlined@{i}"),
            };
            format!("(inlined)  {name}  {position}")
        };
        lines.push(line);
    }
    lines
}

fn position_text(frame: &unstrip::pclntab::PcFrame) -> String {
    let file = frame.file.as_deref().unwrap_or("?");
    match frame.line {
        Some(line) => format!("{file}:{line}"),
        None => format!("{file}:?"),
    }
}

const NO_FUNCTION: &str = "no function covers this PC";

/// One `--addr` or `--addr-file` answer in JSON: the PC's location, with the
/// physical function's signature when one is known, or why there is none.
#[derive(serde::Serialize)]
#[serde(untagged)]
enum AddrEntry<'a> {
    Found {
        #[serde(flatten)]
        location: unstrip::pclntab::PcLocation,
        #[serde(skip_serializing_if = "Option::is_none")]
        signature: Option<&'a str>,
        /// `reflection` or `stdlib`.
        #[serde(skip_serializing_if = "Option::is_none")]
        signature_source: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        signature_release: Option<&'static str>,
    },
    Missing {
        pc: u64,
        error: &'static str,
    },
    Unparsed {
        line: usize,
        error: String,
    },
}

fn write_itabs<W: Write>(
    w: &mut W,
    all: &[unstrip::Itab],
    // None: no annotation. Some(None): no scanner for the architecture.
    reachable: Option<Option<&std::collections::HashSet<u64>>>,
) -> io::Result<()> {
    let iw = all
        .iter()
        .map(|i| i.interface_name.len())
        .max()
        .unwrap_or(20)
        .min(60);
    let cw = all
        .iter()
        .map(|i| i.concrete_name.len())
        .max()
        .unwrap_or(20)
        .min(60);
    for it in all {
        let mut markers = String::new();
        if it.incomplete {
            markers.push_str("  [INCOMPLETE]");
        }
        match reachable {
            Some(Some(set)) if set.contains(&it.addr) => markers.push_str("  (reachable)"),
            Some(Some(_)) => markers.push_str("  (unreachable)"),
            Some(None) => markers.push_str("  (reachability unknown)"),
            None => (),
        }
        writeln!(
            w,
            "0x{:016x}  {:<iw$}  =>  {:<cw$}{}",
            it.addr,
            it.interface_name,
            it.concrete_name,
            markers,
            iw = iw,
            cw = cw,
        )?;
        for m in &it.methods {
            let pruned = if m.pruned {
                "  (pruned: runtime.unreachableMethod)"
            } else {
                ""
            };
            writeln!(
                w,
                "    .{}() -> 0x{:x}{pruned}",
                m.interface_method, m.concrete_fn
            )?;
        }
    }
    Ok(())
}

fn write_types<W: Write>(
    w: &mut W,
    shown: &[&types::Type],
    names: &types::TypeNames<'_>,
) -> io::Result<()> {
    for t in shown {
        writeln!(
            w,
            "0x{:016x}  {:<9}  size={:<6}  {}",
            t.addr,
            t.kind.as_str(),
            t.size,
            names.name(t.addr),
        )?;
        match &t.kind_data {
            types::KindData::Struct { fields } => {
                for f in fields {
                    writeln!(w, "    +{:04x}  {}", f.offset, names.field(f))?;
                }
            }
            types::KindData::Interface { methods } => {
                for m in methods {
                    writeln!(w, "    {}{}", m.name, names.signature(m.typ))?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn write_buildinfo<W: Write>(w: &mut W, info: &BuildInfo) -> io::Result<()> {
    writeln!(w, "go version:    {}", info.go_version)?;
    if let Some(p) = &info.path {
        writeln!(w, "path:          {p}")?;
    }
    if let Some(m) = &info.main {
        let ver = if m.version.is_empty() {
            "(devel)"
        } else {
            &m.version
        };
        writeln!(w, "main module:   {}  {}", m.path, ver)?;
    }
    if !info.deps.is_empty() {
        writeln!(w)?;
        writeln!(w, "dependencies ({})", info.deps.len())?;
        let max_path = info
            .deps
            .iter()
            .map(|m| m.path.len())
            .max()
            .unwrap_or(0)
            .min(60);
        for m in &info.deps {
            writeln!(w, "  {:<path_w$}  {}", m.path, m.version, path_w = max_path)?;
        }
    }
    if !info.replaces.is_empty() {
        writeln!(w)?;
        writeln!(w, "replacements ({})", info.replaces.len())?;
        for r in &info.replaces {
            writeln!(
                w,
                "  {} {}  =>  {} {}",
                r.from.path, r.from.version, r.to.path, r.to.version
            )?;
        }
    }
    if !info.settings.is_empty() {
        writeln!(w)?;
        writeln!(w, "build settings")?;
        let max_key = info
            .settings
            .iter()
            .map(|s| s.key.len())
            .max()
            .unwrap_or(0)
            .min(30);
        for s in &info.settings {
            writeln!(w, "  {:<k$}  {}", s.key, s.value, k = max_key)?;
        }
    }
    Ok(())
}

/// One literal per line, then one indented line per use and per static
/// header: `0x<addr>  <len>  "<text>"`, `  <pc>  <function>  <site>`,
/// `  <addr>  <section>  header`.
fn write_literals(out: &mut impl Write, literals: &[unstrip::strings::Literal]) -> io::Result<()> {
    for l in literals {
        let shown = match (&l.text, &l.hex) {
            (Some(text), _) => format!("{text:?}"),
            (None, Some(hex)) => format!("hex:{hex}"),
            (None, None) => String::new(),
        };
        let origin = match l.origin {
            unstrip::strings::Origin::BuildInfo => "  [buildinfo]",
            _ => "",
        };
        writeln!(out, "0x{:016x}  {:>6}  {shown}{origin}", l.addr, l.len)?;
        for u in &l.uses {
            let site = match u.site {
                unstrip::strings::Site::Registers => "registers",
                unstrip::strings::Site::Store => "store",
                unstrip::strings::Site::Header => "header",
                _ => "use",
            };
            let function = match &u.function {
                Some(name) => format!("{name}+0x{:x}", u.pc - u.function_addr),
                None => format!(
                    "func@0x{:x}+0x{:x}",
                    u.function_addr,
                    u.pc - u.function_addr
                ),
            };
            writeln!(out, "    0x{:016x}  {function}  {site}", u.pc)?;
        }
        for h in &l.headers {
            writeln!(out, "    0x{:016x}  {}  static header", h.addr, h.section)?;
        }
    }
    Ok(())
}

/// The direct hits by category, then the linked ones on one line.
fn write_capabilities(
    out: &mut impl Write,
    report: &unstrip::capabilities::CapabilityReport,
) -> std::io::Result<()> {
    let mut by_category: std::collections::BTreeMap<&str, Vec<&unstrip::capabilities::Capability>> =
        std::collections::BTreeMap::new();
    for c in report.direct() {
        by_category.entry(c.category.as_str()).or_default().push(c);
    }
    if by_category.is_empty() {
        writeln!(out, "no capabilities matched.")?;
    }
    for (category, items) in by_category {
        writeln!(out, "[{category}]")?;
        for c in items {
            let mut ids = c.attack.clone();
            ids.extend(c.mbc.iter().cloned());
            match ids.is_empty() {
                true => writeln!(out, "  {} [{}]", c.name, c.rule_id)?,
                false => writeln!(out, "  {} [{}] {}", c.name, c.rule_id, ids.join(" "))?,
            }
            for e in c.evidence.iter().take(3) {
                writeln!(out, "      {e}")?;
            }
        }
    }
    let linked: Vec<&str> = report.linked().map(|c| c.rule_id.as_str()).collect();
    if !linked.is_empty() {
        writeln!(
            out,
            "linked through the standard library only: {}",
            linked.join(", ")
        )?;
    }
    Ok(())
}

/// What --caps could not look at, on stderr: rule blocks that need relift,
/// and how little survives garble.
fn note_capability_limits(
    facts: &unstrip::capabilities::Facts,
    report: &unstrip::capabilities::CapabilityReport,
) {
    if facts.garbled {
        eprintln!(
            "note: garbled build: function and package names and the module list are hashed \
             or gone, so the rules match on method sets, string literals and standard \
             library names only; relift reads more of such a build"
        );
    }
    if !report.unevaluated.is_empty() {
        let names: Vec<String> = report
            .unevaluated
            .iter()
            .map(|u| {
                let blocks: Vec<String> = u.blocks.iter().map(|b| b.to_string()).collect();
                format!("{} (match {})", u.rule_id, blocks.join(", "))
            })
            .collect();
        let count: usize = report.unevaluated.iter().map(|u| u.blocks.len()).sum();
        let blocks = if count == 1 { "block" } else { "blocks" };
        eprintln!(
            "note: {count} rule {blocks} read facts only relift has and went unevaluated: {}",
            names.join(", ")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_show_value_hides_only_compiler_wrappers() {
        // methodset.go declares Show on *Box and on eight value types; the
        // compiler adds a (*T).Show wrapper for each value type.
        for suffix in ["117", "118", "120", "122", "124", "126"] {
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join(format!("testdata/methodset.go{suffix}.stripped"));
            let Ok(bin) = GoBinary::open(&path) else {
                eprintln!("skipping: {} not built", path.display());
                continue;
            };
            let pcln = Pclntab::parse(&bin).unwrap();
            let wrappers = pointer_wrappers(&pcln);
            let funcs = pcln.functions().unwrap();
            let addr = |name: &str| funcs.iter().find(|f| f.name == name).unwrap().address;
            let declared = addr("main.(*Box).Show");
            let generated = addr("main.(*Handler).Show");
            assert!(
                !wrappers.contains(&declared),
                "go{suffix}: *Box declares Show"
            );
            assert!(
                wrappers.contains(&generated),
                "go{suffix}: *Handler's Show is generated"
            );
            assert!(MethodShow::Value.keeps(wrappers.contains(&declared)));
            assert!(!MethodShow::Value.keeps(wrappers.contains(&generated)));
            assert!(MethodShow::Pointer.keeps(wrappers.contains(&generated)));
            assert!(MethodShow::Both.keeps(wrappers.contains(&generated)));
            assert!(
                MethodShow::Value.keeps(wrappers.contains(&addr("main.main"))),
                "go{suffix}: free functions stay"
            );
        }
    }
}

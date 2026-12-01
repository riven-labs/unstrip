# Using unstrip as a Rust library

Everything the command prints comes from the `unstrip` crate, and each mode has a library call. This page covers the entry points; the full API is on [docs.rs](https://docs.rs/unstrip). It describes the development tree, which becomes the next release: crates.io and docs.rs have 2.0.0 for now.

```toml
[dependencies]
unstrip = "2"
```

The default `stdlib-signatures` feature pulls in [`unstrip-stdlib`](../unstrip-stdlib), the standard library signature table (Apache-2.0 only). `default-features = false` leaves it out.

Calls that read the binary return `unstrip::Result`, and a malformed binary is reported as an `Error`; see [ARCHITECTURE.md](./ARCHITECTURE.md#untrusted-input).

## Open a binary

```rust
use unstrip::gobin::GoBinary;
use unstrip::moduledata::ModuleData;
use unstrip::pclntab::Pclntab;

let bin = GoBinary::open("beacon")?;
let md = ModuleData::locate(&bin)?;
let pcln = Pclntab::parse(&bin)?.with_gofunc(md.gofunc);

for f in pcln.functions()? {
    if f.name.starts_with("main.") {
        println!("{:#x}  {}  {}", f.address, f.name, f.file.as_deref().unwrap_or("?"));
    }
}

let types = unstrip::types::recover_all(&bin, &md)?;
let itabs = unstrip::itabs::recover_all(&bin, &md)?;
println!("{} types, {} itabs", types.len(), itabs.len());
```

`GoBinary::parse` takes the bytes instead of a path. `with_gofunc` hands the pclntab the moduledata's `gofunc` address, which the funcdata readers (the inline tree among them) need on Go 1.18 and later. `ModuleData::locate_all` follows `runtime.firstmoduledata.next` for every module in the chain; on disk a binary almost always has one. On `testdata/beacon` the last line prints `2921 types, 276 itabs`.

`GoBinary::parse` reads the bytes as the container they are. When a file is a dropper, installer or other container whose only pclntab belongs to a Go program carried as data, it fails with `Error::EmbeddedGoImage`, which gives the carried program's file offset, its length when its header is intact, and its GOOS/GOARCH; a file with no container at offset 0, such as a Go program with bytes written in front of it, fails with the container error.

## Programs inside a file, and memory images

`GoBinary::load` and `GoBinary::open_with` read what the command line reads (see [Input](./USAGE.md#input)): a Go program the file carries with its own header, a module dumped from memory, a minidump's Go module. `Select` picks one; its default reads the one the input holds.

```rust
use unstrip::gobin::{GoBinary, Select, Source};

let bin = GoBinary::open_with("dropper.bin", &Select::default())?;
match &bin.source {
    Source::File => println!("the file itself"),
    Source::Embedded { offset, len } => println!("{len} bytes at file offset {offset:#x}"),
    Source::Mapped(mapped) => println!("memory mapped at {:#x}", mapped.base),
    _ => {}
}

// The second Go program the file carries, and a dump mapped at a known base.
let second = GoBinary::open_with("installer.bin", &Select { image: Some(2), ..Default::default() })?;
let dumped = GoBinary::parse_mapped(std::fs::read("module.mem")?, Some(0x7ff6_1234_0000))?;
```

`gobin::embedded_images` lists the programs a file carries (`EmbeddedImage`: offset, length, container, architecture, GOOS and GOARCH), and `GoBinary::parse_embedded` reads the one at a file offset. A file with no Go metadata of its own that carries several fails `load` with `Error::SeveralGoImages`, which lists them. `GoBinary::parse_mapped` reads a memory image; with `None` the base is read from the moduledata's pointer to the pclntab, and `Mapped::base_from` says where it came from. `gobin::minidump::Minidump` reads a minidump's module list and memory: `go_modules` lists the modules whose memory holds a Go pclntab, `module_image` gives a module's mapped bytes, and `read_module` reads it. A selection that names nothing, or a memory image that does not read, fails with `Error::Image` or `Error::Mapped`, whose text says why and what to try.

Every address a memory image gives is a runtime address, and file offsets (`pclntab_offset`, a section's `file_offset`) count from the start of `bin.bytes`: the program read, or the image's first byte. `output::image_json` and `output::image_line` give the JSON object and the phrase the command line prints.

## Frames at a PC

```rust
if let Some(location) = pcln.pc_location(pc) {
    for frame in &location.frames {
        println!("{} {:?} inlined={}", frame.function.as_deref().unwrap_or("?"), frame.line, frame.inlined);
    }
}
```

The frames come innermost first and end with the physical function, as `--addr` prints them. On `testdata/beacon` at `main.(*Beacon).Run`'s entry plus 0x40:

```
os.Hostname Some(9) inlined=true
main.(*Beacon).Run Some(81) inlined=false
```

`location.inlining` is `Inlining::Unread` when the inline tree could not be read: always on Go 1.2 to 1.15, on Go 1.18 and later without `with_gofunc`, or when a record does not decode. Then only the physical frame is listed, at the PC's own position.

## String literals

```rust
let found = unstrip::strings::literals(&bin, &pcln)?;
for literal in &found.literals {
    if literal.text.as_deref() == Some("http://127.0.0.1:9/c") {
        println!("{:#x}, {} uses", literal.addr, literal.uses.len());
    }
}
```

`Literals` also says whether the code was scanned (`code_scanned`), whether calls were read with the register ABI, and how many candidate pairs were dropped and why.

## Capabilities

```rust
use unstrip::capabilities::{Facts, HitScope, RuleSet};

let facts = Facts::from_binary(&bin)?;
let mut rules = RuleSet::builtin();
rules.load_dir(std::path::Path::new("my-rules"))?;
let report = rules.evaluate(&facts);
for hit in report.capabilities.iter().filter(|c| c.scope == HitScope::Direct) {
    println!("{} [{}] {:?}", hit.name, hit.rule_id, hit.evidence);
}
```

`Facts` holds what the rules read: function names, named types with their package and exported methods, itabs, modules, build settings, the string literals with the functions that use them, the garble verdict, and `calls`, the standard library functions and packages that code outside the standard library calls directly. Its fields are public, so a caller with its own view of a program (names recovered on a garbled build, only the code reached from `main`) builds one with `Facts::from_symbols` and sets the rest; with `calls` left None every hit counts as direct. It serializes to the JSON `--facts` prints. `capabilities::compute(&facts)` runs the built-in rules.

`RuleSet::evaluate` returns each hit with its rule's id, revision, source, ATT&CK and MBC ids, the block that held, the evidence and its `scope`, and lists under `unevaluated` the rules whose only blocks need relift's facts. `capabilities::parse` reads one rule file; each `Rule` exposes its `blocks`, and a `Block` its `all`, `any` and `none` conditions, so a tool with more facts can evaluate the conditions unstrip skips (`Condition::Winapi`, `Decoded`, `Calls`, `Data`, and `Block::scope`). The format is in [rules/FORMAT.md](../rules/FORMAT.md).

## The inlined call graph

`unstrip::inline` gives the inlined calls the compiler recorded in `FUNCDATA_InlTree`: one `Node` per physical function, one `Edge` per inlined call site the compiler kept.

```rust
use unstrip::inline::{inline_callgraph, EdgeKind};

let graph = inline_callgraph(&bin, &pcln)?;
for e in &graph.edges {
    if matches!(e.kind, EdgeKind::Inlined) {
        let caller = graph.node(e.from).unwrap();
        let callee = graph.node(e.to).unwrap();
        println!("{} -> {} @ 0x{:x}", caller.name, callee.name, e.call_site);
    }
}
```

On `testdata/inline3`:

```
main.anchor -> main.level1 @ 0x49e163
main.anchor -> main.level2 @ 0x49e16f
main.anchor -> main.level2 @ 0x49e170
main.anchor -> main.level3 @ 0x49e141
main.anchor -> main.level3 @ 0x49e145
...
```

`NodeKind::Physical` nodes are pclntab functions with their entry PC as `addr`. `NodeKind::AnonymousInline` nodes are inlined callees whose name is not in the inline tree: their `addr` is a synthetic ID with the high bit set (`Node::is_anonymous_addr`), so it cannot collide with a code address. They appear when the callee's name offset is zero, as with garble `-tiny`; the call's place in the tree is still there.

The tree is read through the 20-byte `runtime.inlinedCall` record of Go 1.16 to 1.19 and the 16-byte record Go 1.20 introduced with `startLine` (`start_line` is 0 on the older one). Garble leaves the inline tree in place, so the decoder reads garbled binaries too; the callee names come back hashed.

Only `EdgeKind::Inlined` edges are emitted. Direct calls are in `unstrip::xrefs`.

## Per-function metadata

`Pclntab` reads what the runtime keeps per function: the line table, SP deltas, any PCDATA table, the innermost inlined call at a PC, the raw `_func` fields, `FUNCDATA_ArgInfo`, open-coded defer records, stack objects, and the argument and local pointer maps. Each reader takes the `FuncEntry` that `func_entry_at` returns and follows the binary's pclntab layout (Go 1.16/1.17, 1.18/1.19, 1.20+) and pointer size.

```rust
if let Some(func) = pcln.func_entry_at(pc) {
    for span in pcln.line_table(&func) {
        println!("0x{:x}..0x{:x} {}:{}", span.pc_lo, span.pc_hi, span.file, span.line);
    }
    if let Some(leaf) = pcln.inline_leaf(&func, pc) {
        println!("inlined {} called from 0x{:x}", leaf.func_name, leaf.parent_pc);
    }
    if let Some(args) = pcln.arg_info(&func) {
        println!("{} argument components", args.len());
    }
}
```

`stack_objects`, `pointer_maps`, `open_coded_defer_info` and `is_wrapper` follow the same pattern; `parse_arg_info` and `parse_open_defer_info` decode raw record bytes. On Go 1.2 to 1.15 the line table, SP deltas, PCDATA tables and `_func` fields read, and the readers built on funcdata (the inline tree, ArgInfo, defer records, stack objects, pointer maps) return `None`: those releases use older record layouts the decoders do not read yet.

## Standard library signatures

`unstrip-stdlib` has no dependencies and can be used on its own:

```rust
use unstrip_stdlib::{lookup, release_for, Platform};

let release = release_for("go1.22.5").unwrap();
let platform = Platform { goos: Some("linux".into()), goarch: Some("amd64".into()), cgo: None };
let signature = lookup("os.Open", release, &platform).unwrap();
assert_eq!(signature.go_syntax(), "(name string) (*os.File, error)");
```

Inside unstrip, `funcsig::with_sources` merges the reflection and table signatures the listing shows, and `stdlib::signatures` re-exports the table's types.

## Other modes

| Mode | Library call |
|------|--------------|
| `--info` | `triage::triage`, and `triage::diagnose` for a file that does not read |
| `--buildinfo` | `BuildInfo::parse` |
| `--strings` | `strings::literals` |
| `--detect-garble` | `garble::assess` |
| `--reflect-names` | `garble::recover_reflect_names` |
| `--diff` | `diff::compute`, `diff::pair` |
| `--format goresym` | `goresym::document` |
| `--caps`, `--capabilities` | `capabilities::RuleSet::evaluate`, `capabilities::compute` |
| `--facts` | `capabilities::Facts::from_binary` |
| `--fingerprint` | `fingerprint::portable` (`--behavioral`: `fingerprint::compute_behavioral`) |
| `--own` | `origin::OriginIndex` (`of_symbol`, `of_package`, `of_type`), `origin::package_of`, `origin::is_std_package` |
| `--goroutines` | `goroutines::find_spawns`; `goroutines::closures` and `goroutines::closure_parent` give each closure and `go`/`defer` wrapper with the function it is written in |
| `--xrefs`, `--xref` | `xrefs::find_calls`, `callsites::find` |
| `--xref-readers`, `--xref-writers`, itab reachability | `dataxref::code_references`, `dataxref::referenced_itabs` |
| `--data-at` | `dataview::inspect` |
| `--format ida`, `ghidra`, `binja` | `export::write` |
| `--format c` | `export::write_c_header` |
| `--symbols-as` | `rewrite::write_symbols_as_elf`, `rewrite::write_symbols_as_pe` |

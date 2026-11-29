# unstrip compared to GoReSym, gore, and redress

Numeric benchmarks are deferred until we publish a reproducible test setup. This file covers categorical differences only. Every claim below is verifiable against the cited tool's repository.

If a categorical claim reads stale against the current upstream, open an issue. Upstream tools move; keeping this honest is on us.

## What each tool is, briefly

- **unstrip**. Rust CLI. Reads pclntab, moduledata, typelinks, itablinks. Targets stripped Go binaries on ELF, Mach-O, and PE.
- **[GoReSym](https://github.com/mandiant/GoReSym)**. Go CLI by Mandiant. The longest-running tool in this space; recovers function table, type metadata, build info from stripped Go binaries.
- **[gore](https://github.com/goretk/gore)**. Go library, not a CLI. Provides the analysis primitives that other tools (notably redress) consume.
- **[redress](https://github.com/goretk/redress)**. Go CLI. Built on top of `gore`. Targets the same problem space as GoReSym and unstrip.

## What unstrip does that the others do not

Sourced from each tool's README and repository as of late May 2026. Verifiable by visiting the linked repos.

**Method signatures attached to recovered symbols.** Every method whose func type the linker kept in its type's method table gets a Go-syntax signature appended to its name: `(_0 []uint8) (int, error)` for `*os.File.Write`, `() string` for `*errors.errorString.Error`, and so on. Parameter names are not in the binary (positional placeholders preserve the shape). Recovery covers every method called through an interface or reflection; another method keeps its func type only when something else in the program has the same signature. Free functions outside the standard library get none. Standard library functions, free functions included, also get the signature their Go release declares, parameter names included, from a table unstrip builds from the Go API snapshots Ghidra ships for its own Go support (Go 1.15 to 1.26, with Ghidra's patch-release diffs); on our test builds it signs 2,752 to 3,333 more standard library functions per binary (see the README). GoReSym, gore, and redress do not attach signatures to functions. Two of them do recover signatures in other forms: GoReSym emits C typedefs for function types since [PR #79](https://github.com/mandiant/GoReSym/pull/79) (merged June 2026) without applying them to function symbols, and GoReSym and redress print interface method signatures in their type listings. IDA is the exception among disassemblers: since [7.7 SP1](https://docs.hex-rays.com/release-notes/7_7sp1) its Go support applies "reflection function prototypes to methods when available".


**`--data-at <addr>` with symbolic interpretation.** Walks bytes at a data address through the recovered itab table, function table, and section map. Modes for raw bytes, qwords with symbolization, Go interface headers (resolved to concrete type with the dispatched method body address inline), slice headers, and Go string headers with quoted previews.

**`--xref-readers` and `--xref-writers <addr>`.** Scans `.text` for instructions touching a data address: RIP-relative forms on amd64, absolute operands and immediates on 386, and `ADRP` pairs on arm64. Hits are categorized as LEA, MOV-load, MOV-store, CMP, or indirect CALL/JMP, each attributed to the containing function. On Go 1.15, 1.20 and 1.26 builds for linux and windows 386 and linux arm64, every hit was a reference `go tool objdump` shows, and none of the MOV, LEA, PUSH, CMP, CALL and JMP references (on arm64, `ADRP` pairs) was missed.

**`--strings`: exact literals with the functions that use them.** Each literal is reported with its address, length and bytes only where the code or a static header pairs its pointer with its length, and each lists the instructions that use it (amd64, arm64 and 386). GoReSym master (`fa3f0577`) has `-strings`, which lists a value and a start address without the code that uses it. On our builds of `testdata/strlits.go`, a small `net/http` server and a cobra and AWS SDK program (Go 1.15, 1.20 and 1.26, linux amd64, arm64 and 386, plus garble 0.16 builds), judged against the literals the compiler emitted (`go build -a -gcflags=all=-S`): every literal unstrip printed was one of them, and 99.8% or more of GoReSym's. GoReSym printed 13 to 23% of them; unstrip printed 95 to 99% on amd64 and arm64 (42% under garble `-literals`, which replaces most literals with code). On linux and windows 386 builds of `testdata/strlits.go` and the `net/http` server (Go 1.15, 1.20 and 1.26), unstrip printed 97 to 99% of them, and every one it printed was one of them.

**Go-syntax types that tell same-named packages apart.** `--types` prints struct fields and interface methods as Go source declares them, and writes the import path where two packages share a name (`typeid/sync.Mutex` beside `sync.Mutex`; from Go 1.24, `internal/sync.Mutex` inside `sync.Mutex`). GoReSym and redress print Go-syntax types too. On our Go 1.26 windows/amd64 build of `testdata/typeid`, judged field by field against what `reflect` prints for the same program (the 43 fields of `Config`, `Item`, `Node`, `Event`, `Derived`, `Base`, `echo` and `Pair`, and the 6 methods of `Handler` and `Closer`): unstrip declares 43 fields as the source does, redress v1.2.103 (`redress types all -s`) 38 (it drops a variadic `...`, prints `chan (<-chan int)` as `chan<- chan int` and `*main.Node` as `*<nil>`, and prints two named types as their underlying type), and GoReSym master `fa3f0577` (`GoReSym -t`) 37 (it drops the direction of three channels and prints the three embedded fields as named fields). All three print the 6 interface method signatures right. Of the 4 fields whose type is the program's own `sync.Mutex`, unstrip names `typeid/sync` in all 4; GoReSym and redress print `sync.Mutex` for all 4, the same text as for the standard library's.

**GoReSym's JSON schema, for GoReSym's consumers.** `--format goresym` prints a binary in the JSON GoReSym master `fa3f0577` prints for `GoReSym -t -d -p` (with `--strings`, also `-strings`): the same field names, nesting and types, so GoReSym's IDA and Ghidra rename scripts and pipelines built on its output read it. Compared field by field with GoReSym `fa3f0577` on 31 builds of one program (Go 1.13 to 1.26, linux amd64, arm64 and 386, windows amd64) and 18 testdata fixtures (Go 1.5 to 1.26, Linux, Windows and macOS, amd64, arm64, 386 and s390x): every function had the same start, end, name and package, the build info and file list were the same, and wherever both read types (Go 1.7 and later, little-endian) the types and interfaces were the same set at the same addresses. GoReSym read neither a garble v0.18.0 build nor a Go 1.2 Windows build ("no valid pclntab found"); unstrip reads both. The fields unstrip fills differently, among them GoReSym's `chan(T)` rewrite of channel types, `Invalid` for `float64` and a zero slice capacity, are listed in [docs/USAGE.md](./docs/USAGE.md#--format-goresym). unstrip leaves out `CReconstructed`, GoReSym's C declarations, so GoReSym's IDA script names the types but imports no C types from unstrip's output.

**`--itabs` reachability annotation.** Marks each recovered itab `(reachable)` or `(unreachable)` by whether an instruction names an address inside it or a data word other than the linker's own itab list points at it (amd64, arm64 and 386; other architectures print `(reachability unknown)`). The linker drops itabs nothing refers to, so on an unmodified binary the annotation confirms each itab rather than finding dead ones.

**Inlined call stacks on `--addr`.** Walks `FUNCDATA_InlTree` and `PCDATA_InlTreeIndex` to return the full inline chain for a PC, not only the leaf function, with the line each frame is at, as `runtime.CallersFrames` reports it. Checked against `runtime.CallersFrames` in a test program built with Go 1.16 to 1.26 for Windows amd64 and 386, and against DWARF on those builds and on linux/arm64: every frame matched. unstrip also lists compiler-generated wrapper frames, such as the `gowrap` function of a `go` statement (Go 1.21+), which the runtime hides. The library call is `Pclntab::pc_location`.

**`--addr-file` batch reverse-lookup.** One pclntab parse, N PC lookups, stdin supported. Useful for resolving every PC in a crash dump in a single pass.

**Built-in Ghidra, IDA, and Binary Ninja exporters via `--format`.** Emits a script that creates functions, sets names, attaches the signature and `file:line` as comments, declares typed struct types at the recorded field offsets, and labels itabs, type descriptors and moduledata. The Ghidra script also applies method prototypes with the storage Go's ABI gives them; it is checked headless in CI. The IDA and Binary Ninja scripts are not run in those tools. `--install-plugin <ida|ghidra|binja>` drops a wrapper plugin into the user's RE-tool plugin directory.

**`--dispatch-resolver ghidra`.** Emits a Ghidra script that, when invoked at a virtual call site, prints every recovered itab whose method table contains the dereferenced slot.

**`--symbols-as elf|pe`** rewrites the binary with a synthetic ELF `.symtab`+`.strtab` or COFF symbol table so `nm`, `gdb`, `objdump --syms`, `perf`, and eBPF stack traces see the recovered names.

**`--detect-garble` with exit-code contract** (0 clean, 1 garbled, 2 indeterminate, 3 error). Useful as a CI gate.

**`--reflect-relabel`** puts back the names garble's reflection table keeps (mostly types, struct fields and the methods reflection reaches) in the function listing, `--types` and `--itabs`. It is not a degarbler: hashed function names of user code and libraries are not in that table and stay hashed. [relift](https://www.riven-labs.com/relift) does full degarbling.

**`--fingerprint --behavioral`** over the stdlib-interface implementation-count vector. A coarse clustering signal; not garble-stable, since garble renames the interfaces.

**arm64 in `--xref`.** Direct-CALL recognition on arm64 covers the BL instruction with sign-extended 26-bit offsets; indirect-itab dispatch is reported where the function builds the itab's address and calls through its slot, followed through copies, stack slots and joining paths. amd64 paths are fully covered, and on 386 every function is decoded from its entry for direct calls. Other RE tools in this list have not extended their static call-site scanners to arm64.

**Multi-module support.** `ModuleData::locate_all` walks `runtime.firstmoduledata.next` to surface every chained moduledata. On disk most binaries are single-module so the returned set is one record; the chain appears at runtime when a host loads a plugin or shared library, and the walker is ready for that case.

Single static Rust binary, no runtime dependencies.

## What the other tools do that unstrip does not

**Types from Go 1.5 and 1.6.** GoReSym's README states "pclntab parsing: >= Go 1.2" and "moduledata type parsing: >= Go 1.5". unstrip reads functions, files and lines from Go 1.2, and types and itabs from Go 1.7. Use GoReSym for the types of a Go 1.5 or 1.6 binary.

**Long history and ecosystem fit.** Mandiant has shipped GoReSym since 2022; it is the tool most existing analyst workflows already integrate with.

**Library-first design.** `gore` is a Go library that other Go programs can import directly. unstrip's library API is a Rust crate; the analogous interface is available to Rust consumers only.

**radare2 integration.** `redress` runs inside a radare2 session via r2pipe.

## Notes on commonly-asked claims

These appear in casual comparisons of these tools but need a footnote.

- "GoReSym only ships an IDA exporter." False. GoReSym's repository ships `IDAPython/`, `GhidraPython/`, and `BinjaPython/` folders. All three RE tools are supported.
- "gore supports Go 1.2+." Partially false. gore's README states versions prior to Go 1.5 are not supported; 1.5 and 1.6 are partial; 1.7+ is fully supported.
- "redress is unmaintained." As of late May 2026 redress receives automated dependency bumps to track gore. Whether feature work is active is a separate question; the project has not gone silent.
- GoReSym garble handling. GoReSym's README does not document garble detection or recovery. We do not claim either way; test it on your sample if it matters.
- Inlined-call-stack behavior on PC lookup. We have not source-read GoReSym's lookup path to verify whether it walks the inline tree. unstrip walks it; whether GoReSym does is an open question we did not investigate.

## When to reach for which

Use-case fit, not a winner-takes-all ranking. Each tool has a shape; pick the one whose shape matches your job.

**Reach for unstrip when** you want method signatures attached to recovered symbols, when you want the data-side analysis surface (`--data-at` with symbolic resolution, `--xref-readers`/`--xref-writers`, itab reachability), when you want all three RE-tool exporters from a single Rust binary, when you need the inlined call stack on a PC lookup, when you want garble-aware behavior with exit-code semantics for CI, or when batch PC resolution (`--addr-file`) matters.

**Reach for GoReSym when** you need the types of a Go 1.5 or 1.6 binary, when your workflow is already centered on the Mandiant tool, or when you want C declarations of the types (`CReconstructed`). GoReSym's `Types` list is longer than `--types` because it repeats a type each time its walk reaches one: on the builds above, its distinct types were the ones `--types` lists, at the same addresses.

**Reach for gore when** you're building another Go program that needs to parse Go binaries and you want a library, not a CLI subprocess.

**Reach for redress when** you live inside a radare2 session and want Go metadata available there directly.

## Reproducing categorical claims yourself

Each claim above can be checked in 30 seconds by visiting the cited repository's README or browsing its directory structure on GitHub:

- GoReSym: https://github.com/mandiant/GoReSym (check `IDAPython/`, `GhidraPython/`, `BinjaPython/` folders for the exporter claim; check the README for the pclntab version range)
- gore: https://github.com/goretk/gore (check the README's "Supported Go versions" section)
- redress: https://github.com/goretk/redress (check the README for the radare2 integration)
- unstrip: see the [README](./README.md) for every claim, and `--help` for the full flag surface

Numeric comparisons (recovery counts, wall-clock times, peak memory) will land when we publish the benchmark runner alongside the data.

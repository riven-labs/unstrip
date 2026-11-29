# unstrip

[![Crates.io](https://img.shields.io/crates/v/unstrip.svg)](https://crates.io/crates/unstrip)
[![CI](https://github.com/riven-labs/unstrip/actions/workflows/ci.yml/badge.svg)](https://github.com/riven-labs/unstrip/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org)
[![Go versions](https://img.shields.io/badge/go-1.2--1.27-00ADD8.svg)](https://go.dev)
[![Platforms](https://img.shields.io/badge/platforms-linux%20%7C%20macos%20%7C%20windows-lightgrey.svg)](#install)

> Recover function names, method signatures, types, and interface dispatch tables from stripped Go binaries, with inlined call stacks the leaf-only tools miss.

Stripped Go binaries still carry `pclntab`, moduledata, typelinks, and itablinks because the runtime needs them for stack traces and reflection. `unstrip` reads all of it: every function with file and line, every method with its Go-syntax signature where the linker kept the type record, standard library functions with their declared signatures from a per-release table, every type with full struct layout, every `(interface, concrete)` pair the dispatcher uses, and the module dependency tree. ELF, Mach-O, PE. amd64, arm64, and 386. Go 1.2 through 1.27 (types and itabs from Go 1.7).

## Install

```
cargo install unstrip
```

Prebuilt binaries for Linux, macOS, and Windows are on the [releases page](https://github.com/riven-labs/unstrip/releases).

## Quick start

```
unstrip ./bin                       # function names, files, lines
unstrip ./bin --info                # Go version, build ID, module, platform, garble verdict
unstrip ./bin --format ghidra > apply.py    # Python script for Ghidra Script Manager
```

`unstrip -h` prints a one-screen cheat sheet. `unstrip --help` lists every flag grouped by section. The full reference with one paragraph per flag lives in [docs/USAGE.md](./docs/USAGE.md).

## Python

```
pip install unstrip
```

The `unstrip` package on PyPI wraps the same library: open a binary, read its functions, PC locations, types, itabs, build info, `--info` triage, string literals, garble verdict and reflected names, and diff two builds, as plain objects with type hints. CPython 3.9 and newer; wheels for Linux x86_64 and aarch64, macOS arm64 and Windows x86_64.

```python
import unstrip

binary = unstrip.open("beacon")
for f in binary.functions():
    if f.name in ("main.(*Beacon).seal", "fmt.Sprintf"):
        print(f"{f.entry:#x}  {f.name}{f.signature}  ({f.signature_source})")
```

```
0x4d7520  fmt.Sprintf(format string, a ...any) string  (stdlib)
0x633800  main.(*Beacon).seal(_0 []uint8) ([]uint8, error)  (reflection)
```

[python/README.md](./python/README.md) covers the rest of the API.

## Why unstrip

Signatures attached to recovered functions. Methods get a Go-syntax signature from the binary's method tables where the linker kept the method's func type; Go keeps the parameter types but not their names, so a method reads `os.(*File).Write(_0 []uint8) (int, error)`. Standard library functions, free functions included, get the signature their Go release declares, with parameter names, from a table built from the Go API snapshots Ghidra ships (Go 1.15 to 1.26), marked `(stdlib go1.N.P)`. Free functions outside the standard library get none: the binary has no record of their signatures. Signatures show in the default listing, in `--addr` lookups, and in the Ghidra/IDA/Binja exporter comments. IDA applies reflection prototypes to methods too; GoReSym, gore, and redress do not attach signatures to functions (see [COMPARISON.md](./COMPARISON.md)).

Inlined call stacks, not only leaf functions. `--addr` returns the full inline tree from `FUNCDATA_InlTree`, so a PC that lands in inlined code resolves to the chain that led there, with file and line for every frame. On a test program with five levels of inlining, built with Go 1.16 to 1.26 for Windows amd64 and 386, every frame matched what `runtime.CallersFrames` printed for the program's own stacks (1,162 frames; unstrip also lists the `gowrap` wrapper of a `go` statement, which the runtime hides), and every frame of every PC in the program's functions matched DWARF on those builds and on linux/arm64 (144,666 frames).

Built-in Ghidra, IDA, and Binary Ninja Python exporters via `--format`, with typed C struct declarations at the recorded field offsets, labels for itabs and type descriptors, and method prototypes in Ghidra. One Rust binary emits scripts for all three RE tools; `--install-plugin <ida|ghidra|binja>` drops a wrapper plugin into the user's plugin directory.

`--data-at <addr>` interprets bytes at a data address through the recovered itab table and function table. Iface headers resolve to concrete type plus dispatched method body. Slice headers expand to ptr/len/cap with the data pointer symbolized. String headers print a quoted preview.

`--xref <symbol>` enumerates every call site targeting a function, on amd64, arm64 and 386 binaries. Direct CALL/BL coverage is solid on all three. An interface call is reported only where the code names the itab it goes through: on amd64 the `CALL [rip+itab+slot]` form, which stock Go codegen does not emit, and on arm64 a call through a slot of an itab whose address the function builds (see [Targeted xref by symbol](#targeted-xref-by-symbol)).

A 1.4 MiB static Rust binary, no runtime deps. Go 1.2 through 1.27, ELF + Mach-O + PE, amd64 + arm64 + 386, PIE + non-PIE, one tool.

## Compared to

Categorical comparison against GoReSym, gore, and redress lives in [COMPARISON.md](./COMPARISON.md). Headline: similar core function recovery; the tools differ on what they include in the type catalog, on which RE-tool integrations they ship, and on how they handle obfuscated binaries.

A short verified-only table follows. The longer differences and the "when to reach for which" guidance are in COMPARISON.md.

| Capability                              | unstrip              | GoReSym    | redress  | gore     |
|-----------------------------------------|----------------------|------------|----------|----------|
| CLI vs library                          | CLI                  | CLI        | CLI      | library  |
| Go 1.18 through 1.25                    | yes                  | yes        | yes      | yes      |
| Pre-Go-1.18                             | Go 1.2+ (types 1.7+) | Go 1.2+    | Go 1.5+  | Go 1.5+  |
| Signatures attached to functions        | yes                  | no         | no       | no       |
| Ghidra + IDA + Binja exporters          | yes                  | yes        | no       | no       |
| Inlined call stacks on PC lookup        | yes                  | unverified | no       | no       |
| `--data-at` symbolic data inspection    | yes                  | no         | no       | no       |
| `--xref` on amd64, arm64 and 386        | yes                  | n/a        | n/a      | n/a      |
| Literals with the functions using them  | amd64, arm64, 386    | no         | unverified | unverified |
| Static binary, no runtime deps          | yes (Rust)           | yes (Go)   | yes (Go) | n/a      |

## Use

```
unstrip ./samples/hello.stripped
```

Function addresses, sizes (bytes to the next function's entry), names, source files, one function per line. Methods get their Go-syntax signature from the binary's method tables, standard library functions theirs from the table, and other free functions none. From a Go 1.26 build of `testdata/featureset.go`:

```
$ unstrip ./featureset.stripped
0x0000000000453ca0      128  runtime.newproc(fn *runtime.funcval)  (stdlib go1.26.0)       runtime/proc.go
0x0000000000483ae0       32  errors.(*errorString).Error() string                          errors/errors.go
0x0000000000490280      416  os.(*File).Write(_0 []uint8) (int, error)                     os/file.go
0x00000000004a4ea0      160  main.xorCodec.Encode(_0 []uint8) []uint8                      ./featureset.go
0x00000000004a4f40       32  main.xorCodec.Name() string                                   ./featureset.go
0x00000000004a5020      608  main.run                                                      ./featureset.go
0x00000000004a55a0     1184  main.main                                                     ./featureset.go
0x00000000004a5a40      160  main.(*xorCodec).Encode(_0 []uint8) []uint8  (itab thunk)     <autogenerated>
0x000000000049c900      224  fmt.Sprintf(format string, a ...any) string  (stdlib go1.26.0)  fmt/print.go
...
```

A method's signature comes from the binary, which keeps parameter types but not names: the parameters read `_0`, `_1`, ... A standard library signature comes from the table and has the names. Which functions get one:

- **Methods that implement an interface** (`xorCodec.Encode`, `errorString.Error`, `os.File.Write` above): signatures recover reliably, from the interface's declared funcType. An `(itab thunk)` marker flags a `(*T).M` wrapper the compiler generated for a value-receiver method (file `<autogenerated>`) that an itab dispatches through.
- **Methods whose func type the linker dropped** (`(*Beacon).Run` in `testdata/beacon`): a type's method table lists all its methods, but the linker writes a method's func type only when that type is in the binary anyway. It always is for a method called through an interface or reflection; for any other method, only when something else in the program has the same signature. In a Go 1.24 build of `testdata/beacon`, `(*Beacon).seal` keeps `func([]uint8) ([]uint8, error)` because a field of `crypto/internal/fips140/ecdsa.Curve` has that type, while nothing has `func(context.Context, int) error`, so `Run` is listed bare. The binary holds no other record of its signature.
- **Free functions outside the standard library** (`main.run`, `main.main` above, `main.deriveKey` in `testdata/beacon`): none. Go records no signature for a free function, so these print bare.
- **Standard library functions** (`runtime.newproc`, `fmt.Sprintf` above): the declaration their Go release gives them, parameter names included, from the table in the [`unstrip-stdlib`](./unstrip-stdlib) crate, which the default `stdlib-signatures` feature pulls in (build with `--no-default-features` to leave it out; signatures then come from method tables only). That table is generated from the Go API snapshots in Ghidra 12.2: one per Go release from go1.15.0 to go1.26.0, plus the patch releases Ghidra has diffs for (up to go1.24.6). A binary reads the nearest release at or before its own, named in the marker. A function needs its exact name in the table, its source file in its package's directory (a body written in another package and linked under the name gets none), and one declaration on every platform the build could be for; generic functions and functions taking or returning a generic type get none. Where the binary's own method table gives a signature, that one is kept and is unmarked. `--format json` says `signature_source` (`reflection` or `stdlib`) and `signature_release`.

On builds of a test program using `net/http`, `crypto/tls`, `encoding/json`, `text/template` and `os/exec`, made with Go 1.15.15, 1.18.10, 1.20.14 and 1.22.12 for linux/amd64 and windows/386 and with Go 1.26.8 for those and linux/arm64, the table gave 2,752 to 3,333 standard library functions per build a signature where the binary's method tables give none, taking the share of standard library functions (closures and wrappers included) with a signature from 43 to 49% to 81 to 90%. Each one was compared with the DWARF of the same build unstripped (parameter and result names and types, aliases resolved): 2,516 to 3,159 per build could be compared, and all of them matched except these. Go 1.15 to 1.20 DWARF leaves out blank (`_`) parameters, which the source and the table have (14 to 16 per build). On Go 1.22.12, `runtime.(*traceStackTable).put` returns `uint64` but the table says `uint32`, and 4 or 5 functions have a parameter named differently: Ghidra's data took those from the `trace.go` and `mbitmap_noallocheaders.go` variants, not the files the default GOEXPERIMENT builds. On Go 1.26.8, which reads go1.26.0, 10 functions that Go 1.26 patch releases changed differ (`crypto/x509.matchHostnames`, `encoding/asn1.parseField` and others). Of a sample of 16 exported functions per release, the 8 or 9 with a table signature matched `go doc` from the same toolchain; the others were inlined away or kept their reflection signature.

Pass `--no-signatures` for the older shorter listing.

### Triage: version, build, platform, garble

```
$ unstrip ./triage.stripped --info
go version:    go1.26.8
build id:      8YP7hJwyc84IOIMb_O6v/O_q02UZ-fCTrUcUg5s4M/l2bgkBzvkQ7pzQzRZwXw/vytDvP0DdJq9m_Lf-awE
main module:   example.com/triage  v0.0.0-20261125185725-0a02d9dff807
platform:      linux/amd64
cgo:           CGO_ENABLED=0
vcs:           git 0a02d9dff8075a0d1c962b5614778254ed79fedf 2026-11-25T18:57:25Z
garble:        clean (confidence 1.00)

container:     ELF (amd64, little-endian)
pclntab:       0x00000000000d6d48 (658 KB)
functions:     1965
...
```

The release comes from the build info, as `go version` reads it. Go records the platform, cgo and VCS stamp from 1.18; on older builds the platform comes from the entry point's name (`_rt0_amd64_linux`) and the line says so. When the binary's been obfuscated, `--info` says so instead of pretending the symbols are real:

```
$ unstrip ./triage.garbled --info
go version:    (not detected)
build id:      (none)
platform:      linux/amd64  (from the entry point name)
garble:        garbled (confidence 1.00)
  - pclntab magic is not 0xfffffff1 / 0xfffffff0 (garble rewrites it)
  - runtime.buildVersion missing or non-standard (garble overwrites it)
...
```

garble keeps the original names of what reflection reads in a table: mostly types, struct fields and the methods reflection reaches. `--reflect-names` prints it and `--reflect-relabel` puts those names back in the function listing, `--types`, `--itabs` and `--diff`. Function names of user code and libraries are not in it and stay hashed. On a garble v0.14.2 build of `testdata/beacon` (Go 1.24.13) the types `httpTransport`, `dnsTransport` and `Beacon` and their fields came back; the method `seal`, the function `deriveKey` and the package names stayed hashed. [relift](https://www.riven-labs.com/relift) does full degarbling.

The verdict is the one `--detect-garble` gives, which adds exit-code semantics (0 clean, 1 garbled, 2 indeterminate, 3 error). A file with no Go metadata gets the reason instead of a bare error:

```
$ unstrip ./triage.upx --info
go metadata:   none
reason:        packed: UPX (`UPX!` header); the Go tables are compressed or encrypted until the file is unpacked (`upx -d` unpacks it)
container:     ELF (x86-64)
file:          663668 bytes, entropy 7.92 bits/byte
```

### GoReSym's JSON

`--format goresym` prints the binary in GoReSym's JSON schema (`GoReSym -t -d -p`, master `fa3f0577`), so scripts and pipelines written for GoReSym read it. Compared field by field with GoReSym's output on 49 builds, Go 1.5 to 1.26, it gave the same functions with the same start, end and package, the same build info and files, and, wherever both read types (Go 1.7 and later, little-endian), the same types and interfaces at the same addresses. [docs/USAGE.md](./docs/USAGE.md#--format-goresym) lists the fields unstrip fills differently.

### Module dependency tree

```
$ unstrip ./samples/myapp --buildinfo
go version:    go1.22.2
path:          example.com/myapp
main module:   example.com/myapp  v1.4.2

dependencies (12)
  github.com/spf13/cobra          v1.8.0
  github.com/aws/aws-sdk-go-v2    v1.30.5
  github.com/jmespath/go-jmespath v0.4.0
  ...

build settings
  -buildmode     exe
  GOOS           linux
  vcs            git
  vcs.revision   3f8a912...
  vcs.modified   false
```

### Types

From a stripped binary, no debug info, no SDK installed:

```
$ unstrip ./samples/myapp --types --filter cobra.Command
0x00000000005f4f40  struct     size=728     cobra.Command
    +0000  Use string
    +0010  Aliases []string
    +0028  SuggestFor []string
    ...
    +0098  ValidArgsFunction func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective)
    +00a0  Args cobra.PositionalArgs
    ...
    +0230  inReader io.Reader
    ...
    +0268  commandCalledAs struct { name string; called bool }
    +0280  ctx context.Context
    +0290  commands []*cobra.Command
    ...
    +02d0  SuggestionsMinimumDistance int
```

Full struct layouts, including unexported fields, in Go syntax: each field with its offset, its type as the source declares it, and its struct tag; each interface method with its signature. A name two packages share is written with the import path (`internal/sync.Mutex` beside `sync.Mutex`). `--format json` gives every type's package path, whether it is named, its size and alignment, the addresses of the types it refers to, and its method table with the entry of each method. On a test program built with Go 1.7 to 1.27 for amd64, 386 and arm64, every type a `reflect` walk of the program reaches came out with the name, package path, layout and methods `reflect` reports.

### Interfaces

The `(interface, concrete)` pairs the runtime uses for dispatch, what your dynamic dispatch sites actually go to:

```
$ unstrip ./samples/myapp --itabs --filter Writer
0x00000000005a18c8  io.Writer        =>  *os.File
0x00000000005a1948  io.Writer        =>  *bytes.Buffer
0x00000000005a19a8  io.Writer        =>  *gzip.Writer
0x00000000005a1a08  io.StringWriter  =>  *bufio.Writer
```

### Reverse PC lookup, with inline call stacks

For use inside a debugger, a crash dump parser, or a disassembly comment generator. When the PC lands in inlined code, you get every frame the Go runtime's traceback would print for it, innermost first, each at its own line: the PC's line in the innermost function, and the line of the inlined call in each function outside it. The first line gives the PC and its offset in the function the code was compiled into. On a test program built with Go 1.26 and `-trimpath`:

```
$ unstrip inl --addr 0x4a0225
0x00000000004a0225  main.physical+0x25
(inlined)  main.leafA  inl/main.go:35
(inlined)  main.midA  inl/main.go:36
(inlined)  main.topA  inl/main.go:37
(physical) main.physical  inl/main.go:96
```

A PC outside inlined code is one line. For batch lookups against a crash dump, use `--addr-file`. One parse, N lookups:

```
$ printf '0x4a0225\n0x4a0200\n' | unstrip inl --addr-file -
0x00000000004a0225  main.physical+0x25
(inlined)  main.leafA  inl/main.go:35
(inlined)  main.midA  inl/main.go:36
(inlined)  main.topA  inl/main.go:37
(physical) main.physical  inl/main.go:96
0x00000000004a0200  main.physical  inl/main.go:93
```

`--format json` gives each PC's `entry`, its `frames` (`function`, `file`, `line`, the `pc` the position was read at, `inlined`), and `inlining`. The inline tree is read on Go 1.16 and later. On Go 1.2 to 1.15 `inlining` is `unread`: only the function the code was compiled into is listed, at the PC's own line, which inside inlined code is a line of the inlined function. The text output says so under the lookup.

If the runtime addresses came from an ASLR-rebased process, pass `--rebase <DELTA>` (the difference between actual load base and link-time preferred base) and unstrip translates back to the link-time VA on disk.

### Apply to your RE tool of choice

`--format ida`, `--format ghidra`, or `--format binja` emits a Python script that, run inside that tool, applies every recovered function (with the Go name, signature and file:line as the function comment), every recovered struct type as a C declaration, and labels for the itabs, the type descriptors and `runtime.firstmoduledata`. The Ghidra script also applies method prototypes:

```
$ unstrip ./samples/myapp --format ghidra > apply.py
# In a PyGhidra-started Ghidra: Window -> Script Manager -> Run apply.py
```

The Ghidra script is Python 3 (`@runtime PyGhidra`), so Ghidra has to be started with PyGhidra (`support/pyghidraRun`, or `support/pyghidraRun -H` for headless); Ghidra 12 ships no Jython. Every script ends with one count per kind of item and `unstrip: done, N failures`.

Struct names become C identifiers (`errors.errorString` is declared as `errors_errorString`); Ghidra keeps the Go name as the type's description. Fields are typed: strings, slices and interfaces use the declared `GoString`, `GoSlice`, `GoIface` and `GoEface`, a nested struct appears by value and is declared first, a pointer points to the declared type, and an array has its element type. Every declaration is packed with Go's padding spelled out, so each field sits at the recorded offset on 386 as on amd64, and the script checks each parsed size against the recorded one.

Ghidra and Binary Ninja get function names as Go spells them (Ghidra with any space as `_`); IDA gets them with Go's punctuation mapped to `_`. An ABI wrapper shares its target's name in the pclntab; the ABI0 side of each pair is labeled `name.abi0`, as the Go linker names it, and the comment gives the other address.

Prototypes are Ghidra only. A method with a recovered signature gets typed parameters and results with custom storage that follows Go's ABI: registers on amd64 from Go 1.17, the stack on 386 and on older amd64. Go's register ABI is no C calling convention, so the storage is set value by value; the function is marked `abi-internal` or `abi0` when the program's compiler spec has that convention. A method that would pass a padded struct in registers keeps only its comment. A standard library function from the table gets a prototype too when every type it takes and returns is one the binary's type descriptors hold, under one name and from the table's package, and it is a Go function whose name the pclntab lists once (no assembly, no ABI wrapper); otherwise its comment carries the signature, with a `signature: Go go1.N.P standard library` line. Free functions outside the standard library have no recorded signature to apply. IDA and Binary Ninja get the signature in the comment only.

Checked with Ghidra 12.2 headless (PyGhidra), analyzed and unanalyzed, on Go 1.26 amd64 and 386 and Go 1.15 amd64 and 386 builds of the test programs: every declaration parsed at its recorded size, and every function, prototype and label applied. With the standard library prototypes, the scripts for the Go 1.26 amd64 and 386 test programs and for Go 1.15.15 linux/amd64 and Go 1.22.12 windows/386 builds of a larger one applied in Ghidra 12.2 headless (unanalyzed) with no failure, 719 to 2,163 of their prototypes from the table. The IDA and Binary Ninja scripts have not been run in those tools; they compile as Python, and their declarations parse in order with a standard C parser at the recorded sizes and offsets.

For a menu-item install instead of running the script every time:

```
unstrip --install-plugin ida      # ~/.idapro/plugins/, registers as Edit -> Plugins -> Load Go symbols (unstrip), Ctrl-Shift-G
unstrip --install-plugin ghidra   # ~/ghidra_scripts/, run from Script Manager
```

A Binary Ninja installer (`--install-plugin binja`) drops the wrapper into the Binary Ninja plugins directory and registers a menu item under Plugins -> Load Go symbols (unstrip).

### Bake symbols into a runnable binary

`--symbols-as elf` writes a new ELF with a populated `.symtab` + `.strtab` built from the recovered functions. The result is a strict superset of the input that still runs, but `nm`, `gdb`, `objdump --syms`, `perf`, `addr2line`, and eBPF stack traces see the names. `delve` does not: it needs DWARF, which this does not write.

```
$ nm helm
nm: helm: no symbols

$ unstrip --symbols-as elf -o helm.symbols helm
wrote 75630 symbols to helm.symbols

$ nm helm.symbols | head -3
0000000000401000 T fatalf
00000000004012b0 T _cgo_get_context_function
00000000004011e0 T _cgo_set_stacklo

$ gdb -q helm.symbols -ex 'info functions main.main' -ex quit
0x00000000027f50e0  main.main
0x00000000027f53a0  main.main.func1
```

Use `--in-place --yes` to overwrite the input file. `--symbols-as pe` does the same for PE. ELF32 (386, arm), big-endian ELF, and Mach-O are not supported.

### Port symbols between builds

`--diff <OLD_BINARY>` pairs each function of the binary you run unstrip on with its counterpart in an older build, and says how each pair was made and how far to trust it. It is built for two cases: an ordinary rebuild, where names carry over, and two garble builds of the same source made with different seeds, where every name is a different hash. It is not a structural differ: it does not compare control-flow graphs or follow a function through inlining, splitting or a rewrite, and a function changed that way shows up as `removed` plus `added`. For that, use BinDiff or Diaphora.

The passes run from the strongest evidence to the weakest, each over what the earlier ones left:

1. `name`: the same recovered name, unique among the unpaired functions of both builds.
2. `address`: when both function tables hold the same entries at the same addresses with the same sizes, a function pairs with the one at its address, except where another unpaired function has the same code (two methods that both `return true` trade places between garble seeds). When the layouts differ, this pass pairs nothing.
3. `reflected name`: with `--reflect-relabel`, names that garble's reflected-name table (see `--reflect-names`) translates to the same original on both sides.
4. `code`: the same instructions with every field zeroed that changes when the linker moves things (RIP-relative displacements, absolute addresses on 386, `ADRP` pages and offsets on arm64, the targets of calls and jumps out of the function), and with the offsets zeroed that change with garble's names: stack slots (the compiler breaks ties in a frame's layout by variable name) and the itab slot an interface call loads its method from (the slots follow the hashed method names). Paired only when no other unpaired function on either side has the same code.
5. `shape`: the same opcodes with every constant dropped, for `-literals` code whose obfuscation constants differ between seeds. Paired once a paired caller or callee confirms it, or when none of its callers and callees is left unpaired to argue against it.
6. `call graph`: the candidate whose callers and callees are the partners of the function's own, when each is the other's best match. Callers and callees include a closure or deferred function whose address the code loads.

A code, shape or call-graph match is refused when more of the two functions' paired neighbors argue against it than for it. The last three passes repeat until a round pairs nothing. Functions that a fingerprint or the call graph links without pairing (two or more candidates fit equally, or the neighbors refused the one that fits) are reported as ambiguous with their candidates, never paired by guess. The code is read on amd64, arm64 and 386; on other architectures `--diff` says so on stderr and pairs by name and address only.

On two garble v0.14.2 builds (Go 1.24.13) of `testdata/beacon` with seeds `AAAAAAAAAAE` and `AAAAAAAAAAI` (`testdata/build-fixtures.sh` makes them with the garble on `PATH`):

```
$ unstrip beacon.garbled-seed2.linux-amd64.stripped --diff beacon.garbled-seed1.linux-amd64.stripped
old:        5944 functions
new:        5944 functions

identical:  1518
moved:      20 (same name, new address)
renamed:    3720 (paired, different name)
ambiguous:  669 old, 677 new (more than one candidate fits)
added:      9 (in new, not in old)
removed:    17 (in old, not in new)

paired by:  name 1538, code 2937, shape 60, call graph 723
confidence: high 4942, medium 293, low 23
```

`--filter <substring>` lists the pairings and ambiguous groups with a matching name, each with its method and confidence:

```
  R  0x68f1c0 -> 0x68f1e0  main.(*G9v7eT04).Run  ->  main.(*EB_MGtGQuDT).Run  (call graph, medium)
  R  0x68faa0 -> 0x68fac0  main.(*G9v7eT04).v_vBK6o  ->  main.(*EB_MGtGQuDT).q9jP8RkHpr  (code, high)
  M  0x68fd20 -> 0x68fd40  main.main  (name, high)
```

`--format json` gives the counts (`identical`, `moved`, `renamed`, `added`, `removed`, `ambiguous_old`, `ambiguous_new`), `code_compared` (whether both builds' code was read), one entry in `pairings` per paired, added or removed function with `kind`, `method`, `confidence`, `old_addr`, `new_addr`, `old_name`, `new_name` and, with `--reflect-relabel`, `old_reflect_name` and `new_reflect_name` where the table names part of a name, and one entry in `ambiguous` per group with its `method` and the `old` and `new` functions in it.

We checked the pairs against garble's own mapping: `garble -seed=... reverse` turns each build's hashed names back into the source names, and a pair is right when both sides reverse to the same name. Over garble v0.18.0 builds of beacon (linux amd64, arm64 and 386, three seeds) and `testdata/depsdemo` (linux amd64 and arm64, two seeds), each with and without `-literals`, `--diff` paired 87 to 92 percent of the functions both builds share on default builds and 83 to 87 percent with `-literals`, and none of the default-build pairs was wrong; with `-literals`, at most 1 of the 4,300 to 5,800 pairs per build pair was. On garble v0.14.2 builds (Go 1.24.13) of beacon, 88 to 89 percent were paired with none wrong by default (amd64 and arm64), and 80 percent with 12 of 5,057 wrong with `-literals` (amd64). Most of what stays unpaired is methods with the same body as other methods, reached only through itabs (`Done` of several `context` types, `Timeout` and `Temporary` that return `true`), which are reported as ambiguous. Two Go patch releases of the same program (go1.26.6 and go1.26.8) pair completely by name.

Pair with `--port-symbols ida|ghidra|binja` to emit a script that names every paired function in the new binary with the name unstrip recovered for its partner in the old one, translated through the reflected-name table with `--reflect-relabel`. `low` confidence pairs are written as comments. The names come from the old binary's pclntab, not from a disassembler database, so between two garble builds it gives the new build the old build's hashes, which keeps notes keyed by those names valid, and it does not carry names you gave functions in your disassembler:

```
$ unstrip ./new.bin --diff ./old.bin --port-symbols ghidra > port.py
# In Ghidra (with new.bin loaded): Script Manager -> port.py
```

### Cross-references and call graph

`--xrefs` scans `.text` for direct CALL/BL targets and resolves each pair against the recovered function set. Combined with `--from`, `--to`, `--depth`, or `--callgraph`, it answers the questions an analyst opens IDA to ask:

```
$ unstrip ./helm --xrefs --from main.main --depth 1 | head
main.main -> github.com/spf13/cobra.(*Command).ExecuteC
main.main -> main.newRootCmd
main.main -> main.warning
main.main -> os.Exit

$ unstrip ./helm --xrefs --to crypto/rsa.SignPSS
crypto/tls.(*signOpts).Sign -> crypto/rsa.SignPSS

$ unstrip ./helm --xrefs --callgraph > graph.dot && dot -Tsvg graph.dot -o graph.svg
```

On a 61 MiB kubectl, `--xrefs` takes about 2 s end to end, 24 MB of text output included. Direct calls only; virtual dispatch through itabs lives in `--itabs`.

### Targeted xref by symbol

`--xref <SYMBOL>` answers "who calls this," scoped to one target. Faster than building the whole graph when you only have one question, and grouped by caller so the output reads the way a human reads xrefs in IDA:

```
$ unstrip ./helm --xref runtime.mallocgc | head
runtime.makechan @ 0x000000000040a260:
  0x000000000040a2ee  direct
  0x000000000040a340  direct
  0x000000000040a380  direct
runtime.convT @ 0x000000000040fb00:
  0x000000000040fb29  direct
```

Accepts a function name (resolved through pclntab) or a hex address (`0x...`). When the target is an interface-method implementation, calls through that method's slot in an itab are reported alongside direct calls, with the itab and method name carried inline, where the code names the itab. On amd64 that is the `CALL [rip+itab+slot]` form, which stock Go output does not emit. On arm64 each function is decoded from its entry and a register is followed from the `ADRP` and `ADD` that build an itab's address, through copies and stack slots, to the `LDR` of the slot and the `BLR` through it; where paths meet, a register may hold an itab from any of them, and a reported call goes through the itab on at least one path. An interface value read from memory (a variable, a field, an argument) does not say which itab it holds, so most interface calls are not reported. On a Go 1.24.13 linux/arm64 build of `testdata/beacon` and a Go 1.26.8 one of `testdata/typeid`, both with symbols, the 70 and 28 calls reported over every itab slot were exactly the ones a backward search over `go tool objdump` of the same builds finds, such as `(*Request).write` calling `Value` on `context.Background()`'s itab. Before, any `LDR Xt, [Xn, #off]; BLR Xt` pair was reported as a call through that slot of whichever itab was asked about, whatever Xn held.

amd64, arm64 and 386. Direct-CALL coverage is solid on all three; indirect-itab on arm64 reports a call only where the function builds the itab's address, and 386 reports direct calls only. On 386 each function is decoded from its entry; on linux and windows 386 builds of a small `net/http` server and `testdata/strlits.go` with Go 1.15, 1.20 and 1.26, the call graph held every direct call to a function entry that `go tool objdump` shows and no other (32,071 to 43,946 calls a build for the server).

### String literals

`--strings` lists the program's string literals, each with its address, length and bytes, and the code that uses it:

```
$ unstrip ./strlits --strings --filter host.strlits
0x00000000004cd531      27  "static-host.strlits.example"
    0x00000000004a29ae  main.main+0xae  header
    0x000000000058a160  .data  static header
0x00000000004cda41      28  "dynamic-host.strlits.example"
    0x00000000004a26d5  main.build+0x35  store
```

Go packs literals end to end with no terminator, so `strings(1)` and a plain run walk print several literals glued into one line. unstrip reports a literal only where the binary pairs its pointer with its length: two consecutive argument or result registers at a call or return, two adjacent words stored off one base, or a static `{pointer, length}` header in data. Every pair is then checked against the linker's string table, which is sorted by length and packed, and dropped if it does not fit. On amd64 and arm64 builds of Go 1.15, 1.20 and 1.26 (ELF, plus spot checks on PE, Mach-O, PIE and garble), every reported literal matched a literal the compiler emitted, and every function attribution checked against the compiler's `-S` output was right; 88 to 98% of the (function, literal) uses the compiler emitted were found, and 45% under garble `-literals`, which replaces most literals with code. Literals the code never pairs with a length, such as lookup tables indexed byte by byte, are not reported. 386 passes arguments on the stack, so there the pairs are the two adjacent stack words a call's string argument is stored to, and the same table check applies. On linux and windows 386 builds of `testdata/strlits.go` and a small `net/http` server with Go 1.15, 1.20 and 1.26, every reported literal and static header matched what the compiler emitted, every function attribution was right, and 92 to 97% of the (function, literal) uses were found. `--strings --strings-runs` prints the old run output on any architecture. The library call is `unstrip::strings::literals`.

### Goroutines and deferred calls

`--goroutines` lists every `runtime.newproc` and `runtime.deferproc` call site in `.text` and resolves the target function the goroutine or deferred call will run when possible. Surfaces the control flow hidden behind `go func() { ... }` and `defer` in Go programs that other tools don't.

Each site is followed by its frames, one indented line each: the function holding the call, and the functions it was inlined through when the call sits in inlined code. On the test program above:

```
$ unstrip inl --goroutines | head -6
0x0000000000424a78  runtime.newproc         -> runtime.runFinalizers (0x424b60) runtime/mfinal.go:172
    (physical) runtime.createfing  runtime/mfinal.go:172
0x0000000000425b81  runtime.newproc         -> (unresolved: no-lea-pattern) runtime/mgc.go:214
    (physical) runtime.gcenable  runtime/mgc.go:214
0x0000000000425bc0  runtime.newproc         -> (unresolved: no-lea-pattern) runtime/mgc.go:215
    (physical) runtime.gcenable  runtime/mgc.go:215
```

When the target resolves, you see exactly which function the goroutine runs. Resolution is partial: on a Go 1.26 test program 4 of 34 sites resolve on amd64 and 7 of 34 on arm64; a funcval built in a heap object several instructions before the call is not followed. When the LEA pattern doesn't match the heuristic (the funcval came from a register or stack slot), the call site and source file:line still show so you can open the source. On 386 the funcval is the spawner's last stack argument, and a `LEAL` of a static funcval stored to that slot in the same block resolves. On linux and windows 386 builds of a small `net/http` server with Go 1.15, 1.20 and 1.26, every call site matched `go tool objdump`, as did every resolved target: 22 of 49 sites resolve on Go 1.15, which still passes static funcvals, and 4 of 66 on Go 1.26. amd64, arm64 and 386.

### Dispatch resolver for Ghidra

`--dispatch-resolver ghidra` emits a Ghidra Python script that embeds the recovered itab dispatch table and, when invoked at an interface method call, prints every `(interface, concrete impl)` pair with a method in the slot that call reads:

```
$ unstrip ./target --dispatch-resolver ghidra > unstrip_dispatch.py
# Inside Ghidra (started with PyGhidra): Script Manager -> add unstrip_dispatch.py
# Place the cursor on the CALL RDX that follows MOV RDX, qword ptr [RDX + 0x18]
# and run the script.
# Output (console):
#   unstrip dispatch: looking for itabs with a method at slot 0 (offset 0x18)
#     io.Writer => *os.File :: Write -> 0x4b9020
#     io.Writer => *bytes.Buffer :: Write -> 0x4c1a40
#     error => *errors.errorString :: Error -> 0x4a3e60
#     ...
```

Go compiles an interface call as a load from the itab (`MOV reg, [itab + 0x18 + 8*slot]` on amd64 and `ldr xN, [xM, #0x18 + 8*slot]` on arm64 from Go 1.10, `0x20` on Go 1.7 to 1.9; `0xc + 4*slot` on 386 from Go 1.23, `0x10` on Go 1.10 to 1.22, `0x14` before) followed by a call through the register. The script carries the offset of the binary it was made from. The script walks back from the call, within straight-line code, to that load and turns its offset into the method slot. It does not know which itab the register holds, so it lists every itab with a method in that slot; the method name and signature narrow it down. The script is Python 3 and needs a PyGhidra-launched Ghidra.


### Capabilities

`--capabilities` matches the recovered types, itabs, and function names against a curated rule set and reports what the binary appears to do. First-pass answer to "what is this?":

```
$ unstrip ./sliver-client --capabilities
[crypto]
  TLS client/server
  X.509 / PKI
  RSA, ECDSA, AES
[network]
  HTTP server, HTTP client, gRPC, DNS, raw TCP, raw UDP
[offensive-hint]
  shell command execution
  raw socket / ICMP
  Sliver C2 implant
[process]
  child process spawn
  syscall direct invocation
  signal handling
[serialization]
  JSON encoding
  Protocol Buffers
```

The rules cover HTTP servers and clients, TLS, X.509, RSA/ECDSA/AES, AWS/GCP/Azure SDKs, Kubernetes client, Docker/containerd, SQL/SQLite/Postgres/Redis/MongoDB, JSON/proto/YAML, file and child-process operations, raw sockets, and known offensive frameworks (Sliver). Each match includes up to five evidence strings showing exactly which recovered type or function triggered it. Rules match on names, so they report what the binary links, not what it runs: stdlib-only hits such as `syscall.Socket` fire in any program that uses `net`, and on a garbled build the hashed names hide most framework rules (the Sliver rule does not fire on a garbled Sliver implant).

### Triage hints

`--info` includes a count of stdlib interface implementations the binary ships. Useful for the first-pass question "does this binary speak HTTP, do crypto, write files?"

```
stdlib interface implementations:
  error          142
  io.Reader      47
  io.Writer      38
  http.Handler   14
  net.Conn       11
  crypto.Signer  3
```

(`--fingerprint --behavioral` hashes those counts into a SHA-256. Programs that implement the same stdlib interfaces the same number of times hash alike, so it clusters coarsely; garble renames the interfaces, so a garbled build does not hash like its plain build.)

### Inlined call graph (library API)

For tools that want to consume unstrip's recovery from Rust, the `unstrip::inline` module exposes the inlined call graph the compiler recorded in `FUNCDATA_InlTree`. One `Node` per physical function; one `Edge` per inlined call site the compiler kept after optimization:

```rust
use unstrip::gobin::GoBinary;
use unstrip::inline::{inline_callgraph, EdgeKind, NodeKind};
use unstrip::moduledata::ModuleData;
use unstrip::pclntab::Pclntab;

let bin = GoBinary::open("./target")?;
let md = ModuleData::locate(&bin)?;
let pcln = Pclntab::parse(&bin)?.with_gofunc(md.gofunc);
let graph = inline_callgraph(&bin, &pcln)?;

for e in &graph.edges {
    if matches!(e.kind, EdgeKind::Inlined) {
        let caller = graph.node(e.from).unwrap();
        let callee = graph.node(e.to).unwrap();
        println!("{} -> {} @ 0x{:x}", caller.name, callee.name, e.call_site);
    }
}
```

`NodeKind::Physical` nodes are real pclntab functions with their entry PC as `addr`. `NodeKind::AnonymousInline` nodes carry their parent's PC plus the inline-tree start line, and their `addr` is a synthetic high-bit-tagged ID (`Node::is_anonymous_addr`) so they cannot collide with a real text VA. Anonymous-inline records appear when the compiler kept the inlined call's topology but the binary was built with `-tiny`, `-ldflags=-s -w`, or garble's name obfuscation, all of which zero the callee's `name_off`. The topology is intact in all these cases; only the name is gone.

The `runtime.inlinedCall` record has two layouts: the 20-byte record of Go 1.16 through 1.19 and the 16-byte record Go 1.20 introduced with `startLine`. The decoder reads both; `start_line` is 0 on the older one, which does not carry it. Garble's `entryoff` XOR rewrite does not touch the inline-tree FUNCDATA section, so the decoder also runs unchanged on garble-obfuscated binaries; callee names come back obfuscated, not stripped.

For direct (non-inlined) call edges and full-graph traversal, use `--xrefs` (CLI) or `unstrip::xrefs` (library). `EdgeKind::Direct` is reserved on the inlined call graph for a future fold of those edges; today only `EdgeKind::Inlined` is emitted by `inline_callgraph`.

### Per-function metadata (library API)

`Pclntab` also reads what the runtime keeps per function: the line table, SP deltas, any PCDATA table, the innermost inlined call at a PC, the raw `_func` fields, FUNCDATA_ArgInfo, open-coded defer records, stack objects, and the args/locals pointer maps. Each reader takes the `FuncEntry` that `func_entry_at` returns and follows the binary's pclntab layout (Go 1.16/1.17, 1.18/1.19, 1.20+) and pointer size. On Go 1.2 to 1.15 the line table, SP deltas, PCDATA tables and `_func` fields read, while the readers built on funcdata (the inline tree, ArgInfo, defer records, stack objects, pointer maps) return `None`:

```rust
let pcln = Pclntab::parse(&bin)?.with_gofunc(md.gofunc);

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

`stack_objects`, `pointer_maps`, `open_coded_defer_info`, and `is_wrapper` follow the same pattern; `parse_arg_info` and `parse_open_defer_info` decode raw record bytes.

## How it works

Every Go binary built since 1.2 carries a `pclntab`, a self-describing table that maps program counters to function names, source files, and lines. The runtime uses it for stack traces, so `strip` leaves it alone.

`unstrip` does five things, layered:

1. **Find the pclntab.** Look up `.gopclntab` / `__gopclntab` by name; if the section table's stripped or the section was renamed, fall back to a magic-byte scan with a structural sanity filter (so we don't false-positive on random `0xfffffff1` sequences inside other data).
2. **Walk the function table.** For each function entry, resolve the name through the funcnametab, the file through the cutab -> filetab indirection (Go 1.2 to 1.15 have no cutab: the file index goes straight to the file table), and the start line through the pcln pc-value table.
3. **Find the moduledata.** Scan `.noptrdata` / `.data` for a pointer to the pclntab, that's the first field of `runtime.firstmoduledata`. Verify by checking that the next five slice headers all point inside the pclntab (the corroborating-references trick that defeats false positives).
4. **Walk the type graph.** Start from `typelinks` (the linker's list of every type the program references; Go 1.27 dropped it, so there the descriptors are walked back to back from the start of the types region, as the runtime does), parse each `_type` header, resolve its name through the names blob relative to `moduledata.types`, decode kind-specific extra data (pointer.elem, slice.elem, struct fields, ...), and follow the references to pull in types `typelinks` itself missed. Same trick for `itablinks`, or the in-place itab walk on Go 1.27. Every record is read at the binary's pointer size.
5. **Parse buildinfo.** Locate the `\xff Go buildinf:` marker, decode the inline string format introduced in Go 1.18 (or, before 1.18, the two pointers to the version and modinfo string headers), strip the 16-byte sentinel framing, parse the tab-separated `path`/`mod`/`dep`/`build` records.

No relocations. No rewriting. Read-only output. Pipe it into IDA, Ghidra, gdb, or a script.

## Scope

What works:

- Go 1.2 through 1.27 for functions, files and lines; Go 1.7 through 1.27 for types, itabs and method signatures
- ELF, Mach-O, and PE containers
- amd64, arm64, and 386 (on 386 the table readers are checked on Go 1.17 to 1.27, and the pclntab, type and itab readers also on Go 1.7 to 1.15, the pclntab reader from Go 1.5)
- PIE and non-PIE
- Garble-obfuscated binaries (detected and flagged; structural data still recovered)
- Function names, file paths, line numbers
- Method signatures in Go syntax for every method whose type the Go linker kept
- Standard library function signatures, with parameter names, for Go 1.15 to 1.26 binaries whose build info names the release
- Full type recovery (names, kinds, sizes, struct fields with offsets and embedded flags)
- Interface to concrete type recovery via itabs
- Module dependency tree, build settings, VCS info
- PC-to-symbol reverse lookup with inlined call stacks
- Direct CALL/BL call-site enumeration on amd64, arm64 and 386
- Data references from code (`--xref-readers`, `--xref-writers`) on amd64, arm64 and 386
- Exact string literals with the functions that use them, on amd64, arm64 and 386
- IDA, Ghidra, Binary Ninja, JSON, and human-readable output

Tested against: Linux ELF amd64 and arm64 (PIE and non-PIE), Windows PE amd64, Linux ELF and Windows PE 386, and Mach-O amd64 and arm64 (cross-compiled darwin builds in the integration suite), on Go versions in the supported range. Open an issue if it breaks. Garble heuristic detection works and structural recovery survives the default mode (string literals, inline trees, and the funcdata array all stay walkable).

What's out of scope, and where to look instead:

- **Types before Go 1.7**: Go 1.2 to 1.6 binaries give functions, files and lines only. Their moduledata has no types region (Go 1.5 and 1.6 list type pointers instead). Use [GoReSym](https://github.com/mandiant/GoReSym) for Go 1.5 and 1.6 types.
- **Go 1.0 and 1.1**: the symbol table before the Go 1.2 pclntab is not read.
- **A Go program carried as data** (a dropper's payload, an installer, an executable with a Go binary in its data): reported, not read in place. When the file's only pclntab is the carried program's, parsing fails with `EmbeddedGoImage`, which gives its file offset, its length when its header is intact, and its GOOS/GOARCH; parse `bytes[offset..offset + len]` to read it.
- **Generic ELF symbol recovery**: not this tool. Use `eu-unstrip` from elfutils.
- **Decompilation**: not this tool. This gives you names; a decompiler gives you code.

Known gaps:

- Free function signatures outside the standard library: the binary records signatures for methods (where the linker kept the method's func type) but not for free functions; their signatures are absent without DWARF.
- Standard library signatures for Go 1.14 and older, for patch releases after the last one Ghidra 12.2 has a diff for (go1.24.6, go1.25.0, go1.26.0), and for generic functions.
- `--buildinfo` reads the build info Go writes from 1.13; older binaries have none. `--info` reads their release from the runtime's version string, which Go 1.2 and 1.3 binaries do not carry.

## Roadmap

Work we have not landed yet. Ordered roughly by how often we expect it to come up.

Funcdata before Go 1.16. Go 1.2 to 1.15 binaries read their functions, files, lines, types and itabs, but the inline tree, open-coded defer records, stack objects and pointer maps those releases wrote use older record layouts that the decoders do not read yet.

Free-function signature recovery outside the standard library. Methods ship today (we walk `_type.uncommon().methods` and the itab method tables), and standard library functions come from the table. Other free top-level functions do not appear in either method table, so their signatures are absent from a stripped binary unless the compiler emitted a `funcType` for reflection or interface storage. Closing that gap means either reading DWARF when present or recognizing reflective uses and back-resolving.

32-bit arm. The call, goroutine, data-reference and string-literal scanners decode amd64, arm64 and 386 code, not 32-bit arm, and the table readers are untested on it.

`--symbols-as` for Mach-O. ELF and PE write today. The Mach-O equivalent (`LC_SYMTAB` patching) ships once we have a tested fixture; we do not currently have one we can publish.

Rust binary symbol recovery. Not an unstrip mode. If we build it, it ships as a separate tool. DWARF parsing is its own problem and conflating the two would be a mistake.

## Safety posture

unstrip parses attacker-controlled bytes. We treat that as the default operating assumption.

What we do:

- Every offset read is bounds-checked against the source slice; reads that would run past the end return an error rather than panicking.
- Every length field decoded from the binary is range-capped at a sane ceiling (function counts, type counts, method counts, slice lengths). A binary that claims `nfunc = 0xffffffff` rejects rather than allocating.
- `Result`-returning APIs throughout the library; no `unwrap()` on attacker-controlled paths.
- Per-type recovery is best-effort; one malformed record drops that record, not the whole pass.

What we do not claim:

- `fuzz/` holds cargo-fuzz targets for the container parser and the recovery passes, but we do not run a fuzzing campaign in CI. The bounds-checking discipline above is the main defense.
- Garble-obfuscated inputs are detected and flagged, but garble's full transform surface evolves; an obfuscator update that goes further than current behavior may produce output we mis-parse before we patch.
- Mach-O is covered by cross-compiled darwin amd64 and arm64 fixtures, not by binaries built on macOS or a full version matrix.

If you find a crash, an out-of-bounds read, or any other safety issue: see [SECURITY.md](./SECURITY.md) for the private reporting contact.

## Contributing

PRs welcome. Read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening one. Good first issues are tagged [`good first issue`](https://github.com/riven-labs/unstrip/labels/good%20first%20issue). For vulnerability reports see [SECURITY.md](./SECURITY.md).

If `unstrip` can't recover symbols from a binary in the supported matrix, that's a bug. Open an issue with the binary attached if you can share it, or the Go version and target triple if you can't.

## License

Dual-licensed under MIT or Apache-2.0 at your option. Pick whichever fits your downstream needs:

- [`LICENSE-MIT`](./LICENSE-MIT)
- [`LICENSE-APACHE`](./LICENSE-APACHE)

The standard library signature table is a separate crate, [`unstrip-stdlib`](./unstrip-stdlib), under the Apache License 2.0 only: it is derived from the Go API snapshots in [Ghidra](https://github.com/NationalSecurityAgency/ghidra), developed at the National Security Agency. Thanks to the Ghidra team for collecting and publishing that data. Its [NOTICE](./unstrip-stdlib/NOTICE) gives the details and Ghidra's notice, and ships next to the binary in the release archives. unstrip depends on it through the default `stdlib-signatures` feature; `cargo install unstrip --no-default-features` builds without it.

Contact: mohamed@riven-labs.com.

---

A [Riven Labs](https://github.com/riven-labs) project. relift, Riven's Go decompiler, is built on unstrip: unstrip reads the Go metadata, and relift lifts the code on top of it. Download relift from [riven-labs.com/relift](https://www.riven-labs.com/relift).

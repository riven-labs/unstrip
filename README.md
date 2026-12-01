# unstrip

[![Crates.io](https://img.shields.io/crates/v/unstrip.svg)](https://crates.io/crates/unstrip)
[![CI](https://github.com/riven-labs/unstrip/actions/workflows/ci.yml/badge.svg)](https://github.com/riven-labs/unstrip/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org)
[![Go versions](https://img.shields.io/badge/go-1.2--1.27-00ADD8.svg)](https://go.dev)
[![Platforms](https://img.shields.io/badge/platforms-linux%20%7C%20macos%20%7C%20windows-lightgrey.svg)](#install)

unstrip recovers function names, source lines, signatures, types and interface tables from stripped Go binaries. Stripping removes the symbol table and DWARF, but a Go binary keeps the pclntab, moduledata, type descriptors and itabs, because its runtime needs them for stack traces, interfaces and reflection. unstrip reads those: every function with its file and line, inlined frames included; methods with their Go signatures where the binary keeps them, standard library functions with the signatures their Go release declares; every type with its full layout; the interface dispatch table; and the build info. It reads ELF, Mach-O and PE, amd64, arm64 and 386, and reads the code of 32-bit arm, mips, ppc64 and riscv64 builds too, Go 1.2 to 1.27, and is a command-line tool, a Rust library and a Python package.

## Install

```
cargo install unstrip
```

This installs 2.0.0, the version on crates.io. The [releases page](https://github.com/riven-labs/unstrip/releases) has 2.1.0 binaries for Linux (x86_64, aarch64), macOS (arm64) and Windows (x86_64). Everything below describes the development tree, which becomes the next release; a mode or field that 2.1.0 lacks arrives with it.

The Python package installs from PyPI from the next release on:

```
pip install unstrip
```

## Quick start

The function listing, here on a Go 1.26 linux/amd64 build of `testdata/featureset.go` (the builds behind each example are listed at the top of [docs/USAGE.md](./docs/USAGE.md)):

```
$ unstrip featureset
...
0x0000000000453ca0      128  runtime.newproc(fn *runtime.funcval)  (stdlib go1.26.0)       runtime/proc.go
...
0x0000000000490280      416  os.(*File).Write(_0 []uint8) (int, error)                     os/file.go
...
0x000000000049c900      224  fmt.Sprintf(format string, a ...any) string  (stdlib go1.26.0)  fmt/print.go
...
0x00000000004a4ea0      160  main.xorCodec.Encode(_0 []uint8) []uint8                      ./featureset.go
...
0x00000000004a55a0     1184  main.main                                                     ./featureset.go
...
```

Address, size, name, signature, source file. A method's signature comes from the binary's method tables, which keep parameter types but not their names (`_0`). A standard library function's comes from a table of what each Go release declares, marked with the release read. Other free functions have no recorded signature and print bare.

What the binary is:

```
$ unstrip beacon.linux-amd64.stripped --info
go version:    go1.24.13
build id:      7T0rF8Sj2AowxPECu8LU/153sih02CMWlOfqe1uJt/oGmbaTwIR6mY41XXPC40/j2Gu1IT46_XY_myQxr9R
main module:   beacon  (devel)
platform:      linux/amd64
cgo:           CGO_ENABLED=0
garble:        clean (confidence 1.00)
...
```

Every frame at a PC, inlined ones first, in a build of `testdata/inline3`:

```
$ unstrip inline3 --addr 0x49e150
0x000000000049e150  main.anchor+0x10
(inlined)  main.level3  example.com/inline3/main.go:13
(inlined)  main.level2  example.com/inline3/main.go:17
(inlined)  main.level1  example.com/inline3/main.go:21
(physical) main.anchor  example.com/inline3/main.go:26
```

A script that applies all of it in Ghidra (IDA and Binary Ninja scripts too, not yet run in those tools):

```
$ unstrip featureset --format ghidra > apply.py
```

`unstrip -h` prints a one-screen summary, and [docs/USAGE.md](./docs/USAGE.md) covers every flag with real output.

## What it recovers

| What | Mode | Go | Code it reads |
|------|------|----|---------------|
| Functions, source files and lines | default listing | 1.2 to 1.27 | any |
| Inlined frames at a PC | `--addr`, `--addr-file` | 1.16 to 1.27 | any |
| Method signatures | default listing | 1.7 to 1.27 | any |
| Standard library signatures, with parameter names | default listing | 1.15 to 1.26 (table releases) | any |
| Types: layouts, fields, tags, method tables | `--types` | 1.7 to 1.27 | any |
| Interface tables (itabs) | `--itabs` | 1.7 to 1.27 | reachability on amd64, arm64, 386, arm, mips, ppc64, riscv64 |
| Build info: modules, dependencies, settings | `--buildinfo` | 1.13 to 1.27 | any |
| Triage summary and garble verdict | `--info`, `--detect-garble` | 1.2 to 1.27 | any |
| String literals with the code that uses them | `--strings` | 1.7 to 1.27; 1.2 to 1.6 few | amd64, arm64, 386, arm, mips, ppc64, riscv64 |
| Call graph and call sites | `--xrefs`, `--xref` | all read | amd64, arm64, 386, arm, mips, ppc64, riscv64 |
| Goroutine and defer targets | `--goroutines` | all read | amd64, arm64, 386, arm, mips, ppc64, riscv64 |
| References to a data address | `--xref-readers`, `--xref-writers` | all read | amd64, arm64, 386, arm, mips, ppc64, riscv64 |
| Function pairing between two builds | `--diff` | all read | code passes on amd64, arm64, 386, arm, mips, ppc64, riscv64 |
| The program's own code apart from its dependencies | `--own` | by module 1.13 to 1.27; package `main` on all | any |
| Struct types as a C header | `--format c` | 1.7 to 1.27 | any |
| A hash of the program's own source, equal across architectures | `--fingerprint` | 1.2 to 1.27 | any |
| What the program can do, from capability rules | `--caps`, `--rules DIR` | all read | any; linked hits told apart on amd64, arm64, 386, arm, mips, ppc64, riscv64 |
| Go programs inside a file, memory dumps, minidumps | `--images`, `--image`, `--base`, `--carve` | 1.2 to 1.27 in a file; 1.7 to 1.27 in memory, whose base and map come from the moduledata | any |

`--caps` runs the capability rules in [rules/](./rules/README.md), one TOML file each, which anyone can extend with `--rules DIR`.

"Any" means the table is read whatever the architecture; the integration tests cover amd64, arm64, 386, 32-bit arm, mips, ppc64, riscv64 and s390x. mips stands for mips, mipsle, mips64 and mips64le, and ppc64 for both byte orders. [docs/USAGE.md](./docs/USAGE.md) says for each mode what it was checked against: `reflect` for types, the runtime and DWARF for inlined frames, DWARF for the standard library signatures, the compiler's own output for string literals, and `go tool objdump` and the compiler's relocations for the code scanners.

## Disassembler scripts

`--format ghidra` prints a Python script for Ghidra that creates every function with its Go name, signature and `file:line`, declares the struct types at their recorded offsets, applies method and standard library prototypes with Go ABI storage, and labels itabs, type descriptors and moduledata. It is run in Ghidra 12.2 headless in CI. It needs a Ghidra started through PyGhidra on CPython 3.13 or older, since Ghidra 12.2 ships JPype wheels only up to 3.13; [docs/EXPORTERS.md](./docs/EXPORTERS.md#setting-up-pyghidra) says how to set that up.

`--format ida` and `--format binja` print the same functions, comments, declarations and labels for IDA and Binary Ninja, without prototypes. They have not been run in those tools: they compile as Python and their declarations parse with a standard C parser at the recorded sizes and offsets, and that is all that was checked.

`--format c` prints the struct types as a C header, packed with each field at its recorded offset and `_Static_assert` checks of every size and offset, and `--format goresym` fills GoReSym's `CReconstructed` from the same declarations.

`--install-plugin` adds a menu item instead, `--dispatch-resolver ghidra` lists the possible targets of an interface call, and `--diff` with `--port-symbols` carries names from one build to the next. See [docs/EXPORTERS.md](./docs/EXPORTERS.md).

## Python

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

The package wraps the same library: functions, PC locations, types, itabs, build info, the `--info` triage, string literals, the garble verdict and reflected names, and `diff` of two builds, as frozen objects with type hints. Wheels for CPython 3.9 and newer on Linux x86_64 and aarch64, macOS arm64 and Windows x86_64. [python/README.md](./python/README.md) covers the API.

## Rust library

```rust
use unstrip::gobin::GoBinary;
use unstrip::moduledata::ModuleData;
use unstrip::pclntab::Pclntab;

let bin = GoBinary::open("beacon")?;
let md = ModuleData::locate(&bin)?;
let pcln = Pclntab::parse(&bin)?.with_gofunc(md.gofunc);

let functions = pcln.functions()?;
let types = unstrip::types::recover_all(&bin, &md)?;
let location = pcln.pc_location(functions[0].address);
```

[docs/LIBRARY.md](./docs/LIBRARY.md) has the entry points for each mode, the inlined call graph and the per-function metadata readers.

## Compared with GoReSym, redress and gore

| | unstrip | GoReSym | redress | gore |
|-|-|-|-|-|
| Form | CLI, Rust library, Python | CLI | CLI | Go library |
| Functions, files and lines | Go 1.2+ | Go 1.2+ | Go 1.5+ | Go 1.5+ |
| Types | Go 1.7+ | Go 1.7+, 1.5 and 1.6 partly | Go 1.7+, 1.5 and 1.6 partly | Go 1.7+, 1.5 and 1.6 partly |
| Signatures attached to functions | yes | no | no | no |
| Ghidra, IDA and Binary Ninja scripts | Ghidra run in CI; IDA and Binary Ninja not run in the tool | yes | no | no |
| Inlined frames on a PC lookup | yes | not checked | no | no |
| String literals with the code using them | amd64, arm64, 386, arm, mips, ppc64, riscv64 | no (`-strings` lists values) | not checked | not checked |
| GoReSym's JSON | `--format goresym` | yes | no | no |

Against GoReSym master `fa3f0577`, `--format goresym` gave the same functions, build info, files and types on 49 builds from Go 1.5 to 1.26. Against its release v3.4.1, on 56 builds of one program from Go 1.2 to 1.27: GoReSym read none of the Go 1.27 builds, garbled or not, and no Go 1.2 to 1.4 Windows build; it read 0 types from the garble builds it did read; and it took a median 952 ms and 190 MB per real Go sample to unstrip's 54 ms and 19 MB. [docs/BENCHMARK.md](./docs/BENCHMARK.md) has the numbers, how to reproduce them, and how to move a GoReSym pipeline to `--format goresym`.

## Scope and limits

- Types and itabs are read from Go 1.7, on little- and big-endian binaries. Go 1.2 to 1.6 binaries give functions, files and lines; [GoReSym](https://github.com/mandiant/GoReSym) lists the func and unnamed types of Go 1.5 and 1.6 builds.
- String literals are proven from Go 1.7 code on. Go 1.2 to 1.6 code rarely pairs a pointer with a length the way the scanner reads, so few of such a program's literals are found; `--strings-runs` prints the printable runs on every release.
- Go 1.0 and 1.1, which predate the Go 1.2 pclntab, are not read.
- Free functions outside the standard library have no signature: the binary records none. Standard library signatures need a Go 1.15 or later binary whose build info names the release, and are missing for generic functions; a binary of a later minor release than the table's last (go1.26.0) gets them only for the Go 1 compatible API: exported functions and methods outside internal packages.
- The inline tree, defer records, stack objects and pointer maps of Go 1.2 to 1.15 binaries use older layouts that are not read yet.
- The code scanners decode amd64, arm64, 386, 32-bit arm, mips, ppc64 and riscv64, not s390x, loong64 or wasm; there the code modes exit with the reason, and `--strings` reports `code_scanned: false`. Calls through an itab (`--xref`) are found on amd64 and arm64 only.
- `--symbols-as` writes little-endian ELF64 and PE, not ELF32, big-endian ELF or Mach-O.
- A Go program carried inside another file with its own header (bytes in front of it, a dropper's payload in the clear, a resource or overlay) is read in place, and `--carve` writes it out. One packed or encrypted inside the file is not: unstrip unpacks nothing.
- A module dumped from memory reads in its mapped layout, with its headers or without, at the base its moduledata gives, and so does a Go module in a Windows minidump; see [Input](./docs/USAGE.md#input).
- garble: unstrip detects it and reads the tables garble leaves intact, but does not reverse its hashed names beyond what garble's reflection table keeps (`--reflect-relabel`).
- unstrip gives names, not code. It is not a decompiler, and not a tool for stripped binaries in other languages (for ELF in general, see `eu-unstrip` from elfutils).

## Documentation

- [docs/USAGE.md](./docs/USAGE.md): every flag, with real output and what each mode was checked against.
- [docs/EXPORTERS.md](./docs/EXPORTERS.md): the Ghidra, IDA and Binary Ninja scripts.
- [docs/LIBRARY.md](./docs/LIBRARY.md): the Rust library.
- [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md): how the tables are found, and how unstrip handles hostile input.
- [python/README.md](./python/README.md): the Python package.
- [docs/BENCHMARK.md](./docs/BENCHMARK.md): unstrip and GoReSym v3.4.1 measured on the same binaries, how to reproduce it, and moving a GoReSym pipeline to `--format goresym`.
- [CHANGELOG.md](./CHANGELOG.md): what changed in each release.

## Contributing

Read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request. If unstrip cannot read a binary in the supported range, that is a bug: open an issue with the binary if you can share it, or the Go version and target if you cannot. Security issues go to the private contact in [SECURITY.md](./SECURITY.md), not to an issue.

## License

MIT or Apache-2.0, at your option ([LICENSE-MIT](./LICENSE-MIT), [LICENSE-APACHE](./LICENSE-APACHE)).

The standard library signature table is a separate crate, [`unstrip-stdlib`](./unstrip-stdlib), under the Apache License 2.0 only: it is derived from the Go API snapshots in [Ghidra](https://github.com/NationalSecurityAgency/ghidra), developed at the National Security Agency. Thanks to the Ghidra team for collecting and publishing that data. Its [NOTICE](./unstrip-stdlib/NOTICE) gives the details and Ghidra's notice, and ships next to the binary in the release archives. unstrip depends on it through the default `stdlib-signatures` feature; `cargo install unstrip --no-default-features` builds without it.

Contact: mohamed@riven-labs.com.

---

A [Riven Labs](https://github.com/riven-labs) project. relift, Riven's Go decompiler, is built on unstrip: unstrip reads the Go metadata, and relift lifts the code on top of it. Download relift from [riven-labs.com/relift](https://www.riven-labs.com/relift).

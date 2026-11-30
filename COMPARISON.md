# unstrip compared with GoReSym, redress and gore

Three other open-source tools read the same Go metadata. This page says where they differ, with the numbers we measured and how. Each number names the other tool's version and the builds it was taken on; the tools move, so a number is only as current as that version. If one reads wrong against a newer release, open an issue.

The versions compared: GoReSym release v3.4.1 (2026-09-14) and master `fa3f0577` (2026-11-06), redress v1.2.103 (2026-11-19). gore was compared from its README only.

## The tools

- **unstrip**: Rust command-line tool, Rust library and Python package. ELF, Mach-O and PE.
- **[GoReSym](https://github.com/mandiant/GoReSym)**: Go command-line tool by Mandiant, shipping since 2022. Prints one JSON document per binary and ships IDA, Ghidra and Binary Ninja scripts that read it (`IDAPython/`, `GhidraPython/`, `BinjaPython/`).
- **[gore](https://github.com/goretk/gore)**: Go library for parsing Go binaries.
- **[redress](https://github.com/goretk/redress)**: Go command-line tool built on gore, which also runs inside radare2 through r2pipe.

## Measured

### Function table, build info and types, in GoReSym's JSON

`unstrip --format goresym` prints GoReSym's JSON schema, so the two can be compared field by field. Compared with GoReSym `fa3f0577` (`GoReSym -t -d -p`) on 31 builds of one program (Go 1.13 to 1.26; linux amd64, arm64 and 386, windows amd64) and 18 testdata fixtures (Go 1.5 to 1.26; Linux, Windows and macOS; amd64, arm64, 386 and s390x):

- Every function had the same start, end, name and package, and the build info and file list were the same.
- Wherever both read types (Go 1.7 and later, little-endian), the types and interfaces were the same set at the same addresses. GoReSym lists a type each time its walk reaches it, so its `Types` list is longer: 3,412 to 23,888 entries for 518 to 2,275 distinct types.
- GoReSym read neither a garble v0.18.0 build (a Go 1.27 binary, which GoReSym does not read garbled or not; see below) nor a Go 1.2 Windows build ("no valid pclntab found"); unstrip read both.
- On the Go 1.5 and 1.6 builds GoReSym read types partly: the func and unnamed types `typelinks` lists, not the program's named structs. unstrip reads no types there. GoReSym read the types of the big-endian s390x build, which unstrip did not read before 2.2.0.

The fields that differ, such as GoReSym's `chan(T)` rewrite of channel types and `Invalid` for `float64`, are listed in [docs/USAGE.md](./docs/USAGE.md#--format-goresym). From 2.2.0 unstrip fills `CReconstructed` too, with packed declarations that keep each field at its recorded offset; unstrip 2.1.0 and earlier left it out, so GoReSym's IDA script named the types from unstrip's output but imported no C types.

### Against GoReSym v3.4.1

An outside evaluation on 2026-11-30 ran GoReSym's release v3.4.1 and unstrip at development commit `4f842a2` on 56 stripped builds of one probe program, each with an unstripped twin for ground truth (Go 1.2 to 1.27; linux, windows and darwin; amd64, 386, arm64, arm, mips, ppc64le, riscv64 and s390x; PIE and `-trimpath`), 13 garble builds, and 26 Go malware samples. Ground truth came from the symbol table, DWARF, `debug/buildinfo` and `debug/gosym` of each twin.

| | unstrip | GoReSym v3.4.1 |
|-|-|-|
| Builds read | 56 of 56 | 47 of 56: none of Go 1.2, 1.3 and 1.4 on Windows, none of the six Go 1.27 builds |
| Function names and starts, where both read | identical sets on 47 of 47 | identical sets on 47 of 47 |
| The program's struct fields, little-endian Go 1.7 and later | 24 of 24 fields right, with offsets, on 47 of 47 builds | 3 of 24 field types wrong on each of 41 builds (channel direction dropped), no offsets |
| The program's 4 named structs, Go 1.5 and 1.6 | none | none: it lists only the func and unnamed types `typelinks` names |
| Build info settings, against `debug/buildinfo` | 37 of 37 builds exact | 31 of 37 |
| Go version | 54 of 56 (Go 1.2 and 1.3 record none) | 47 of 56 |
| The program's 19 string literals, ELF and PE, Go 1.7 to 1.27 | 19 of 19 | 3 to 5 of 19 |
| garble builds (v0.16 on Go 1.26, v0.18 on Go 1.27) | 13 of 13, functions and types | 2 of 13, functions only, 0 types |

On the 19 samples both tools read, the function sets were equal on 18. On the other, a Go 1.26 Windows build linked with cgo, unstrip put every function 0x540 bytes low; 2.2.0 fixes it.

GoReSym v3.4.1 reads no Go 1.27 binary, garbled or not: it failed on all six plain Go 1.27 builds and on both Go 1.27 samples with "no valid pclntab found", although the magic is where Go 1.20 put it. Its failure on garble v0.18 builds is that, not garble: garble v0.18 needs Go 1.27. On the garble v0.16 builds it reads, and on the three garbled samples, it lists the functions and 0 types; unstrip listed 2,299, 7,356 and 8,389 distinct types on those samples.

Speed and memory, wall clock and peak working set, for the whole binary in JSON (`unstrip --format goresym` against `GoReSym -t -d -p`):

| | unstrip | GoReSym v3.4.1 |
|-|-|-|
| 19 samples both read, median | 54 ms, 19 MB | 952 ms, 190 MB |
| 19 samples both read, largest | 179 ms, 47 MB | 2.7 s, 790 MB |
| kubectl (61 MB) | 0.51 s, 122 MB | 90 s, 6.4 GB, 1.5 GB of JSON |

A function listing alone is close: on kubectl unstrip's listing with signatures took 0.84 s and `GoReSym -d -p` 0.59 s, with 2.9 times unstrip's memory. [docs/BENCHMARK.md](./docs/BENCHMARK.md) has the build matrix timed again on 2.2.0 and how to reproduce the numbers.

### Types in Go syntax

All three print struct fields and interface methods in Go syntax. On a Go 1.26 windows/amd64 build of `testdata/typeid`, judged field by field against what `reflect` prints for the same program (the 43 fields of `Config`, `Item`, `Node`, `Event`, `Derived`, `Base`, `echo` and `Pair`, and the 6 methods of `Handler` and `Closer`):

| | fields as the source declares them | interface methods |
|-|-|-|
| unstrip (`--types`) | 43 of 43 | 6 of 6 |
| redress v1.2.103 (`redress types all -s`) | 38 | 6 of 6 |
| GoReSym `fa3f0577` (`GoReSym -t`) | 37 | 6 of 6 |

redress drops a variadic `...`, prints `chan (<-chan int)` as `chan<- chan int` and `*main.Node` as `*<nil>`, and prints two named types as their underlying type. GoReSym drops the direction of three channels and prints the three embedded fields as named fields. The program has its own `sync.Mutex` in 4 fields: unstrip prints `typeid/sync.Mutex` for all 4, GoReSym and redress print `sync.Mutex`, the same text as for the standard library's.

### String literals

GoReSym has `-strings`, which lists a value and a start address; unstrip's `--strings` lists a literal only where the code or a static header pairs its pointer with its length, with the instructions that use it. Judged against the literals the compiler emitted (`go build -a -gcflags=all=-S`), on builds of `testdata/strlits.go`, a small `net/http` server and a cobra and AWS SDK program (Go 1.15, 1.20 and 1.26; linux amd64, arm64 and 386; plus garble 0.16 builds):

| | share of the compiler's literals printed | printed entries that are compiler literals |
|-|-|-|
| unstrip, amd64 and arm64 | 95 to 99% (42% under garble `-literals`) | all |
| unstrip, linux and windows 386 | 97 to 99% | all |
| GoReSym `fa3f0577` | 13 to 23% | 99.8% or more |

### Inlined frames on a PC lookup

`unstrip --addr` returns every frame at a PC, inlined ones included, as `runtime.CallersFrames` reports them. Checked on a test program built with Go 1.16 to 1.26 for windows amd64 and 386: all 1,162 frames the runtime printed for the program's own stacks matched, and against DWARF on those builds and on linux/arm64, all 144,666 frames at every PC of the program's functions matched. unstrip also lists compiler-generated wrapper frames, such as the `gowrap` function of a `go` statement, which the runtime hides. We have not checked whether GoReSym's lookup walks the inline tree.

## Signatures on functions

unstrip attaches a Go-syntax signature to each function that has one recorded: methods from the binary's method tables (parameter types without names), and standard library functions, free functions included, from a per-release table built from the Go API snapshots Ghidra ships (Go 1.15 to 1.26, with names). On our test builds the table gives 2,752 to 3,333 more standard library functions per binary a signature ([docs/USAGE.md](./docs/USAGE.md#the-function-listing) has the details and the DWARF check). Free functions outside the standard library get none: the binary does not record them.

GoReSym, gore and redress do not attach signatures to functions. GoReSym emits C typedefs for function types since [PR #79](https://github.com/mandiant/GoReSym/pull/79) (merged June 2026) without applying them to function symbols, and GoReSym and redress print interface method signatures in their type listings. Among disassemblers, IDA applies "reflection function prototypes to methods when available" since [7.7 SP1](https://docs.hex-rays.com/release-notes/7_7sp1).

## What unstrip has that the others do not

- Exact string literals with the instructions that use them (above).
- Every inlined frame on a PC lookup, and `--addr-file` for many PCs with one parse.
- `--data-at`: the bytes at a data address read as pointers, interface headers, slice headers or string headers, each resolved against the recovered functions, itabs and sections.
- `--xref-readers` and `--xref-writers`: the instructions that touch a data address, on amd64, arm64 and 386.
- `--xrefs` and `--xref`: a direct call graph on amd64, arm64 and 386, and calls through an itab slot where the code names the itab.
- `--itabs` reachability from the code and data that refer to each itab.
- `--diff`: pairing two builds' functions, two garble seeds of one program included, with a method and confidence per pair, and `--port-symbols` to carry names across.
- `--detect-garble` with an exit code per verdict for CI, since 2.2.0 (0 clean, 1 garbled, 2 indeterminate, 3 error), and `--reflect-relabel` for the names garble's reflection table keeps. Neither is a degarbler; [relift](https://www.riven-labs.com/relift) does full degarbling.
- `--symbols-as elf|pe`: a copy of the binary with a symbol table `nm`, `gdb`, `perf` and eBPF stack traces read.
- A Ghidra script that also applies method and standard library prototypes with Go ABI storage, run headless in CI. [docs/EXPORTERS.md](./docs/EXPORTERS.md) has what each script does.
- A Python package alongside the Rust library.

## What the others have that unstrip does not

- **Big-endian types, against unstrip 2.1.0 and earlier.** On mips and s390x builds GoReSym v3.4.1 read 21 of the probe program's 24 struct fields, where unstrip 2.1.0 read no types; unstrip reads them from 2.2.0. This was GoReSym's one measured lead on types.
- **Some types from Go 1.5 and 1.6.** GoReSym's README gives "moduledata type parsing: >= Go 1.5"; on those builds it lists the func and unnamed types `typelinks` names, not the program's named structs. unstrip reads functions, files and lines from Go 1.2, and types and itabs from Go 1.7.
- **C declarations of the types, against unstrip 2.1.0 and earlier.** GoReSym's `CReconstructed`. unstrip writes them from 2.2.0, in `--format goresym` and as a C header with `--format c`, with the padding and offsets GoReSym's leave out.
- **History and existing workflows.** GoReSym is the tool most analyst pipelines already use; `--format goresym` exists so unstrip can stand in for it.
- **A Go library.** gore can be imported by Go programs; unstrip's library is for Rust and Python.
- **radare2.** redress runs inside a radare2 session.

## Common claims, checked

- "GoReSym only ships an IDA exporter." False: its repository has `IDAPython/`, `GhidraPython/` and `BinjaPython/`.
- "gore supports Go 1.2 and later." Not as its README states it: 1.7 and later fully, 1.5 and 1.6 partially, nothing before 1.5.
- "redress is unmaintained." It publishes releases that track gore (v1.2.98 to v1.2.103 between October and November 2026, each an automated "Update Gore version"). Whether feature work is active is a separate question.
- "GoReSym fails on garble." Not as measured: GoReSym v3.4.1 reads no Go 1.27 binary, garbled or not, and garble v0.18 needs Go 1.27. On garble v0.16 builds (Go 1.26) it read the functions, the same set unstrip read, and 0 types. Its README does not document garble detection or recovery.

## When to use which

Pick by the job, not by a ranking.

**unstrip** when you want signatures attached to functions, exact string literals with their uses, the inline frames at a PC, the data-side views (`--data-at`, data references, itab reachability), scripts for all three disassemblers from one binary, garble verdicts with exit codes for CI, or pairing two builds.

**GoReSym** when you need C declarations of the types, the func and unnamed types of a Go 1.5 or 1.6 binary, or your pipeline is already built on it.

**gore** when you are writing a Go program that parses Go binaries and want a library, not a subprocess.

**redress** when you work inside radare2.

## Checking the claims yourself

- GoReSym: https://github.com/mandiant/GoReSym (the `IDAPython/`, `GhidraPython/` and `BinjaPython/` folders; the README for the version ranges)
- gore: https://github.com/goretk/gore (the README's supported Go versions)
- redress: https://github.com/goretk/redress (the README's radare2 section)
- unstrip: [docs/USAGE.md](./docs/USAGE.md), with how each mode was checked, and `unstrip --help`

`benches/` holds the corpus recipe and a runner that times unstrip and GoReSym side by side (`benches/compare-runner.py`). The speed and memory numbers above were taken separately, with a wall-clock and peak-working-set wrapper on Windows.

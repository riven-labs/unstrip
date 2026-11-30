# unstrip and GoReSym, measured

unstrip's `--format goresym` writes the JSON document [GoReSym](https://github.com/mandiant/GoReSym) writes, so the two can be compared on the same binaries field by field, and timed on the same work. This page gives the numbers, how they were taken, and how to move a GoReSym pipeline to unstrip.

- [Versions and method](#versions-and-method)
- [One program, 57 builds](#one-program-57-builds)
- [Real samples and a large binary](#real-samples-and-a-large-binary)
- [What each tool reads](#what-each-tool-reads)
- [Reproducing the numbers](#reproducing-the-numbers)
- [Migrating from GoReSym](#migrating-from-goresym)

## Versions and method

- unstrip: the development tree that becomes 2.2.0, built with `cargo build --release`.
- GoReSym: release v3.4.1 (2026-09-14), the Windows binary from its releases page.
- Machine: Windows 11 x64. Each run is one process; time is wall clock, memory the peak working set, both read by a wrapper around the process.
- The work is the same on both sides: the whole binary as JSON, `unstrip BIN --format goresym` against `GoReSym -t -d -p BIN` (types, standard library functions, file paths).

Two sets of numbers are on this page. The build matrix was measured again for this page, on the tree with every fix of the 2.2.0 cycle in. The real samples, kubectl, the literal and build info counts come from an outside review of unstrip at commit `4f842a2` (2.1.0 plus documentation); each row says which. Where a fix since then changed a result, the row says what changed and the commit that changed it.

## One program, 57 builds

One test program with structs, interfaces, generics (on Go 1.18 and later), closures, goroutines and 22 string literals, built stripped (`-s -w`) with Go 1.2 to 1.27: windows/amd64 for Go 1.2 to 1.12 and linux/amd64 for most releases from Go 1.5 to 1.24; Go 1.26.8 for linux 386, amd64, arm, arm64, mips, ppc64le, riscv64 and s390x, windows 386, amd64 and arm64, darwin amd64 and arm64, PIE on linux and windows, and `-trimpath`; Go 1.27.1 for linux 386, amd64 and arm64, windows 386 and amd64, and darwin arm64; and a few 386, arm64 and darwin builds of older releases. 57 builds in all. Measured for this page.

| | unstrip | GoReSym v3.4.1 |
|-|-|-|
| Builds read | 57 of 57 | 48 of 57: none of the 6 Go 1.27 builds, none of the 3 Go 1.2 to 1.4 Windows builds ("no valid pclntab found") |
| Function sets (start, end, full name), where both read | identical on 48 of 48 | identical on 48 of 48 |
| Distinct type addresses, where both read types | the same count on 44 of 44 | the same count on 44 of 44 |
| Types on Go 1.5 and 1.6 (4 builds) | none (unstrip reads types from Go 1.7) | 1,348 to 1,398 entries: the func and unnamed types `typelinks` lists, not the program's named structs |
| Time, median of the 48 both read | 15 ms (largest 26 ms) | 222 ms (largest 327 ms) |
| Peak memory, median of the 48 both read | 8.4 MB (largest 8.9 MB) | 46 MB (largest 252 MB) |

The mips and s390x builds are among the 44 with types: unstrip reads big-endian type descriptors since `4ac21e3`, and the review, on `4f842a2`, found none there.

## Real samples and a large binary

26 real Go malware samples, read statically (never run), and kubectl, a 61 MB Go binary.

| | unstrip | GoReSym v3.4.1 | When |
|-|-|-|-|
| Samples read | 21 of 26 | 19 of 26 | review, `4f842a2` |
| Samples that neither reads | 5: 2 UPX, 1 packed by another tool, 1 truncated, 1 not a Go binary in that form; unstrip names the reason for each | 5, "no valid pclntab found" | review |
| Function sets equal, where both read | 18 of 19 at `4f842a2`: on a Go 1.26 cgo Windows build every function came out 0x540 bytes low. Since `8bfe59c` unstrip puts `runtime.goexit` and `runtime.main` of that build at the addresses GoReSym gives (checked for this page) | correct on 19 | review |
| Types on the 3 garbled samples | 2,299, 7,356 and 8,389 distinct types | 0, 0, 0 | review |
| Go 1.27 samples | 2 of 2 read | 0 of 2 | review |
| Time, median and largest | 57 ms and 218 ms over the 21 it reads (54 ms and 179 ms over 19 at `4f842a2`) | 952 ms and 2.7 s over the 19 it reads | unstrip measured for this page; GoReSym, review |
| Peak memory, median and largest | 21 MB and 49 MB over 21 (19 MB and 47 MB over 19 at `4f842a2`) | 190 MB and 790 MB over 19 | as above |
| kubectl, 61 MB | 0.51 s, 122 MB | 90 s, 6.4 GB, 1.5 GB of JSON | review |

GoReSym's JSON for kubectl is large because it lists a type each time its walk reaches it: 2,055,858 entries for 32,139 types. unstrip lists each type once.

A function listing alone is close: on kubectl unstrip's listing with signatures took 0.84 s and `GoReSym -d -p` 0.59 s, with 2.9 times unstrip's memory (review).

## What each tool reads

From the review on `4f842a2`, on the same build matrix, with what the 2.2.0 fixes changed:

| | unstrip | GoReSym v3.4.1 |
|-|-|-|
| Go version string | 54 of 56 builds (Go 1.2.2 and 1.3.3 carry none) | 47 of 56 |
| Build info settings exact against `debug/buildinfo` | 37 of 37 | 31 of 37 |
| Struct fields with offsets and types, Go 1.7 and later little-endian | 24 of 24 fields on 47 of 47 builds | 21 of 24 per build (channel direction dropped), no offsets |
| The program's 19 string literals, amd64, 386 and arm64, Go 1.7 to 1.27 | 19 of 19 | 3 to 5 of 19 (`-strings`) |
| Same, darwin | 19 of 19 since `006a429` (14 to 15 at `4f842a2`) | 4 of 19 |
| Same, Windows Go 1.7 to 1.10 | the Go 1.11 build's literals since `8834f0e` (0 at `4f842a2`) | 0 to 3 of 12 checked |
| garble builds (v0.16 on Go 1.26, v0.18 on Go 1.27) | 13 of 13, functions and types | 2 of 13, functions only |
| C type declarations | `CReconstructed`, packed with each field at its recorded offset, since 2.2.0 (none at `4f842a2`) | `CReconstructed` without padding or offsets |
| Packed input (UPX, 21 files) | not read; says why and names the packer | not read |
| File cut short at 97% and 99% | read | refused |

[COMPARISON.md](../COMPARISON.md) has the type, literal and build info comparisons in detail, with redress and gore too.

## Reproducing the numbers

1. Build the test program for each target with each Go release, stripped (`go build -ldflags='-s -w'`), as `testdata/build-fixtures.sh` builds the repository's fixtures. `go install golang.org/dl/go1.N.P@latest` and `go1.N.P download` give the older releases; Go 1.4 and older build only for their host.
2. For each build, run both tools under a wrapper that records wall time and peak memory (on Linux, `/usr/bin/time -v`; on Windows, a small program that starts the process and reads its peak working set when it exits):

   ```
   unstrip BIN --format goresym > unstrip.json
   GoReSym -t -d -p BIN > goresym.json
   ```

3. Compare the two JSON documents: the set of `(Start, End, FullName)` over `UserFunctions` and `StdFunctions`, and the set of `VA` in `Types`. The two tools split user and standard functions differently (see below), so compare the union.

`benches/` holds a runner that times both tools over a corpus (`benches/run-bench.sh`, `benches/compare-runner.py`).

## Migrating from GoReSym

`--format goresym` is a drop-in for `GoReSym -t -d -p`: same field names, nesting, JSON types and four-space indent, so a script or pipeline written for GoReSym output reads it, GoReSym's own IDA and Ghidra rename scripts included.

| GoReSym | unstrip |
|-|-|
| `GoReSym -t -d -p BIN` | `unstrip BIN --format goresym` |
| `GoReSym -t -d -p -strings BIN` | `unstrip BIN --format goresym --strings` |
| a run that fails: `{"error": "Failed to parse file: ..."}` | the same object, with the reason unstrip found (packed, truncated, an embedded program and its offset), and exit code 1 |

The fields, and what unstrip puts in them:

| Field | unstrip |
|-|-|
| `Version` | the Go release from the build info, without `go`; empty when the build info holds none (GoReSym copies what is there, or the first `go1.` string in the file) |
| `BuildId` | the Go build ID, as GoReSym |
| `Arch`, `OS` | from the build settings, then the entry point's name, then the container; filled on garbled builds too |
| `TabMeta` | the pclntab's address, layout, byte order, PC quantum and pointer size, as GoReSym |
| `ModuleMeta` | the moduledata's addresses and lengths, as GoReSym; `Typelinks.Capacity` and `ITablinks.Capacity` are the recorded capacities (GoReSym writes 0) |
| `Types`, `Interfaces` | each type once, struct types last and ordered for GoReSym's IDA script (GoReSym repeats a type each time its walk meets it); `Str` as `reflect` prints it, channel direction kept; `Kind` `Float64` for `float64` (GoReSym writes `Invalid`) |
| `Types[].Reconstructed` | the Go declaration of a struct or interface type |
| `Types[].CReconstructed` | the C declaration of a struct type, packed, each field at its recorded offset, parsing alone |
| `BuildInfo` | as `debug/buildinfo` reads it |
| `Files` | the file table, in its own order (GoReSym's order is a Go map's) |
| `UserFunctions`, `StdFunctions` | the same functions; a package is standard when its first path element is a directory of the Go source tree, so `internal/runtime/...` and other packages added since GoReSym's list was made count as standard |
| `Strings` | with `--strings`, the literals the code proves, not every printable run |

[USAGE.md](./USAGE.md#--format-goresym) lists every difference with the builds it was checked on. Beyond GoReSym's document, the same binary gives `--format json` for each mode, with addresses, sizes, signatures, inlined frames and literal uses that GoReSym's schema has no field for.

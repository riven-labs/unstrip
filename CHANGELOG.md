# Changelog

All notable changes are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Unreleased changes accumulate under `## [Unreleased]` until a tag is cut.

## [Unreleased]

### Added

- Capability rules are data: one TOML file per rule under `rules/`, built
  into unstrip, with a public format (`rules/FORMAT.md`), a README and a
  guide to writing and testing a rule (`rules/CONTRIBUTING.md`). A rule has
  a stable id, a revision, a category, ATT&CK and MBC ids, a garble claim,
  and `[[match]]` blocks of `all`, `any` and `none` conditions on modules
  (with a version range), packages, functions, named types, itabs, method
  sets, proven string literals, build settings and the garble verdict, with
  the globs and regexes of relift-extractors' match rules. Conditions only
  relift evaluates (`decoded`, `winapi`, `calls`, `data`, `scope`) are part
  of the format; unstrip skips a block that holds one, says so in one line
  on stderr, and lists the rule under `unevaluated` in JSON. A malformed
  rule is refused with its file and line, and unknown keys are errors.
  `--rules DIR` (repeatable) reads more rules, replacing built-in ones by
  id. `--facts` prints the facts the rules read as JSON.
- 23 rules for what real Go malware carries, from the libraries it links
  and the files it names: screen capture, WMI, COM automation, scheduled
  tasks, Chromium credential and cookie stores, wallet files, the Discord
  token store, Telegram sessions, the Run key, registry access, the machine
  id, system information, the process list, the clipboard, an embedded
  WebAssembly runtime, QUIC, TON, SOCKS5, pseudo-terminals, .NET CLR
  hosting, direct system calls and TLS fingerprint mimicry. The Sliver rule
  also matches the method set of Sliver's protobuf envelope, which garble
  keeps.
- Rule tests (`cargo test --test rules`): every rule fires on a fixture
  built from open-source Go code with a pinned go.mod (`rules/tests/`), a
  rule that claims to survive garble fires on a garbled build, no rule
  fires on hello world for linux, windows and darwin, and no collection,
  credential, c2, evasion or persistence rule fires on a set of benign
  programs (an HTTP client and server, a cobra CLI, a YAML tool, gofmt, a
  garbled server). The tests read facts recorded by `rules/tests/build.sh`.
  Library: `capabilities::RuleSet` (`builtin`, `load_dir`, `insert`,
  `evaluate`), `capabilities::Facts` (`from_binary`, `from_symbols`),
  `capabilities::parse`, `Rule`, `Block`, `Condition`, `Glob`,
  `VersionRange`, `RuleError`, `HitScope`, `Unevaluated`.
- `--caps` is a shorter name for `--capabilities`, which still works.
- Go programs that are not a clean file on disk are read. A program
  inside another file with its own ELF, PE or Mach-O header (bytes written
  in front of it, a payload a dropper carries in the clear, a resource or
  an overlay) is read in place when the file has no Go metadata of its own
  and carries exactly one; with several, the run stops and lists them.
  A module dumped from memory reads in its mapped layout, with its PE or
  ELF headers or with them zeroed: the base comes from the moduledata's
  pointer to the pclntab, so it holds after ASLR, and without headers the
  section map comes from the moduledata. A Windows minidump's Go module
  reads at the base its module list records (the format is read by hand:
  header, stream directory, module list, Memory and Memory64 lists).
  Every address printed is the runtime address. New flags: `--images`
  lists what the input holds, `--image N` and `--offset OFF` pick a
  program, `--base ADDR` reads the input as memory mapped there, `--carve
  PATH` writes the program read to a file. Every mode names the image it
  read on stderr, `--info` in an `image:` line, and every JSON document in
  an `image` object (a new field: `schema_version` stays 1); `--images
  --format json` lists them under `images`. `--symbols-as` refuses a
  program that is not the file itself. Checked on 54 memory images built
  from the fixtures by a test helper that maps each section and applies
  the relocations (ELF, PE and Mach-O; amd64, arm64 and 386; Go 1.8 to
  1.27; moved by ASLR or not; headers zeroed or not; in minidumps):
  functions, types, itabs and build info equal the file's, each address
  moved by the base. Library: `GoBinary::load`, `GoBinary::open_with`,
  `GoBinary::parse_embedded`, `GoBinary::parse_mapped`, `GoBinary::source`
  (`gobin::Source`, `Mapped`, `BaseSource`), `gobin::Select`,
  `gobin::embedded_images`, `gobin::EmbeddedImage`,
  `gobin::minidump::Minidump`, `Error::SeveralGoImages`, `Error::Image`,
  `Error::Mapped`, `triage::Reason::Image`, `output::image_json`,
  `output::image_line`. Python: `open` and `parse` take `image`, `offset`
  and `base`; `Binary.image`.
- docs/BENCHMARK.md: unstrip against GoReSym v3.4.1 on the same binaries,
  with how to reproduce it and a guide to moving a GoReSym pipeline to
  `--format goresym` with the field mapping. Timed again on this tree over
  57 builds of one program: GoReSym read 48, with function sets identical
  to unstrip's on all 48; median 15 ms and 8.4 MB for unstrip, 222 ms and
  46 MB for GoReSym. The real sample and kubectl numbers come from an
  outside review of `4f842a2`, marked as such.
- `--own` keeps only the program's own code in the function listing,
  `--types`, `--strings` and `--format c`: package `main` and the main
  module's packages, as the build info places them, apart from dependency
  modules, the standard library and compiler symbols. What the build info
  cannot place (no main module, garbled package paths) is left out and
  counted on stderr with the reason; nothing is guessed from a path's shape.
  On `testdata/beacon` the listing goes from 5,937 functions to 13. Library:
  `origin::OriginIndex`, `origin::Origin`, `origin::package_of`,
  `origin::is_std_package` (GoReSym's user and standard split in `--format
  goresym` uses the same list). Python: `Binary.origin(name)`.
- `--format c` prints the binary's struct types as a C11 header: each
  struct packed, Go's padding spelled out, so every field sits at the
  offset its type descriptor records, with `_Static_assert` checks of every
  size and offset that compile where pointers have the target's width.
  `--filter`, `--types-full` and `--reflect-relabel` apply. `--format
  goresym` fills `CReconstructed` from the same generator, with the builtins
  spelled out so each declaration parses alone, and lists the struct types
  last in `Types`, ordered for GoReSym's IDA script, which reads them from
  the end. The disassembler scripts' declarations come from the same code.
  No C compiler was available: a test lays each struct out from its C types
  and checks it against the asserts and the descriptors (13,822 checks on
  six builds). Library: `export::write_c_header`.
- `--goroutines` names the target of a `go` or `defer` statement whose
  funcval is a closure built on the heap, which is how Go 1.17 and later
  compile most of them. A site resolves (`wrapper` in JSON) when the
  spawning function stores the entry of a `.gowrapN` or `.deferwrapN` (Go
  1.22 and later), `.funcN` (Go 1.18 to 1.21) or `·dwrap·N` (Go 1.17)
  of a function at the call site into the closure's first word,
  and that closure starts on the call's line. For a `.gowrapN`,
  `.deferwrapN` or `·dwrap·N` target, `calls` (`wrapped_addr`, `wrapped_name`) names the
  function the statement runs: the one function outside the runtime the
  wrapper calls directly, or the literal it calls through its context.
  Nothing is named when that callee was inlined into the wrapper. On a Go
  1.24 build of `testdata/beacon` 39 of 70 sites resolve, from 4, and each
  of the 13 named calls is the one the source's statement makes; on a test
  program every statement resolves on Go 1.26 for linux amd64, arm64 and
  386 and windows amd64, and on Go 1.17, 1.20 and 1.21 for linux amd64. A LEA of a function's entry right before the call is no
  longer read as a static funcval. Library: `goroutines::closures` and
  `goroutines::closure_parent` give each closure and wrapper with the
  function it is written in (`Closure`, `ClosureKind`).
- Python bindings, the `unstrip` package for PyPI (`python/`, built with
  pyo3 and maturin, MIT or Apache-2.0, the standard library table and its
  NOTICE included). `unstrip.open(path)` and `unstrip.parse(data)` read a
  binary; its methods return what the CLI's modes print, as frozen objects
  with type hints (a stub and `py.typed`): `functions()` with entry, end,
  file, line and the signature with its source, `pc_location(pc)` with every
  frame, `types()` with Go-syntax names, kind, size, package path, fields and
  methods, `itabs()`, `buildinfo()`, `info()` (the `--info` summary),
  `strings()` (literals with their uses), `garble()` and `reflect_names()`;
  `unstrip.diff(old, new)` pairs two builds. A file that does not read raises
  `unstrip.UnstripError` with the reason the CLI gives. One abi3 wheel per
  platform for CPython 3.9 and newer: Linux x86_64 and aarch64 (manylinux),
  macOS arm64, Windows x86_64, and a source distribution. CI builds the wheel
  and runs the pytest suite on Python 3.9 and 3.14; the release workflow
  builds the wheels and publishes them to PyPI through trusted publishing once
  it is set up (CONTRIBUTING.md says how).
- Standard library functions get the signature their Go release declares,
  parameter names included, free functions too: `fmt.Sprintf(format
  string, a ...any) string  (stdlib go1.26.0)`. The table,
  `signatures.txt` in the new `unstrip-stdlib` crate (Apache-2.0 only, with
  Ghidra's NOTICE; unstrip stays MIT or Apache-2.0), is generated by
  `tools/stdlib-sigs` from the
  Go API snapshots Ghidra 12.2 ships under the Apache License 2.0 (go1.15.0
  to go1.26.0 and Ghidra's patch-release diffs up to go1.24.6, 135 releases,
  deduplicated across them to 1.7 MB). unstrip uses it through the default
  `stdlib-signatures` feature; with `--no-default-features` signatures come
  from method tables only. Release archives carry unstrip-stdlib's NOTICE and
  LICENSE-APACHE next to the binary. A binary reads the nearest table release at or before
  the one in its build info, and the marker names it. A function gets a
  signature only when the table lists its exact name, its source file is in
  its package's directory, its name is once in the pclntab (or twice as an
  ABI wrapper pair), and every platform the build could be for declares it
  the same; generic functions and functions that name a generic type get
  none. A signature from the binary's method tables wins and stays unmarked.
  The default listing, `--addr`, `--xrefs` and the IDA, Ghidra and Binary
  Ninja comments show them; `--format json` adds `signature_source`
  (`reflection` or `stdlib`) and `signature_release`. The Ghidra script
  applies a prototype to a table function when every type it names is one
  of the binary's type descriptors, from the table's package, and the
  function is plain Go (not assembly, not an ABI wrapper); on four test
  builds (Go 1.15 to 1.26, amd64 and 386) those scripts applied in Ghidra
  12.2 headless with no failure. On builds of a
  test program with Go 1.15.15, 1.18.10, 1.20.14 and 1.22.12 (linux/amd64,
  windows/386) and Go 1.26.8 (also linux/arm64), 2,752 to 3,333 more
  standard library functions per build have a signature (81 to 90% of them
  now, from 43 to 49%). Against DWARF of the same builds, all of the 2,516
  to 3,159 per build that could be compared matched, except: Go 1.15 to 1.20
  DWARF leaves out blank parameters the table has (14 to 16); on Go
  1.22.12 one result type and 4 or 5 parameter names come from the
  GOEXPERIMENT variant of a runtime file the default build does not use;
  on Go 1.26.8, read with go1.26.0, 10 functions that later patch releases
  changed. Library: `unstrip_stdlib` (`release_for`, `lookup`,
  `does_not_return`, `Signature`, `Param`, `Platform`, `Release`),
  re-exported with `by_pc` and `context` as `stdlib::signatures`,
  `funcsig::with_sources`, `funcsig::stdlib_prototypes`,
  `funcsig::from_reflection`,
  `funcsig::FunctionSignature`, `funcsig::SignatureSource`, and
  `output::write_function_list`.
- `--strings` prints exact string literals: each literal's address, length
  and bytes, with every instruction that uses it and the function it sits
  in. A literal is reported only where the binary pairs its pointer with its
  length (two consecutive argument or result registers at a call or return,
  two adjacent stored words, or a static header in data) and the pair fits
  the linker's string table, which is sorted by length and packed. amd64,
  arm64 and 386. On amd64 and arm64 builds of Go 1.15, 1.20 and 1.26,
  plain and garbled, every reported literal was one the compiler emitted and
  every function attribution checked against `-gcflags=-S` was right. The
  library call is `strings::literals`, returning `strings::Literals`.
- The instruction scanners read 386 code: the call graph (`--xrefs`),
  `--xref`, `--goroutines`, `--xref-readers` and `--xref-writers`, itab
  reachability, and `--strings`. Each function is decoded from its entry,
  not swept byte by byte. A goroutine's funcval is read from the spawner's
  last stack argument, data references are the absolute operands and
  address immediates of MOV, LEA, PUSH, CMP, CALL and JMP, and a string
  argument pairs through the two stack words it is stored to. On Go 1.15,
  1.20 and 1.26 builds of a `net/http` server and `testdata/strlits.go`
  for linux and windows 386, the direct calls, spawn sites, resolved spawn
  targets and data references were exactly the ones `go tool objdump`
  shows, and every literal and function attribution `--strings` reported
  was one the compiler emitted (97 to 99% of the literals were found).
  `--xref` on 386 reports direct calls only.
- The instruction scanners read 32-bit arm, mips, mipsle, mips64,
  mips64le, ppc64, ppc64le and riscv64 code: the call graph (`--xrefs`),
  direct calls for `--xref`, `--goroutines`, `--xref-readers` and
  `--xref-writers`, itab reachability, `--strings` and the `--diff` code
  passes. The four decoders share one instruction model
  (`disasm/risc.rs`): an address is an upper part (`LUI`, `ADDIS` from
  zero, `AUIPC`) and the `ADD`, load or store after it, with `DADDU` of
  R28 on mips64, or on arm a literal-pool word after the function. A mips
  branch delay slot is read before its branch, riscv64 compressed
  instructions and `AUIPC` with `JALR` calls are read, and so are POWER10
  prefixed instructions. A string argument pairs through two stack words
  on arm and mips, and on ppc64 before Go 1.18 and riscv64 before Go 1.19,
  and through the register ABI from those releases. On 83 builds of
  `testdata/strlits.go` (Go 1.17 to 1.27) and `testdata/beacon` (Go 1.24
  to 1.27) for those architectures, the call graph (10,007 to 46,093 calls
  a build) and the 2,296 goroutine spawn sites were exactly the ones
  `go tool objdump` shows (on mips, which objdump does not decode, every
  `JAL` in the function), a `go` or `defer` closure resolves through its
  wrapper as on amd64 (every statement of `testdata/spawns.go` as on
  amd64), all 8,447 itabs were reachable, every reported literal was one the
  compiler emitted with 88 to 97% of the uses found, and every address
  the code's relocations name was a data reference (or the field past it
  that the access reads).
  `--diff` paired 91 to 92% of the functions of two garble v0.18.0 seeds
  of `testdata/beacon` (Go 1.27.1; arm, mips, ppc64le, riscv64), and every
  pair `garble reverse` resolves was right. Not covered: calls through an
  itab, which `--xref` finds on amd64 and arm64 only.
- `testdata/build-fixtures.sh` builds `featureset.go` and `strlits.go` for
  linux arm (GOARM=7 and 5), mips, mipsle, mips64, mips64le, ppc64,
  ppc64le and riscv64, and `strlits.go` with Go 1.17 for ppc64le and Go
  1.18 for riscv64, before the register ABI; `tests/archscan.rs` and
  `tests/strlits.rs` check the scanners on them.
- `--xref-readers` and `--xref-writers` on arm64: an `ADRP` with the `ADD`,
  load or store after it, reported at that second instruction, and the
  `ADRP`, `ADD`, `MOVD (R27)` triple Go 1.18 and earlier use for a global
  as one load or store. On Go 1.15, 1.20 and 1.26 builds (linux, and Go
  1.26 darwin and windows), every reference matched `go tool objdump`.
- Type identity on `types::Type`: `pkg_path` (the import path of a named
  type, from its uncommon block, as `reflect.Type.PkgPath()` gives it),
  `named`, `align`, `field_align`, and `methods`, the uncommon method table:
  every method's name, method type, and the `Ifn` and `Tfn` entries resolved
  to code addresses (`types::Method`); on the 55 builds named below each one
  is the entry of a pclntab function. `--types --format json` carries them.
  `sync.Mutex` and `internal/sync.Mutex` are now told apart.
- `types::TypeNames` renders references in a recovered type set as Go
  source writes them: `name`, `signature` and `field`. Where two named types
  share a name in different packages, both are written with their import
  path (`internal/sync.Mutex`), and so is every type that mentions one
  (`[]*internal/sync.Mutex`).
- Go 1.2 to 1.15 binaries are read (pclntab magic `0xfffffffb`): every
  function with its file and line, PC lookups, line tables, SP deltas and
  PCDATA. The function table matches `debug/gosym` entry for entry on every
  build checked: Go 1.2 to 1.4 for Windows, and Go 1.5 to 1.15 for Linux,
  Windows and macOS (amd64, 386, arm, arm64).
  Windows builds from Go 1.8 and older keep the table inside `.text` and used
  to fail with "no pclntab section found"; they are found and read too. The
  readers built on funcdata (inline tree, ArgInfo, defer records, stack
  objects, pointer maps) return `None` on those releases.
- Types and itabs of Go 1.7 to 1.15 binaries, through two more moduledata
  layouts: `moduledata::Layout::V107` (Go 1.7) and `V108` (Go 1.8 to 1.15,
  with `textsectmap`). Struct sizes and field offsets match DWARF and the itab
  count matches `go tool nm` on every build checked. Go 1.7 to 1.9 leave the
  itab method slots zero for the runtime to fill; each slot is resolved from
  the concrete type's method table the way the runtime does it. Go 1.7 and
  1.8 store an embedded field with an empty name and no flag; it is flagged
  embedded and named after its type, as reflect names it.
- The Ghidra script applies method prototypes: typed parameters and results
  with custom storage that follows Go's ABI (registers on amd64 from Go 1.17,
  the stack on 386 and older amd64), marked `abi-internal` or `abi0` when the
  compiler spec has it. IDA and Binary Ninja keep the signature in the comment.
- The scripts label itabs (`go:itab.*T,I`), type descriptors (`type:T`) and
  `runtime.firstmoduledata` under the linker's names (`go.itab.` and `type.`
  before Go 1.20).
- `export::write` and `export::Export` take the prototypes, itabs, moduledata
  address, pointer size, ABI and linker naming; `write_script` is unchanged.
  `funcsig::prototypes_by_pc`, `funcsig::Prototype`,
  `RecoveredMethod::receiver_type` and `types::recover_with_roots` support them.
- A CI job runs the Ghidra script headless (Ghidra 12.2, PyGhidra) on Go 1.26
  amd64 and 386 and Go 1.15 amd64 builds and fails on any failed declaration,
  function, prototype or label.
- `Pclntab::pc_location`: every frame at a PC, innermost first, as the Go
  runtime's traceback and `runtime.CallersFrames` report them. Each frame
  (`PcFrame`) has its function, file and line, the PC that position was read
  at, and whether it was inlined. The line is the PC's own for the innermost
  frame and the line of the inlined call for each frame outside it, read at
  the inline record's parentPc through the Go 1.16 to 1.19 and the Go 1.20+
  record layouts. `PcLocation` also gives the physical function's entry and
  `inlining`: `Inlining::Unread` when the tree cannot be read (always on Go
  1.2 to 1.15, on Go 1.18+ without `with_gofunc`, or when a record does not
  decode), and then only the physical frame is listed, at the PC's own
  position. A test program with up to five levels of inlining, closures,
  methods, a generic function and a second package, built with Go 1.16,
  1.17, 1.18, 1.20, 1.22, 1.24 and 1.26 for windows/amd64 and windows/386,
  with and without `-gcflags=-l`, ran `runtime.Callers` and
  `runtime.CallersFrames` on its own stacks: all 1,162 frames the runtime
  printed match. Against the DWARF inline tree of the same builds and of
  linux/arm64 builds, at every PC of the program's functions, all 144,666
  frames match, and the innermost frame agrees with `go tool objdump` (Go
  1.26.8) on every instruction. Frames of compiler-generated wrappers are
  listed; the runtime hides them, so a `go` statement's `gowrap` function
  (Go 1.21+) is one frame more than its traceback shows.
- `GoroutineSpawn::location`: the frames at the call site. `find_spawns`
  reads the inline tree of a Go 1.18+ binary when its `Pclntab` has the
  gofunc.

- `--info` opens with a triage summary: the Go release (from the build
  info), the build ID, the main module and its version, GOOS/GOARCH,
  `CGO_ENABLED`, the VCS revision, time and modified flag, and the garble
  verdict `--detect-garble` gives. Before Go 1.18, which records no build
  settings, GOOS/GOARCH come from the entry point's name
  (`_rt0_amd64_linux`), and the line says so. `--format json` carries the
  same fields. Checked against `go version -m` and `go tool buildid` (Go
  1.26.8) on 33 builds of one program: Go 1.13, 1.14, 1.15, 1.16, 1.17,
  1.18, 1.20 and 1.26 for linux amd64, arm64 and 386 and windows amd64 (Go
  1.16 and 1.17 linux only), a Go 1.26 build with `CGO_ENABLED=1`, one from
  a modified tree, and a garble v0.18.0 build. Every field matched, and the
  garble verdict was the one `--detect-garble` gave.
- When a file has no Go metadata, `--info` prints why instead of a bare
  error, and every other mode's error says it too: packed (UPX by its
  `UPX!` header or section names, other packers by section names, or a
  high-entropy layout), truncated (the file is shorter than its headers
  say), a Go program carried as data, not a Go program, or not an ELF, PE
  or Mach-O file. `--format json` prints the reason, the container, the
  file size and entropy. Library: `triage::diagnose`.
- `--format goresym` prints the whole binary as GoReSym's JSON
  (`GoReSym -t -d -p`, master `fa3f0577`): the same field names, nesting
  and JSON types, so a script or pipeline written for GoReSym reads it.
  `--strings` adds `Strings` from the proven literals. docs/USAGE.md lists
  the fields unstrip fills differently.
- The function listing gives each function's size, and `--format json` its
  `size` and `end`. `Function::size` is the distance to the next functab
  entry, the end `debug/gosym` reports.
- Library: `triage::triage` and `triage::Triage`, `triage::build_id`,
  `triage::entry_point_platform`, `goresym::document`, `Pclntab::files`
  (the file table as `debug/gosym` lists it), `BuildInfo::setting`,
  `GoBinary::read_loaded`, and `output::go_version_from` for a caller that
  parsed the build info already.

### Changed

- `gobin::Arch` names mips, mipsle, mips64, mips64le, ppc64, ppc64le,
  riscv64, s390x and loong64 builds. `--info`, the JSON `arch` fields and
  the Python `Binary.arch` give those names where they gave `other`, and
  so does the `goarch` the triage falls back to without build info.
- A code mode on an architecture without a scanner (s390x, loong64)
  fails with "no instruction scanner for s390x; ... are read", not "only
  little-endian binaries supported today", and `--itabs` says on stderr
  why every entry's reachability is unknown.
- Breaking: `capabilities::compute` takes a `capabilities::Facts` instead of
  the function, type and itab lists (`Facts::from_symbols` builds one from
  them), and `Capability` carries owned strings plus `revision`, `source`,
  `scope`, `attack`, `mbc` and the `match` block. `CapabilityReport` adds
  `unevaluated`. The `itabsig` module is gone: its six `iface.*` method-set
  fingerprints are rules now, with the same ids.
- `--caps` marks a hit linked when all its evidence is standard library
  code that only the standard library calls (`crypto/rsa` in a program that
  speaks TLS), lists those hits on one line after the others, and gives
  each hit's `scope` in JSON. On a garbled build stderr says how little the
  rules can see.
- `offensive.shell.exec` and `offensive.rawsock` are plain library use and
  move to the `process` and `network` categories; `offensive.revshell` is
  in `execution` and `offensive.sliver` in `c2`. The ids are unchanged.
- COMPARISON.md is gone; docs/BENCHMARK.md has the measured numbers
  against GoReSym and how to reproduce them.
- Breaking for stored hashes: `--fingerprint` hashes what the program's
  own source fixes (scheme `portable-v1`): its main module and dependency
  modules, the names of its own functions, the shapes of its own named
  types without sizes or offsets, and the itabs of its own types. One
  source hashes alike for every target: the 16 Go 1.26.8 builds of a test
  program (linux 386, amd64, arm, arm64, mips, ppc64le, riscv64, s390x;
  windows 386, amd64, arm64; darwin amd64, arm64; PIE; `-trimpath`) give
  one hash, and so do its 6 Go 1.27.1 builds and each group of the
  repository's fixtures. Across Go releases it changes where the compiler
  names the program's code differently (Go 1.22 to 1.27 share one hash);
  garble builds hash alike only with the same `-seed`. The literals the
  program's own functions use get their own hash, `literals_sha256`, kept
  out of the main one since the scanner reads amd64, arm64 and 386 only.
  2.1 hashed names against a fixed list of standard library prefixes,
  which let architecture-specific symbols in. Library:
  `fingerprint::portable`, `fingerprint::Portable`; `fingerprint::compute`
  keeps the old hash.
- Breaking for scripts: every `--format json` document is an object that
  starts with `schema_version` (now 1), which goes up when a field is
  removed, renamed or changes type or meaning, or a document changes shape.
  Modes that printed a bare list or map put it under a key: `--types` under
  `types`, `--itabs` `itabs`, `--goroutines` `sites`, `--xrefs` `edges`,
  `--xref` `call_sites`, `--xref-readers` and `--xref-writers`
  `references`, `--data-at` `rows`, `--addr-file` `entries`, `--strings
  --strings-runs` `runs`, `--reflect-names` `names`. `--format goresym` is
  GoReSym's schema and is unchanged. A test runs every JSON mode and checks
  the field. `output::SCHEMA_VERSION` holds the value.
- docs/EXPORTERS.md says which scripts were run in their tool (the Ghidra
  script, in Ghidra 12.2 headless and in CI) and which were not (IDA and
  Binary Ninja), and how to set up PyGhidra: Ghidra 12.2 ships JPype wheels
  for CPython up to 3.13, so a newer CPython needs a C++ compiler. The README
  presents the three scripts accordingly.
- Garble verdicts change. An unknown pclntab magic is no longer conclusive
  alone: one corrupted byte, or a Go release with a new magic, sets it too.
  With an overwritten build version or hashed names it is `garbled` at 1.00
  as before; alone, it is `indeterminate` (exit code 2). Without the magic,
  the build version and the two name signals are weak: all three make
  `garbled` at 0.75, two make `indeterminate` (2.1 said `garbled` at 0.75).
  A release written without a patch number (`go1.8`) counts as a real
  release, and a short name counts as hashed only when its package name
  reads as a hash, so `main.main` and `fmt.Println` do not.
  `output::GarbleReport::verdict` asks for the magic and one other signal.
  A Go 1.26 build with one byte of its magic changed went from `garbled
  (confidence 1.00)` to `indeterminate`. On three real Go 1.8 and 1.22
  programs that tripped one weak signal, none trips now. Every garble
  build in the tests (garble v0.14 to v0.18) and three garbled real
  programs stay `garbled`.
- A binary built with a Go release past the standard library table's last
  minor release (go1.27 against go1.26.0) gets table signatures only for
  the API the Go 1 compatibility promise keeps unchanged: exported
  functions and exported methods of exported types, outside `internal`,
  `vendor`, `syscall` and `unsafe`. stderr says so once. Before, every
  table function got its go1.26.0 declaration, and DWARF of a Go 1.27.1
  build contradicted at least 15 of them (`fmt.(*pp).fmtString` gained
  parameters, `runtime.decoderune` takes `k uint`). On that build 33
  functions keep a table signature, from 1,390. `stdlib::signatures::context`
  returns a `Context` (`release`, `platform`, `go_version`,
  `newer_than_table`), and `by_pc` takes it.
- Breaking for scripts: `--detect-garble` exits 0 for a clean binary and 1
  for a garbled one, the reverse of 2.1. 2 (indeterminate) and 3 (the file
  does not read as a Go binary) stay. A clean binary is a success, as a CI
  gate expects, and a script that tested for 0 to find garble tests for 1.
  `garble::GarbleAssessment::exit_code` returns the same values. `--info`
  gives the same verdict and still exits 0.
- `--degarble` is `--reflect-relabel`. It puts back only the names garble's
  reflection table holds, mostly types, struct fields and the methods
  reflection reaches; hashed function names of user code and libraries stay
  hashed. `--help`, the README and USAGE say so and point at
  relift for full degarbling. `--degarble` still works in this release,
  hidden from `--help`, and prints a one-line deprecation note on stderr.
- `funcsig::Prototype::receiver` is a `funcsig::Receiver`: the receiver's
  type, an itab slot's data word, or none for a function.
  `export::Export::signatures` maps PCs to `funcsig::FunctionSignature`.
- `--itabs` marks arm64 and 386 itabs `(reachable)` or `(unreachable)`
  from a scan of their code, where it printed `(reachability unknown)`;
  `dataxref::referenced_addresses` reads arm64 and 386 code, and on 386
  data words are 4 bytes.
- `--addr` and `--addr-file` print a PC in inlined code as a line with the
  PC and its offset in the physical function (`0x00000000004a0225
  main.physical+0x25`), then one `(inlined)` line per inlined frame and the
  `(physical)` line, as before. `--addr-file` used to print the frames with
  no PC, so lookups could not be told apart. A PC outside inlined code is
  still one line. When the inline tree is not read (Go 1.2 to 1.15), a line
  under the lookup says so.
- `--addr` shows the physical function's signature at any PC in it, not only
  at its entry.
- `--goroutines` prints the frames at each call site under it, one indented
  line each, so the function holding the call is named. The summary line is
  unchanged.

- `--types` prints Go syntax: struct fields as declared
  (``C2 string `json:"c2"` ``, `Next *main.Node`, an embedded field as its
  bare type) and interface methods with their signatures
  (`Handle([]uint8) ([]uint8, error)`). They printed `type@0x...` and
  `.Handle(): type@0x...`. `--filter` also matches the path-qualified name.
  Checked against `reflect` on a test program (`testdata/typeid`) built with
  Go 1.7 to 1.27 for Windows, Linux and macOS on amd64, 386 and arm64, 55
  builds: all 5,850 types a `reflect` walk of the program reaches have the
  same name, package path, kind, size, alignment, fields, interface methods
  and exported methods. Rebuilt from its parts, each of the 114,398 unnamed
  types in those builds and the testdata fixtures equals the name the
  compiler stored.
- `--strings` prints literals instead of printable runs, which often glued
  a dozen literals into one line. `--strings --strings-runs` prints the runs
  as before, on every architecture. `--strings-min` now defaults to 1 for
  literals and stays 8 for runs, and `--filter` matches a literal's text.
- `Pclntab::parse` and `GoBinary::parse` no longer return
  `UnsupportedPclntabVersion`, and `pclntab::unsupported_pre118_magic`
  returns `None` for every magic.
- Struct declarations in the scripts have typed fields: `GoString`,
  `GoSlice`, `GoIface` and `GoEface` for strings, slices and interfaces,
  nested structs by value (declared first), pointers to the declared type and
  arrays of the element type. They used to be byte arrays and `void *`. Each
  declaration is packed with Go's padding spelled out, so 386 offsets hold in
  tools that align 8-byte fields to 8, and each script checks the parsed size
  against the recorded one. Ghidra declarations use `intN_t`: the golang
  compiler spec makes `int` 8 bytes.
- Ghidra and Binary Ninja labels are the Go names; Ghidra keeps the Go type
  name as each declared type's description.
- The ABI0 side of each ABI wrapper pair, which shares its pclntab name with
  the other side, is labeled `name.abi0` as the Go linker labels it, and both
  comments give the other address.
- Every script ends with a count per kind and `unstrip: done, N failures`.
  The declaration helper is `_type(name, decl, size, go_name)`; it was
  `_struct(decl)`.
- `--info --format json` gives the garble verdict as `garble`, the object
  `--detect-garble --format json` prints. `garble_magic_rewritten`,
  `garble_version_overwritten`, `garble_hashed_names` and `garble_verdict`
  are gone: they came from a second, older rule that could disagree with
  `--detect-garble` on the same file.
- Build settings keep their key as recorded and drop the quotes around a
  quoted value, as `go version -m` prints them: `-buildmode exe` and
  `-ldflags -s -w`, which were `buildmode exe` and `ldflags "-s -w"`.
- `--diff` pairs two garble builds of the same source made with different
  seeds. It paired by name alone, so on two garble v0.18.0 seeds of one
  Go 1.27.1 program it reported 2,112 functions added and 2,112 removed
  that sit in both; it now pairs 1,917 of them, groups 190 as ambiguous
  and leaves 3 added and 5 removed. After the name it pairs by address
  when the two layouts match, by garble's reflected-name table with
  `--reflect-relabel`, by the code with the fields zeroed that change
  with the layout and the seed (addresses, call targets, stack-slot and
  itab-slot offsets), by the opcodes alone for `-literals` code, and by
  the call graph, including closures and deferred functions whose address
  the code loads. A code, shape or call-graph match the paired neighbors
  argue against is refused, and functions with more than one candidate
  are reported in `ambiguous` instead of paired by guess. Each pairing has
  a `method` and a `confidence` (`High`, `Medium`, `Low`); the text output
  counts both and `--filter` shows them per pairing. Checked against
  `garble reverse` on garble v0.18.0 builds of beacon and depsdemo for
  linux amd64, arm64 and 386: 87 to 92% of the shared functions paired
  with no wrong pair on default builds, 83 to 87% with at most one wrong
  pair per build pair with `-literals`; on garble v0.14.2 `-literals`
  builds, 80% with 12 wrong of 5,057. Code is read on amd64, arm64 and 386. `--port-symbols`
  writes `Low` pairings as comments and ports the reflected name where
  there is one. Library: `diff::pair`, `diff::Build`, `diff::read_code`,
  `diff::CodeFacts`, `diff::FunctionCode`, `diff::Method`,
  `diff::Confidence`, `diff::Ambiguity`, `diff::FunctionRef`, the
  `DiffReport` fields `ambiguous_old`, `ambiguous_new`, `code_compared`
  and `ambiguous`, the `Pairing` fields `method`, `confidence`,
  `old_reflect_name` and `new_reflect_name`, and `Error::Diff`.
  `diff::compute` takes the same arguments as before.

### Fixed

- `--strings` reported a run of zero bytes as a literal where code
  compares a large value with its zero value: `crypto/mldsa.Verify`
  passes `runtime.memequal` a static zero array and its size (2,720 bytes
  on amd64 and arm64 with Go 1.27). On a big-endian mips Go 1.27 build the
  block also let a static header outside the string table through. A run
  of 16 or more zero bytes is now dropped, counted as `zeros` in
  `Dropped`.
- `--caps` no longer fires on hello world: `fs.file.rw` matched the
  `*os.File` itab behind `os.Stdout`, and `proc.syscall` matched
  `syscall.Syscall`, which every program links. `offensive.revshell`
  matched shell names against function names and never meant what its
  name says; it now needs a shell path among the string literals, a call
  to `os/exec` and a network dial. The cloud, database, container,
  websocket and Sliver rules looked for package paths in type names, which
  carry only the package name, and never fired; they match packages now.
- A Go program with bytes written in front of it was reported as "not an
  ELF, PE or Mach-O file". It is now read in place (see Added). Where it
  cannot be, the reason (`embedded_go_image`) gives its offset, length and
  platform: "a Go program (linux/amd64) starts at file offset 0x384 and
  runs 1802402 bytes; read it with --offset 0x384, or write it out with
  --carve".
- `--symbols-as elf` on a PE file, or `pe` on an ELF file, refused the run.
  The symbol table is written in the format the input has, with a note on
  stderr. `macho` is accepted as a name and refused with the reason: there
  is no Mach-O writer.
- A reader that closed stdout early (`unstrip x --format json | head`)
  made unstrip print `The pipe is being closed. (os error 232)` on Windows,
  or `Broken pipe` elsewhere, and exit 1. It stops quietly and exits 0.
- `--info` printed `text start: 0x0000000000000000` for every Go 1.2 to
  1.17 binary, whose pclntab header has no text start. It prints `n/a`
  there, and `text_start` is `null` in the JSON of `--info` and of the
  listing (`None` in the Python package's `Info`). `Pclntab::text_base`
  gives the value with that distinction; `text_start` still returns 0 there.
- Every function address was wrong on a Go 1.26 or later binary whose
  external linker (cgo) put C code in front of the Go code: the pclntab
  header leaves its text start zero there, and the table was read from the
  start of the text section instead of `runtime.text`. On a Go 1.26.2
  windows/amd64 cgo build all 10,273 functions came out 0x540 bytes low,
  and everything that uses addresses inherited it: the listing, `--addr`,
  `--xrefs`, literal uses, `--symbols-as` and the scripts. The table is
  read from `moduledata.text`, as the runtime does, when the moduledata
  agrees with it (its first entry measured from there is
  `moduledata.minpc`); `GoBinary::text_addr` holds that address. A test
  checks the entry of `runtime.goexit` against the instructions its
  assembly declares on every fixture, and another builds the external
  linker's layout (text section starting before `runtime.text`, zero text
  start) from ELF, PE and Mach-O fixtures, since no C toolchain is needed
  for that. On 25 other real Go programs the addresses are unchanged.
- `--strings` and `--strings --strings-runs` printed nothing on Windows
  builds of Go 1.10 and older, which have no `.rdata`: the linker writes the
  read-only data into `.text` after the code, and the scanners skipped it.
  That part of `.text` is read now. Go 1.7 to 1.10 builds of a test program
  give the same literals as its Go 1.11 build, from none, and a real Go 1.8
  program gives 3,522, from none. Go 1.2 to 1.6 code rarely pairs a pointer
  with a length the way the scanner reads, so there few of a program's own
  literals are found; the runs are printed. stderr says so when no literal
  is proven, and when no printable run is found. The runs leave out the
  pclntab, also where it sits inside `.rdata`.
- garble v0.18 reflected-name tables with fewer than 8 pairs were not found:
  a fixed floor kept chance runs of string headers out, and garble v0.18 no
  longer pads the table with hashed reflect internals. A table is
  recognized by its structure now, whatever its size: the slice header of
  garble's injected `[]string` with `len == cap`, keys strictly ascending,
  each key a name garble's hash makes (6 to 12 characters, exported exactly
  when its original is), on a binary whose pclntab magic garble rewrote.
  A garble v0.18.0 build of a program with one reflected struct gives its
  4 pairs, from none; garble v0.16 tables read as before, and no clean
  fixture gives a table. Big-endian binaries are read too.
- Mach-O literals reached through a static header in `__DATA_CONST,__rodata`
  were missed: the section was classified as other and not scanned. It is
  read-only data now. darwin builds of a test program give 19 of its 19
  literals, from 14.
- itab slots the linker pruned printed as methods of the concrete type. A
  slot that holds `runtime.unreachableMethod` is marked `(pruned:
  runtime.unreachableMethod)` in `--itabs`, and `itabs::ItabMethod::pruned`
  (`pruned` in JSON and in the Python package) is true. 52 of the 90 slots
  of a Go 1.26 linux/amd64 build are.
- Types were not read on big-endian binaries (mips, s390x): the type reader
  read its words little-endian. It reads them in the binary's byte order
  now. On Go 1.26 mips and s390x builds of a test program the structs,
  fields, offsets, field types and interface methods are the ones its 386
  and amd64 builds give: 24 of 24 fields, from none. `--format goresym`
  fills `Types` and `Interfaces` there.
- README said string literals were read on every Go release; they are
  proven from Go 1.7, and on Go 1.2 to 1.6 few are. USAGE says the
  `--detect-garble` exit codes hold since 2.2.0.
- An interface that holds another package's unexported method lost that
  package's qualifier when `types::TypeNames` rebuilt its name
  (`interface { l6YEa0_I.i4PgAHAjW(...) }` came out without `l6YEa0_I.`).
  The method's package path is read from its name
  (`types::InterfaceMethod::pkg_path`), and the qualifier is written as the
  compiler writes it, by package name, which garble hashes apart from the
  path. Seen on a garble v0.18.0, Go 1.27.1 386 build; text output of plain
  builds is unchanged.
- README and USAGE said `--diff` paired what names left by masked code;
  the command gave the matcher no code, so it paired by name alone. The
  README's sample output came from no build in the repository; it now
  shows a run on two garble seeds of `testdata/beacon`, and README and
  USAGE describe the passes and the fields as they are.
- `--addr -f json` and `--addr-file -f json` printed text. `--addr` prints
  the location as one object (`pc`, `entry`, `frames`, `inlining`, and
  `signature` when known); `--addr-file` prints an array with one entry per
  PC, or an `error` for a PC no function covers and a line that is not a PC.
- Method tables of named map types (`http.Header`, `url.Values`) are found on
  Go 1.7 to 1.13, whose map type record differs from 1.14's: 1.7 to 1.10
  have an `hmap` type where 1.14 has the hasher, and 1.11 to 1.13 have
  neither. Their methods get signatures in the listing too.
- The Ghidra script created no functions in a program Ghidra had not
  analyzed: it called `createFunction` without a body, which Ghidra refuses
  ("Function body must contain the entrypoint"), so 2136 of 2137 functions
  failed on a Go 1.26 build. It disassembles the entry and lets Ghidra find
  the body.
- `--info` and `--detect-garble` could give different garble verdicts for
  one file. Both use `garble::assess` now.
- A UPX-packed file gave "no pclntab section found and magic scan turned up
  nothing". It now says it is packed with UPX and that `upx -d` unpacks it.
  An ELF packed by UPX has no section table, so the probe also reads UPX's
  `UPX!` header.
- `--buildinfo` on a Go 1.13 to 1.17 binary read the version's string header
  through the section table only, and failed with "string header unmapped"
  when no section covered it. It falls back to the PT_LOAD segments, as Go's
  `debug/buildinfo` reads it. Go 1.13 to 1.15 builds failed before the
  pclntab reader learned their table; on the builds above `--buildinfo` and
  `--info` read all of them.
- `--reflect-names --format json` printed text when the binary has no
  reflected-name table. It prints `{}`.
- `--buildinfo` failed with "buildinfo string header at 0x... unmapped" on a
  pre-Go 1.18 build made outside module mode (`GO111MODULE=off`, Go 1.15.15,
  `testdata/strlits.go`). Nothing sets `runtime.modinfo` there, so its string
  header is in `.bss`, which has no file bytes. A string header in memory the
  loader fills with zeros reads as an empty string, and the build info has
  the Go release alone, as `go version -m` prints it.
- `--xref` and `callsites::find` put an itab's first method pointer 40 bytes
  in. The runtime's itab has it at 24 on 64-bit from Go 1.10 and at 32 on Go
  1.7 to 1.9 (`runtime2.go`, then `internal/abi.ITab`). On arm64 a call
  through slot 2 was reported as a call to the method in slot 0, and calls
  through slots 0 and 1 were not found. The offset is the new
  `Itab::fun_offset`.
- `--xref` and `callsites::find` on arm64 reported every `LDR Xt, [Xn,
  #off]; BLR Xt` pair as a call through that slot of the itab asked about,
  whatever Xn held, so a call through any interface's slot 0 was listed
  under each method in a slot 0. A call is reported now only where the
  function builds the itab's address with `ADRP` and `ADD` and that
  register reaches the `LDR` of the slot, followed through copies, stack
  slots and paths that meet; it goes through the itab on at least one path.
  On linux/arm64 builds of `testdata/beacon` (Go 1.24.13) and
  `testdata/typeid` (Go 1.26.8), with symbols so that `go tool objdump`
  reads them, the 70 and 28 calls reported over every
  itab slot are exactly the ones a backward search over `go tool objdump`
  of the same builds finds. An interface value read from memory does not
  name its itab, so most interface calls are not reported.
- The `--dispatch-resolver ghidra` script turned a load offset into a slot
  with `fun` at 24 and 8-byte pointers on every binary. It carries the
  binary's own values: 24, or 32 on Go 1.7 to 1.9, on 64-bit; on 386 12
  from Go 1.23, 16 on Go 1.10 to 1.22 and 20 on Go 1.7 to 1.9. A 386 program
  is no longer refused. Checked on the Go 1.7 to 1.15 typeset builds and Go
  1.26 386 builds; the script was not run in Ghidra.
- `--itabs` marked every itab `(reachable)` whatever the code did: its data
  pass read `itablinks`, which lists every itab. An itab is reachable now
  when an instruction names an address inside it or a data word other than
  `itablinks` points at it; in a 64-bit position-independent ELF that word
  is read from its relative relocation. amd64 code is decoded from each function's
  entry, so a load into R8 to R15 (`LEAQ go:itab.*net.TCPConn,io.Reader(SB),
  R9`) or of a field (`MOVQ go:itab...+8(SB), BX`) counts; the byte sweep
  matched only REX.W forms naming the itab's first byte. The linker drops
  itabs nothing refers to, and on 14 test builds (Go 1.9 to 1.26; amd64,
  arm64 and 386; ELF, PE and Mach-O; PIE and garble) every itab is
  reachable; with the one `.data` word that points at context's
  `deadlineExceededError` itab cleared, that itab is not. Library:
  `dataxref::referenced_itabs` and `dataxref::code_references`;
  `dataxref::referenced_addresses` still reads every data word.
- `--itabs` marked 257 of the 277 itabs of a linux/386 PIE build of
  `testdata/beacon` (Go 1.24.13) `(unreachable)`. Position-independent 386
  code takes its own address from a `__x86.get_pc_thunk` call and names an
  itab as `LEAL disp(AX)` from there, which the scan of absolute operands
  did not see. `dataxref::code_references` follows the thunk's register
  now, and all 277 are reachable. Its relocations need no reading: a 32-bit
  ELF uses `.rel`, which keeps each pointer's value in the data word.
- The README said a method lists bare when the linker left out its type's
  `_type` record. In the case an outside review reported, `(*Beacon).Run`
  bare beside `(*Beacon).seal` with a signature, the type and its method
  table are there and the table names both methods: what the linker leaves
  out is the method's func type, which it writes only when that type is in
  the binary anyway (always for a method called through an interface or
  reflection, otherwise only when something else has the same signature).
  The README, USAGE and `types::Method::typ` say so, and
  `testdata/beacon` pins it.
- The README and USAGE say which functions get a signature:
  methods from the binary's method tables, with no parameter names (`_0`,
  `_1`, ...), standard library functions from the `unstrip-stdlib` table
  with them, and free functions outside the standard library none. They
  said every method on a type with a `_type` record got one.

## [2.1.0] - 2026-11-25

### Added

- `Pclntab::pc_position`: the file and line of a PC from the pcfile and pcln
  tables, the position `go tool objdump` prints.
- `output::go_version`: the Go release from the build info, with the byte scan
  as a fallback.
- `XrefResult::walked_edges`: the call edges a `callers_of` or `callees_from`
  traversal walked.

### Changed

- `--detect-garble` exits 3 when the file cannot be read as a Go binary. A
  clean binary still exits 1, garbled 0, indeterminate 2.
- `dataxref::referenced_addresses` returns an error on an architecture it has
  no code scanner for (anything but little-endian amd64) instead of an empty
  set.
- `--show value` hides only the `(*T).M` wrappers the compiler generates for
  value-receiver methods, which the binary marks as wrappers. It used to hide
  every `pkg.(*T).M` function, methods declared on `*T` included (888 of the
  962 it hid on a Go 1.26 test program). `--show pointer` keeps only those
  wrappers, and `(itab thunk)` marks only wrappers.

### Fixed

- An ELF cut short between the end of its pclntab and its moduledata is read
  at its own addresses. 2.0.0 read it with every function 0x1000 bytes low:
  without the section table the text address was the start of the segment
  holding the ELF headers.
- `--addr`, `--addr-file` and `--goroutines` report the line of the PC, not
  the line of the function's `func` keyword. `Pclntab::lookup_inline` gave the
  physical frame `Function::start_line`; it now reads the line table, at the
  outermost call site when the PC is in inlined code.
- The stdlib-interface list matches itab names again. Since 2.0.0 itab
  interface names carry no leading `*`, so nothing matched:
  `Itab::stdlib_interface` was always `None`, `--info` never printed its stdlib
  section, and `--fingerprint --behavioral` gave every binary the same hash.
- `--info`, `--buildinfo` and `--detect-garble` take the Go version from the
  build info. They took the first `go1.` string in the file, which is often
  another package's version string (`go1.23.0H9` for a go1.26.3 build).
- `--types-full` (`types::Mode::Full`) keeps only candidates that read as real
  type descriptors. The linear scan emitted hundreds of entries per binary
  with control-character names and sizes past 1e9.
- `--itabs` prints `(reachability unknown)` on architectures without a code
  scanner, instead of `(unreachable)` for every itab.
- `--xrefs --callgraph` honors `--from`, `--to` and `--depth`.
- The IDA, Ghidra and Binary Ninja scripts declare structs under C
  identifiers (`errors_errorString`). Ghidra's C parser rejected the dotted Go
  names: 524 of 540 declarations failed on a Go 1.26 test program, and all
  parse now. Two Go types that map to one identifier are told apart by the Go
  type hash.
- `--dispatch-resolver ghidra` finds the method slot the way Go compiles an
  interface call: a load from the itab into a register, then a call through
  it. It took the offset from the call instruction and divided by 8, which
  never matched Go code and was off by the three-word itab header, and it
  used Python 2's `long`, so under PyGhidra the slot was never found. The
  script now walks back from the call to the load, subtracts the 24-byte
  header, and runs on Python 3.
- `unstrip -h` printed version 1.0.0.
- README, COMPARISON.md and USAGE.md claims that did not hold: other tools and
  signatures (IDA applies reflection prototypes to methods; GoReSym emits
  function-type signatures without attaching them), goroutine resolution
  rates, the `--xrefs` timing, `delve` reading `--symbols-as` output, the
  `--diff` pairing passes, `--fingerprint --behavioral` being garble-stable,
  Mach-O and fuzzing coverage, and the missing `--reflect-names` and
  `--degarble` entries.

- A universal (fat) Mach-O whose arch slice points back at its own header no
  longer overflows the stack. The selected slice was unpacked as another fat
  binary, again and again; a slice is now parsed as a thin Mach-O, so such a
  file is an error.
- A Go program carried inside another file as data (a dropper's payload, an
  installer, an executable built with a Go binary in its data) is no longer
  read as the file's own code. When the container names no pclntab section,
  the scan could stop at the carried program's table, and a zero `textStart`
  (every Windows build, and Go 1.26 and later everywhere) anchored that
  function table at the container's `.text`: the carried program's names
  landed on unrelated machine code. A scanned table that no moduledata in the
  container references is now checked for positive evidence that it belongs to
  another image: an ELF, PE, or Mach-O header earlier in the file whose image,
  parsed on its own, has its pclntab at exactly that offset; a pointer size or
  PC quantum the container does not use; or entries that land on code without
  Go's stack-check prologue. Such a table is passed over and the scan resumes,
  so a Go program that carries another Go program still opens as itself.
  When no table of the file's own remains, `GoBinary::parse` returns the new
  `Error::EmbeddedGoImage`, with the carried program's offset, its length when
  its header is intact (so `bytes[offset..offset + len]` parses on its own),
  and its GOOS and GOARCH when known. A table nothing references and nothing
  ties to another image is read as before.

## [2.0.0] - 2026-11-06

### Breaking changes

- The structs unstrip returns are `#[non_exhaustive]`, so new fields no longer
  need a major release: `ModuleData`, `ContainerProbe`, `SectionInfo`,
  `GoBinary`, `Section`, `Function`, `FuncEntry`, `InlineFrame`, `Type`,
  `StructField`, `InterfaceMethod`, `Itab`, `ItabMethod`, `BuildInfo`, `Module`,
  `Replace`, `Setting`, `RecoveredMethod`, `CallSite`, `CallEdge`, `XrefNode`,
  `XrefResult`, `DataXref`, `DataRow`, `ItabMethodEntry`, `GoroutineSpawn`,
  `InlinedCall`, `CallGraph`, `Node`, `Edge`, `Capability`,
  `CapabilityReport`, `Fingerprint`, `Components`, `BehavioralFingerprint`,
  `GarbleReport`, `GarbleVerdict`, `GarbleAssessment`, `Signal`,
  `ReflectNames`, `DiffReport`, `Pairing`, `GoString`, and `InstallReport`,
  plus the new `FuncFields`, `LineSpan`, `InlineLeaf`, `OpenDeferInfo`,
  `StackObject`, and `PointerMaps`. A struct literal or an exhaustive
  destructuring pattern of any of them no longer compiles outside the crate:
  use the values the crate returns, and add `..` to patterns. Field access is
  unchanged.
- These enums are `#[non_exhaustive]`: `Error`, `moduledata::Layout`,
  `NameEnc`, `gobin::Container`, `Arch`, `SectionKind`, `types::KindData`,
  `output::Format`, `export::Target`, `callsites::Target`, `CallKind`,
  `dataview::As`, `dataview::Symbol`, `dataxref::Kind`, `goroutines::Resolution`,
  `garble::Verdict`, `diff::MatchKind`, `inline::NodeKind`, `inline::EdgeKind`,
  and the new `ArgComp` and `OpenDeferFormat`. A `match` on one of them from
  outside the crate needs a wildcard arm. Constructing their variants is
  unchanged.
- `ModuleData` has the new `typedesclen`, `itaboffset`, and `itabsize` fields,
  `ContainerProbe` the new `declared_size` and `import_count`, and
  `moduledata::Layout` the new `V127` variant.
- `moduledata::Layout`'s variants run oldest to newest (`Pre118` first), which
  changes their discriminants. Code that cast a `Layout` to an integer gets
  different values.

### Added

- `Default` for `Type`, `StructField` and `FuncEntry` (and `KindName`,
  `KindData`), so code that builds these values by hand starts from
  `Default::default()` and sets the fields it needs.

- Go 1.27 support. Go 1.27 dropped `moduledata.typelinks` and `itablinks`; the
  new `Layout::V127` reads its moduledata (the new `typedesclen`, `itaboffset`,
  and `itabsize` fields), and `ModuleData::type_addrs` and
  `ModuleData::itab_addrs` return the type and itab addresses on every layout,
  walking the types region in place on Go 1.27 as the runtime does. A Go 1.27
  binary used to have no moduledata, and so no types, itabs, or gofunc-relative
  funcdata.

- GOARCH=386 binaries. Type-graph recovery, method tables, itabs, build info,
  stack objects, garble's reflected-name table, the C struct declarations of the
  exporters, and the `--data-at` `ptrs`, `ifaces`, `slice-header`, and `string`
  views all read at the binary's pointer size. Checked on Go 1.17 to 1.27 Linux
  and Windows builds. The call, goroutine, and data-reference scanners still
  decode amd64 and arm64 code only; big-endian targets are still refused by type
  recovery.

- Per-function metadata readers on `Pclntab`, for the Go 1.16/1.17, 1.18/1.19,
  and 1.20+ layouts. Each takes the `FuncEntry` that `func_entry_at(pc)` returns:
  - `line_table` returns the per-PC source positions as `LineSpan { pc_lo,
    pc_hi, file, line }`, increasing and merged where adjacent; PCs with no
    resolvable file or a non-positive line are left out.
  - `sp_delta_at` reads the pcsp table; `pcdata_value` reads any PCDATA table.
  - `inline_leaf` returns the innermost inlined call at a PC as `InlineLeaf`.
  - `func_fields` decodes the fixed `_func` fields (`FuncFields`; `start_line`
    only on Go 1.20+), and `funcdata` the address of a funcdata slot.
  - `arg_info` decodes FUNCDATA_ArgInfo as the runtime's traceback printer
    walks it (`ArgComp`), and `arg_live_first` reads the first tracked spill
    slot from FUNCDATA_ArgLiveInfo.
  - `open_coded_defer_info` decodes FUNCDATA_OpenCodedDeferInfo in all three
    formats (Go 1.14 to 1.17, 1.18 to 1.21, 1.22+).
  - `stack_objects` and `stack_object_mask` read FUNCDATA_StackObjects and each
    object's pointer mask; `pointer_maps` and `stack_map_index` read the args
    and locals pointer bitmaps and the bitmap index at a PC.
  - `is_wrapper` checks the funcID against the binary's own FuncIDWrapper.
  - `parse_arg_info` and `parse_open_defer_info` decode raw record bytes, and
    the FUNCDATA_* and PCDATA_* index constants are exported.

- `ModuleData::is_pointer_word` tells whether a package variable's word holds a
  pointer, from the `gcdata` and `gcbss` GC programs expanded as the runtime
  does. `ModuleData::text_addr` maps a text offset to an address through
  `textsectmap`, and `ModuleData::itab_fun_offset` gives where an itab's method
  slots start.

- `ContainerProbe::declared_size`, the end of the section and segment data the
  headers describe (larger than the file when it is truncated), and
  `ContainerProbe::import_count`, the number of functions a PE imports.

### Changed

- An ELF whose section header table points outside the file (damaged on purpose,
  or a truncated download) is read from its program headers, as the loader maps
  it, instead of failing to open. The probe names its architecture and segments.

- `UnsupportedPclntabVersion` names Go 1.16 as the oldest release that is read.

### Fixed

- Build info on Go 1.17 and older: `BuildInfo::parse` now decodes the
  pre-Go-1.18 format (two pointers to the version and modinfo string headers),
  so those binaries report their Go version and modules.
- Struct field offsets on Go 1.16 to 1.18, which store `offset<<1 | embedded`,
  are decoded; the encoding is picked from the pclntab magic and the build
  version.
- Itab type names honor `TFlagExtraStar`, so a value type is no longer listed as
  a pointer (`*main.Shape = *main.Circle`).
- Method tables of named func types were read 4 bytes early, which produced
  thousands of nameless methods on every Go 1.23+ binary and some fabricated
  signatures. Methods of named map types are recovered on every map layout,
  including Go 1.27's `MapType`, and a method table with a nameless method or an
  offset outside its region is rejected as a whole.
- Itab method slots on 32-bit Go 1.23+: `fun[0]` is at 12, not 16, since Go 1.23
  dropped the pad after `hash`.
- The type-name encoding probe read the 64-bit `_type` layout and could garble
  every itab and type name of a 32-bit binary.
- Inline frames and inline trees on Go 1.16 to 1.19: `lookup_inline` and
  `decode_inline_tree` read the Go 1.20+ `_func` and `inlinedCall` layouts.
  Both now read each layout, and `lookup_inline` walks the inline tree on every
  supported release (`InlinedCall::start_line` is 0 before Go 1.20).
- pc-value tables honor the pclntab quantum (it was taken as 1, wrong on arm64),
  and a table offset of 0 means no table, as in the runtime.
- ELF NOBITS and Mach-O zero-fill sections (`.bss`, `.noptrbss`) have no file
  bytes; reads used to return whatever another section kept at that offset.
- A garbled binary whose Go version was overwritten no longer reports a bogus
  version such as `go1.go`, and the garble report flags the overwrite.
- The inline-tree docs no longer claim parentPc is -1 for top-level entries.

## [1.2.0] - 2026-07-01

### Added

- Parse the Go 1.16 and 1.17 pclntab (magic `0xfffffffa`). The header has no
  textStart, the functab entries are pointer-sized with absolute entry PCs, and
  the `_func` struct leads with a uintptr entry, all of which differ from Go
  1.18+. The reader branches on the magic and recovers the function table (names,
  entry addresses, file and line) for these releases, on ELF through the named
  section and on PE by locating the header in the magic scan. `functions`,
  `lookup`, and code-signature identification now work on a Go 1.16/1.17 binary
  that before reported no functions.

- Recover types and itabs on the Go 1.16/1.17 moduledata. Go 1.18 inserted
  `rodata` and `gofunc` after `etypes`; the new `Layout::Pre118`, selected from
  the pclntab magic, skips them so `types::recover_all` and `itabs::recover_all`
  reach the right `types`, `typelinks`, and `itablinks`.

- Decode pre-1.17 type-name lengths. Go 1.17 switched the runtime `name` length
  from a 2-byte big-endian prefix to a varint (1.18+ kept the varint), but Go
  1.16 and 1.17 share the pclntab magic, so the encoding is detected per binary by
  probing type names with both forms and keeping the one that decodes. With this,
  go1.16 type, field, and itab names resolve, not just their structure; go1.17 and
  1.18+ stay on the varint path unchanged.

### Changed

- A Go 1.2 to 1.15 binary is named honestly instead of read as a non-Go
  container. The pclntab locator knows the Go 1.16 through 1.20+ header shapes,
  so an older binary used to fall through to "no pclntab section found". A shallow
  recognizer, consulted only after the magic and structural scans fail, validates
  the version-independent header prefix and returns `UnsupportedPclntabVersion`
  with the named release, so a caller reports which Go built the binary rather
  than implying it is not Go.

- A container whose header goblin cannot parse now yields a best-effort probe
  (format, size, whole-file entropy, and the PE machine when the COFF header
  outlives a zeroed PE signature) instead of a bare parse error, so a sample with
  a deliberately damaged header still gets a summary.

### Fixed

- The functab walk bounds every offset, so a hostile or corrupt pclntab (a huge
  nfunc, a funcoff past the table, an out-of-range entry index) returns no entry
  instead of overflowing a usize. A property test runs thousands of mutated
  headers through parse, functions, and lookup for every layout, so a crafted
  pclntab cannot crash the reader.

## [1.1.0] - 2026-06-26

### Added

- `--reflect-names` recovers garble's obfuscated-to-original reflected-name
  dictionary from the data the runtime keeps for reflection. `--degarble`
  relabels the hashed identifiers in the function, type, and itab output
  back to those names where they are known.
- Parses the Go 1.26 moduledata layout. Recovery is now exercised across
  Go 1.18 through 1.26, including PIE address rebasing and arm64 type
  recovery.
- Recovers itabs and reads moduledata on 32-bit and big-endian binaries.
  Pointer size and byte order come from the container header instead of an
  assumed 64-bit little-endian. Type-graph recovery still requires 64-bit
  little-endian and reports a clear error rather than returning a wrong
  answer on anything else.
- Selects the matching slice from a Mach-O universal (fat) binary, and
  locates moduledata through the Mach-O `go_module` section.
- Recovers struct field tags into the type catalog.
- Recovers the ELF load base from the program headers when an ELF has had
  its section table stripped, so addresses still resolve.
- Finds the pclntab structurally when its magic has been rewritten,
  validating each candidate by layout instead of trusting the magic bytes.
- A container probe names packed and non-Go inputs by reason, so a file
  that is not a Go binary fails with an explanation instead of a misparse.
- `--fingerprint` emits a stable structural hash for clustering recompiles
  of the same source. `--behavioral` narrows it to the stdlib-interface
  method-set vector, which stays stable under garble.
- libfuzzer targets covering the parser entry points.

### Changed

- `--diff` matches functions by identity (name, then code signature)
  instead of by address, so a rebuild that moves code still lines the two
  binaries up.
- The export generator records which tool produced the output, in both the
  Ghidra metadata and the stats lines, so an export driven by another tool
  is not labeled as unstrip.
- `--buildinfo` degrades when the modinfo blob is stripped, reporting what
  it can recover instead of failing.
- `Pclntab` derives `Clone`.

### Fixed

- Bounds and overflow checks across the parsers for attacker-crafted
  headers: cutab index arithmetic, moduledata section offsets, PE section
  address arithmetic, the Mach-O fat-arch count, section file ranges, and
  moduledata slice extents are all verified or saturated before use.
- `--data-at` reads NOBITS sections without panicking and rejects
  implausible string headers.
- The pcHeader scan accepts a zero `textStart`.
- Pre-1.18 pclntab layouts fail with an honest version error instead of a
  partial misread.

## [1.0.0] - 2026-06-01

First public release.

### Added

- `--xref` runs on arm64 binaries (was amd64-only). Direct-CALL
  recognition is fully covered (BL with sign-extended 26-bit
  offset). Indirect-itab dispatch is recognized via the canonical
  `LDR Xt, [Xn, #slot]; BLR Xt` pair where slot equals the recovered
  itab slot offset; other arm64 dispatch shapes the compiler emits
  are silently skipped pending a real disassembler integration.
- `ModuleData::locate_all` walks `runtime.firstmoduledata.next` to
  return every chained module in a binary. On disk most binaries have a
  single moduledata so the returned vector usually has length 1; the
  chain shows up at runtime when a host loads a plugin or shared
  library, and any future on-disk multi-module fixture will now walk
  cleanly. The walker recognizes `next` structurally (each chained
  moduledata starts with a pcHeader pointer whose target carries the
  pclntab magic), so no version-specific tail-field offset table is
  needed.
- Method-signature recovery. The default function listing, `--addr`,
  and `--xrefs` now append a Go-syntax signature like
  `(_0 []uint8) (int, error)` to every method whose mtyp resolves to a
  funcType record. Two paths feed the recovery: every type's
  `_type.uncommon().methods` table, and every itab's method table.
  Disable with `--no-signatures`. Argument names are not in the binary;
  positional placeholders (`_0`, `_1`, ...) keep the shape correct.
  Coverage scope: methods on types the Go linker emitted a `_type`
  record for (every interface-method implementation, plus any type
  reached through reflection or stored as `any`) recover reliably.
  Methods on types the linker elided because nothing at runtime
  needed the type record stay bare. Free top-level functions are
  always bare. JSON output gains an optional `signature` field per
  function.
- `--xref <SYMBOL>` finds every call site that targets the given function
  name or hex address, grouped by containing caller. Scanner 1 resolves
  direct `CALL rel32` sites; Scanner 2 adds direct `CALL [rip+itab+slot]`
  indirect dispatch sites for any interface-method implementation,
  carrying the resolved itab address and interface method name inline.
- `--data-at <ADDR>` inspects bytes at a data address through every
  recovery map the binary has: function table, itab table, section map.
  Six interpretation modes: `bytes`, `qwords`, `ptrs` (qwords plus
  symbolize each value), `ifaces` (16-byte Go iface header resolved
  through the itab table, with the dispatched method body address
  inline), `slice-header`, `string` (with quoted preview). `--data-count
  N` reads N records instead of N bytes for the structured modes.
- `--xref-readers <ADDR>` and `--xref-writers <ADDR>` scan `.text` for
  RIP-relative instructions touching a data address. Five-kind taxonomy:
  `lea`, `mov-load`, `mov-store`, `cmp`, `call-indirect`.
- `--strings` walks read-only sections for printable runs with
  `--strings-min` and substring filter via `--filter`.
- `--info` prints a section map with `(ptr|noptr, ro|rw)` classification
  for every Go-relevant section.
- `--show value|pointer|both` hides Go's autogenerated pointer-receiver
  method thunks (or shows only thunks). Applies to the function listing,
  `--itabs` concrete column, and `--xrefs`. Itab-dispatched pointer
  thunks stay visible under `--show value` with an `(itab thunk)`
  marker.
- `--itabs` annotates each row with `(reachable)` or `(unreachable)`
  based on whether the itab address is referenced from `.text` or any
  data section. Suppress with `--no-itab-reachability`.
- `--buildinfo` synthesizes a fallback record from the pclntab magic
  byte when the modinfo blob is stripped. The synthesized `go_version`
  encodes the inference inline so downstream consumers cannot mistake
  the guess for ground truth.
- `unstrip::inline::inline_callgraph` reconstructs the inlined-call
  graph from a stripped Go binary's `FUNCDATA_InlTree`. Anonymous-inline
  nodes are preserved as first-class structural recoveries when callee
  names have been stripped (garble `-tiny`, `-ldflags=-s -w`).
- `docs/USAGE.md` reference with one paragraph per flag.
- `CONTRIBUTING.md` with development setup and PR conventions.
- `SECURITY.md` with the vulnerability reporting contact.
- `CODE_OF_CONDUCT.md` and GitHub issue / PR templates for the
  community-onboarding surface.
- README `Safety posture` section: what the parser does to defend
  against attacker-crafted bytes, and where it does not yet claim
  coverage (structured fuzzing, garble-update resilience, Mach-O
  integration fixture matrix).

### Changed

- `--info` and `--detect-garble` share one unified verdict. The two
  heuristics previously contradicted each other on the same input.
  `--detect-garble` defines exit-code semantics: `0` garbled, `1` clean,
  `2` indeterminate.
- `--itabs --filter` matches against interface-method names in addition
  to interface and concrete names.
- `--xrefs` text output is indented by depth-from-root. Truncation
  footer lands on stdout so piping through `less` does not hide it.
- `--help` output grouped into sections (`Analysis modes`, `Mode
  modifiers`, `Output`, `Rewrite the binary`, `RE-tool integration`).
  `-h` prints a one-screen cheat sheet of common invocations.

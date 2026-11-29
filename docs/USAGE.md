# unstrip usage reference

The full flag list with one paragraph per flag explaining when and how to use it. `unstrip -h` gives a one-screen cheat sheet of common invocations; `unstrip --help` gives the same flag list as below but condensed. Use this file when you want the longer "why" behind a flag.

Sections match the groupings in `--help`.

- [Analysis modes](#analysis-modes)
- [Mode modifiers](#mode-modifiers)
- [Output](#output)
- [Rewrite the binary](#rewrite-the-binary)
- [RE-tool integration](#re-tool-integration)

---

## Analysis modes

Each flag below picks a single analysis. They are mutually exclusive in spirit; pass one at a time.

### `--info`

The first answer about a binary. It opens with a triage summary: the Go release, read from the build info as `go version` reads it; the build ID (`go tool buildid`); the main module and its version; GOOS/GOARCH; `CGO_ENABLED`; the VCS revision, commit time and `(modified)` flag; and the garble verdict, the one `--detect-garble` gives, with the signals that fired. Go records GOOS, GOARCH, `CGO_ENABLED` and the VCS stamp as build settings from Go 1.18; before that GOOS/GOARCH come from the name of the linker's entry point (`_rt0_amd64_linux`), and the platform line says `(from the entry point name)`. A line the binary has nothing for is left out. Then the container, where the pclntab sits, its header facts, and the section map. Cheap to run on a queue of suspicious binaries.

When the file has no Go metadata, `--info` prints the reason instead of a bare error, with the container, file size and entropy the probe saw, and exits 1: packed (UPX by its `UPX!` header or section names, other packers by section names, or a high-entropy layout), truncated (the file is shorter than its headers say), a Go program carried as data, not a Go program, or not an ELF, PE or Mach-O file. Every other mode's error names the same reason.

`--format json` gives the same fields: `go_version`, `build_id`, `main_module`, `goos`, `goarch`, `platform_from` (`build_info`, `entry_point` or `container`), `cgo_enabled`, `vcs`, and `garble`, the object `--detect-garble --format json` prints. For a file without Go metadata it prints `reason`, `detail`, `container`, `arch`, `file_size`, `file_entropy` and `packer`.

### `--buildinfo`

Parses the buildinfo blob that `runtime/debug.ReadBuildInfo` reads. Outputs the module dep tree and build settings (`-trimpath`, `-buildmode`, `-ldflags`, VCS revision when present). Works on stripped binaries, unlike `go version -m`.

### `--types`

Walks the typelinks table plus references reachable from it, prints recovered type names with kind and size, struct fields and interface methods. It lists the types the typelinks walk reaches, each once; on the builds `--format goresym` was checked on, those were the distinct types GoReSym lists, at the same addresses (GoReSym repeats a type each time its walk reaches it). Pass `--types-full` to also scan the types region for descriptors no walk reaches.

Types print in Go syntax, as `reflect.Type.String()` gives them: a field as `+0018  Items []main.Item` with its offset and struct tag, an embedded field as its bare type, an interface method as `Handle([]uint8) ([]uint8, error)`. When two named types share a name in different packages (from Go 1.24 `sync.Mutex` holds an `internal/sync.Mutex`), both print with their import path, and so does every type that mentions one (`[]*internal/sync.Mutex`). A reference to a type outside the recovered set prints as `type@0x...`.

`--format json` adds what identifies a type beyond its name: `pkg_path` (the import path of a named type), `named`, `align`, `field_align`, and `methods`, the type's method table with each method's name, method type address and the `ifn` (interface call) and `tfn` (direct call) entry addresses. A part the linker dropped as unreachable is left out.

### `--itabs`

Recovers `(interface, concrete) -> method set` pairs from `runtime.itablinks`. Tags each entry `(reachable)` when an instruction names an address inside the itab or a data word points at it (in a 64-bit position-independent ELF, a relative relocation), and `(unreachable)` otherwise. `itablinks` itself, which lists every itab, does not count. The code scan reads amd64, arm64 and 386, and 386 position-independent code through the address its `__x86.get_pc_thunk` calls return; on other architectures every entry reads `(reachability unknown)`. The linker drops an itab nothing refers to, so on 14 test builds (Go 1.9 to 1.26; amd64, arm64 and 386; ELF, PE and Mach-O; PIE and garble) every itab was reachable. Useful for de-virtualizing calls in a disassembler.

### `--strings`

The program's string literals, each as its address, length and bytes, with the instructions that use it:

```
$ unstrip testdata/strlits.linux-amd64.stripped --strings --filter host.strlits
0x00000000004cd531      27  "static-host.strlits.example"
    0x00000000004a29ae  main.main+0xae  header
    0x000000000058a160  .data  static header
0x00000000004cda41      28  "dynamic-host.strlits.example"
    0x00000000004a26d5  main.build+0x35  store
```

Go packs its literals end to end with no terminator, so the bytes alone do not say where one ends.
A literal is reported only where the binary pairs a pointer with a length: two consecutive argument or result registers at a call or return (`registers`), two adjacent words stored off one base (`store`), or a `{pointer, length}` header in an initialized global or a read-only composite literal (`static header`, with any code that loads the header's address listed as `header`).
Each pair must also fit the linker's string table, which is sorted by length and packed; a pair that does not is dropped, not guessed at.
A literal the code never pairs with its length, such as a lookup table indexed byte by byte, is not reported.

Text that is not valid UTF-8 prints as `hex:...`.
`--filter` matches the text.
The toolchain version and module info strings are marked `[buildinfo]`.
In JSON (`-f json`) each literal has `addr`, `len`, `text` (or `hex`), `origin`, `uses` (`pc`, `function_addr`, `function`, `site`) and `headers`, and the report says whether the code was scanned, whether calls were read with the register ABI, and how many pairs were dropped and why.

amd64, arm64 and 386.
386 passes arguments on the stack, so there a string argument pairs through the two stack words it is stored to.
On other architectures nothing is reported; `--strings --strings-runs` still prints the printable runs.
Garble's default mode leaves literals in place; `-literals` replaces most of them with code that builds them at run time, and what remains (including the encrypted bytes) is reported as it is.

### `--capabilities`

Matches the recovered types, itabs, and functions against a curated pattern set and reports what the binary appears to do: HTTP server, AWS S3 client, child-process spawn, raw socket, Sliver implant, and so on. First-pass triage answer to "what does this thing do?".

### `--reflect-names`

Recovers the table garble keeps so that reflection still returns original names, and prints each obfuscated -> original pair. On a binary without one it says so. Pass `--reflect-relabel` to apply the names to other output.

### `--fingerprint`

Stable structural sha256 over the user-package surface: functions, types, itabs, deps. Same source rebuilt with different flags or on a different host produces the same hash. Useful for clustering malware families across recompiles.

### `--goroutines`

Lists every `runtime.newproc` and `runtime.deferproc` call site in `.text`, resolving the target function when the LEA/ADRP pattern decodes. Surfaces the control flow hidden behind `go func() { ... }` and `defer`. Under each site, one indented line per frame at the call: the function holding it, and the functions it was inlined through when the call sits in inlined code. `--format json` gives them as each site's `location`. amd64, arm64 and 386; on 386 the funcval is read from the spawner's last stack argument.

### `--xrefs`

Builds a static call graph from direct `CALL` / `BL` scans in `.text`. Direct calls only; virtual dispatch through itabs lives in `--itabs`. Combine with `--from`, `--to`, `--depth`, and `--callgraph`.

### `--xref <SYMBOL>`

Lists every call site targeting the given symbol. Accepts a function name (resolved through pclntab) or a hex address (`0x...`). Output groups call sites under their containing function. amd64, arm64 and 386. Direct-CALL coverage is solid on all three; indirect-itab on arm64 reports a call through an itab slot only where the function builds that itab's address (most interface calls read the itab from memory and are not reported), and 386 reports direct calls only.

### `--xref-readers <ADDR>` / `--xref-writers <ADDR>`

Scans `.text` for instructions touching the given data address: RIP-relative forms on amd64, absolute operands and immediates in every function on 386, and on arm64 an `ADRP` with the `ADD`, load or store after it, reported at that second instruction.
Go 1.18 and earlier build an arm64 load or store as `ADRP R27; ADD $lo, R27, R27; MOVD (R27), R0`, which is reported once, as the load or store.
Readers cover LEA (on 386 also a `MOV` or `PUSH` of the address as an immediate), MOV-load, CMP, and CALL/JMP through a memory pointer.
Writers cover MOV-store.
On 386 no other instruction with an absolute operand is reported (`INCL x(SB)`, `ADDL`, SSE arithmetic).
Each hit reports the containing function plus the instruction PC and kind.
Checked against `go tool objdump` on Go 1.15, 1.20 and 1.26 builds of a small `net/http` server and `testdata/strlits.go`, for linux and windows 386 and linux arm64, and on Go 1.26 darwin and windows arm64 builds of the server: every reference unstrip reported was one objdump shows, and it missed none of the MOV, LEA, PUSH, CMP, CALL and JMP references (on arm64, `ADRP` pairs).

### `--data-at <ADDR>`

Inspects bytes at a data address. The interpretation is set by `--data-as`:

- `bytes` (default): hex+ASCII dump.
- `qwords`: 8-byte little-endian values.
- `ptrs`: pointer-sized values (8 bytes, 4 on a 32-bit binary), each resolved against the recovered function table, itab table, and section map.
- `ifaces`: Go interface headers (16 bytes; 8 on 32-bit), with the itab resolved to a concrete type and the dispatched method body address inline.
- `slice-header`: slice headers (`ptr + len + cap`; 24 bytes, 12 on 32-bit).
- `string`: Go string headers (`ptr + len`) with a printable preview of the pointed-to bytes.

Length is controlled by `--data-len` (bytes) or `--data-count` (records); the two are mutually exclusive. Defaults: 64 for `bytes`/`qwords`/`ptrs`, one record for `ifaces`/`string`/`slice-header` (16, 16 and 24 bytes on 64-bit).

### `--addr <PC>`

PC -> every frame at the PC, innermost first, as the Go runtime's traceback reports them: the inline call stack walked from `FUNCDATA_InlTree` and `PCDATA_InlTreeIndex`, then the function the code was compiled into. Each frame has its own file and line: the PC's line for the innermost frame, the line of the inlined call for each frame outside it. A PC outside inlined code prints one line, `PC  function  file:line`. A PC in inlined code prints `PC  function+offset`, then an `(inlined)` line per inlined frame and a `(physical)` line. `--format json` prints the PC, the function's `entry`, the `frames` and `inlining`. The inline tree is read on Go 1.16 and later; on Go 1.2 to 1.15 `inlining` is `unread`, only the physical frame is listed at the PC's own line, and the text output adds a line saying the inline tree was not read. Frames of compiler-generated wrappers (such as the `gowrap` function of a `go` statement) are listed; the runtime hides them in a traceback. The PC must be a link-time VA, the address as your disassembler shows it when the binary is loaded at its preferred base. For a runtime PC from an ASLR-rebased process, pass the delta via `--rebase`.

### `--addr-file <PATH>`

Batch reverse-lookup. Reads PCs from a file (one per line; `#`-comments allowed, blank lines skipped). Use `-` for stdin. Re-uses one parsed pclntab, so 200 lookups cost about the same as one. Each PC prints as `--addr` prints it, without signatures. `--format json` prints an array with one entry per line that is not blank or a comment: the location, or `{"pc", "error"}` when no function covers the PC, or `{"line", "error"}` for a line that is not a PC.

### `--diff <OLD_BINARY>`

Pairs each function of the binary you run unstrip on with its counterpart in the older build passed here: an ordinary rebuild, or a garble build of the same source with another seed. The passes, strongest first, each over what the earlier ones left: the same name (unique on both sides); the same address when both function tables hold the same entries at the same addresses and sizes, except for code another unpaired function shares; with `--reflect-relabel`, names garble's reflected-name table translates to the same original; the same code with address-bearing fields, stack-slot offsets and itab-slot offsets zeroed, unique on both sides; the same opcodes with constants dropped, unique on both sides and confirmed by a paired caller or callee (or with no caller or callee left unpaired); and callers and callees that pair with each other's (closures and deferred functions whose address the code loads count). A code, shape or call-graph match that more paired neighbors argue against than for is refused. Functions a fingerprint or the call graph links without pairing are reported as ambiguous with their candidates, never paired by guess. Code is read on amd64, arm64 and 386; elsewhere a note goes to stderr and functions pair by name and address only.

The text output gives `identical` (same name, same address), `moved` (same name, new address), `renamed` (paired, different name), `ambiguous` (old and new functions in ambiguous groups), `added` and `removed`, then the pairings per method (`name`, `address`, `reflected name`, `code`, `shape`, `call graph`) and per confidence (`high`, `medium`, `low`). With `--filter <substring>` it lists the pairings and groups with a matching name, each pairing with its method and confidence. `--format json` prints `old_total`, `new_total`, those counts as `identical`, `moved`, `renamed`, `added`, `removed`, `ambiguous_old` and `ambiguous_new`, `code_compared`, `pairings` (one per paired, added or removed function: `kind`, `method`, `confidence`, `old_addr`, `new_addr`, `old_name`, `new_name`, and `old_reflect_name` / `new_reflect_name` with `--reflect-relabel` where the table names part of a name) and `ambiguous` (one per group: `method`, `old`, `new`, each a list of `addr` and `name`).

Confidence: `high` for the same name or reflected name, the same address and code in a matching layout, or the same code of at least 8 instructions (found unique or picked out by the call graph); `medium` for the same address with other code (or no code read), shorter code, a shape of at least 8 instructions, or a call-graph match backed by shorter code, the shape or three paired neighbors; `low` for a shorter shape or a call-graph match on two neighbors alone. Pair with `--port-symbols` to emit a script that names the paired functions of the new binary with the old build's names.

### `--detect-garble`

Runs the garble obfuscation heuristic and prints the verdict and its signals. Independent of `--info` / `--buildinfo` so CI can gate on the exit code: 0 clean, 1 garbled, 2 indeterminate, 3 when the file could not be read as a Go binary.

---

## Mode modifiers

These flags only make sense alongside one of the analysis modes above.

- `--types-full`: with `--types`, also surface every type descriptor in the `[md.types, md.etypes)` region the focused walk missed. A candidate is kept only when its header holds together (alignment, kind, size and pointer data for the kind, a printable name, references inside the region).
- `--behavioral`: with `--fingerprint`, hash only the stdlib-interface implementation-count vector. Coarser. Not garble-stable: garble renames the interfaces, so a garbled build hashes differently from its plain build.
- `--reflect-relabel`: relabel the hashed names garble's reflection table holds (see `--reflect-names`) in function, type, itab and `--diff` output. The table has what reflection reads: mostly types, struct fields and the methods reflection reaches. Hashed function names of user code and libraries, and hashed package names, are not in it and stay hashed; [relift](https://www.riven-labs.com/relift) does full degarbling. `--degarble`, the old name, still works for this release and prints a deprecation note on stderr.
- `--rebase <DELTA>`: with `--addr`, subtract this offset (the `actual_load_base - preferred_load_base` delta) so you can pass a runtime PC instead of a link-time VA. Hex (`0x` prefix) or decimal.
- `--data-as <KIND>`: with `--data-at`, the interpretation. See `--data-at` above.
- `--data-len <N>` / `--data-count <N>`: with `--data-at`, bytes vs records. Mutually exclusive. The actual read is clamped to the containing section's file-backed range.
- `--strings-runs`: with `--strings`, print the printable runs of the read-only sections (`.rodata` and `.noptrdata` on ELF, `__rodata` and `__noptrdata` on Mach-O, `.rdata` on PE) instead of literals, as unstrip 2.1 and earlier did. A run often holds many literals glued together. Works on every architecture.
- `--strings-min <N>`: with `--strings`, the minimum length in bytes. Default 1 for literals, 8 for runs (below that runs are mostly struct-field-name fragments).
- `--strings-max <N>`: with `--strings`, cap the number of literals or runs emitted. Default unlimited.
- `--from <FUNCNAME>` / `--to <FUNCNAME>`: with `--xrefs`, filter to callers/callees of a named function. Combine with `--depth` for transitive walks.
- `--depth <N>`: with `--xrefs --from`/`--to`, transitive depth. Default 1.
- `--max-nodes <N>`: with `--xrefs --from`/`--to`, BFS node cap so a deep traversal on a large binary cannot blow memory. Default 5000. Output includes a `truncated` flag in JSON or a warning line in text when the cap is hit.
- `--callgraph`: with `--xrefs`, emit Graphviz dot format. With `--from` or `--to`, only the edges that traversal walks to `--depth`. Pipe to `dot -Tsvg -o callgraph.svg`.
- `--goroutines-show <KIND>`: with `--goroutines`, restrict by resolution state. `all` (default), `resolved`, or `unresolved`. The `unresolved` set is the one worth eyeballing in a disassembler.
- `--no-itab-reachability`: with `--itabs`, skip the `(reachable)/(unreachable)` annotation. On architectures without a code scanner (anything but amd64, arm64 and 386) the annotation is `(reachability unknown)`. Useful on large binaries where the scan is not free, or for scripted consumers that prefer the raw JSON shape.

---

## Output

- `-f, --format <FORMAT>`: `text` (default), `json`, `ida`, `ghidra`, `binja`, `goresym`. `goresym` is GoReSym's JSON for the whole binary; see [below](#--format-goresym). The disassembler formats emit a runnable script. `--format ghidra > apply.py` produces a Ghidra script (PyGhidra) that creates functions, sets names, attaches the Go name, signature and `file:line` as comments, declares typed struct types at the recorded field offsets, applies method prototypes and standard library prototypes (see `--no-signatures`) with Go ABI storage, and labels itabs, type descriptors and moduledata. The IDA and Binary Ninja scripts do the same without prototypes. Each script prints its counts and `unstrip: done, N failures`.
- `--filter <STRING>`: substring filter. With `--types` matches type name, or the name with its import path; with `--itabs` matches interface name, concrete name, or any interface-method name (method-column matching is where the signal usually lives in garble-default binaries); otherwise matches function name.
- `--show <value|pointer|both>`: hides or shows the `pkg.(*T).M` wrappers Go's compiler generates for value-receiver methods, which the binary marks as wrappers (file `<autogenerated>`). Methods declared on `*T` are not wrappers. `both` (default) shows everything. `value` hides the wrappers, except in the default listing those an itab dispatches through. `pointer` shows only the wrappers. Applies to the default listing, `--itabs` (an itab whose every slot is a wrapper), and `--xrefs`.
- `--no-garble-warning`: suppress the auto garble warning that fires on `--info`/`--buildinfo` when the heuristic returns confidence >= 0.9. Useful for CI that treats stderr as fatal.
- `--no-signatures`: skip method-signature recovery. The default listing appends a Go-syntax signature to a method whose func type the binary's method tables keep: every method called through an interface or reflection, and any other method whose signature something else in the program has. Go keeps no parameter names, so a method reads `(_0 []uint8) (int, error)`. Free functions outside the standard library get none. Standard library functions get the signature their Go release declares, parameter names included, from the table in the `unstrip-stdlib` crate (Apache-2.0, generated from Ghidra's Go API snapshots, Go 1.15 to 1.26; a build with `--no-default-features` leaves it out), followed by `(stdlib go1.N.P)`, the table release read: the nearest at or before the release in the build info. A function the table does not list exactly, whose source file is outside its package's directory, whose name the pclntab repeats (an ABI wrapper pair excepted), or whose declaration differs between the platforms the build could be for gets none. Where the binary's method table gives a signature, that one is kept. `--format json` gives each signature's `signature_source` (`reflection` or `stdlib`) and, for a table one, `signature_release`; so does `--addr`. In the scripts a table signature's comment says `signature: Go go1.N.P standard library`. `--format goresym` has no signature field and is unchanged. A method whose func type the linker dropped (nothing called it through an interface or reflection, and nothing else in the program has its signature) stays bare outside the standard library; pass this flag to drop signatures everywhere for diff-friendly output or the smallest column width.

### `--format goresym`

Prints the whole binary in the JSON schema of [GoReSym](https://github.com/mandiant/GoReSym) (`ExtractMetadata` in its `main.go`, master `fa3f0577`), as `GoReSym -t -d -p` fills it: `Version`, `BuildId`, `Arch`, `OS`, `TabMeta`, `ModuleMeta`, `Types`, `Interfaces`, `BuildInfo`, `Files`, `UserFunctions`, `StdFunctions`, `Strings`, with GoReSym's field names, nesting, JSON types and four-space indent. A script or pipeline written for GoReSym output reads it, including GoReSym's IDA and Ghidra rename scripts. Add `--strings` to fill `Strings` from the literals `--strings` proves (amd64, arm64 and 386). It does not combine with the analysis modes. When the file does not read, it prints GoReSym's `{"error": "Failed to parse file: ..."}` with the reason and exits 1.

Checked against GoReSym master `fa3f0577` (`GoReSym -t -d -p`, field by field) on 31 builds of one program (Go 1.13, 1.14, 1.15, 1.16, 1.17, 1.18, 1.20 and 1.26; linux amd64, arm64 and 386, windows amd64) and 18 of the testdata fixtures (Go 1.5 to 1.26, Linux, Windows and macOS, amd64, arm64, 386 and s390x, PIE, a cobra program, a garbled build). GoReSym read none of a garble v0.18.0 build of the program and a Go 1.2 Windows fixture ("no valid pclntab found"); unstrip reads both. Equal on every build where both read the part: `BuildId`, `Arch`, `TabMeta`, `ModuleMeta` addresses and lengths, `BuildInfo`, the `Files` set, and every function's `Start`, `End`, `FullName` and `PackageName`; `Version` and `OS` on every build that is not garbled. `Types` and `Interfaces` hold the same types at the same addresses with the same `CStr`, and the same `Str` and `Kind` except as listed below. What unstrip fills differently:

- No `FileType` field: GoReSym `fa3f0577` has none.
- `Version` is empty when the build info holds no Go release; GoReSym copies what is there (`unknown` on a garbled build) or the first `go1.` string in the file.
- `OS` and `Arch` come from the build settings, then the entry point's name, then the container. On the garbled build GoReSym left `OS` empty and unstrip gave `linux`.
- `ModuleMeta.Typelinks.Capacity` and `ITablinks.Capacity` are the capacities recorded in the moduledata; GoReSym writes 0.
- `Types` and `Interfaces` list each type once. GoReSym repeats a type each time its walk reaches it: 3,412 to 23,888 entries for 518 to 2,275 distinct types on the builds above that have types.
- `Str` is the type's name as `reflect` gives it. GoReSym rewrites a channel type to `chan(T)`, dropping its direction (`<-chan error` becomes `chan(error)`) and a named channel type's name (`main.Pipe` becomes `chan(int)`).
- `Kind` is `Float64` for `float64`; GoReSym writes `Invalid`.
- `Reconstructed` is the Go declaration of a struct or interface type, one field or method per line, and is absent for other kinds. GoReSym fills more kinds in its own layout. `CReconstructed` is absent: GoReSym's IDA script imports C types only from types that have it, and still names every type and function.
- `UserFunctions` and `StdFunctions` hold the same functions as GoReSym's, split differently: a package is standard when its first path element is a directory of the Go source tree. GoReSym's fixed list misses packages added since it was made (`internal/runtime/...`, `internal/strconv`, `internal/sync`), so it lists their functions as user functions: up to 373 per build here.
- `Files` is in file-table order; GoReSym's order is a Go map's.
- Go 1.5 and 1.6: `ModuleMeta` is zero and `Types` and `Interfaces` are `null`, since unstrip reads types from Go 1.7. GoReSym reads them.
- Big-endian binaries (s390x, ppc64, mips): `Types` and `Interfaces` are `null`, since the type reader is little-endian only. GoReSym reads them.

---

## Rewrite the binary

This is the destructive surface. By default unstrip writes a new file next to the input; only `--in-place --yes` mutates the input.

### `--symbols-as <elf|pe>`

Writes a new binary with a populated symbol table built from the recovered functions. For ELF the result has a synthetic `.symtab` + `.strtab` so `nm`, `gdb`, `objdump --syms`, `perf`, and eBPF stack traces see the symbols (`delve` needs DWARF and does not). ELF input must be little-endian ELF64; ELF32 (386, arm) is refused. For PE the result has a populated COFF symbol table referenced from `IMAGE_FILE_HEADER` so `dumpbin /symbols` and WinDbg pick it up. Pass the format that matches the input container.

- `-o, --output <PATH>`: write the result here. Default: `<input>.symbols` next to the input.
- `--in-place`: overwrite the input file. Refuses to run without `--yes`. Mutually exclusive with `--output`.
- `--yes`: confirm a destructive operation.

---

## RE-tool integration

### `--install-plugin <ida|ghidra|binja>`

Drops a wrapper plugin into the user's RE-tool plugin directory. IDA gets a menu item under Edit -> Plugins; Ghidra gets a script under Script Manager; Binary Ninja gets a Plugins menu item. The wrapper shells out to the unstrip binary on `$PATH`, so make sure unstrip is installed. Overrides the default install path via `$UNSTRIP_PLUGIN_DIR` if set.

### `--dispatch-resolver <ghidra>`

Emits a Ghidra script (Python 3, PyGhidra) that, when invoked at an interface method call (cursor on the `CALL reg` or `blr xN` that follows the itab method load), finds that load, turns its offset into the method slot (`(offset - fun) / pointer size`), and prints every recovered itab with a method in that slot. `fun` is where the binary's Go release puts the itab's first method: 0x18 on 64-bit from Go 1.10 and 0x20 on Go 1.7 to 1.9; on 386 0xc from Go 1.23, 0x10 on Go 1.10 to 1.22 and 0x14 on Go 1.7 to 1.9. The script carries the value of the binary it was made from. Useful for de-virtualizing dispatch in a stripped Go program inside Ghidra. Only Ghidra is supported today.

### `--port-symbols <ida|ghidra|binja>`

With `--diff`, emit a port-symbols script for the chosen RE tool instead of the text/json report. The script applies the names unstrip recovered from the OLD binary's pclntab (translated through garble's reflected-name table with `--reflect-relabel`) at the paired addresses in the binary you're running unstrip on, for every pairing `--diff` reports; `low` confidence pairings are written as comments. It does not read names you added in a disassembler database.

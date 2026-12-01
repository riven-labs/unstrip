# How unstrip reads a stripped Go binary

`strip` and `-ldflags='-s -w'` remove the symbol table and DWARF, but a Go binary keeps the tables its runtime needs: the pclntab for stack traces, and the moduledata, type descriptors and itabs for interfaces and reflection. unstrip reads those tables in place. It relocates nothing and writes nothing, except with `--symbols-as`.

## The passes

1. **Find the pclntab.** Look up `.gopclntab` or `__gopclntab` by name. When the section table is stripped or the section was renamed, scan for the pclntab magic and keep a hit only when the header around it holds together, so a stray `0xfffffff1` inside other data does not count. Windows builds from Go 1.8 and older keep the table inside `.text`; the scan finds it there.
2. **Walk the function table.** For each entry, read the name from the funcnametab, the file through the cutab and filetab (Go 1.2 to 1.15 have no cutab: the file index goes straight to the file table), and the line from the pc-value tables.
 From Go 1.18 an entry is an offset from `runtime.text`. The header records that address, except on Go 1.26 and later and on Windows, where it is zero; then it is `moduledata.text` (pass 3), not the start of the text section, which an external linker (cgo) can begin with C code.
3. **Find the moduledata.** Scan `.noptrdata` and `.data` for a pointer to the pclntab, which is the first field of `runtime.firstmoduledata`, and accept the hit only when the `pclntable` slice header a few fields in points at the same table with a sensible length, and the typelinks and itablinks slices at the end of the layout read. Each release's moduledata layout from Go 1.7 to 1.27 is read (`moduledata::Layout`); where two releases share a pclntab magic, both layouts are tried and the one whose typelinks validate is kept.
4. **Walk the type graph.** Start from `typelinks`, the linker's list of the types the program uses; Go 1.27 dropped it, so there the descriptors are walked back to back from the start of the types region, as the runtime does. Parse each `_type` header, read its name from the names blob relative to `moduledata.types`, decode the kind-specific part (element types, struct fields, interface methods, the uncommon method table), and follow every reference to pick up types `typelinks` does not list. Itabs come from `itablinks`, or from an in-place walk on Go 1.27. Go 1.7 to 1.9 leave the itab method slots zero for the runtime to fill, so each slot is resolved from the concrete type's method table the way the runtime does it. Every record is read at the binary's pointer size and in its byte order.
5. **Parse the build info.** Find the `\xff Go buildinf:` marker, decode the inline string format Go 1.18 introduced (or, before 1.18, follow the two pointers to the version and modinfo string headers), strip the 16-byte sentinels, and parse the tab-separated `path`, `mod`, `dep` and `build` records.

Before the first pass comes the choice of bytes (`gobin::load`). A file is read as the container it is; when it has no Go metadata of its own, the bytes are searched for an ELF, PE or Mach-O header that starts a Go program, which is then read in place. A memory image is read with each section at its offset from the image's first byte: the moduledata word that points at the pclntab, less the pclntab's offset, gives the base, and without headers the moduledata's text, data and bss bounds give the section map. A minidump's module is assembled from the dump's memory ranges into that layout first.

The instruction scanners (call graph, `--xref`, `--goroutines`, data references, string literals, itab reachability, the `--diff` code passes) decode amd64, arm64, 386, 32-bit arm, mips, mipsle, mips64, mips64le, ppc64, ppc64le and riscv64 code. Each function is decoded from its entry, not swept byte by byte.
x86 has its own decoder (`disasm/x86.rs`, both modes), and so does arm64 (`disasm/arm64.rs`).
The other fixed-width architectures share one instruction model (`disasm/risc.rs`) that each decoder (`arm.rs`, `mips.rs`, `ppc64.rs`, `riscv64.rs`) fills in, so a scanner reads all of them with one pass.
None of them builds an address in one instruction: Go's assemblers emit an upper part (`LUI`, `ADDIS` from zero, `AUIPC`) and an `ADD` or an access that adds the low bits, or on arm load it from a literal pool after the function, and the model follows a value from the upper part to the instruction that completes it.
Decoding a function drops arm's literal-pool words, runs the instruction in a mips branch delay slot before the branch, and joins a riscv64 `AUIPC` and `JALR` into one call.

Capability rules (`--caps`) run last, over facts gathered from the passes above: names, named types, itabs, the build info's modules and settings, the string literals and the call graph. The rules are TOML files under `rules/`, embedded at build time by `build.rs`; `src/capabilities/` parses and checks them, and evaluates each block of conditions with no code in the rule files. The call graph decides whether a hit is direct or linked: a standard library function or package counts as the program's only when code outside the standard library calls it directly.

## Untrusted input

unstrip is pointed at malware and other hostile files, so the parsers assume the input lies.

- Every read is bounds-checked against the source slice; a read past the end returns an error.
- Every count and length decoded from the binary (functions, types, methods, slice lengths) is capped. A binary that claims `nfunc = 0xffffffff` is refused, not allocated for.
- The library returns `Result` throughout, with no `unwrap()` on values read from the file.
- Type recovery drops a malformed record and keeps the rest of the pass.
- unstrip never runs the binary.

What this does not cover:

- `fuzz/` holds cargo-fuzz targets for the container parser and the recovery passes, but no fuzzing campaign runs in CI. The bounds checks above are the main defense.
- garble changes with each release; a version that goes further than today's may produce input unstrip misreads until it is updated.
- Mach-O is covered by cross-compiled darwin amd64 and arm64 fixtures, not by binaries built on macOS or a full version matrix.

A crash, an out-of-bounds read or any other safety issue goes to the private contact in [SECURITY.md](../SECURITY.md).

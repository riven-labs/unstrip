# Scripts for Ghidra, IDA and Binary Ninja

unstrip writes Python scripts that apply what it recovered inside a disassembler. Each one is a single self-contained file: run it in the tool with the same binary loaded. The examples use the `featureset` build described in [USAGE.md](./USAGE.md).

- [Apply the recovered symbols](#apply-the-recovered-symbols)
- [Menu items](#menu-items)
- [Interface dispatch in Ghidra](#interface-dispatch-in-ghidra)
- [Port names between builds](#port-names-between-builds)

## Apply the recovered symbols

```
$ unstrip featureset --format ghidra > apply.py
$ unstrip featureset --format ida > apply_ida.py
$ unstrip featureset --format binja > apply_binja.py
```

Each script creates every recovered function with its Go name and a comment holding the signature and `file:line`, declares every recovered struct type as a C type, and labels the itabs (`go:itab.*T,I`), the type descriptors (`type:T`) and `runtime.firstmoduledata`, under the linker's names (`go.itab.` and `type.` before Go 1.20). The Ghidra script also applies prototypes. The header says what is in it:

```
# 303 type declarations, 2137 functions (27 ABI wrapper pairs marked), 884 prototypes, 934 labels (23 itabs, 910 type descriptors, 1 moduledata).
```

The IDA and Binary Ninja scripts carry the same functions, labels and declarations, without prototypes. Every script ends with one count per kind of item and `unstrip: done, N failures`.

How to run them:

- Ghidra: the script is Python 3 (`@runtime PyGhidra`), so Ghidra has to be started with PyGhidra; Ghidra 12 ships no Jython. See [Setting up PyGhidra](#setting-up-pyghidra). Window -> Script Manager, then run `apply.py`.
- IDA: File -> Script file (IDAPython 3).
- Binary Ninja: in the Python console, with `bv` set, `exec(open('apply_binja.py').read())`.

### Which scripts were run in their tool

| Script | Run in the tool | What applies |
|--------|-----------------|--------------|
| `--format ghidra` | Yes: Ghidra 12.2 headless through PyGhidra, by hand and in CI (see [How the scripts were tested](#how-the-scripts-were-tested)) | functions, comments, struct declarations, prototypes, labels |
| `--format ida` | No. It compiles as Python, and its declarations parse with a standard C parser at the recorded sizes and offsets. | functions, comments, struct declarations, labels; no prototypes |
| `--format binja` | No. Same checks as the IDA script. | functions, comments, struct declarations, labels; no prototypes |

CI runs only the `--format ghidra` script; the `--install-plugin` wrappers, the `--port-symbols` scripts and the `--dispatch-resolver` script are not run in CI.

### Setting up PyGhidra

The Ghidra script needs a Ghidra started through PyGhidra. Ghidra 12.2 carries PyGhidra and its dependencies as wheels under `Ghidra/Features/PyGhidra/pypkg/dist`; among them is JPype, whose wheels there are built for CPython up to 3.13. On CPython 3.14 or newer pip finds no JPype wheel and builds it from source, which needs a C++ compiler. Use CPython 3.13 or older:

```
# Linux or macOS, Ghidra unpacked in ~/ghidra_12.2_PUBLIC
python3.13 -m venv ~/pyghidra
~/pyghidra/bin/pip install --no-index \
    --find-links ~/ghidra_12.2_PUBLIC/Ghidra/Features/PyGhidra/pypkg/dist pyghidra
~/pyghidra/bin/python -m pyghidra.ghidra_launch --install-dir ~/ghidra_12.2_PUBLIC ghidra.GhidraRun
```

On Windows: `py -3.13 -m venv %USERPROFILE%\pyghidra`, then the same `pip install` with `%USERPROFILE%\pyghidra\Scripts\pip`. Ghidra's own `support/pyghidraRun` (`-H` for headless) installs the same wheels, so it needs the same CPython 3.13 or older. Headless, as CI runs it (on CPython 3.13):

```
python -m pyghidra.ghidra_launch --install-dir ~/ghidra_12.2_PUBLIC \
    ghidra.app.util.headless.AnalyzeHeadless /tmp/proj featureset \
    -import featureset -scriptPath . -postScript apply.py -deleteProject
```

Ghidra 12.2 needs Java 25.

### Names

Ghidra and Binary Ninja get function names as Go spells them (Ghidra with any space as `_`); IDA gets them with Go's punctuation mapped to `_`. An ABI wrapper shares its target's name in the pclntab; the ABI0 side of each pair is labeled `name.abi0`, as the Go linker names it, and the comment gives the other address.

### Types

Struct names become C identifiers (`errors.errorString` is declared as `errors_errorString`); Ghidra keeps the Go name as the type's description. Fields are typed: strings, slices and interfaces use the declared `GoString`, `GoSlice`, `GoIface` and `GoEface`, a nested struct appears by value and is declared first, a pointer points to the declared type, and an array has its element type. Every declaration is packed with Go's padding spelled out, so each field sits at the recorded offset on 386 as on amd64, and the script checks each parsed size against the recorded one. Ghidra declarations use `intN_t`, because the golang compiler spec makes `int` 8 bytes.

### Prototypes (Ghidra)

A method with a recovered signature gets typed parameters and results with custom storage that follows Go's ABI: registers on amd64 from Go 1.17, the stack on 386 and on older amd64. Go's register ABI is no C calling convention, so the storage is set value by value; the function is marked `abi-internal` or `abi0` when the program's compiler spec has that convention. A method that would pass a padded struct in registers keeps only its comment.

A standard library function with a signature from the table gets a prototype too, when every type it takes and returns is one the binary's type descriptors hold, under one name and from the table's package, and it is a Go function whose name the pclntab lists once (no assembly, no ABI wrapper). Otherwise its comment carries the signature, with a `signature: Go go1.N.P standard library` line. Free functions outside the standard library have no recorded signature to apply. `--no-signatures` leaves signatures and prototypes out.

### How the scripts were tested

The Ghidra script was run in Ghidra 12.2 headless (PyGhidra), on analyzed and unanalyzed programs, on Go 1.26 amd64 and 386 and Go 1.15 amd64 and 386 builds of the test programs: every declaration parsed at its recorded size, and every function, prototype and label applied. With the standard library prototypes, the scripts for the Go 1.26 amd64 and 386 test programs and for Go 1.15.15 linux/amd64 and Go 1.22.12 windows/386 builds of a larger one applied with no failure, 719 to 2,163 of their prototypes from the table. A CI job runs the script headless on Go 1.26 amd64 and 386 and Go 1.15 amd64 builds and fails on any failed declaration, function, prototype or label.

The IDA and Binary Ninja scripts have not been run in those tools. They compile as Python, and their declarations parse in order with a standard C parser at the recorded sizes and offsets.

## Menu items

To get a menu item instead of running the script each time:

```
unstrip --install-plugin ida      # Edit -> Plugins -> Load Go symbols (unstrip), Ctrl-Shift-G
unstrip --install-plugin ghidra   # a script in Script Manager
unstrip --install-plugin binja    # Plugins -> Load Go symbols (unstrip)
```

The wrapper runs the `unstrip` on `PATH` on the open binary and applies the script it prints. Where each tool's wrapper goes is in [USAGE.md](./USAGE.md#--install-plugin-idaghidrabinja).

## Interface dispatch in Ghidra

```
$ unstrip featureset --dispatch-resolver ghidra > unstrip_dispatch.py
```

Go compiles an interface call as a load of the method from the itab into a register, then a call through it:

```
amd64: MOV RDX, qword ptr [RDX + 0x18] ... CALL RDX
arm64: ldr x1, [x0, #0x18] ... blr x1
386:   MOV EDX, dword ptr [ECX + 0xc] ... CALL EDX
```

Put the cursor on the call and run the script. It walks back, within straight-line code, to the load, turns its offset into the method slot (`(offset - fun) / pointer size`), and prints every recovered `(interface, concrete type)` pair with a method in that slot, one line each as `interface => concrete :: Method -> address`. It does not know which itab the register holds, so it lists every candidate; the method name and signature narrow it down.

`fun`, where the itab's first method sits, depends on the Go release: 0x18 on 64-bit from Go 1.10 and 0x20 on Go 1.7 to 1.9; on 386 0xc from Go 1.23, 0x10 on Go 1.10 to 1.22 and 0x14 on Go 1.7 to 1.9. The script carries the value and pointer size of the binary it was made from, and the itab table. It needs a PyGhidra-launched Ghidra. Only Ghidra is supported.

## Port names between builds

```
$ unstrip new.bin --diff old.bin --port-symbols ghidra > port.py
```

`--port-symbols ida|ghidra|binja` turns a `--diff` pairing (see [USAGE.md](./USAGE.md#--diff-old_binary)) into a script that names every paired function in the new binary with the name unstrip recovered for its partner in the old one, translated through garble's reflected-name table with `--reflect-relabel`. `low` confidence pairs are written as comments. Load `new.bin` in the tool and run the script there.

The names come from the old binary's pclntab, not from a disassembler database. Between two garble builds it gives the new build the old build's hashes, which keeps notes keyed by those names valid, and it does not carry names you gave functions in your disassembler.

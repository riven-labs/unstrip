"""Recover symbols, types, and method signatures from stripped Go binaries."""

import os
from typing import Literal as _Literal, final

__all__ = [
    "Ambiguity",
    "Binary",
    "BuildInfo",
    "DiffReport",
    "Field",
    "Frame",
    "Function",
    "FunctionRef",
    "GarbleAssessment",
    "Info",
    "Itab",
    "ItabMethod",
    "Literal",
    "LiteralHeader",
    "LiteralUse",
    "Location",
    "Method",
    "Module",
    "Pairing",
    "Replace",
    "Signal",
    "Type",
    "UnstripError",
    "Vcs",
    "diff",
    "open",
    "parse",
]

__version__: str

class UnstripError(Exception):
    """A file that does not read as a Go binary, or a part of one that does not read."""

def open(
    path: str | os.PathLike[str],
    *,
    image: int | None = None,
    offset: int | None = None,
    base: int | None = None,
) -> Binary:
    """Reads the Go binary at `path`. With nothing selected, a program the file
    carries is read when the file has none of its own, and a minidump gives its
    one Go module. `image` picks the Nth Go program the file carries (0 is the
    file itself) or the Nth Go module of a minidump, `offset` the program whose
    header starts there, and `base` reads the input as memory mapped at that
    address."""

def parse(
    data: bytes,
    *,
    image: int | None = None,
    offset: int | None = None,
    base: int | None = None,
) -> Binary:
    """Reads a Go binary from its bytes, as `open` does."""

def diff(old: Binary, new: Binary, *, reflect_names: bool = False) -> DiffReport:
    """Pairs the functions of `old` with those of `new`: by name, then by address,
    code, code shape and call graph, so two garble seeds of one build pair too.
    With `reflect_names`, names garble's reflection table translates to the
    same original pair as well."""

@final
class Binary:
    """A Go binary, read once. Every method reads its part of the binary again on
    each call; keep the results rather than calling twice."""

    @property
    def container(self) -> _Literal["ELF", "PE", "Mach-O"]: ...
    @property
    def arch(
        self,
    ) -> _Literal[
        "amd64",
        "arm64",
        "386",
        "arm",
        "mips",
        "mipsle",
        "mips64",
        "mips64le",
        "ppc64",
        "ppc64le",
        "riscv64",
        "s390x",
        "loong64",
        "other",
    ]: ...
    @property
    def pointer_size(self) -> int: ...
    @property
    def little_endian(self) -> bool: ...
    @property
    def image(self) -> dict[str, int | str | None] | None:
        """Where the program was read, None for the input file itself:
        `{"kind": "embedded", "offset", "len"}` for a program inside the file,
        `{"kind": "memory", "base", "base_from", "headers", "module"}` for a
        memory image."""
    @property
    def go_version(self) -> str | None:
        """The Go release the build info records (`go1.22.0`), or the runtime's
        version string when there is no build info."""

    def functions(self, *, signatures: bool = True) -> list[Function]:
        """Every function in the function table, in address order. With
        `signatures`, a method gets the signature its func type in the binary
        gives, and a standard library function the one its Go release declares."""

    def pc_location(self, pc: int) -> Location | None:
        """The frames at `pc`, innermost first, the physical function last. None
        when no function covers `pc`."""

    def types(self, *, full: bool = False) -> list[Type]:
        """The type descriptors reachable from the linker's type list. With
        `full`, also those a scan of the types region finds."""

    def itabs(self) -> list[Itab]:
        """Every (interface, concrete type) pair the binary dispatches through."""

    def buildinfo(self) -> BuildInfo:
        """The module information `go version -m` prints. When the binary has
        none, the Go release the pclntab's magic implies, marked `~` as
        inferred, as `unstrip --buildinfo` gives it."""

    def info(self) -> Info:
        """The triage summary `unstrip --info` prints."""

    def strings(self) -> list[Literal]:
        """The string literals the code uses, in address order, each with the
        instructions that use it."""

    def garble(self) -> GarbleAssessment:
        """Whether the binary was obfuscated with garble, and the signals that
        decided it."""

    def origin(
        self, symbol: str
    ) -> _Literal["own", "dependency", "stdlib", "generated", "undecided"]:
        """Where the code of `symbol` (a function or method name) comes from,
        by the build info: `own` (package main and the main module),
        `dependency`, `stdlib`, `generated` (compiler and linker symbols) or
        `undecided` (a package the build info does not place, such as a
        garbled path)."""

    def reflect_names(self) -> dict[str, str]:
        """garble's table of obfuscated names to the original ones reflection
        needs, sorted by obfuscated name. Empty when the binary carries none."""

@final
class Function:
    name: str
    entry: int
    """Address of the first instruction."""
    end: int | None
    """Entry of the next function, as `debug/gosym` gives `Func.End`."""
    file: str | None
    line: int | None
    """Line of the `func` keyword."""
    signature: str | None
    """`(_0 []uint8) (int, error)` for a method, `(format string, a ...any) string`
    for a standard library function."""
    signature_source: _Literal["reflection", "stdlib"] | None
    signature_release: str | None
    """The standard library table's release (`go1.22.0`) for a `stdlib` signature."""

@final
class Frame:
    function: str | None
    file: str | None
    line: int | None
    """The PC's own line in the innermost frame, the line of the inlined call in
    every frame outside it."""
    pc: int
    inlined: bool

@final
class Location:
    pc: int
    entry: int
    """Entry of the physical function."""
    frames: list[Frame]
    inlining: _Literal["complete", "unread"]
    """`unread` when the inline tree did not read: only the physical frame is
    listed."""

@final
class Type:
    addr: int
    name: str
    """The type as Go source writes it: `*main.Node`, `map[string]int`."""
    kind: str
    """`struct`, `pointer`, `interface`, ..., as `reflect.Kind` names it."""
    size: int
    pkg_path: str
    """Import path of the package that defines a named type, or empty."""
    named: bool
    fields: list[Field]
    methods: list[Method]
    """An interface's declared methods, or a type's method table."""

@final
class Field:
    name: str
    type: str
    offset: int
    embedded: bool
    tag: str

@final
class Method:
    name: str
    signature: str | None
    """`([]uint8) (int, error)`. None when the linker dropped the method's type."""
    pkg_path: str
    """For an interface's unexported method of another package, that package."""
    ifn: int | None
    """Entry of the code an interface call reaches."""
    tfn: int | None
    """Entry of the code a direct call reaches."""

@final
class Itab:
    addr: int
    interface: str
    concrete: str
    methods: list[ItabMethod]
    incomplete: bool

@final
class ItabMethod:
    name: str
    entry: int
    pruned: bool

@final
class Module:
    path: str
    version: str
    sum: str | None

@final
class Replace:
    old: Module
    new: Module

@final
class BuildInfo:
    go_version: str
    path: str | None
    main: Module | None
    deps: list[Module]
    replaces: list[Replace]
    @property
    def settings(self) -> dict[str, str]:
        """The `build` lines in the order `go build` wrote them."""

@final
class Signal:
    id: str
    fired: bool
    detail: str

@final
class GarbleAssessment:
    verdict: _Literal["garbled", "clean", "indeterminate"]
    confidence: float
    signals: list[Signal]

@final
class Vcs:
    system: str | None
    revision: str | None
    time: str | None
    modified: bool | None

@final
class Info:
    go_version: str | None
    build_id: str | None
    main_module: Module | None
    goos: str | None
    goarch: str | None
    platform_from: _Literal["build_info", "entry_point", "container"]
    cgo_enabled: bool | None
    vcs: Vcs | None
    garble: GarbleAssessment
    container: str
    arch: str
    little_endian: bool
    pointer_size: int
    pclntab_offset: int
    pclntab_size: int
    pclntab_addr: int
    text_start: int | None  # None on Go 1.2 to 1.17, whose table has none
    quantum: int
    function_count: int
    magic_is_official: bool
    @property
    def stdlib_interfaces(self) -> dict[str, int]:
        """Standard library interfaces the binary's itabs implement, with how many
        concrete types implement each, most first."""

@final
class Literal:
    addr: int
    length: int
    text: str | None
    """The bytes as text, when they are valid UTF-8."""
    origin: _Literal["literal", "buildinfo"]
    uses: list[LiteralUse]
    headers: list[LiteralHeader]
    @property
    def data(self) -> bytes:
        """The literal's bytes, valid UTF-8 or not."""

@final
class LiteralUse:
    pc: int
    function: str | None
    function_entry: int
    site: _Literal["registers", "store", "header"]

@final
class LiteralHeader:
    addr: int
    section: str

@final
class DiffReport:
    old_total: int
    new_total: int
    identical: int
    moved: int
    renamed: int
    added: int
    removed: int
    ambiguous_old: int
    ambiguous_new: int
    code_compared: bool
    """Whether both builds' code was read, so the address, code, shape and call
    graph passes ran."""
    pairings: list[Pairing]
    ambiguous: list[Ambiguity]

_Method = _Literal["name", "address", "reflected_name", "code", "shape", "call_graph"]

@final
class Pairing:
    kind: _Literal["identical", "moved", "renamed", "added", "removed"]
    method: _Method | None
    confidence: _Literal["high", "medium", "low"] | None
    old_addr: int | None
    new_addr: int | None
    old_name: str | None
    new_name: str | None
    old_reflect_name: str | None
    new_reflect_name: str | None

@final
class Ambiguity:
    method: _Method
    old: list[FunctionRef]
    new: list[FunctionRef]

@final
class FunctionRef:
    addr: int
    name: str

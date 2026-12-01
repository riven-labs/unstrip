import pathlib

import pytest

import unstrip
from conftest import fixture, fixture_path

METHODSET = "methodset.go126.stripped"
FUNCINFO = "funcinfo.go126.stripped"
STRLITS = "strlits.linux-amd64.stripped"
DEPSDEMO = "depsdemo.linux-amd64.stripped"


def by_name(functions):
    return {f.name: f for f in functions}


def test_open_takes_a_path_and_parse_takes_bytes():
    path = fixture_path(METHODSET)
    from_path = unstrip.open(path)
    from_str = unstrip.open(str(path))
    from_bytes = unstrip.parse(path.read_bytes())
    assert from_path.functions() == from_str.functions() == from_bytes.functions()
    assert (from_path.container, from_path.arch, from_path.pointer_size) == ("ELF", "amd64", 8)
    assert from_path.little_endian
    assert from_path.go_version.startswith("go1.26")
    assert repr(from_path).startswith("<unstrip.Binary ELF amd64 go1.26")



def test_a_program_behind_junk_is_read_in_place_and_says_where():
    program = fixture_path(METHODSET).read_bytes()
    data = b"\0JUNK" * 100 + program
    carried = unstrip.parse(data)
    assert carried.image == {"kind": "embedded", "offset": 500, "len": len(program)}
    assert carried.functions() == unstrip.parse(program).functions()
    assert unstrip.parse(data, offset=500).functions() == carried.functions()
    assert unstrip.parse(program).image is None
    with pytest.raises(unstrip.UnstripError):
        unstrip.parse(data, image=0)

def test_functions_are_in_address_order_and_end_where_the_next_starts():
    functions = fixture(METHODSET).functions()
    assert len(functions) > 1000
    for prev, nxt in zip(functions, functions[1:]):
        assert prev.entry < nxt.entry
        assert prev.end == nxt.entry, prev.name
    main = by_name(functions)["main.main"]
    assert main.file == "./methodset.go"
    assert main.line == 49


def test_a_method_has_its_reflection_signature_and_a_stdlib_function_its_declaration():
    functions = by_name(fixture(METHODSET).functions())
    show = functions["main.(*Box).Show"]
    assert (show.signature, show.signature_source, show.signature_release) == (
        "(_0 string) string",
        "reflection",
        None,
    )
    sprint = functions["fmt.Sprint"]
    assert sprint.signature == "(a ...any) string"
    assert sprint.signature_source == "stdlib"
    assert sprint.signature_release == "go1.26.0"
    assert functions["main.main"].signature is None, "a free function outside std has none"


def test_signatures_off_leaves_every_function_bare():
    functions = fixture(METHODSET).functions(signatures=False)
    assert all(f.signature is None and f.signature_source is None for f in functions)


def test_pc_location_lists_the_inlined_frame_before_the_physical_one():
    # funcinfo.go inlines main.triple (line 40) into main.main at line 56.
    binary = fixture(FUNCINFO)
    main = by_name(binary.functions())["main.main"]
    locations = [binary.pc_location(pc) for pc in range(main.entry, main.end)]
    inlined = [loc for loc in locations if loc.frames[0].function == "main.triple"]
    assert inlined, "triple's body is inlined into main.main"
    for loc in inlined:
        assert loc.entry == main.entry
        assert loc.inlining == "complete"
        triple, physical = loc.frames
        assert (triple.line, triple.pc, triple.inlined) == (40, loc.pc, True)
        assert (physical.function, physical.line, physical.inlined) == ("main.main", 56, False)
        assert physical.file.endswith("funcinfo.go")

    entry = binary.pc_location(main.entry)
    assert len(entry.frames) == 1
    assert entry.frames[0].function == "main.main"
    assert binary.pc_location(0) is None


def test_types_carry_go_syntax_names_fields_and_method_tables():
    types = fixture(METHODSET).types()
    named = {t.name: t for t in types if t.pkg_path == "main"}
    assert named["main.Celsius"].kind == "float64"
    assert named["main.Header"].kind == "map"
    assert named["main.Quad"].size == 32
    show = named["main.Label"].methods
    assert [(m.name, m.signature) for m in show] == [("Show", "(string) string")]
    assert show[0].ifn is not None and show[0].tfn is not None

    box = next(t for t in types if t.name == "main.Box")
    assert box.kind == "struct"
    assert [(f.name, f.type, f.offset, f.embedded) for f in box.fields] == [("v", "int", 0, False)]

    shower = next(t for t in types if t.name == "main.shower")
    assert shower.kind == "interface"
    assert [(m.name, m.signature) for m in shower.methods] == [("Show", "(string) string")]

    assert len(fixture(METHODSET).types(full=True)) >= len(types)


def test_itabs_point_at_the_methods_they_dispatch_to():
    # A pointer-shaped receiver (a func, a map, a chan) is the interface's
    # data word itself, so its itab calls the method. Any other value type's
    # itab calls the compiler's (*T).M wrapper, which loads the receiver.
    binary = fixture(METHODSET)
    names = {f.entry: f.name for f in binary.functions()}
    targets = {
        i.concrete: [(m.name, names[m.entry]) for m in i.methods]
        for i in binary.itabs()
        if i.interface == "main.shower" and not i.incomplete
    }
    assert targets["main.Handler"] == [("Show", "main.Handler.Show")]
    assert targets["main.Label"] == [("Show", "main.(*Label).Show")]
    assert targets["*main.Box"] == [("Show", "main.(*Box).Show")]


def test_buildinfo_lists_the_modules_and_settings_in_order():
    info = fixture(DEPSDEMO).buildinfo()
    assert info.path == "example.com/depsdemo"
    assert info.main.path == "example.com/depsdemo"
    deps = {m.path: m.version for m in info.deps}
    assert deps["github.com/spf13/cobra"] == "v1.8.0"
    assert all(m.sum.startswith("h1:") for m in info.deps)
    assert list(info.settings)[:2] == ["-buildmode", "-compiler"]
    assert info.settings["GOOS"] == "linux"


def test_info_is_the_triage_summary():
    binary = fixture(METHODSET)
    info = binary.info()
    assert (info.goos, info.goarch, info.platform_from) == ("linux", "amd64", "build_info")
    assert info.go_version == binary.go_version
    assert info.cgo_enabled is False
    assert info.garble.verdict == "clean"
    assert info.function_count == len(binary.functions())
    assert info.magic_is_official
    assert info.stdlib_interfaces["error"] > 0
    assert info.build_id


def test_strings_are_literals_with_the_code_that_uses_them():
    literals = fixture(STRLITS).strings()
    by_text = {l.text: l for l in literals if l.text is not None}
    host = by_text["strlits: empty host given to connect"]
    assert "main.connect" in {u.function for u in host.uses}
    assert host.length == len(host.data) == len(host.text.encode())
    assert all(u.site in ("registers", "store", "header") for u in host.uses)

    banner = by_text["strlits global banner value"]
    assert banner.headers, "it sits in an initialized global"

    binary = next(l for l in literals if l.data == b"strlits\x00binary\xff")
    assert binary.text is None, "it is not UTF-8"
    assert {l.origin for l in literals} <= {"literal", "buildinfo"}


def test_garble_verdict_and_reflect_names():
    plain = fixture(METHODSET)
    assert plain.garble().verdict == "clean"
    assert plain.reflect_names() == {}

    garbled = fixture("beacon.garbled-seed1.linux-amd64.stripped")
    assessment = garbled.garble()
    assert assessment.verdict == "garbled"
    assert 0.0 < assessment.confidence <= 1.0
    assert any(s.fired for s in assessment.signals)
    names = garbled.reflect_names()
    assert "Interval" in names.values(), "Beacon.Interval is reflected by encoding/json"
    assert list(names) == sorted(names)


def test_diff_with_itself_pairs_every_function_as_identical():
    binary = fixture(METHODSET)
    report = unstrip.diff(binary, binary)
    assert report.code_compared
    assert report.identical == report.old_total == report.new_total
    assert {p.kind for p in report.pairings} == {"identical"}


def test_diff_pairs_two_garble_seeds_and_accounts_for_every_function():
    old = fixture("beacon.garbled-seed1.linux-amd64.stripped")
    new = fixture("beacon.garbled-seed2.linux-amd64.stripped")
    report = unstrip.diff(old, new)
    assert report.code_compared
    assert report.renamed > 0, "the seeds hash names differently"
    paired = report.identical + report.moved + report.renamed
    assert paired + report.removed + report.ambiguous_old == report.old_total
    assert paired + report.added + report.ambiguous_new == report.new_total
    renamed = [p for p in report.pairings if p.kind == "renamed"]
    assert all(p.method is not None and p.confidence is not None for p in renamed)
    assert {a.method for a in report.ambiguous} <= {
        "name",
        "address",
        "reflected_name",
        "code",
        "shape",
        "call_graph",
    }


def test_a_file_without_go_raises_with_the_reason():
    with pytest.raises(unstrip.UnstripError, match="not an ELF, PE or Mach-O file"):
        unstrip.parse(b"plain text, not a binary")
    with pytest.raises(FileNotFoundError):
        unstrip.open(pathlib.Path(__file__).with_name("missing.bin"))


def test_strings_raise_where_no_scanner_reads_the_code():
    binary = fixture("featureset.linux-s390x.stripped")
    assert binary.arch == "s390x"
    with pytest.raises(unstrip.UnstripError, match="no instruction scanner"):
        binary.strings()


def test_results_are_frozen_values_with_a_readable_repr():
    main = by_name(fixture(METHODSET).functions())["main.main"]
    with pytest.raises(AttributeError):
        main.name = "other"
    assert repr(main).startswith(f"Function(name='main.main', entry={main.entry:#x}, ")
    assert unstrip.__version__.count(".") == 2


def test_origin_places_a_symbol_by_the_build_info():
    binary = fixture(DEPSDEMO)
    assert binary.origin("main.main") == "own"
    assert binary.origin("github.com/spf13/cobra.(*Command).Execute") == "dependency"
    assert binary.origin("fmt.Println") == "stdlib"
    assert binary.origin("type:.eq.main.T") == "generated"
    assert binary.origin("iz6vkWmjF.F") == "undecided"

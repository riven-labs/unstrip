//! String literal recovery on `testdata/strlits.go`, built for the targets
//! `testdata/build-fixtures.sh` lists. A fixture that was not built is
//! skipped.
//!
//! The expectations come from the Go source: which function uses which
//! literal, and which literals sit in initialized globals. They hold for
//! any Go release the fixture is built with, so they name functions and
//! headers, not the instruction shape (registers before Go 1.17, stack
//! stores after).

use std::path::PathBuf;

use unstrip::gobin::GoBinary;
use unstrip::pclntab::Pclntab;
use unstrip::strings::{literals, Literals};

fn fixture(name: &str) -> Option<GoBinary> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    if !path.exists() {
        eprintln!("skipping: fixture {name} not built (run testdata/build-fixtures.sh)");
        return None;
    }
    Some(GoBinary::open(&path).expect("fixture parses"))
}

fn recover(bin: &GoBinary) -> Literals {
    let pcln = Pclntab::parse(bin).expect("pclntab parses");
    literals(bin, &pcln).expect("literal recovery runs")
}

/// The functions that use the literal `text`, by name.
fn users(report: &Literals, text: &str) -> Vec<String> {
    let mut out: Vec<String> = report
        .literals
        .iter()
        .filter(|l| l.text.as_deref() == Some(text))
        .flat_map(|l| l.uses.iter().filter_map(|u| u.function.clone()))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn static_headers(report: &Literals, text: &str) -> usize {
    report
        .literals
        .iter()
        .filter(|l| l.text.as_deref() == Some(text))
        .map(|l| l.headers.len())
        .sum()
}

/// What every report must satisfy, whatever the target: the bytes are the
/// binary's own, and no two literals overlap.
fn check_invariants(bin: &GoBinary, report: &Literals) {
    let mut end = 0u64;
    for l in &report.literals {
        let bytes = bin
            .read_at_addr(l.addr, l.len as usize)
            .expect("a literal's bytes are mapped");
        assert_eq!(bytes, l.bytes.as_slice(), "literal at 0x{:x}", l.addr);
        assert_eq!(l.len as usize, l.bytes.len());
        assert!(
            l.addr >= end,
            "literal at 0x{:x} overlaps the one before it",
            l.addr
        );
        end = l.addr + l.len;
    }
}

/// Literals of strlits.go and the function that uses each, as the source
/// says.
const USED_BY: [(&str, &str); 8] = [
    ("dynamic-host.strlits.example", "main.build"),
    ("strlits-agent/2.0 (", "main.build"),
    ("/strlits/first", "main.build"),
    ("strlits-pick-a", "main.main"),
    ("strlits-pick-suffix", "main.main"),
    ("strlits kind unknown", "main.describe"),
    ("strlits: empty host given to connect", "main.connect"),
    ("strlits-map-value-one", "main.init"),
];

/// `classify` compares its argument with these through
/// `runtime.memequal`. Before the register ABI the length reaches the call
/// from a register only the preceding branch pins, so this holds from Go
/// 1.17 on.
const COMPARED_IN_CLASSIFY: [&str; 3] = [
    "strlits-case-alpha",
    "strlits-case-charlie-longer-value",
    "strlits comparison value that is long enough",
];

/// Literals held by initialized globals: `endpoints`, `defaultConfig`,
/// `banner`.
const IN_GLOBALS: [&str; 4] = [
    "https://alpha.strlits.example/api/v1",
    "https://charlie.strlits.example/upload",
    "static-host.strlits.example",
    "strlits global banner value",
];

fn check_strlits(name: &str) -> Option<Literals> {
    let bin = fixture(name)?;
    let report = recover(&bin);
    assert!(report.code_scanned, "{name}: the code is scanned");
    check_invariants(&bin, &report);
    for (text, function) in USED_BY {
        assert!(
            users(&report, text).iter().any(|f| f == function),
            "{name}: {text:?} is used by {function}, got {:?}",
            users(&report, text)
        );
    }
    for text in IN_GLOBALS {
        assert!(
            static_headers(&report, text) >= 1,
            "{name}: {text:?} sits in an initialized global"
        );
    }
    if report.register_abi {
        for text in COMPARED_IN_CLASSIFY {
            assert!(
                users(&report, text).iter().any(|f| f == "main.classify"),
                "{name}: classify compares with {text:?}"
            );
        }
    }
    // `defaultConfig.Host` is read straight from the global's header.
    assert!(
        users(&report, "static-host.strlits.example")
            .iter()
            .any(|f| f == "main.main"),
        "{name}: main reads defaultConfig.Host through its header"
    );
    Some(report)
}

#[test]
fn linux_amd64_literals_match_the_source() {
    if let Some(report) = check_strlits("strlits.linux-amd64.stripped") {
        assert!(
            report.register_abi,
            "a current Go build passes arguments in registers"
        );
    }
}

#[test]
fn linux_arm64_literals_match_the_source() {
    check_strlits("strlits.linux-arm64.stripped");
}

#[test]
fn windows_amd64_literals_match_the_source() {
    check_strlits("strlits.windows-amd64.stripped.exe");
}

#[test]
fn darwin_arm64_literals_match_the_source() {
    check_strlits("strlits.darwin-arm64.stripped");
}

#[test]
fn go115_literals_pair_through_stack_stores() {
    if let Some(report) = check_strlits("strlits.go115.linux-amd64.stripped") {
        assert!(
            !report.register_abi,
            "Go 1.15 passes arguments on the stack"
        );
    }
}

#[test]
fn literals_with_odd_bytes_keep_them() {
    let Some(bin) = fixture("strlits.linux-amd64.stripped") else {
        return;
    };
    let report = recover(&bin);
    assert!(
        report
            .literals
            .iter()
            .any(|l| l.text.as_deref() == Some("strlits non-ascii: h\u{e9}llo w\u{f6}rld")),
        "UTF-8 text comes back as text"
    );
    let binary = report
        .literals
        .iter()
        .find(|l| l.bytes == b"strlits\x00binary\xff")
        .expect("the literal with a NUL and a 0xff byte is found");
    assert_eq!(binary.text, None, "it is not UTF-8");
    assert_eq!(
        binary.hex.as_deref(),
        Some("7374726c6974730062696e617279ff")
    );
}

#[test]
fn linux_386_literals_match_the_source() {
    if let Some(report) = check_strlits("strlits.linux-386.stripped") {
        assert!(!report.register_abi, "386 passes arguments on the stack");
    }
}

/// The other architectures the code scanners read, and whether their Go
/// 1.26 builds pass arguments in registers: ppc64 from Go 1.18, riscv64
/// from Go 1.19, arm and mips never.
const OTHER_ARCHES: [(&str, bool); 9] = [
    ("arm", false),
    ("arm5", false),
    ("mips", false),
    ("mipsle", false),
    ("mips64", false),
    ("mips64le", false),
    ("ppc64", true),
    ("ppc64le", true),
    ("riscv64", true),
];

#[test]
fn other_architectures_literals_match_the_source() {
    for (tag, register_abi) in OTHER_ARCHES {
        let name = format!("strlits.linux-{tag}.stripped");
        if let Some(report) = check_strlits(&name) {
            assert_eq!(report.register_abi, register_abi, "{name}");
            // ABI0 passes `memequal(a, b, size)` on the stack, `b` and
            // `size` in adjacent words, so the comparisons pair there too.
            for text in COMPARED_IN_CLASSIFY {
                assert!(
                    users(&report, text).iter().any(|f| f == "main.classify"),
                    "{name}: classify compares with {text:?}"
                );
            }
        }
    }
}

#[test]
fn ppc64_and_riscv64_before_the_register_abi_pair_through_stack_stores() {
    for name in [
        "strlits.go117.linux-ppc64le.stripped",
        "strlits.go118.linux-riscv64.stripped",
    ] {
        if let Some(report) = check_strlits(name) {
            assert!(!report.register_abi, "{name} passes arguments on the stack");
        }
    }
}

#[test]
fn go115_build_outside_module_mode_has_a_version_and_no_modinfo() {
    // GO111MODULE=off leaves runtime.modinfo unset, in .bss. `go version -m`
    // prints the version alone.
    let Some(bin) = fixture("strlits.go115.linux-amd64.stripped") else {
        return;
    };
    let info = unstrip::buildinfo::BuildInfo::parse(&bin).expect("build info reads");
    assert_eq!(info.go_version, "go1.15.15");
    assert!(info.path.is_none() && info.main.is_none() && info.deps.is_empty());
}

#[test]
fn darwin_literals_reached_through_static_headers_in_data_const() {
    // Go's darwin images are position-independent, so the read-only string
    // headers a constant converted to an interface gets sit in
    // `__DATA_CONST,__rodata`. `fmt.Fprintln(os.Stderr, "strlits connect
    // failed:", err)` and the two literals `main` prints are reached that way.
    let Some(bin) = fixture("strlits.darwin-arm64.stripped") else {
        return;
    };
    let report = recover(&bin);
    for text in [
        "strlits connect failed:",
        "strlits non-ascii: h\u{e9}llo w\u{f6}rld",
    ] {
        let literal = report
            .literals
            .iter()
            .find(|l| l.text.as_deref() == Some(text))
            .unwrap_or_else(|| panic!("{text:?} is found"));
        assert!(
            literal
                .headers
                .iter()
                .any(|h| h.section == "__DATA_CONST,__rodata"),
            "{text:?} has its header in __DATA_CONST,__rodata: {:?}",
            literal.headers
        );
    }
}

/// Windows builds of Go 1.10 and older have no `.rdata`: the linker writes
/// the read-only data into `.text` after the code.
const OLD_WINDOWS: [&str; 5] = [
    "strlits.go12.windows-amd64.stripped.exe",
    "strlits.go15.windows-amd64.stripped.exe",
    "strlits.go18.windows-amd64.stripped.exe",
    "strlits.go18.windows-386.stripped.exe",
    "strlits.go110.windows-amd64.stripped.exe",
];

#[test]
fn old_windows_literals_are_read_from_the_text_section() {
    for name in OLD_WINDOWS {
        let Some(bin) = fixture(name) else {
            continue;
        };
        assert!(
            !bin.sections.iter().any(|s| s.name == ".rdata"),
            "{name} keeps its read-only data in .text"
        );
        let report = recover(&bin);
        check_invariants(&bin, &report);
        assert!(
            report.literals.iter().all(|l| bin
                .section_for_addr(l.addr)
                .is_some_and(|s| s.name == ".text")),
            "{name}: every literal is in .text"
        );
        // Go 1.7 and later code pairs its literals the way the scanner reads;
        // Go 1.2 to 1.6 code mostly does not, so there only what is reported
        // is checked.
        if name.contains("go18") || name.contains("go110") {
            check_strlits(name);
        }
    }
}

#[test]
fn old_windows_runs_are_read_from_the_text_section() {
    for name in OLD_WINDOWS {
        let Some(bin) = fixture(name) else {
            continue;
        };
        let runs = unstrip::strings::extract(&bin, &unstrip::strings::Options::default());
        assert!(
            runs.iter()
                .any(|r| r.text.contains("strlits global banner value")),
            "{name}: the printable runs after the code hold the banner"
        );
        let pcln = Pclntab::parse(&bin).expect("pclntab");
        let code_end = pcln
            .functions()
            .expect("functions")
            .iter()
            .filter_map(|f| Some(f.address + f.size?))
            .max()
            .expect("a function");
        assert!(
            runs.iter().all(|r| r.addr >= code_end),
            "{name}: no run is read from the code"
        );
    }
}

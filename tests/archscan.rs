//! The code scanners on 32-bit arm, mips, mipsle, mips64, mips64le, ppc64,
//! ppc64le and riscv64, over `testdata/featureset.go` and
//! `testdata/strlits.go` built for each by `testdata/build-fixtures.sh`. A
//! fixture that was not built is skipped.
//!
//! The expectations come from the Go source: which function calls which,
//! where the `go` statement is, which literal each function uses. They were
//! checked against `go tool objdump` and the compiler's `-S` listing of the
//! same builds unstripped.

use std::collections::HashSet;
use std::path::PathBuf;

use unstrip::gobin::{Arch, GoBinary};
use unstrip::moduledata::ModuleData;
use unstrip::pclntab::Pclntab;

/// The build tags of the fixtures, and the architecture each must read as.
const TARGETS: [(&str, Arch); 9] = [
    ("arm", Arch::Arm),
    ("arm5", Arch::Arm),
    ("mips", Arch::Mips),
    ("mipsle", Arch::Mipsle),
    ("mips64", Arch::Mips64),
    ("mips64le", Arch::Mips64le),
    ("ppc64", Arch::Ppc64),
    ("ppc64le", Arch::Ppc64le),
    ("riscv64", Arch::Riscv64),
];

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

/// Each built `featureset` fixture with its tag.
fn featuresets() -> Vec<(&'static str, GoBinary)> {
    TARGETS
        .iter()
        .filter_map(|&(tag, arch)| {
            let bin = fixture(&format!("featureset.linux-{tag}.stripped"))?;
            assert_eq!(bin.arch, arch, "{tag}");
            Some((tag, bin))
        })
        .collect()
}

#[test]
fn call_graph_and_callsites_agree() {
    for (tag, bin) in featuresets() {
        let pcln = Pclntab::parse(&bin).expect("parse");
        let edges = unstrip::xrefs::find_calls(&bin, &pcln).expect("scan");
        // featureset.go: main.main calls main.run once.
        let to_run: Vec<u64> = edges
            .iter()
            .filter(|e| e.caller_name == "main.main" && e.callee_name == "main.run")
            .map(|e| e.call_site)
            .collect();
        assert_eq!(to_run.len(), 1, "{tag}: main.main calls main.run once");
        let target = unstrip::callsites::Target::Function("main.run".into());
        let sites = unstrip::callsites::find(&bin, &pcln, &[], &target).expect("callsites");
        let sites: Vec<u64> = sites.iter().map(|s| s.call_site).collect();
        assert_eq!(sites, to_run, "{tag}: --xref and --xrefs see the same call");
        let functions = pcln.functions().expect("functions");
        let entries: HashSet<u64> = functions.iter().map(|f| f.address).collect();
        for e in &edges {
            assert!(entries.contains(&e.callee_addr), "{tag}: {e:?}");
            let caller = pcln.lookup(e.call_site).expect("the call is in a function");
            assert_eq!(caller.address, e.caller_addr, "{tag}: {e:?}");
        }
        // No call goes through an itab the code names in a way these
        // scanners read, and they say so rather than report nothing.
        let itab_method = unstrip::callsites::Target::ItabMethod {
            itab_addr: 0,
            method_index: 0,
        };
        assert!(
            unstrip::callsites::find(&bin, &pcln, &[], &itab_method).is_err(),
            "{tag}: indirect-itab call sites are not scanned"
        );
    }
}

#[test]
fn goroutine_spawns_are_found_and_static_funcvals_resolve() {
    for (tag, bin) in featuresets() {
        let pcln = Pclntab::parse(&bin).expect("parse");
        let spawns = unstrip::goroutines::find_spawns(&bin, &pcln).expect("scan");
        // featureset.go: one `go` statement in main.run, on line 80.
        let in_run: Vec<_> = spawns
            .iter()
            .filter(|s| {
                pcln.lookup(s.call_site)
                    .is_some_and(|f| f.name == "main.run")
            })
            .collect();
        assert_eq!(in_run.len(), 1, "{tag}: one go statement in main.run");
        assert_eq!(in_run[0].line, Some(80), "{tag}");
        // The runtime starts its helpers from static funcvals.
        let names: Vec<&str> = spawns
            .iter()
            .filter_map(|s| s.target_name.as_deref())
            .collect();
        assert!(
            names.contains(&"runtime.forcegchelper"),
            "{tag}: runtime.init starts forcegchelper; resolved {names:?}"
        );
    }
}

#[test]
fn data_references_load_itabs_and_every_itab_is_reachable() {
    for (tag, bin) in featuresets() {
        let pcln = Pclntab::parse(&bin).expect("pcln");
        let md = ModuleData::locate(&bin).expect("md");
        let itabs = unstrip::itabs::recover_all(&bin, &md).expect("itabs");
        let mut readers = 0;
        for it in &itabs {
            let find = |direction| {
                unstrip::dataxref::find_refs(&bin, &pcln, it.addr, direction).expect("scan")
            };
            let read = find(unstrip::dataxref::Direction::Readers);
            assert!(
                find(unstrip::dataxref::Direction::Writers).is_empty(),
                "{tag}: code never writes an itab"
            );
            for h in &read {
                assert_eq!(h.target_addr, it.addr);
                assert!(h.function_name.is_some(), "{tag}: {h:?}");
            }
            readers += read.len();
        }
        assert!(readers > 0, "{tag}: code loads some itab");
        // The linker drops an itab nothing refers to.
        let reachable =
            unstrip::dataxref::referenced_itabs(&bin, &md, &itabs).expect("reachability");
        for it in &itabs {
            assert!(
                reachable.contains(&it.addr),
                "{tag}: {} => {} is reachable",
                it.interface_name,
                it.concrete_name
            );
        }
    }
}

#[test]
fn globals_are_read_where_the_code_says() {
    // strlits.go: main.main reads `defaultConfig.Host`, whose header the
    // literal scan finds in data; the data scan finds the read.
    for &(tag, _) in &TARGETS {
        let Some(bin) = fixture(&format!("strlits.linux-{tag}.stripped")) else {
            continue;
        };
        let pcln = Pclntab::parse(&bin).expect("pcln");
        let report = unstrip::strings::literals(&bin, &pcln).expect("literals");
        let header = report
            .literals
            .iter()
            .find(|l| l.text.as_deref() == Some("static-host.strlits.example"))
            .and_then(|l| l.headers.first())
            .expect("defaultConfig.Host has a static header");
        let refs = unstrip::dataxref::find_refs(
            &bin,
            &pcln,
            header.addr,
            unstrip::dataxref::Direction::Readers,
        )
        .expect("scan");
        assert!(
            refs.iter()
                .any(|r| r.function_name.as_deref() == Some("main.main")),
            "{tag}: main.main reads defaultConfig at 0x{:x}; got {refs:?}",
            header.addr
        );
    }
}

#[test]
fn diff_reads_the_code_and_pairs_a_build_with_itself() {
    for (tag, bin) in featuresets() {
        let pcln = Pclntab::parse(&bin).expect("parse");
        let functions = pcln.functions().expect("functions");
        let code = unstrip::diff::read_code(&bin, &pcln).expect("code");
        assert_eq!(code.functions.len(), functions.len(), "{tag}");
        // main.main refers to main.run through its call.
        let main = functions
            .iter()
            .find(|f| f.name == "main.main")
            .expect("main");
        let run = functions
            .iter()
            .find(|f| f.name == "main.run")
            .expect("run");
        assert!(
            code.functions[&main.address]
                .references
                .contains(&run.address),
            "{tag}: main.main refers to main.run"
        );
        let report = unstrip::diff::pair(
            unstrip::diff::Build::new(&functions).with_code(&code),
            unstrip::diff::Build::new(&functions).with_code(&code),
        );
        assert!(report.code_compared, "{tag}");
        assert_eq!(report.identical, functions.len(), "{tag}");
    }
}

#[test]
fn an_architecture_without_a_scanner_is_an_error_that_names_it() {
    let Some(bin) = fixture("featureset.linux-s390x.stripped") else {
        return;
    };
    assert_eq!(bin.arch, Arch::S390x);
    let pcln = Pclntab::parse(&bin).expect("parse");
    let err = unstrip::xrefs::find_calls(&bin, &pcln).expect_err("no s390x scanner");
    assert!(
        err.to_string().contains("no instruction scanner for s390x"),
        "{err}"
    );
    assert!(unstrip::goroutines::find_spawns(&bin, &pcln).is_err());
    assert!(unstrip::dataxref::code_references(&bin).is_err());
    let report = unstrip::strings::literals(&bin, &pcln).expect("literals");
    assert!(!report.code_scanned && report.literals.is_empty());
}

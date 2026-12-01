//! `go` and `defer` targets on `testdata/spawns.go`, whose statements cover
//! each shape the compiler lowers differently.

use std::path::PathBuf;

use unstrip::gobin::GoBinary;
use unstrip::goroutines::{self, ClosureKind, Resolution};
use unstrip::moduledata::ModuleData;
use unstrip::pclntab::Pclntab;

fn fixture(name: &str) -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    if path.exists() {
        Some(path)
    } else {
        eprintln!("skipping: fixture {name} not built (run testdata/build-fixtures.sh)");
        None
    }
}

/// One site: line, spawner, target, wrapped call and resolution.
type Site = (u32, String, Option<String>, Option<String>, Resolution);

/// Every site in `main.spawn` and `main.cleanup`, by line.
fn program_sites(path: &PathBuf) -> Vec<Site> {
    let bin = GoBinary::open(path).expect("open");
    let pcln = Pclntab::parse(&bin).expect("parse");
    let pcln = match ModuleData::locate(&bin) {
        Ok(md) => pcln.with_gofunc(md.gofunc),
        Err(_) => pcln,
    };
    let spawns = goroutines::find_spawns(&bin, &pcln).expect("scan");
    let mut sites: Vec<_> = spawns
        .into_iter()
        .filter(|s| {
            let physical = s.location.as_ref().and_then(|l| l.frames.last());
            let name = physical.and_then(|f| f.function.as_deref()).unwrap_or("");
            name == "main.spawn" || name == "main.cleanup"
        })
        .map(|s| {
            (
                s.line.expect("a line"),
                s.spawner,
                s.target_name,
                s.wrapped_name,
                s.resolution,
            )
        })
        .collect();
    sites.sort_by_key(|s| s.0);
    sites
}

#[test]
fn go_and_defer_statements_resolve_through_their_wrappers() {
    let some = |s: &str| Some(s.to_string());
    let expected = [
        (
            39,
            "runtime.deferproc",
            some("main.cleanup.deferwrap1"),
            some("main.release"),
            Resolution::Wrapper,
        ),
        (
            47,
            "runtime.newproc",
            some("main.spawn.gowrap1"),
            some("main.produce"),
            Resolution::Wrapper,
        ),
        (
            48,
            "runtime.newproc",
            some("main.spawn.gowrap2"),
            some("main.(*worker).run"),
            Resolution::Wrapper,
        ),
        (
            49,
            "runtime.newproc",
            some("main.spawn.gowrap3"),
            some("main.spawn.func1"),
            Resolution::Wrapper,
        ),
        (
            53,
            "runtime.newproc",
            some("main.spawn.func2"),
            None,
            Resolution::Wrapper,
        ),
        (
            57,
            "runtime.newproc",
            some("main.tick"),
            None,
            Resolution::Resolved,
        ),
    ];
    for name in [
        "spawns.linux-amd64.stripped",
        "spawns.linux-arm64.stripped",
        "spawns.linux-386.stripped",
        "spawns.windows-amd64.stripped.exe",
        "spawns.linux-arm.stripped",
        "spawns.linux-mips.stripped",
        "spawns.linux-mipsle.stripped",
        "spawns.linux-mips64.stripped",
        "spawns.linux-mips64le.stripped",
        "spawns.linux-ppc64.stripped",
        "spawns.linux-ppc64le.stripped",
        "spawns.linux-riscv64.stripped",
    ] {
        let Some(path) = fixture(name) else {
            continue;
        };
        let sites = program_sites(&path);
        let want: Vec<_> = expected
            .iter()
            .map(|(line, spawner, target, wrapped, resolution)| {
                (
                    *line,
                    spawner.to_string(),
                    target.clone(),
                    wrapped.clone(),
                    *resolution,
                )
            })
            .collect();
        assert_eq!(
            sites, want,
            "{name}: each statement names the function it runs"
        );
    }
}

#[test]
fn go120_wrappers_are_literals_and_name_nothing_further() {
    // Go 1.17 to 1.20 name the wrapper `.funcN`, like any literal, so a site
    // resolves to it and no wrapped call is claimed.
    let Some(path) = fixture("spawns.go120.linux-amd64.stripped") else {
        return;
    };
    let sites = program_sites(&path);
    assert_eq!(sites.len(), 6, "{sites:?}");
    for (line, _, target, wrapped, resolution) in &sites {
        assert!(target.is_some(), "line {line} resolves");
        assert!(
            wrapped.is_none(),
            "line {line}: a literal is not a known wrapper"
        );
        if *line != 57 {
            assert_eq!(*resolution, Resolution::Wrapper, "line {line}");
            assert!(
                target.as_deref().unwrap().contains(".func"),
                "line {line}: {target:?}"
            );
        }
    }
}

#[test]
fn closures_name_their_enclosing_function() {
    let Some(path) = fixture("spawns.linux-amd64.stripped") else {
        return;
    };
    let bin = GoBinary::open(&path).expect("open");
    let pcln = Pclntab::parse(&bin).expect("parse");
    let functions = pcln.functions().expect("functions");
    let closures = goroutines::closures(&functions);
    let find = |name: &str| closures.iter().find(|c| c.name == name).expect(name);
    let spawn = functions
        .iter()
        .find(|f| f.name == "main.spawn")
        .unwrap()
        .address;
    let gowrap = find("main.spawn.gowrap1");
    assert_eq!(
        (gowrap.parent.as_str(), gowrap.kind),
        ("main.spawn", ClosureKind::GoWrap)
    );
    assert_eq!(gowrap.parent_addr, Some(spawn));
    let nested = find("main.spawn.func1.deferwrap1");
    assert_eq!(
        nested.parent, "main.spawn.func1",
        "a wrapper inside a literal"
    );
    assert_eq!(nested.kind, ClosureKind::DeferWrap);
    assert!(
        closures
            .iter()
            .all(|c| c.name != "main.main" && c.name != "main.tick"),
        "functions that are not closures are left out"
    );
}

#[test]
fn go117_dwrap_wrappers_name_the_call_they_make() {
    let Some(path) = fixture("spawns.go117.linux-amd64.stripped") else {
        return;
    };
    let some = |s: &str| Some(s.to_string());
    let sites = program_sites(&path);
    let calls: Vec<(u32, Option<String>, Option<String>)> = sites
        .into_iter()
        .map(|(line, _, target, wrapped, _)| (line, target, wrapped))
        .collect();
    assert_eq!(
        calls,
        [
            (39, some("main.cleanup·dwrap·3"), some("main.release")),
            (47, some("main.spawn·dwrap·4"), some("main.produce")),
            (48, some("main.spawn·dwrap·5"), some("main.(*worker).run")),
            (49, some("main.spawn·dwrap·6"), some("main.spawn.func1")),
            (53, some("main.spawn.func2"), None),
            (57, some("main.tick"), None),
        ]
    );
}

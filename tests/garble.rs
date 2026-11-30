//! garble's reflected-name table and the garble verdict, on garbled and
//! clean fixtures.

use std::path::PathBuf;

use unstrip::garble::{assess, recover_reflect_names, Verdict};
use unstrip::gobin::GoBinary;
use unstrip::pclntab::Pclntab;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata")
}

fn fixture(name: &str) -> Option<GoBinary> {
    let path = testdata().join(name);
    if !path.exists() {
        eprintln!("skipping: fixture {name} not built (run testdata/build-fixtures.sh)");
        return None;
    }
    Some(GoBinary::open(&path).expect("fixture parses"))
}

/// Every built fixture, garbled or not, by file name.
fn all_fixtures() -> Vec<(String, GoBinary)> {
    let Ok(dir) = std::fs::read_dir(testdata()) else {
        return Vec::new();
    };
    let mut names: Vec<String> = dir
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".stripped") || n.ends_with(".exe") || n.ends_with(".unstripped"))
        .collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|n| {
            let bin = GoBinary::open(testdata().join(&n)).ok()?;
            Some((n, bin))
        })
        .collect()
}

fn verdict(bin: &GoBinary) -> unstrip::garble::GarbleAssessment {
    let pcln = Pclntab::parse(bin).expect("pclntab");
    let functions = pcln.functions().expect("functions");
    let version = unstrip::output::go_version(bin);
    assess(&functions, version.as_deref(), pcln.magic_is_official())
}

#[test]
fn garble_v018_small_name_tables_are_found() {
    // gtest has one reflected struct, so garble v0.18 writes four pairs:
    // the type and its three fields.
    for name in [
        "gtest.garbled018.linux-amd64.stripped",
        "gtest.garbled018.linux-386.stripped",
    ] {
        let Some(bin) = fixture(name) else {
            continue;
        };
        let names = recover_reflect_names(&bin)
            .unwrap_or_else(|| panic!("{name}: the name table is found"));
        let mut originals: Vec<&str> = names.iter().map(|(_, orig)| orig).collect();
        originals.sort();
        assert_eq!(
            originals,
            ["Account", "Balance", "Password", "Username"],
            "{name}"
        );
    }
}

#[test]
fn clean_fixtures_have_no_name_table_and_garbled_ones_keep_theirs() {
    let mut garbled = 0;
    for (name, bin) in all_fixtures() {
        let found = recover_reflect_names(&bin);
        if name.contains("garbled") {
            garbled += 1;
            continue;
        }
        assert!(
            found.is_none(),
            "{name}: a clean build has no name table, got {:?}",
            found.map(|n| n
                .iter()
                .map(|(k, v)| format!("{k}->{v}"))
                .collect::<Vec<_>>())
        );
    }
    if let Some(bin) = fixture("gtest.garbled.stripped") {
        let names = recover_reflect_names(&bin).expect("the garble v0.16 table");
        assert!(
            names.len() >= 8,
            "garble v0.16 hashes the reflect internals too"
        );
    }
    eprintln!("{garbled} garbled fixtures seen");
}

#[test]
fn every_garbled_fixture_is_garbled_and_every_clean_one_is_not() {
    for (name, bin) in all_fixtures() {
        let Ok(pcln) = Pclntab::parse(&bin) else {
            continue;
        };
        if pcln.functions().is_err() {
            continue;
        }
        let a = verdict(&bin);
        if name.contains("garbled") {
            assert_eq!(a.verdict, Verdict::Garbled, "{name}: {:#?}", a.signals);
        } else {
            assert_ne!(a.verdict, Verdict::Garbled, "{name}: {:#?}", a.signals);
        }
    }
}

#[test]
fn an_unknown_magic_on_a_clean_build_is_indeterminate() {
    // One flipped byte of the pclntab magic, on a build whose build info
    // names its release and whose names read.
    let path = testdata().join("hello.linux-amd64.stripped");
    let Ok(mut bytes) = std::fs::read(&path) else {
        eprintln!("skipping: fixture hello.linux-amd64.stripped not built");
        return;
    };
    let off = GoBinary::parse(bytes.clone())
        .expect("parses")
        .pclntab_offset;
    bytes[off] = 0xf7;
    let bin = GoBinary::parse(bytes).expect("still parses");
    assert!(!Pclntab::parse(&bin).unwrap().magic_is_official());
    let a = verdict(&bin);
    assert_eq!(a.verdict, Verdict::Indeterminate, "{:#?}", a.signals);
    assert_eq!(a.exit_code(), 2);
}

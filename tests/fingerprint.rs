//! `--fingerprint`: one source built for several targets hashes alike.

use std::path::PathBuf;

use unstrip::gobin::GoBinary;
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

fn portable(name: &str) -> Option<unstrip::fingerprint::Portable> {
    let path = fixture(name)?;
    let bin = GoBinary::open(&path).expect("open");
    let pcln = Pclntab::parse(&bin).expect("pclntab");
    Some(unstrip::fingerprint::portable(&bin, &pcln).expect("fingerprint"))
}

/// Builds of one source with one Go release, each group for several
/// architectures, operating systems and link modes.
const GROUPS: [&[&str]; 4] = [
    &[
        "beacon.linux-amd64.stripped",
        "beacon.linux-arm64.stripped",
        "beacon.linux-amd64.pie.stripped",
        "beacon.linux-386.pie.stripped",
        "beacon.windows-amd64.stripped.exe",
        "beacon.darwin-arm64.stripped",
        "beacon.linux-amd64.unstripped",
    ],
    &[
        "featureset.go126.stripped",
        "featureset.linux-386.stripped",
        "featureset.linux-mips.stripped",
        "featureset.linux-s390x.stripped",
        "featureset.windows-386.stripped.exe",
    ],
    &[
        "typeid.linux-amd64.stripped",
        "typeid.linux-arm64.stripped",
        "typeid.linux-386.stripped",
        "typeid.windows-amd64.stripped.exe",
        "typeid.darwin-arm64.stripped",
    ],
    &[
        "spawns.linux-amd64.stripped",
        "spawns.linux-arm64.stripped",
        "spawns.linux-386.stripped",
        "spawns.windows-amd64.stripped.exe",
    ],
];

#[test]
fn one_source_hashes_alike_on_every_target() {
    let mut firsts = Vec::new();
    for group in GROUPS {
        let hashes: Vec<(&str, unstrip::fingerprint::Portable)> = group
            .iter()
            .filter_map(|name| Some((*name, portable(name)?)))
            .collect();
        let Some((first_name, first)) = hashes.first() else {
            continue;
        };
        assert!(
            first.functions > 0,
            "{first_name}: the program's functions count"
        );
        for (name, fp) in &hashes {
            assert_eq!(
                fp.sha256, first.sha256,
                "{name} and {first_name} are one source"
            );
            assert_eq!(fp.scheme, "portable-v1");
        }
        firsts.push(first.sha256.clone());
    }
    let distinct: std::collections::HashSet<&String> = firsts.iter().collect();
    assert_eq!(
        distinct.len(),
        firsts.len(),
        "different programs hash apart"
    );
}

#[test]
fn the_go_release_shows_where_it_names_wrappers_differently() {
    // Go 1.20 names the wrappers of `go` and `defer` statements `.funcN`,
    // Go 1.21 and later `.gowrapN` and `.deferwrapN`.
    let (Some(old), Some(new)) = (
        portable("spawns.go120.linux-amd64.stripped"),
        portable("spawns.linux-amd64.stripped"),
    ) else {
        return;
    };
    assert_ne!(old.sha256, new.sha256);
    // The literals are hashed apart from the names, and the scanner finds
    // the same ones on both.
    assert_eq!(old.literals_sha256, new.literals_sha256);
}

#[test]
fn architectures_without_a_literal_scanner_keep_the_main_hash() {
    let (Some(s390x), Some(mips), Some(amd64)) = (
        portable("featureset.linux-s390x.stripped"),
        portable("featureset.linux-mips.stripped"),
        portable("featureset.go126.stripped"),
    ) else {
        return;
    };
    assert_eq!(s390x.literals_sha256, None, "s390x code is not scanned");
    assert!(mips.literals_sha256.is_some(), "mips code is scanned");
    assert!(amd64.literals_sha256.is_some());
    assert_eq!(s390x.sha256, amd64.sha256);
    assert_eq!(mips.sha256, amd64.sha256);
}

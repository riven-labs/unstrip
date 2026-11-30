//! Type descriptors on big-endian binaries read as they do on little-endian
//! ones: the same program built for s390x and amd64 (64-bit), and for mips
//! and 386 (32-bit), gives the same structs, fields, field types and offsets.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use unstrip::gobin::GoBinary;
use unstrip::moduledata::ModuleData;
use unstrip::types::{self, KindData};

fn fixture(name: &str) -> Option<GoBinary> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    if !path.exists() {
        eprintln!("skipping: fixture {name} not built (run testdata/build-fixtures.sh)");
        return None;
    }
    Some(GoBinary::open(&path).expect("open binary"))
}

/// Every struct of package main, by name: its size and each field's name,
/// type and offset.
type Structs = BTreeMap<String, (u64, Vec<(String, String, u64)>)>;

fn main_structs(bin: &GoBinary) -> Structs {
    let md = ModuleData::locate(bin).expect("locate moduledata");
    let all = types::recover_all(bin, &md).expect("recover types");
    let names: HashMap<u64, &str> = all.iter().map(|t| (t.addr, t.name.as_str())).collect();
    let mut out = BTreeMap::new();
    for t in &all {
        let KindData::Struct { fields } = &t.kind_data else {
            continue;
        };
        if !t.name.starts_with("main.") {
            continue;
        }
        let fields = fields
            .iter()
            .map(|f| {
                let typ = names.get(&f.typ).copied().unwrap_or("?").to_string();
                (f.name.clone(), typ, f.offset)
            })
            .collect();
        out.insert(t.name.clone(), (t.size, fields));
    }
    out
}

#[test]
fn big_endian_types_match_the_little_endian_build() {
    let pairs = [
        (
            "featureset.linux-s390x.stripped",
            "featureset.go126.stripped",
        ),
        (
            "featureset.linux-mips.stripped",
            "featureset.linux-386.stripped",
        ),
    ];
    for (big, little) in pairs {
        let (Some(big_bin), Some(little_bin)) = (fixture(big), fixture(little)) else {
            continue;
        };
        assert!(!big_bin.little_endian, "{big} is big-endian");
        let got = main_structs(&big_bin);
        let want = main_structs(&little_bin);
        assert!(
            want.contains_key("main.xorCodec"),
            "{little}: main.xorCodec is read: {want:?}"
        );
        assert_eq!(got, want, "{big} reads the structs {little} does");
    }
}

#[test]
fn big_endian_interfaces_and_method_tables_read() {
    let Some(bin) = fixture("featureset.linux-s390x.stripped") else {
        return;
    };
    let md = ModuleData::locate(&bin).expect("locate moduledata");
    let all = types::recover_all(&bin, &md).expect("recover types");
    let codec = all
        .iter()
        .find(|t| t.name == "main.Codec")
        .expect("main.Codec is read");
    let KindData::Interface { methods } = &codec.kind_data else {
        panic!("main.Codec is an interface: {:?}", codec.kind_data);
    };
    let names: Vec<&str> = methods.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["Encode", "Name"]);
    let xor = all
        .iter()
        .find(|t| t.name == "main.xorCodec")
        .expect("main.xorCodec is read");
    let methods: Vec<&str> = xor.methods.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(methods, ["Encode", "Name"], "main.xorCodec's method table");
}

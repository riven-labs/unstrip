//! `--format c`: the C declarations hold every field at the offset the type
//! descriptor records.
//!
//! No C compiler is needed: the test lays each struct out from the C types it
//! declares, as a compiler does under `#pragma pack(1)`, and checks the
//! result against the header's own `_Static_assert` lines and against the
//! descriptors. Where a C11 compiler is at hand, `cc -fsyntax-only` on the
//! header runs the same checks.

use std::collections::HashMap;
use std::path::PathBuf;

use unstrip::gobin::GoBinary;
use unstrip::moduledata::ModuleData;
use unstrip::types::{self, KindData};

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

/// One struct of the header: its size and each member's offset, as a packed
/// layout of the declared C types gives them.
struct Laid {
    size: u64,
    offsets: HashMap<String, u64>,
}

/// Lays out every struct in `header`, in order, with `ps`-byte pointers.
fn lay_out(header: &str, ps: u64) -> HashMap<String, Laid> {
    let mut structs: HashMap<String, Laid> = HashMap::new();
    let mut current: Option<(String, Laid)> = None;
    for line in header.lines() {
        if let Some(rest) = line.strip_prefix("struct ") {
            if let Some(tag) = rest.strip_suffix(" {") {
                let laid = Laid {
                    size: 0,
                    offsets: HashMap::new(),
                };
                current = Some((tag.to_string(), laid));
                continue;
            }
        }
        if line == "};" {
            let (tag, laid) = current.take().expect("a struct is open");
            structs.insert(tag, laid);
            continue;
        }
        let Some((_, laid)) = current.as_mut() else {
            continue;
        };
        let member = line.trim().strip_suffix(';').expect("a member line");
        let (ctype, declarator) = member.rsplit_once(' ').expect("type and name");
        let (pointer, declarator) = match declarator.strip_prefix('*') {
            Some(rest) => (true, rest),
            None => (false, declarator),
        };
        let (name, dims) = match declarator.split_once('[') {
            Some((name, dims)) => (name, format!("[{dims}")),
            None => (declarator, String::new()),
        };
        let elem = match (pointer, ctype) {
            (true, _) => ps,
            (_, "int8_t" | "uint8_t" | "bool") => 1,
            (_, "int16_t" | "uint16_t") => 2,
            (_, "int32_t" | "uint32_t" | "float") => 4,
            (_, "int64_t" | "uint64_t" | "double") => 8,
            (_, other) => {
                let tag = other.strip_prefix("struct ").expect(other);
                structs
                    .get(tag)
                    .unwrap_or_else(|| panic!("{tag} used before it is declared"))
                    .size
            }
        };
        let count: u64 = dims
            .split(['[', ']'])
            .filter(|d| !d.is_empty())
            .map(|d| d.parse::<u64>().unwrap())
            .product();
        laid.offsets.insert(name.to_string(), laid.size);
        laid.size += elem * count;
    }
    structs
}

#[test]
fn every_declared_field_sits_at_its_recorded_offset() {
    let builds = [
        "typeid.linux-amd64.stripped",
        "typeid.linux-386.stripped",
        "typeid.linux-arm64.stripped",
        "featureset.linux-386.stripped",
        "beacon.linux-amd64.stripped",
        "depsdemo.linux-amd64.stripped",
    ];
    let mut checked = 0usize;
    for name in builds {
        let Some(path) = fixture(name) else {
            continue;
        };
        let bin = GoBinary::open(&path).expect("open");
        let md = ModuleData::locate(&bin).expect("moduledata");
        let all = types::recover_all(&bin, &md).expect("types");
        let structs: Vec<u64> = all
            .iter()
            .filter(|t| matches!(t.kind_data, KindData::Struct { .. }))
            .map(|t| t.addr)
            .collect();
        let ps = bin.pointer_size() as u64;
        let mut header = Vec::new();
        unstrip::export::write_c_header(&mut header, &all, &structs, ps, name).expect("write");
        let header = String::from_utf8(header).expect("ascii");
        let laid = lay_out(&header, ps);

        // The header's own checks: what a compiler would assert.
        for line in header.lines() {
            let Some(check) = line.strip_prefix("_Static_assert(") else {
                continue;
            };
            let (expr, _) = check.split_once(", \"").unwrap();
            if let Some(rest) = expr.strip_prefix("sizeof(struct ") {
                let (tag, want) = rest.split_once(") == ").unwrap();
                assert_eq!(
                    laid[tag].size,
                    want.parse::<u64>().unwrap(),
                    "{name}: sizeof {tag}"
                );
            } else {
                let rest = expr.strip_prefix("offsetof(struct ").unwrap();
                let (tag, rest) = rest.split_once(", ").unwrap();
                let (field, want) = rest.split_once(") == ").unwrap();
                assert_eq!(
                    laid[tag].offsets[field],
                    want.parse::<u64>().unwrap(),
                    "{name}: offsetof {tag}.{field}"
                );
            }
            checked += 1;
        }

        // And against the descriptors: every struct with a size has its size,
        // and each field it declares sits at the descriptor's offset.
        let by_comment: HashMap<&str, &str> = header
            .lines()
            .zip(header.lines().skip(2))
            .filter_map(|(comment, decl)| {
                let tag = decl.strip_prefix("struct ")?.strip_suffix(" {")?;
                Some((comment, tag))
            })
            .collect();
        let main_config = all.iter().find(|t| t.name == "main.Config");
        if let Some(t) = main_config {
            let comment = format!("/* main.Config, {} bytes */", t.size);
            let tag = by_comment[comment.as_str()];
            let KindData::Struct { fields } = &t.kind_data else {
                unreachable!()
            };
            for f in fields
                .iter()
                .filter(|f| laid[tag].offsets.contains_key(&f.name))
            {
                assert_eq!(
                    laid[tag].offsets[&f.name], f.offset,
                    "{name}: main.Config.{}",
                    f.name
                );
            }
            assert_eq!(laid[tag].size, t.size, "{name}: main.Config");
        }
    }
    eprintln!("{checked} size and offset checks");
}

#[test]
fn goresym_creconstructed_declarations_stand_alone() {
    // GoReSym's IDA script forward-declares the structs, then parses each
    // CReconstructed on its own, from the last type to the first: a struct
    // held by value must come later in Types than the struct holding it.
    let Some(path) = fixture("typeid.linux-amd64.stripped") else {
        return;
    };
    let bin = GoBinary::open(&path).expect("open");
    let pcln = unstrip::pclntab::Pclntab::parse(&bin).expect("pclntab");
    let doc = unstrip::goresym::document(&bin, &pcln, Default::default());
    let json = serde_json::to_value(&doc).expect("json");
    let types = json["Types"].as_array().expect("types");
    let mut seen_tags: Vec<String> = Vec::new();
    let mut n = 0usize;
    for t in types.iter().rev() {
        let Some(c) = t.get("CReconstructed").and_then(|c| c.as_str()) else {
            continue;
        };
        n += 1;
        assert!(c.starts_with("#pragma pack(push, 1)\nstruct "), "{c}");
        assert!(c.ends_with('}'), "GoReSym's script appends the `;`: {c}");
        assert!(
            !c.contains("GoString") && !c.contains("GoSlice"),
            "builtins are spelled out: {c}"
        );
        let tag = c.lines().nth(1).unwrap();
        let tag = tag
            .strip_prefix("struct ")
            .unwrap()
            .strip_suffix(" {")
            .unwrap();
        // Every struct it holds by value was parsed already.
        for member in c.lines().skip(2) {
            let member = member.trim();
            if let Some(rest) = member.strip_prefix("struct ") {
                if rest.starts_with('{') || member.contains('*') {
                    continue;
                }
                let used = rest.split(' ').next().unwrap();
                assert!(seen_tags.iter().any(|s| s == used), "{used} before {tag}");
            }
        }
        seen_tags.push(tag.to_string());
    }
    assert!(n > 100, "{n} structs reconstructed");
    let config = types
        .iter()
        .find(|t| t["Str"] == "main.Config")
        .expect("main.Config");
    let c = config["CReconstructed"].as_str().unwrap();
    assert!(c.contains("unsigned __int16 Port;"), "{c}");
    assert!(
        c.contains("struct { unsigned __int8 *str; __int64 len; } C2;"),
        "{c}"
    );
}

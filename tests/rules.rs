//! The capability rules against the facts recorded from their fixtures and
//! from the benign programs, in rules/tests/. `rules/tests/build.sh` records
//! the facts; `UNSTRIP_BLESS=1 cargo test --test rules` rewrites the expected
//! hits after a deliberate change.

use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use unstrip::capabilities::{Facts, Garble, HitScope, RuleSet};

/// Categories no rule may fire in on a benign program.
const NOT_BENIGN: &[&str] = &["c2", "collection", "credentials", "evasion", "persistence"];

/// Rules without a built fixture, and why. Each has a test on facts written
/// by hand below.
const NO_FIXTURE: &[(&str, &str)] = &[(
    "offensive.sliver",
    "Windows Defender quarantines any build that links Sliver's protobuf package",
)];

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("rules")
}

struct Build {
    name: String,
    facts: Facts,
}

fn builds() -> Vec<Build> {
    let dir = rules_dir().join("tests").join("facts");
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("rules/tests/facts")
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().ends_with(".json.gz"))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let mut text = String::new();
            flate2::read::GzDecoder::new(fs::File::open(&path).unwrap())
                .read_to_string(&mut text)
                .unwrap();
            let facts: Facts =
                serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let file = path.file_name().unwrap().to_string_lossy();
            Build {
                name: file.trim_end_matches(".json.gz").to_string(),
                facts,
            }
        })
        .collect()
}

/// `direct net.http.client` and `linked crypto.rsa` lines, sorted.
fn hits(rules: &RuleSet, facts: &Facts) -> Vec<String> {
    let report = rules.evaluate(facts);
    let mut lines: Vec<String> = report
        .capabilities
        .iter()
        .map(|c| {
            let scope = match c.scope {
                HitScope::Direct => "direct",
                _ => "linked",
            };
            format!("{scope} {}", c.rule_id)
        })
        .collect();
    lines.sort();
    lines
}

#[test]
fn builtin_rules_read_and_match_the_files() {
    let builtin = RuleSet::builtin();
    let mut loaded = RuleSet::default();
    let count = loaded.load_dir(&rules_dir()).expect("rules/ reads");
    assert_eq!(count, builtin.rules().len(), "every file is built in");
    let ids: BTreeSet<&str> = builtin.rules().iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids.len(), builtin.rules().len(), "ids are unique");
    for rule in loaded.rules() {
        let unstrip::capabilities::Source::File(path) = &rule.source else {
            panic!("{} was read from a file", rule.id);
        };
        let namespace = rule.id.split('.').next().unwrap();
        let parent = path.parent().unwrap().file_name().unwrap();
        assert_eq!(parent, namespace, "{} sits in rules/{namespace}/", rule.id);
    }
}

#[test]
fn the_ids_of_unstrip_2_1_are_kept() {
    let builtin = RuleSet::builtin();
    for id in [
        "net.http.server",
        "net.http.client",
        "net.websocket",
        "net.grpc",
        "net.dns",
        "net.tcp",
        "net.udp",
        "crypto.tls",
        "crypto.x509",
        "crypto.rsa",
        "crypto.ecdsa",
        "crypto.aes",
        "cloud.aws.s3",
        "cloud.aws.ec2",
        "cloud.aws.iam",
        "cloud.aws.sts",
        "cloud.gcp",
        "cloud.azure",
        "cloud.k8s.client",
        "fs.file.rw",
        "fs.dir.walk",
        "proc.spawn",
        "proc.syscall",
        "proc.signal",
        "db.sql",
        "db.sqlite",
        "db.postgres",
        "db.redis",
        "db.mongo",
        "container.docker",
        "container.containerd",
        "offensive.shell.exec",
        "offensive.revshell",
        "offensive.rawsock",
        "offensive.sliver",
        "serde.json",
        "serde.protobuf",
        "serde.yaml",
        "ui.terminal",
        "iface.ssh",
        "iface.net.conn",
        "iface.net.packetconn",
        "iface.sql.driver",
        "iface.crypto.aead",
        "iface.crypto.block",
    ] {
        assert!(builtin.get(id).is_some(), "{id} is still a rule");
    }
}

#[test]
fn recorded_facts_give_the_expected_hits() {
    let rules = RuleSet::builtin();
    let expected_dir = rules_dir().join("tests").join("expected");
    let bless = std::env::var_os("UNSTRIP_BLESS").is_some();
    let mut failures = Vec::new();
    for build in builds() {
        let got = hits(&rules, &build.facts).join("\n") + "\n";
        let path = expected_dir.join(format!("{}.txt", build.name));
        if bless {
            fs::create_dir_all(&expected_dir).unwrap();
            fs::write(&path, &got).unwrap();
            continue;
        }
        let want = fs::read_to_string(&path)
            .unwrap_or_default()
            .replace("\r\n", "\n");
        if want != got {
            failures.push(format!("{}:\n  want {want:?}\n  got  {got:?}", build.name));
        }
    }
    assert!(
        failures.is_empty(),
        "hits changed (UNSTRIP_BLESS=1 records them):\n{}",
        failures.join("\n")
    );
}

#[test]
fn every_rule_fires_on_a_fixture_and_garble_claims_hold() {
    let rules = RuleSet::builtin();
    let mut plain = BTreeSet::new();
    let mut garbled = BTreeSet::new();
    for build in builds().iter().filter(|b| !b.name.starts_with("benign-")) {
        for c in rules.evaluate(&build.facts).direct() {
            match build.facts.garbled {
                true => garbled.insert(c.rule_id.clone()),
                false => plain.insert(c.rule_id.clone()),
            };
        }
    }
    let mut missing = Vec::new();
    for rule in rules.rules() {
        if NO_FIXTURE.iter().any(|(id, _)| *id == rule.id) {
            continue;
        }
        if !plain.contains(&rule.id) && !garbled.contains(&rule.id) {
            missing.push(format!("{}: fires on no fixture", rule.id));
        }
        if rule.garble == Garble::Survives && !garbled.contains(&rule.id) {
            missing.push(format!(
                "{}: claims to survive garble, fires on no garbled fixture",
                rule.id
            ));
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

#[test]
fn no_rule_fires_on_hello_world() {
    let rules = RuleSet::builtin();
    let mut seen = 0;
    for build in builds()
        .iter()
        .filter(|b| b.name.starts_with("benign-hello-"))
    {
        seen += 1;
        let fired = hits(&rules, &build.facts);
        assert!(fired.is_empty(), "{}: {fired:?}", build.name);
    }
    assert!(
        seen >= 3,
        "hello world is recorded for linux, windows and darwin"
    );
}

#[test]
fn benign_programs_fire_no_collection_credential_or_c2_rule() {
    let rules = RuleSet::builtin();
    for build in builds().iter().filter(|b| b.name.starts_with("benign-")) {
        let report = rules.evaluate(&build.facts);
        let bad: Vec<&str> = report
            .capabilities
            .iter()
            .filter(|c| {
                NOT_BENIGN.contains(&c.category.as_str()) || c.rule_id == "offensive.revshell"
            })
            .map(|c| c.rule_id.as_str())
            .collect();
        assert!(bad.is_empty(), "{}: {bad:?}", build.name);
    }
}

#[test]
fn sliver_fires_on_its_packages_and_on_the_envelope_method_set() {
    // The facts a plain and a garbled build of a program marshalling
    // sliverpb.Envelope give, cut down to what the rule reads.
    let plain: Facts = serde_json::from_str(
        r#"{
            "functions": ["github.com/bishopfox/sliver/protobuf/sliverpb.(*Envelope).GetData"],
            "types": [{
                "name": "sliverpb.Envelope",
                "package": "github.com/bishopfox/sliver/protobuf/sliverpb",
                "methods": ["Descriptor", "GetData", "GetID", "GetType", "GetUnknownMessageType",
                            "ProtoMessage", "ProtoReflect", "Reset", "String"]
            }]
        }"#,
    )
    .unwrap();
    let garbled: Facts = serde_json::from_str(
        r#"{
            "garbled": true,
            "types": [{
                "name": "f4O_N3.Envelope",
                "package": "f4O_N3",
                "methods": ["Descriptor", "GetData", "GetID", "GetType", "GetUnknownMessageType",
                            "ProtoMessage", "ProtoReflect", "Reset", "String"]
            }]
        }"#,
    )
    .unwrap();
    let rules = RuleSet::builtin();
    for (facts, block) in [(&plain, 1), (&garbled, 2)] {
        let report = rules.evaluate(facts);
        let hit = report
            .capabilities
            .iter()
            .find(|c| c.rule_id == "offensive.sliver");
        let hit = hit.expect("offensive.sliver fires");
        assert_eq!((hit.block, hit.scope), (block, HitScope::Direct));
    }
}

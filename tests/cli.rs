//! What the command prints and how it exits, run as a process.

use std::path::PathBuf;
use std::process::{Command, Output};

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

fn unstrip(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_unstrip"))
        .args(args)
        .output()
        .expect("run unstrip")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn text_start_is_given_only_where_the_table_has_one() {
    let cases = [
        ("typeset.go115.linux-amd64.stripped", false),
        ("hello.go116.stripped", false),
        ("hello.go117.stripped", false),
        ("hello.go118.stripped", true),
        ("hello.go126.stripped", true),
    ];
    for (name, has_one) in cases {
        let Some(path) = fixture(name) else {
            continue;
        };
        let path = path.to_str().unwrap();
        let text = stdout(&unstrip(&[path, "--info"]));
        let line = text
            .lines()
            .find(|l| l.starts_with("text start:"))
            .expect("a text start line");
        assert_eq!(!line.contains("n/a"), has_one, "{name}: {line}");
        assert!(
            !line.contains("0x0000000000000000"),
            "{name}: no zero text start is printed: {line}"
        );
        let json: serde_json::Value =
            serde_json::from_slice(&unstrip(&[path, "--info", "--format", "json"]).stdout)
                .expect("json");
        assert_eq!(json["text_start"].is_u64(), has_one, "{name}");
        assert_eq!(json["text_start"].is_null(), !has_one, "{name}");
    }
}

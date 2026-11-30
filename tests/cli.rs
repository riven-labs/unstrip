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

#[test]
fn a_reader_that_stops_early_ends_the_run_quietly() {
    // `unstrip x | head`: the listing of a few thousand functions overflows
    // the pipe's buffer, so unstrip is still writing when the reader leaves.
    use std::io::Read;
    let Some(path) = fixture("beacon.linux-amd64.stripped") else {
        return;
    };
    for format in ["text", "json"] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_unstrip"))
            .args([path.to_str().unwrap(), "--format", format])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn");
        let mut stdout = child.stdout.take().unwrap();
        let mut head = [0u8; 256];
        stdout.read_exact(&mut head).expect("the first bytes");
        drop(stdout);
        let out = child.wait_with_output().expect("wait");
        assert!(out.status.success(), "{format}: exit {:?}", out.status);
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "",
            "{format}: nothing on stderr"
        );
    }
}

#[test]
fn symbols_as_writes_the_input_s_own_format() {
    let dir = std::env::temp_dir().join(format!("unstrip-symbols-as-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cases = [
        ("hello.windows-amd64.stripped.exe", "elf", Some("PE")),
        ("hello.linux-amd64.stripped", "pe", Some("ELF")),
        ("hello.linux-amd64.stripped", "elf", None),
    ];
    for (name, asked, note) in cases {
        let Some(path) = fixture(name) else {
            continue;
        };
        let written = dir.join(format!("{name}.{asked}"));
        let out = unstrip(&[
            path.to_str().unwrap(),
            "--symbols-as",
            asked,
            "-o",
            written.to_str().unwrap(),
        ]);
        assert!(out.status.success(), "{name} as {asked}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        match note {
            Some(container) => assert!(
                stderr.contains(&format!("the symbol table is written as {container}")),
                "{name} as {asked}: {stderr}"
            ),
            None => assert_eq!(stderr, "", "{name}: no note when the format matches"),
        }
        let copy = unstrip::gobin::GoBinary::open(&written).expect("the copy reads");
        let original = unstrip::gobin::GoBinary::open(&path).unwrap();
        assert_eq!(copy.container, original.container, "{name}");
    }
    if let Some(path) = fixture("hello.darwin-arm64.stripped") {
        let out = unstrip(&[path.to_str().unwrap(), "--symbols-as", "macho"]);
        assert!(!out.status.success(), "Mach-O has no writer");
        assert!(String::from_utf8_lossy(&out.stderr).contains("ELF and PE symbol tables only"));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

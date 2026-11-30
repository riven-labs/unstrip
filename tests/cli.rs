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

#[test]
fn every_json_document_carries_the_schema_version() {
    let Some(path) = fixture("beacon.linux-amd64.stripped") else {
        return;
    };
    let bin = path.to_str().unwrap();
    let json = |args: &[&str]| -> serde_json::Value {
        let mut all = vec![bin];
        all.extend_from_slice(args);
        all.extend_from_slice(&["--format", "json"]);
        let out = unstrip(&all);
        serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {}", stdout(&out)))
    };
    let listing = json(&[]);
    let main = listing["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "main.main")
        .expect("main.main");
    let main_addr = format!("{:#x}", main["address"].as_u64().unwrap());
    let itab_addr = format!(
        "{:#x}",
        json(&["--itabs"])["itabs"][0]["addr"].as_u64().unwrap()
    );
    let addr_file = std::env::temp_dir().join(format!("unstrip-pcs-{}", std::process::id()));
    std::fs::write(&addr_file, format!("{main_addr}\nnot-a-pc\n")).unwrap();
    let addr_file_arg = addr_file.to_str().unwrap().to_string();
    let old = fixture("beacon.linux-amd64.pie.stripped").unwrap_or(path.clone());
    let old = old.to_str().unwrap().to_string();

    let modes: Vec<Vec<&str>> = vec![
        vec![],
        vec!["--info"],
        vec!["--buildinfo"],
        vec!["--types"],
        vec!["--itabs"],
        vec!["--strings"],
        vec!["--strings", "--strings-runs"],
        vec!["--capabilities"],
        vec!["--caps"],
        vec!["--reflect-names"],
        vec!["--fingerprint"],
        vec!["--fingerprint", "--behavioral"],
        vec!["--goroutines"],
        vec!["--xrefs"],
        vec!["--xrefs", "--from", "main.main"],
        vec!["--xrefs", "--to", "main.main"],
        vec!["--xref", "runtime.mallocgc"],
        vec!["--xref-readers", &itab_addr],
        vec!["--data-at", &itab_addr],
        vec!["--addr", &main_addr],
        vec!["--addr", "0x1"],
        vec!["--addr-file", &addr_file_arg],
        vec!["--diff", &old],
        vec!["--detect-garble"],
    ];
    for args in &modes {
        let document = json(args);
        assert_eq!(
            document["schema_version"],
            serde_json::json!(unstrip::output::SCHEMA_VERSION),
            "{args:?}"
        );
    }
    std::fs::remove_file(&addr_file).unwrap();

    // A file with no Go metadata, under --info.
    let junk = std::env::temp_dir().join(format!("unstrip-junk-{}", std::process::id()));
    std::fs::write(&junk, b"not a binary".repeat(100)).unwrap();
    let out = unstrip(&[junk.to_str().unwrap(), "--info", "--format", "json"]);
    let document: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["reason"], "not_a_container");
    std::fs::remove_file(&junk).unwrap();
}

#[test]
fn own_keeps_the_main_module_and_says_what_it_cannot_place() {
    if let Some(path) = fixture("depsdemo.linux-amd64.stripped") {
        let path = path.to_str().unwrap();
        let out = unstrip(&[path, "--own", "--no-signatures"]);
        let names: Vec<String> = stdout(&out)
            .lines()
            .map(|l| l.split_whitespace().nth(2).unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            ["main.main"],
            "cobra is a dependency, not the program"
        );
    }
    if let Some(path) = fixture("beacon.linux-amd64.stripped") {
        let path = path.to_str().unwrap();
        let out = unstrip(&[path, "--own", "--format", "json"]);
        let listing: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        let names: Vec<&str> = listing["functions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"main.(*Beacon).Run"), "{names:?}");
        assert!(names.iter().all(|n| n.starts_with("main.")), "{names:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "",
            "a module build places everything"
        );

        let types = stdout(&unstrip(&[path, "--types", "--own"]));
        assert!(types.contains("  main.Beacon\n"), "{types}");
        assert!(types.contains("*main.Beacon"), "{types}");
        assert!(
            types
                .lines()
                .filter(|l| l.starts_with("0x"))
                .all(|l| l.contains("main.")),
            "every type kept is built from main's: {types}"
        );

        let literals = stdout(&unstrip(&[path, "--strings", "--own"]));
        let uses: Vec<&str> = literals
            .lines()
            .filter(|l| l.starts_with("    0x") && !l.ends_with("static header"))
            .collect();
        assert!(!uses.is_empty());
        assert!(
            literals.split("\n0x").all(|lit| lit.contains("  main.")),
            "each literal kept has a use in main: {literals}"
        );
    }
    if let Some(path) = fixture("beacon.garbled.linux-amd64.stripped") {
        let out = unstrip(&[path.to_str().unwrap(), "--own"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("whose origin cannot be decided: the binary looks garbled"),
            "{stderr}"
        );
        assert!(
            stdout(&out).lines().all(|l| l.contains(" main.")),
            "only package main is known"
        );
    }
    if let Some(path) = fixture("beacon.linux-amd64.stripped") {
        let out = unstrip(&[path.to_str().unwrap(), "--own", "--itabs"]);
        assert!(!out.status.success(), "--own does not apply to --itabs");
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// `name` with bytes written in front of it, in a file of its own.
fn junk_prefixed(name: &str) -> Option<(PathBuf, Vec<u8>, usize)> {
    let program = std::fs::read(fixture(name)?).unwrap();
    let mut bytes = b"\0JUNKDATA".repeat(100);
    let offset = bytes.len();
    bytes.extend_from_slice(&program);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.junk"));
    std::fs::write(&path, &bytes).unwrap();
    Some((path, program, offset))
}

#[test]
fn a_carried_program_is_read_listed_and_carved_with_its_offset_named() {
    let Some((path, program, offset)) = junk_prefixed("hello.linux-amd64.stripped") else {
        return;
    };
    let file = path.to_str().unwrap();

    let out = unstrip(&[file, "--images"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("no Go metadata of its own"), "{text}");
    let row = text.lines().find(|l| l.starts_with('1')).expect("row 1");
    assert!(row.contains(&format!("0x{offset:x}")), "{row}");
    assert!(row.contains("linux/amd64"), "{row}");

    let json: serde_json::Value =
        serde_json::from_slice(&unstrip(&[file, "--images", "-f", "json"]).stdout).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["images"][1]["offset"], offset);
    assert_eq!(json["images"][1]["len"], program.len());
    assert_eq!(json["images"][0]["go"], false);

    // Every mode names the image on stderr, and a JSON document carries it.
    let out = unstrip(&[file, "-f", "json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains(&format!("file offset 0x{offset:x}")),
        "{}",
        stderr(&out)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["image"]["kind"], "embedded");
    assert_eq!(json["image"]["offset"], offset);
    let json: serde_json::Value =
        serde_json::from_slice(&unstrip(&[file, "--types", "-f", "json"]).stdout).unwrap();
    assert_eq!(json["image"]["offset"], offset);
    let info = stdout(&unstrip(&[file, "--info"]));
    assert!(
        info.contains(&format!(
            "image:         the Go program at file offset 0x{offset:x}"
        )),
        "{info}"
    );

    let carved = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("carved.bin");
    let out = unstrip(&[file, "--carve", carved.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read(&carved).unwrap(), program);

    // Rewriting needs the program as a file of its own.
    let out = unstrip(&[file, "--symbols-as", "elf", "-o", carved.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--carve"), "{}", stderr(&out));
    // A plain Go binary has nothing to carve.
    let plain = fixture("hello.linux-amd64.stripped").unwrap();
    let out = unstrip(&[plain.to_str().unwrap(), "--carve", carved.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--images"), "{}", stderr(&out));
}

#[test]
fn base_reads_a_mapped_image_and_bad_numbers_are_refused() {
    let Some(path) = fixture("hello.linux-amd64.stripped") else {
        return;
    };
    let file = path.to_str().unwrap();
    // A Go ELF from Go's own linker has the same layout mapped as on disk.
    let out = unstrip(&[file, "--base", "0x400000", "--info", "-f", "json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["image"]["kind"], "memory");
    assert_eq!(json["image"]["base"], 0x400000);
    assert_eq!(json["image"]["base_from"], "given");
    assert_eq!(json["image"]["headers"], "ELF");

    let out = unstrip(&[file, "--base", "nope"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("--base takes a number"),
        "{}",
        stderr(&out)
    );
}

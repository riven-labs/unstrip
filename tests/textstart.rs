//! Function addresses are anchored where the runtime anchors them.
//!
//! Since Go 1.18 a function table entry is an offset from `runtime.text`.
//! The pclntab header has a textStart field for it, which Go 1.26 and later
//! and Windows builds leave zero. The text section's start is `runtime.text`
//! only when Go's own linker laid out the file: under cgo an external linker
//! can put C code first, and the runtime takes the start from
//! `moduledata.text`. These tests check the entry of `runtime.goexit` against
//! the instructions its assembly declares, on every fixture, and build the
//! external-linker layout from fixtures, as no C toolchain is needed then.

use std::path::PathBuf;

use unstrip::gobin::{Arch, GoBinary};
use unstrip::pclntab::Pclntab;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata")
}

fn fixture(name: &str) -> Option<Vec<u8>> {
    let path = testdata().join(name);
    match std::fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(_) => {
            eprintln!("skipping: fixture {name} not built (run testdata/build-fixtures.sh)");
            None
        }
    }
}

/// Whether the code at `runtime.goexit` is the one its assembly declares: a
/// NOP, then a call to `runtime.goexit1` (`asm_amd64.s`, `asm_386.s`,
/// `asm_arm64.s`, `asm_arm.s`). None when the arch is not one of those, or
/// when goexit is not in assembly (Go 1.4 and older wrote it in C).
fn goexit_matches(bin: &GoBinary) -> Option<Result<(), String>> {
    let pcln = Pclntab::parse(bin).ok()?;
    let functions = pcln.functions().ok()?;
    let goexit = functions.iter().find(|f| f.name == "runtime.goexit")?;
    if !goexit.file.as_deref().is_some_and(|f| f.ends_with(".s")) {
        return None;
    }
    let code = bin.text_slice_at(goexit.address, 8).unwrap_or_default();
    let word = |i: usize| -> Option<u32> {
        let b = code.get(4 * i..4 * i + 4)?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    };
    let ok = match bin.arch {
        Arch::X86_64 | Arch::X86 => code.starts_with(&[0x90, 0xe8]),
        // MOVD R0, R0 (ORR X0, XZR, X0), then BL.
        Arch::Aarch64 => word(0) == Some(0xaa0003e0) && word(1).is_some_and(|w| w >> 26 == 0x25),
        // MOVW R0, R0, then BL.
        Arch::Arm => word(0) == Some(0xe1a00000) && word(1).is_some_and(|w| w >> 24 == 0xeb),
        _ => return None,
    };
    if ok {
        return Some(Ok(()));
    }
    Some(Err(format!(
        "runtime.goexit at 0x{:x} starts {:02x?}",
        goexit.address,
        &code[..code.len().min(8)]
    )))
}

#[test]
fn goexit_entry_is_its_instructions_on_every_fixture() {
    let Ok(dir) = std::fs::read_dir(testdata()) else {
        return;
    };
    let mut names: Vec<String> = dir
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".stripped") || n.ends_with(".exe") || n.ends_with(".unstripped"))
        .collect();
    names.sort();
    let mut checked = Vec::new();
    let mut wrong = Vec::new();
    for name in &names {
        let Ok(bin) = GoBinary::open(testdata().join(name)) else {
            continue;
        };
        match goexit_matches(&bin) {
            Some(Ok(())) => checked.push(name.as_str()),
            Some(Err(e)) => wrong.push(format!("{name}: {e}")),
            None => (),
        }
    }
    assert!(wrong.is_empty(), "function addresses are off: {wrong:#?}");
    if names.is_empty() {
        eprintln!("skipping: no fixtures built (run testdata/build-fixtures.sh)");
        return;
    }
    let formats = [".exe", "darwin", "linux"];
    for format in formats {
        assert!(
            checked.iter().any(|n| n.contains(format)),
            "no {format} fixture was checked: {checked:?}"
        );
    }
}

/// How far [`grow_text_down`] moves the text section's start, the size of
/// the C code an external linker put in front of `runtime.text`. It has to
/// fit in the header bytes before the section in the file.
const GAP: u64 = 0x300;

fn u16_at(b: &[u8], at: usize) -> usize {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap()) as usize
}

fn u32_at(b: &[u8], at: usize) -> u64 {
    u64::from(u32::from_le_bytes(b[at..at + 4].try_into().unwrap()))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// Add `delta` to the `width`-byte little-endian field at `at`.
fn bump(b: &mut [u8], at: usize, width: usize, delta: i64) {
    let v = match width {
        4 => u32_at(b, at),
        _ => u64_at(b, at),
    };
    let v = (v as i64 + delta) as u64;
    b[at..at + width].copy_from_slice(&v.to_le_bytes()[..width]);
}

/// The layout an external linker makes when it puts C code first: the text
/// section starts [`GAP`] bytes before `runtime.text`. The text section's
/// header grows down over the bytes in front of it, so the code, the
/// function table and the moduledata stay where they are. ELF and PE, 32-
/// and 64-bit, and 64-bit Mach-O.
fn grow_text_down(mut b: Vec<u8>) -> Vec<u8> {
    let gap = GAP as i64;
    if b.starts_with(b"\x7fELF") {
        let is64 = b[4] == 2;
        let (shoff, entsize, shnum, strndx) = if is64 {
            (
                u64_at(&b, 0x28) as usize,
                u16_at(&b, 0x3a),
                u16_at(&b, 0x3c),
                u16_at(&b, 0x3e),
            )
        } else {
            (
                u32_at(&b, 0x20) as usize,
                u16_at(&b, 0x2e),
                u16_at(&b, 0x30),
                u16_at(&b, 0x32),
            )
        };
        // Offsets of sh_addr, sh_offset and sh_size in a section header, and
        // their width.
        let (addr, off, size, w) = if is64 {
            (0x10, 0x18, 0x20, 8)
        } else {
            (0x0c, 0x10, 0x14, 4)
        };
        let strtab = shoff + strndx * entsize + off;
        let strtab = if is64 {
            u64_at(&b, strtab)
        } else {
            u32_at(&b, strtab)
        } as usize;
        for i in 0..shnum {
            let sh = shoff + i * entsize;
            let name = strtab + u32_at(&b, sh) as usize;
            if b[name..].starts_with(b".text\0") {
                bump(&mut b, sh + addr, w, -gap);
                bump(&mut b, sh + off, w, -gap);
                bump(&mut b, sh + size, w, gap);
                return b;
            }
        }
    } else if b.starts_with(b"MZ") {
        let pe = u32_at(&b, 0x3c) as usize;
        let nsec = u16_at(&b, pe + 6);
        let table = pe + 24 + u16_at(&b, pe + 20);
        for i in 0..nsec {
            let s = table + i * 40;
            if b[s..s + 8].starts_with(b".text\0") {
                bump(&mut b, s + 8, 4, gap); // VirtualSize
                bump(&mut b, s + 12, 4, -gap); // VirtualAddress
                bump(&mut b, s + 16, 4, gap); // SizeOfRawData
                bump(&mut b, s + 20, 4, -gap); // PointerToRawData
                return b;
            }
        }
    } else if b.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) {
        const LC_SEGMENT_64: u64 = 0x19;
        let ncmds = u32_at(&b, 16) as usize;
        let mut cmd = 32;
        for _ in 0..ncmds {
            if u32_at(&b, cmd) == LC_SEGMENT_64 {
                let nsects = u32_at(&b, cmd + 64) as usize;
                for i in 0..nsects {
                    let s = cmd + 72 + i * 80;
                    if b[s..s + 16].starts_with(b"__text\0") {
                        bump(&mut b, s + 32, 8, -gap); // addr
                        bump(&mut b, s + 40, 8, gap); // size
                        bump(&mut b, s + 48, 4, -gap); // offset
                        return b;
                    }
                }
            }
            cmd += u32_at(&b, cmd + 4) as usize;
        }
    }
    panic!("no text section header to move");
}

/// Zero the pcHeader's textStart, as Go 1.26 and later and Windows builds
/// store it, so the function table is read from the text start unstrip
/// works out.
fn zero_text_start(mut b: Vec<u8>) -> Vec<u8> {
    let bin = GoBinary::parse(b.clone()).expect("fixture parses");
    let ps = bin.pointer_size();
    let at = bin.pclntab_offset + 8 + 2 * ps;
    b[at..at + ps].fill(0);
    b
}

fn entries(bin: &GoBinary) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = Pclntab::parse(bin)
        .expect("pclntab")
        .functions()
        .expect("functions")
        .into_iter()
        .map(|f| (f.name, f.address))
        .collect();
    v.sort();
    v
}

#[test]
fn go_code_behind_c_code_in_the_text_section_keeps_its_addresses() {
    let fixtures = [
        "hello.linux-amd64.stripped",
        "featureset.linux-386.stripped",
        "hello.linux-arm64.stripped",
        "hello.windows-amd64.stripped.exe",
        "featureset.windows-386.stripped.exe",
        "hello.darwin-amd64.stripped",
        "hello.darwin-arm64.stripped",
    ];
    for name in fixtures {
        let Some(bytes) = fixture(name) else {
            continue;
        };
        let bytes = zero_text_start(bytes);
        let right = GoBinary::parse(bytes.clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let want = entries(&right);
        assert_eq!(goexit_matches(&right), Some(Ok(())), "{name} as built");

        let moved =
            GoBinary::parse(grow_text_down(bytes)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let text = moved
            .sections
            .iter()
            .find(|s| s.name.ends_with("text"))
            .expect("a text section");
        assert_eq!(
            text.addr + GAP,
            right.text_addr,
            "{name}: the text section starts GAP bytes before runtime.text"
        );
        assert_eq!(
            moved.text_addr, right.text_addr,
            "{name}: the text start is moduledata.text, not the section start"
        );
        assert_eq!(
            entries(&moved),
            want,
            "{name}: every function keeps its address"
        );
        assert_eq!(goexit_matches(&moved), Some(Ok(())), "{name} behind C code");
    }
}

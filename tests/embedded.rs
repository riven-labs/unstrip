//! A Go program carried inside another file as data is reported, not mapped onto
//! the carrier's code, and real Go binaries are never mistaken for one.

use std::path::PathBuf;

use unstrip::gobin::{GoBinary, Select, Source};
use unstrip::pclntab::Pclntab;
use unstrip::Error;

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

fn function_table(bin: &GoBinary) -> Vec<(u64, String)> {
    Pclntab::parse(bin)
        .expect("parse pclntab")
        .functions()
        .expect("walk functab")
        .into_iter()
        .map(|f| (f.address, f.name))
        .collect()
}

fn put_u16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

const PE_TEXT_RAW: usize = 0x400;
const PE_TEXT_SIZE: usize = 0x1000;
const PE_RDATA_RAW: usize = PE_TEXT_RAW + PE_TEXT_SIZE;

/// A small non-Go PE32+ executable for amd64: a `.text` of ordinary
/// frame-pointer prologues and an `.rdata` that holds `payload` 0x10 bytes in,
/// the way a dropper or a test executable carries a file in its data. Returns
/// the file and the payload's file offset.
fn pe_carrying(payload: &[u8]) -> (Vec<u8>, usize) {
    let rdata_size = (0x10 + payload.len()).div_ceil(0x200) * 0x200;
    let mut b = vec![0u8; PE_RDATA_RAW + rdata_size];

    b[0..2].copy_from_slice(b"MZ");
    put_u32(&mut b, 0x3c, 0x80); // e_lfanew
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    put_u16(&mut b, coff, 0x8664); // AMD64
    put_u16(&mut b, coff + 2, 2); // sections
    put_u16(&mut b, coff + 16, 240); // optional header size
    put_u16(&mut b, coff + 18, 0x22); // executable, large address aware
    let opt = coff + 20;
    put_u16(&mut b, opt, 0x20b); // PE32+
    put_u32(&mut b, opt + 4, PE_TEXT_SIZE as u32); // SizeOfCode
    put_u32(&mut b, opt + 8, rdata_size as u32); // SizeOfInitializedData
    put_u32(&mut b, opt + 16, 0x1000); // entry point
    put_u32(&mut b, opt + 20, 0x1000); // BaseOfCode
    put_u64(&mut b, opt + 24, 0x1_4000_0000); // ImageBase
    put_u32(&mut b, opt + 32, 0x1000); // SectionAlignment
    put_u32(&mut b, opt + 36, 0x200); // FileAlignment
    put_u16(&mut b, opt + 40, 6); // OS version
    put_u16(&mut b, opt + 48, 6); // subsystem version
    let image_size = 0x2000 + rdata_size.div_ceil(0x1000) * 0x1000;
    put_u32(&mut b, opt + 56, image_size as u32); // SizeOfImage
    put_u32(&mut b, opt + 60, PE_TEXT_RAW as u32); // SizeOfHeaders
    put_u16(&mut b, opt + 68, 3); // console
    put_u32(&mut b, opt + 108, 16); // data directories (all empty)

    let sections = opt + 240;
    let mut section = |i: usize, name: &[u8], va: u32, raw: usize, size: usize, flags: u32| {
        let s = sections + i * 40;
        b[s..s + name.len()].copy_from_slice(name);
        put_u32(&mut b, s + 8, size as u32); // VirtualSize
        put_u32(&mut b, s + 12, va);
        put_u32(&mut b, s + 16, size as u32); // SizeOfRawData
        put_u32(&mut b, s + 20, raw as u32);
        put_u32(&mut b, s + 36, flags);
    };
    section(0, b".text", 0x1000, PE_TEXT_RAW, PE_TEXT_SIZE, 0x6000_0020); // code, r-x
    section(1, b".rdata", 0x2000, PE_RDATA_RAW, rdata_size, 0x4000_0040); // data, r--

    // push rbp; mov rbp, rsp; sub rsp, 0x20; ...; ret -- the shape of MSVC and
    // LLVM code, not Go's.
    let body = [
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0x90, 0x90, 0x5d, 0xc3,
    ];
    for (i, byte) in b[PE_TEXT_RAW..PE_RDATA_RAW].iter_mut().enumerate() {
        *byte = body[i % body.len()];
    }
    let at = PE_RDATA_RAW + 0x10;
    b[at..at + payload.len()].copy_from_slice(payload);
    (b, at)
}

/// A 0x800-byte ELF64 amd64 image: one PT_LOAD over the file, no section table,
/// and a Go 1.20 pcHeader at 0x200 describing one function. It parses on its own
/// with its table at 0x200.
fn small_go_elf() -> Vec<u8> {
    let len = 0x800;
    let mut b = vec![0u8; len];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // 64-bit
    b[5] = 1; // little endian
    b[6] = 1; // version
    put_u16(&mut b, 16, 2); // ET_EXEC
    put_u16(&mut b, 18, 62); // EM_X86_64
    put_u32(&mut b, 20, 1);
    put_u64(&mut b, 24, 0x400000); // entry
    put_u64(&mut b, 32, 64); // e_phoff
    put_u16(&mut b, 52, 64); // e_ehsize
    put_u16(&mut b, 54, 56); // e_phentsize
    put_u16(&mut b, 56, 1); // e_phnum
    put_u16(&mut b, 58, 64); // e_shentsize
    let ph = 64;
    put_u32(&mut b, ph, 1); // PT_LOAD
    put_u32(&mut b, ph + 4, 5); // r-x
    put_u64(&mut b, ph + 16, 0x400000); // p_vaddr
    put_u64(&mut b, ph + 24, 0x400000); // p_paddr
    put_u64(&mut b, ph + 32, len as u64); // p_filesz
    put_u64(&mut b, ph + 40, len as u64); // p_memsz
    put_u64(&mut b, ph + 48, 0x1000); // p_align
    let off = 0x200;
    b[off..off + 4].copy_from_slice(&[0xf1, 0xff, 0xff, 0xff]);
    b[off + 6] = 1; // quantum
    b[off + 7] = 8; // pointer size
                    // nfunc, nfiles, textStart (zero), then the five table offsets.
    for (i, v) in [1u64, 1, 0, 0x60, 0x80, 0xa0, 0xc0, 0xe0]
        .iter()
        .enumerate()
    {
        put_u64(&mut b, off + 8 + i * 8, *v);
    }
    b
}

/// The Linux hello fixture with its pcHeader textStart zeroed, as Go 1.26+ and
/// every Windows build store it. That is the shape that used to slip through:
/// a nonzero textStart has to land in the carrier's text to be accepted at all.
fn hello_with_zero_text_start() -> Option<Vec<u8>> {
    let mut elf = fixture("hello.linux-amd64.stripped")?;
    let off = GoBinary::parse(elf.clone())
        .expect("fixture parses")
        .pclntab_offset;
    put_u64(&mut elf, off + 8 + 2 * 8, 0);
    Some(elf)
}

#[test]
fn a_go_elf_inside_a_non_go_pe_is_reported_with_its_platform_and_extent() {
    let Some(elf) = hello_with_zero_text_start() else {
        return;
    };
    let expected = function_table(&GoBinary::parse(elf.clone()).unwrap());
    let (pe, at) = pe_carrying(&elf);

    let err = match GoBinary::parse(pe.clone()) {
        Err(e) => e,
        Ok(bin) => panic!(
            "the carrier's code was read as Go: pclntab at 0x{:x}, text at 0x{:x}",
            bin.pclntab_offset, bin.text_addr
        ),
    };
    let msg = err.to_string();
    let Error::EmbeddedGoImage {
        offset,
        len,
        goos,
        goarch,
        ..
    } = err
    else {
        panic!("expected EmbeddedGoImage, got {msg}");
    };
    assert_eq!(offset, at);
    assert_eq!(len, Some(elf.len()));
    assert_eq!(goos.as_deref(), Some("linux"));
    assert_eq!(goarch.as_deref(), Some("amd64"));
    assert!(
        msg.starts_with(&format!(
            "embedded Go program at file offset 0x{at:x} (linux/amd64)"
        )),
        "{msg}"
    );

    // The carved image is the original program, function for function.
    let carved = GoBinary::parse(pe[offset..offset + len.unwrap()].to_vec()).unwrap();
    assert_eq!(function_table(&carved), expected);
}

#[test]
fn a_go_pe_whose_data_carries_a_go_image_still_opens_as_itself() {
    // Plant a small Go image (an ELF with its own pcHeader) in the .rdata of a
    // real Go PE, ahead of the PE's own pclntab, so the scan meets it first. The
    // PE must still open with its own table.
    let Some(pe) = fixture("hello.windows-amd64.stripped.exe") else {
        return;
    };
    let own = GoBinary::parse(pe.clone()).unwrap();
    let expected = function_table(&own);

    let img = small_go_elf();
    let inner = GoBinary::parse(img.clone()).expect("the planted image parses alone");
    assert_eq!(inner.pclntab_offset, 0x200);

    let mut carrier = pe.clone();
    let rdata = own.sections.iter().find(|s| s.name == ".rdata").unwrap();
    let at = rdata.file_offset + 0x1000;
    assert!(at + img.len() < own.pclntab_offset);
    carrier[at..at + img.len()].copy_from_slice(&img);
    let bin = GoBinary::parse(carrier).expect("the PE still opens");
    assert_eq!(bin.pclntab_offset, own.pclntab_offset);
    assert_eq!(function_table(&bin), expected);
}

#[test]
fn no_go_fixture_is_reported_as_embedded() {
    let Ok(dir) = std::fs::read_dir(testdata()) else {
        return;
    };
    let mut seen = 0;
    for entry in dir.flatten() {
        let path = entry.path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !(name.contains(".stripped") || name.contains(".unstripped") || name.ends_with(".exe")) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        seen += 1;
        if let Err(e @ Error::EmbeddedGoImage { .. }) = GoBinary::parse(bytes) {
            panic!("{name}: a real Go binary was reported as embedded: {e}");
        }
    }
    eprintln!("checked {seen} fixtures");
}

#[test]
fn a_go_elf_cut_short_before_its_moduledata_reads_as_itself() {
    // A truncated download or a carved sample loses the section table and the
    // moduledata, which sits after the pclntab. Nothing references the table
    // then, but it is still the file's own, at its own addresses.
    for name in ["hello.linux-amd64.stripped", "hello.linux-arm64.stripped"] {
        let Some(elf) = fixture(name) else {
            continue;
        };
        let full = GoBinary::parse(elf.clone()).unwrap();
        let expected = function_table(&full);
        let pclntab_end = full.pclntab_offset + full.pclntab_size;
        let md = unstrip::moduledata::ModuleData::locate(&full).unwrap();
        assert!(
            pclntab_end < md.file_offset,
            "{name}: moduledata follows the pclntab"
        );
        for cut in [
            pclntab_end,
            (pclntab_end + md.file_offset) / 2,
            md.file_offset + 8,
        ] {
            let bin = match GoBinary::parse(elf[..cut].to_vec()) {
                Ok(bin) => bin,
                Err(e) => panic!("{name} cut at 0x{cut:x}: {e}"),
            };
            assert_eq!(
                function_table(&bin),
                expected,
                "{name} cut at 0x{cut:x}: same functions at the same addresses"
            );
        }
    }
}

#[test]
fn a_go_program_behind_a_junk_prefix_is_named_with_its_offset() {
    // Bytes written in front of a Go program leave no container at offset
    // 0, so the file does not open; the reason says where the program is.
    for (name, platform) in [
        ("hello.linux-amd64.stripped", "linux/amd64"),
        ("hello.windows-amd64.stripped.exe", "windows/amd64"),
        ("hello.darwin-arm64.stripped", "darwin/arm64"),
    ] {
        let Some(program) = fixture(name) else {
            continue;
        };
        let mut bytes = b"\0JUNKDATA".repeat(100);
        let offset = bytes.len();
        bytes.extend_from_slice(&program);
        let Err(err) = GoBinary::parse(bytes.clone()) else {
            panic!("{name}: no container at offset 0");
        };
        let why = unstrip::triage::diagnose(&bytes, &err).expect("a reason");
        assert_eq!(
            why.reason,
            unstrip::triage::Reason::EmbeddedGoImage,
            "{name}"
        );
        assert!(
            why.detail
                .contains(&format!("({platform}) starts at file offset 0x{offset:x}")),
            "{name}: {}",
            why.detail
        );
        let carved = GoBinary::parse(bytes[offset..].to_vec()).expect("the carved program reads");
        assert!(!function_table(&carved).is_empty());
    }
    let junk = b"\0JUNKDATA".repeat(1000);
    let Err(err) = GoBinary::parse(junk.clone()) else {
        panic!("junk is not a binary");
    };
    let why = unstrip::triage::diagnose(&junk, &err).expect("a reason");
    assert_eq!(
        why.reason,
        unstrip::triage::Reason::NotAContainer,
        "junk alone holds no program"
    );
}

/// Function table, type names and build info, for telling two reads apart.
type Program = (Vec<(u64, String)>, Vec<(u64, String)>, Option<String>);

fn program(bin: &GoBinary) -> Program {
    let types = unstrip::moduledata::ModuleData::locate(bin)
        .ok()
        .and_then(|md| unstrip::types::recover_all(bin, &md).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|t| (t.addr, t.name))
        .collect();
    let info = unstrip::buildinfo::BuildInfo::parse(bin)
        .ok()
        .map(|bi| format!("{bi:?}"));
    (function_table(bin), types, info)
}

fn select(image: Option<usize>, offset: Option<usize>) -> Select {
    Select {
        image,
        offset,
        ..Default::default()
    }
}

#[test]
fn a_go_program_behind_a_junk_prefix_is_read_in_place() {
    for name in [
        "hello.linux-amd64.stripped",
        "beacon.windows-amd64.stripped.exe",
        "hello.darwin-arm64.stripped",
        "featureset.windows-386.stripped.exe",
    ] {
        let Some(original) = fixture(name) else {
            continue;
        };
        let want = program(&GoBinary::parse(original.clone()).unwrap());
        let mut bytes = b"\0JUNKDATA".repeat(100);
        let offset = bytes.len();
        bytes.extend_from_slice(&original);

        let bin = GoBinary::load(bytes.clone(), &Select::default()).expect(name);
        assert_eq!(
            bin.source,
            Source::Embedded {
                offset,
                len: original.len()
            },
            "{name}"
        );
        assert_eq!(
            program(&bin),
            want,
            "{name}: the same program at the same addresses"
        );
        assert!(!want.1.is_empty(), "{name}: types compared");
        // Picked by offset, and the bytes it read are the program's.
        let bin = GoBinary::load(bytes.clone(), &select(None, Some(offset))).unwrap();
        assert_eq!(bin.bytes, original, "{name}");
        // The file itself has no Go metadata.
        assert!(GoBinary::load(bytes, &select(Some(0), None)).is_err());
    }
}

#[test]
fn a_go_program_a_non_go_pe_carries_is_read_in_place() {
    let Some(elf) = hello_with_zero_text_start() else {
        return;
    };
    let want = program(&GoBinary::parse(elf.clone()).unwrap());
    let (pe, at) = pe_carrying(&elf);
    let bin = GoBinary::load(pe, &Select::default()).expect("the payload reads");
    assert_eq!(
        bin.source,
        Source::Embedded {
            offset: at,
            len: elf.len()
        }
    );
    assert_eq!(program(&bin), want);
}

#[test]
fn a_go_pe_with_a_go_overlay_reads_as_itself_until_the_overlay_is_picked() {
    let (Some(pe), Some(elf)) = (
        fixture("hello.windows-amd64.stripped.exe"),
        fixture("hello.linux-amd64.stripped"),
    ) else {
        return;
    };
    let own = program(&GoBinary::parse(pe.clone()).unwrap());
    let payload = program(&GoBinary::parse(elf.clone()).unwrap());
    let mut file = pe.clone();
    file.extend_from_slice(&elf);

    let bin = GoBinary::load(file.clone(), &Select::default()).unwrap();
    assert_eq!(
        bin.source,
        Source::File,
        "the PE has Go metadata of its own"
    );
    assert_eq!(program(&bin), own);

    let images = unstrip::gobin::embedded_images(&file);
    assert_eq!(images.len(), 1, "{images:?}");
    assert_eq!(images[0].offset, pe.len());
    assert_eq!(images[0].len, elf.len());
    assert_eq!(images[0].container, unstrip::gobin::Container::Elf);
    assert_eq!(images[0].goos.as_deref(), Some("linux"));

    let bin = GoBinary::load(file.clone(), &select(Some(1), None)).unwrap();
    assert_eq!(program(&bin), payload);
    let bin = GoBinary::load(file, &select(Some(0), None)).unwrap();
    assert_eq!(program(&bin), own);
}

#[test]
fn several_go_programs_are_listed_and_none_is_picked_without_a_choice() {
    let (Some(first), Some(second)) = (
        fixture("hello.linux-amd64.stripped"),
        fixture("hello.windows-amd64.stripped.exe"),
    ) else {
        return;
    };
    let mut file = b"JUNK".repeat(64);
    let first_at = file.len();
    file.extend_from_slice(&first);
    file.extend_from_slice(&[0u8; 0x100]);
    let second_at = file.len();
    file.extend_from_slice(&second);

    let err = match GoBinary::load(file.clone(), &Select::default()) {
        Err(err) => err,
        Ok(bin) => panic!("one was picked: {:?}", bin.source),
    };
    let text = err.to_string();
    let Error::SeveralGoImages { images } = err else {
        panic!("{text}");
    };
    let offsets: Vec<usize> = images.iter().map(|i| i.offset).collect();
    assert_eq!(offsets, [first_at, second_at]);
    assert!(
        text.contains(&format!(
            "1 at file offset 0x{first_at:x} (linux/amd64), 2 at file offset 0x{second_at:x} \
             (windows/amd64)"
        )),
        "{text}"
    );
    let why = unstrip::triage::diagnose(&file, &Error::SeveralGoImages { images }).unwrap();
    assert_eq!(why.reason, unstrip::triage::Reason::EmbeddedGoImage);

    let bin = GoBinary::load(file.clone(), &select(Some(2), None)).unwrap();
    assert_eq!(bin.bytes, second);
    let bin = GoBinary::load(file.clone(), &select(None, Some(first_at))).unwrap();
    assert_eq!(bin.bytes, first);

    for (bad, says) in [
        (select(Some(3), None), "carries 2 Go programs"),
        (
            select(None, Some(first_at + 1)),
            "no ELF, PE or Mach-O header",
        ),
        (select(Some(1), Some(first_at)), "give one"),
    ] {
        let err = match GoBinary::load(file.clone(), &bad) {
            Err(err) => err.to_string(),
            Ok(bin) => panic!("{bad:?} read {:?}", bin.source),
        };
        assert!(err.contains(says), "{bad:?}: {err}");
    }
}

#[test]
fn every_go_fixture_loads_as_the_file_itself() {
    let Ok(dir) = std::fs::read_dir(testdata()) else {
        return;
    };
    let mut seen = 0;
    for entry in dir.flatten() {
        let path = entry.path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !(name.contains(".stripped") || name.contains(".unstripped") || name.ends_with(".exe")) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if GoBinary::parse(bytes.clone()).is_err() {
            continue;
        }
        seen += 1;
        let bin = GoBinary::load(bytes, &Select::default()).expect(&name);
        assert_eq!(bin.source, Source::File, "{name}");
    }
    eprintln!("checked {seen} fixtures");
}

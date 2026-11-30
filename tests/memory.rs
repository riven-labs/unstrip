//! Go programs read from memory. The helpers here lay a fixture out the way a
//! loader maps it (each section at its virtual address, relocations applied
//! for another base), wipe the headers, and write minidumps around the result;
//! nothing is run. Every image must give the original file's functions, types,
//! itabs and build info, with each address moved by the base.

use std::path::PathBuf;

use goblin::elf::program_header::PT_LOAD;
use unstrip::gobin::{BaseSource, Container, GoBinary, Select, Source};
use unstrip::moduledata::ModuleData;
use unstrip::pclntab::Pclntab;

fn fixture(name: &str) -> Option<Vec<u8>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    match std::fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(_) => {
            eprintln!("skipping: fixture {name} not built (run testdata/build-fixtures.sh)");
            None
        }
    }
}

/// What a reader recovers from a Go binary, addresses moved by `delta`.
#[derive(Debug, PartialEq, Eq)]
struct Facts {
    functions: Vec<(u64, String)>,
    types: Vec<(u64, String)>,
    itabs: Vec<(u64, String, String, Vec<u64>)>,
    buildinfo: Option<String>,
}

fn facts(bin: &GoBinary, delta: u64) -> Facts {
    let moved = |addr: u64| addr.wrapping_sub(delta);
    let pcln = Pclntab::parse(bin).expect("pclntab");
    let functions = pcln
        .functions()
        .expect("functions")
        .into_iter()
        .map(|f| (moved(f.address), f.name))
        .collect();
    let md = ModuleData::locate(bin).ok();
    let types = md
        .as_ref()
        .and_then(|md| unstrip::types::recover_all(bin, md).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|t| (moved(t.addr), t.name))
        .collect();
    let itabs = md
        .as_ref()
        .and_then(|md| unstrip::itabs::recover_all(bin, md).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|i| {
            // A slot the linker pointed at runtime.unreachableMethod carries
            // no dynamic relocation in a position-independent ELF, so in
            // memory it keeps its link-time address. Only its place counts.
            let methods = i
                .methods
                .iter()
                .map(|m| match m.pruned {
                    true => 0,
                    false => moved(m.concrete_fn),
                })
                .collect();
            (moved(i.addr), i.interface_name, i.concrete_name, methods)
        })
        .collect();
    let buildinfo = unstrip::buildinfo::BuildInfo::parse(bin)
        .ok()
        .map(|bi| format!("{bi:?}"));
    Facts {
        functions,
        types,
        itabs,
        buildinfo,
    }
}

fn error(res: unstrip::Result<GoBinary>) -> unstrip::Error {
    match res {
        Ok(bin) => panic!("expected an error, read {:?}", bin.source),
        Err(err) => err,
    }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// A PE file as the Windows loader maps it at `base`: the headers, each
/// section's raw data at its virtual address, the base relocations applied
/// and the header's ImageBase set to the new base, as the loader leaves it.
/// None when `base` differs from the file's own and the file has no
/// relocations to move it with.
fn map_pe(file: &[u8], base: Option<u64>) -> Option<(Vec<u8>, u64)> {
    let pe = goblin::pe::PE::parse(file).expect("a PE");
    let opt = pe.header.optional_header.expect("an optional header");
    let link = opt.windows_fields.image_base;
    let base = base.unwrap_or(link);
    let mut image = vec![0u8; opt.windows_fields.size_of_image as usize];
    let headers = opt.windows_fields.size_of_headers as usize;
    image[..headers].copy_from_slice(&file[..headers]);
    for s in &pe.sections {
        let raw = s.pointer_to_raw_data as usize;
        let len = (s.size_of_raw_data as usize)
            .min(s.virtual_size.max(s.size_of_raw_data) as usize)
            .min(file.len().saturating_sub(raw));
        let rva = s.virtual_address as usize;
        image[rva..rva + len].copy_from_slice(&file[raw..raw + len]);
    }
    let delta = base.wrapping_sub(link);
    if delta != 0 {
        let table = opt.data_directories.get_base_relocation_table()?;
        if table.size == 0 {
            return None;
        }
        let (mut at, end) = (
            table.virtual_address as usize,
            (table.virtual_address + table.size) as usize,
        );
        while at + 8 <= end {
            let page = u32_at(&image, at) as usize;
            let size = u32_at(&image, at + 4) as usize;
            if size < 8 {
                break;
            }
            for e in (at + 8..at + size).step_by(2) {
                let entry = u16_at(&image, e);
                let off = page + (entry & 0xfff) as usize;
                match entry >> 12 {
                    // IMAGE_REL_BASED_DIR64
                    10 => {
                        let v = u64_at(&image, off).wrapping_add(delta);
                        image[off..off + 8].copy_from_slice(&v.to_le_bytes());
                    }
                    // IMAGE_REL_BASED_HIGHLOW
                    3 => {
                        let v = u32_at(&image, off).wrapping_add(delta as u32);
                        image[off..off + 4].copy_from_slice(&v.to_le_bytes());
                    }
                    _ => {}
                }
            }
            at += size;
        }
        let lfanew = u32_at(&image, 0x3c) as usize;
        let optional = lfanew + 24;
        match pe.is_64 {
            true => image[optional + 24..optional + 32].copy_from_slice(&base.to_le_bytes()),
            false => {
                image[optional + 28..optional + 32].copy_from_slice(&(base as u32).to_le_bytes())
            }
        }
    }
    Some((image, base))
}

/// An ELF as the kernel maps it, its first PT_LOAD page at `base`. A
/// position-independent build gets its R_*_RELATIVE relocations applied; a
/// fixed-address one maps at its own address only (None otherwise).
fn map_elf(file: &[u8], base: Option<u64>) -> Option<(Vec<u8>, u64, u64)> {
    let elf = goblin::elf::Elf::parse(file).expect("an ELF");
    let loads: Vec<_> = elf
        .program_headers
        .iter()
        .filter(|ph| ph.p_type == PT_LOAD)
        .collect();
    let lowest = loads.iter().map(|ph| ph.p_vaddr).min()? & !0xfff;
    let top = loads.iter().map(|ph| ph.p_vaddr + ph.p_memsz).max()?;
    let pie = elf.header.e_type == goblin::elf::header::ET_DYN;
    let base = base.unwrap_or(lowest);
    if !pie && base != lowest {
        return None;
    }
    let mut image = vec![0u8; (top - lowest) as usize];
    for ph in &loads {
        let at = (ph.p_vaddr - lowest) as usize;
        let (off, len) = (ph.p_offset as usize, ph.p_filesz as usize);
        image[at..at + len].copy_from_slice(&file[off..off + len]);
    }
    let delta = base.wrapping_sub(lowest);
    if pie && delta != 0 {
        const RELATIVE: u32 = 8; // R_X86_64_RELATIVE and R_386_RELATIVE
        for r in elf.dynrelas.iter().filter(|r| r.r_type == RELATIVE) {
            let at = (r.r_offset - lowest) as usize;
            let v = (r.r_addend.unwrap_or(0) as u64).wrapping_add(delta);
            image[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        for r in elf.dynrels.iter().filter(|r| r.r_type == RELATIVE) {
            let at = (r.r_offset - lowest) as usize;
            let v = u32_at(&image, at).wrapping_add(delta as u32);
            image[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
    Some((image, base, lowest))
}

/// A Mach-O as dyld maps it at its own address: each segment with file bytes
/// at its virtual address from the lowest one (`__PAGEZERO` maps nothing).
fn map_macho(file: &[u8]) -> (Vec<u8>, u64) {
    let goblin::Object::Mach(goblin::mach::Mach::Binary(m)) = goblin::Object::parse(file).unwrap()
    else {
        panic!("a thin Mach-O");
    };
    let segments: Vec<_> = m.segments.iter().filter(|s| s.filesize > 0).collect();
    let lowest = segments.iter().map(|s| s.vmaddr).min().unwrap();
    let top = segments.iter().map(|s| s.vmaddr + s.vmsize).max().unwrap();
    let mut image = vec![0u8; (top - lowest) as usize];
    for s in segments {
        let at = (s.vmaddr - lowest) as usize;
        let (off, len) = (s.fileoff as usize, s.filesize as usize);
        image[at..at + len].copy_from_slice(&file[off..off + len]);
    }
    (image, lowest)
}

/// Zero the header page, as a loader that erases its traces does.
fn wipe_headers(image: &mut [u8]) {
    image[..0x1000].fill(0);
}

fn mapped_base(bin: &GoBinary) -> (u64, BaseSource, Option<Container>) {
    match &bin.source {
        Source::Mapped(m) => (m.base, m.base_from, m.headers),
        other => panic!("expected a memory image, read {other:?}"),
    }
}

/// Every function, type, itab and the build info agree.
fn assert_same(name: &str, what: &str, want: &Facts, got: &Facts) {
    assert!(
        !want.functions.is_empty(),
        "{name}: the original has functions"
    );
    assert_eq!(
        want.functions.len(),
        got.functions.len(),
        "{name} {what}: function count"
    );
    assert_eq!(want.functions, got.functions, "{name} {what}: functions");
    assert_eq!(want.types, got.types, "{name} {what}: types");
    let mut itabs = got.itabs.clone();
    for (got, want) in itabs.iter_mut().zip(&want.itabs) {
        for (slot, &wanted) in got.3.iter_mut().zip(&want.3) {
            if wanted == 0 {
                *slot = 0;
            }
        }
    }
    assert_eq!(want.itabs, itabs, "{name} {what}: itabs");
    assert_eq!(want.buildinfo, got.buildinfo, "{name} {what}: build info");
    eprintln!(
        "{name} {what}: {} functions, {} types, {} itabs, build info {}",
        got.functions.len(),
        got.types.len(),
        got.itabs.len(),
        if got.buildinfo.is_some() {
            "read"
        } else {
            "absent"
        }
    );
}

const ELF_FIXTURES: &[&str] = &[
    "hello.linux-amd64.stripped",
    "beacon.linux-amd64.stripped",
    "hello.linux-arm64.stripped",
    "strlits.linux-386.stripped",
    "hello.go116.stripped",
    "hello.go117.stripped",
    "hello.go118.stripped",
    "hello.go127.stripped",
    "strlits.go115.linux-amd64.stripped",
    "beacon.garbled.linux-amd64.stripped",
];

const PIE_FIXTURES: &[&str] = &[
    "hello.linux-amd64.pie.stripped",
    "beacon.linux-amd64.pie.stripped",
    "beacon.linux-386.pie.stripped",
];

const PE_FIXTURES: &[&str] = &[
    "hello.windows-amd64.stripped.exe",
    "beacon.windows-amd64.stripped.exe",
    "spawns.windows-amd64.stripped.exe",
    "featureset.windows-386.stripped.exe",
    "strlits.go18.windows-amd64.stripped.exe",
];

#[test]
fn an_elf_mapped_at_its_own_address_reads_like_the_file() {
    for &name in ELF_FIXTURES {
        let Some(file) = fixture(name) else {
            continue;
        };
        let want = facts(&GoBinary::parse(file.clone()).unwrap(), 0);
        let (image, base, _) = map_elf(&file, None).unwrap();

        let given = GoBinary::parse_mapped(image.clone(), Some(base)).expect(name);
        assert_eq!(
            mapped_base(&given),
            (base, BaseSource::Given, Some(Container::Elf))
        );
        assert_same(name, "with headers, --base", &want, &facts(&given, 0));

        let inferred = GoBinary::parse_mapped(image.clone(), None).expect(name);
        assert_eq!(
            mapped_base(&inferred).0,
            base,
            "{name}: base from the moduledata"
        );
        assert_eq!(mapped_base(&inferred).1, BaseSource::ModuleData);

        let mut wiped = image;
        wipe_headers(&mut wiped);
        let bin = GoBinary::load(wiped, &Select::default()).expect(name);
        assert_eq!(
            mapped_base(&bin),
            (base, BaseSource::ModuleData, None),
            "{name}"
        );
        assert_eq!(
            bin.container,
            Container::Elf,
            "{name}: linux from the build info"
        );
        assert_same(name, "headers wiped", &want, &facts(&bin, 0));
    }
}

#[test]
fn a_position_independent_elf_reads_at_the_address_aslr_gave_it() {
    for &name in PIE_FIXTURES {
        let Some(file) = fixture(name) else {
            continue;
        };
        let want = facts(&GoBinary::parse(file.clone()).unwrap(), 0);
        // Where Linux puts a position-independent program, 64 or 32 bit.
        let base = match file[4] {
            2 => 0x5555_5555_4000,
            _ => 0x5655_5000,
        };
        let (image, _, link) = map_elf(&file, Some(base)).unwrap();
        let delta = base - link;

        let bin = GoBinary::parse_mapped(image.clone(), None).expect(name);
        assert_eq!(
            mapped_base(&bin),
            (base, BaseSource::ModuleData, Some(Container::Elf))
        );
        assert_same(name, "rebased", &want, &facts(&bin, delta));

        let mut wiped = image;
        wipe_headers(&mut wiped);
        let bin = GoBinary::load(wiped, &Select::default()).expect(name);
        assert_eq!(mapped_base(&bin).0, base, "{name}");
        assert_same(name, "rebased, headers wiped", &want, &facts(&bin, delta));
    }
}

#[test]
fn a_pe_mapped_by_the_loader_reads_with_and_without_headers() {
    for &name in PE_FIXTURES {
        let Some(file) = fixture(name) else {
            continue;
        };
        let want = facts(&GoBinary::parse(file.clone()).unwrap(), 0);
        let pe = goblin::pe::PE::parse(&file).unwrap();
        let link = pe.header.optional_header.unwrap().windows_fields.image_base;
        // Where ASLR puts a 64-bit image, and a 32-bit one in its 4 GiB.
        let rebased = match pe.is_64 {
            true => link + 0x7ff0_0000_0000,
            false => link + 0x1000_0000,
        };
        let mut bases = vec![link];
        if map_pe(&file, Some(rebased)).is_some() {
            bases.push(rebased);
        } else {
            eprintln!("{name}: no base relocations, read at its own base only");
        }
        for base in bases {
            let (image, _) = map_pe(&file, Some(base)).unwrap();
            let delta = base - link;

            // A mapped PE is told from a PE file without being asked.
            let bin = GoBinary::load(image.clone(), &Select::default()).expect(name);
            assert_eq!(
                mapped_base(&bin),
                (base, BaseSource::ModuleData, Some(Container::Pe)),
                "{name} at 0x{base:x}"
            );
            assert_same(name, &format!("at 0x{base:x}"), &want, &facts(&bin, delta));

            let mut wiped = image;
            wipe_headers(&mut wiped);
            let bin = GoBinary::load(wiped, &Select::default()).expect(name);
            assert_eq!(
                mapped_base(&bin),
                (base, BaseSource::ModuleData, None),
                "{name}"
            );
            assert_eq!(
                bin.container,
                Container::Pe,
                "{name}: windows from the build info"
            );
            assert_eq!(
                bin.arch,
                GoBinary::parse(file.clone()).unwrap().arch,
                "{name}"
            );
            let what = format!("at 0x{base:x}, headers wiped");
            assert_same(name, &what, &want, &facts(&bin, delta));
        }
    }
}

#[test]
fn a_mach_o_mapped_with_its_headers_wiped_reads_from_its_moduledata() {
    for name in ["hello.darwin-arm64.stripped", "hello.darwin-amd64.stripped"] {
        let Some(file) = fixture(name) else {
            continue;
        };
        let want = facts(&GoBinary::parse(file.clone()).unwrap(), 0);
        let (mut image, base) = map_macho(&file);
        wipe_headers(&mut image);
        let bin = GoBinary::load(image, &Select::default()).expect(name);
        assert_eq!(
            mapped_base(&bin),
            (base, BaseSource::ModuleData, None),
            "{name}"
        );
        assert_eq!(bin.container, Container::MachO, "{name}");
        assert_same(name, "headers wiped", &want, &facts(&bin, 0));
    }
}

#[test]
fn a_wrong_base_is_refused_with_the_one_the_moduledata_gives() {
    let Some(file) = fixture("hello.linux-amd64.stripped") else {
        return;
    };
    let (image, base, _) = map_elf(&file, None).unwrap();
    let Err(err) = GoBinary::parse_mapped(image, Some(base + 0x10000)) else {
        panic!("a base 64 KiB off reads no moduledata");
    };
    let text = err.to_string();
    assert!(
        text.contains(&format!("try --base 0x{base:x}")),
        "the error names the right base: {text}"
    );
}

#[test]
fn memory_with_no_go_program_says_so() {
    let junk: Vec<u8> = (0..0x20000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let err = error(GoBinary::parse_mapped(junk.clone(), Some(0x1000_0000)));
    assert!(err.to_string().contains("no Go pclntab"), "{err}");
    // Without --base an arbitrary file keeps the container error.
    let err = error(GoBinary::load(junk, &Select::default()));
    assert!(matches!(err, unstrip::Error::UnknownContainer), "{err}");
}

/// A minidump as `MiniDumpWithFullMemory` writes it: a module list and a
/// Memory64 list whose ranges hold each module's image in 64 KiB pieces, then
/// `loose` memory no module covers.
fn minidump(modules: &[(&str, u64, &[u8])], loose: &[(u64, &[u8])]) -> Vec<u8> {
    const PIECE: usize = 0x10000;
    let mut ranges: Vec<(u64, &[u8])> = Vec::new();
    for &(_, base, image) in modules {
        for (i, piece) in image.chunks(PIECE).enumerate() {
            ranges.push((base + (i * PIECE) as u64, piece));
        }
    }
    ranges.extend_from_slice(loose);

    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(b"MDMP");
    b[4..8].copy_from_slice(&0xa793u32.to_le_bytes());
    b[8..12].copy_from_slice(&2u32.to_le_bytes());
    b[12..16].copy_from_slice(&32u32.to_le_bytes());
    let directory = b.len();
    b.resize(directory + 24, 0);

    let module_list = b.len();
    b.extend_from_slice(&(modules.len() as u32).to_le_bytes());
    let records = b.len();
    b.resize(records + 108 * modules.len(), 0);
    for (i, &(name, base, image)) in modules.iter().enumerate() {
        let name_rva = b.len() as u32;
        let units: Vec<u16> = name.encode_utf16().collect();
        b.extend_from_slice(&((units.len() * 2) as u32).to_le_bytes());
        for u in units {
            b.extend_from_slice(&u.to_le_bytes());
        }
        b.extend_from_slice(&[0, 0]);
        let at = records + 108 * i;
        b[at..at + 8].copy_from_slice(&base.to_le_bytes());
        b[at + 8..at + 12].copy_from_slice(&(image.len() as u32).to_le_bytes());
        b[at + 20..at + 24].copy_from_slice(&name_rva.to_le_bytes());
    }
    let module_list_size = b.len() - module_list;

    let memory = b.len();
    let data_rva = memory + 16 + 16 * ranges.len();
    b.extend_from_slice(&(ranges.len() as u64).to_le_bytes());
    b.extend_from_slice(&(data_rva as u64).to_le_bytes());
    for &(addr, data) in &ranges {
        b.extend_from_slice(&addr.to_le_bytes());
        b.extend_from_slice(&(data.len() as u64).to_le_bytes());
    }
    let memory_size = b.len() - memory;
    for &(_, data) in &ranges {
        b.extend_from_slice(data);
    }

    let entries = [
        (4u32, module_list_size, module_list),
        (9u32, memory_size, memory),
    ];
    for (i, (kind, size, rva)) in entries.into_iter().enumerate() {
        let at = directory + 12 * i;
        b[at..at + 4].copy_from_slice(&kind.to_le_bytes());
        b[at + 4..at + 8].copy_from_slice(&(size as u32).to_le_bytes());
        b[at + 8..at + 12].copy_from_slice(&(rva as u32).to_le_bytes());
    }
    b
}

#[test]
fn a_minidump_gives_its_go_module_at_the_base_the_module_list_records() {
    for name in [
        "hello.windows-amd64.stripped.exe",
        "beacon.windows-amd64.stripped.exe",
    ] {
        let Some(file) = fixture(name) else {
            continue;
        };
        let want = facts(&GoBinary::parse(file.clone()).unwrap(), 0);
        let link = goblin::pe::PE::parse(&file)
            .unwrap()
            .header
            .optional_header
            .unwrap()
            .windows_fields
            .image_base;
        let base = 0x7ff6_1230_0000;
        let Some((image, _)) = map_pe(&file, Some(base)) else {
            continue;
        };
        let ntdll: Vec<u8> = (0..0x30000u32).map(|i| (i % 251) as u8).collect();
        let heap = vec![0x41u8; 0x8000];
        let dump = minidump(
            &[
                (r"C:\Windows\System32\ntdll.dll", 0x7ffd_0000_0000, &ntdll),
                (r"C:\Users\a\hello.exe", base, &image),
            ],
            &[(0x2000_0000, &heap)],
        );

        let parsed = unstrip::gobin::minidump::Minidump::parse(&dump).unwrap();
        assert_eq!(parsed.modules().len(), 2);
        assert_eq!(parsed.go_modules().len(), 1, "{name}: only the Go module");

        let delta = base - link;
        for select in [
            Select::default(),
            Select {
                image: Some(1),
                ..Default::default()
            },
            Select {
                base: Some(base),
                ..Default::default()
            },
        ] {
            let bin = GoBinary::load(dump.clone(), &select).expect(name);
            let Source::Mapped(m) = &bin.source else {
                panic!("{name}: a memory image");
            };
            assert_eq!(m.base, base);
            assert_eq!(m.base_from, BaseSource::ModuleList);
            assert_eq!(m.module.as_deref(), Some(r"C:\Users\a\hello.exe"));
            assert_same(
                name,
                &format!("minidump {select:?}"),
                &want,
                &facts(&bin, delta),
            );
        }
        let err = error(GoBinary::load(
            dump.clone(),
            &Select {
                image: Some(2),
                ..Default::default()
            },
        ));
        assert!(
            err.to_string().contains("1 module with a Go pclntab"),
            "{err}"
        );

        // An image mapped by hand is in no module list: the error points at
        // its pclntab, and --base reads it.
        let hidden = minidump(
            &[(r"C:\Windows\System32\ntdll.dll", 0x7ffd_0000_0000, &ntdll)],
            &[(base, &image)],
        );
        let err = error(GoBinary::load(hidden.clone(), &Select::default()));
        assert!(err.to_string().contains("pass --base"), "{err}");
        let bin = GoBinary::load(
            hidden,
            &Select {
                base: Some(base),
                ..Default::default()
            },
        )
        .expect(name);
        assert_eq!(
            mapped_base(&bin),
            (base, BaseSource::Given, Some(Container::Pe))
        );
        assert_same(
            name,
            "hand-mapped in a minidump",
            &want,
            &facts(&bin, delta),
        );
    }
}

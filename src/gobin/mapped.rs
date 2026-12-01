//! A Go program read from memory: a module dumped in its mapped layout, each
//! section at its virtual address from the image base rather than at its file
//! offset, with the container headers intact or wiped.
//!
//! The base comes from the image itself. The runtime finds its function table
//! through `runtime.firstmoduledata`, whose first words point at the pclntab
//! and at a table inside it, so in memory a pointer-sized word `w` that is
//! followed, a fixed number of words on, by `w + d` (`d` an offset the
//! pcHeader records) is that moduledata, and `w` less the pclntab's offset in
//! the dump is the address the dump starts at. The relation holds whatever the
//! headers say and wherever ASLR put the image.
//!
//! Without headers the section map is rebuilt from the moduledata, which
//! records where the runtime's text, data and bss lie.

use super::{
    classify_pe_section, pcheader_at, read_uint_at, segments, Arch, BaseSource, Container, Failed,
    GoBinary, Mapped, Section, SectionKind, Source,
};
use crate::error::Error;
use crate::moduledata::ModuleData;
use crate::Result;

/// pcHeader candidates examined at most. A real image has one, a dump of a
/// process with Go DLLs loaded a few.
const MAX_CANDIDATES: usize = 16;

/// Bases one candidate's moduledata scan offers at most.
const MAX_BASES: usize = 8;

/// Images are mapped at page boundaries, so an inferred base off one is a
/// chance match, not the moduledata.
const PAGE: u64 = 0x1000;

/// Read `bytes` as a memory image. See [`GoBinary::parse_mapped`].
pub(super) fn parse(bytes: Vec<u8>, base: Option<u64>, module: Option<String>) -> Result<GoBinary> {
    parse_keep(bytes, base, module).map_err(|(err, _)| err)
}

/// [`parse`], giving the bytes back on failure.
pub(super) fn parse_keep(
    mut bytes: Vec<u8>,
    base: Option<u64>,
    module: Option<String>,
) -> std::result::Result<GoBinary, Failed> {
    let headers = pe_headers(&bytes).or_else(|| elf_headers(&bytes));
    let candidates = candidates(&bytes, headers.as_ref());
    if candidates.is_empty() {
        let err = Error::Mapped(format!(
            "no Go pclntab in the {} bytes (searched for the pcHeader by its magic and its \
             shape); the dump may be of another region, or of a program still packed in memory",
            bytes.len()
        ));
        return Err((err, bytes));
    }

    for candidate in &candidates {
        let bases = match base {
            Some(base) => vec![(base, BaseSource::Given)],
            None => inferred_bases(&bytes, candidate)
                .into_iter()
                .map(|base| (base, BaseSource::ModuleData))
                .collect(),
        };
        for (base, base_from) in bases {
            let bin = image(bytes, candidate, base, headers.as_ref(), base_from, &module);
            match ModuleData::locate(&bin) {
                Ok(md) => return Ok(refine(bin, &md, headers.as_ref())),
                Err(_) => bytes = bin.bytes,
            }
        }
    }

    let first = &candidates[0];
    let pclntab = first.offset;
    if let Some(base) = base {
        if let Some(other) = inferred_bases(&bytes, first).first() {
            let reason = format!(
                "a Go pclntab is at offset 0x{pclntab:x}, but no moduledata points at its                  address 0x{:x} under base 0x{base:x}; the moduledata there says the image was                  mapped at 0x{other:x}, try --base 0x{other:x}",
                base.wrapping_add(pclntab as u64)
            );
            return Err((Error::Mapped(reason), bytes));
        }
    }

    // No moduledata points at any pclntab. With PE headers the section map
    // and an image base are still there, so the function table reads; types
    // and anything else the moduledata leads to do not.
    if let Some(headers) = headers.as_ref().filter(|h| h.container == Container::Pe) {
        let (base, base_from) = match base {
            Some(base) => (base, BaseSource::Given),
            None => (headers.image_base, BaseSource::Header),
        };
        let mut bin = image(bytes, first, base, Some(headers), base_from, &module);
        if let Some(text) = bin.sections.iter().find(|s| s.kind == SectionKind::Text) {
            bin.text_addr = text.addr;
        }
        return Ok(bin);
    }

    let reason = format!(
        "a Go pclntab is at offset 0x{pclntab:x}, but no moduledata points at it{}, so the          section layout is not known; the data section may be missing from the dump",
        match base {
            Some(base) => format!(" under base 0x{base:x}"),
            None => ", nor does one give the base: pass --base with the address the image was                      mapped at if it is known"
                .to_string(),
        }
    );
    Err((Error::Mapped(reason), bytes))
}

/// Whether `bytes` are a PE in its mapped layout rather than a PE file: the
/// first section with file bytes is zero where the file would hold it (inside
/// the header page in memory) and holds data at its virtual address.
pub(super) fn pe_looks_mapped(bytes: &[u8]) -> bool {
    const PROBE: usize = 64;
    let Some(headers) = pe_headers(bytes) else {
        return false;
    };
    let Some(first) = headers
        .sections
        .iter()
        .find(|s| s.file_size > 0 && s.file_offset != s.addr as usize)
    else {
        return false;
    };
    let raw = first.file_offset;
    let virt = first.addr as usize;
    let (Some(at_raw), Some(at_virt)) = (
        bytes.get(raw..raw.saturating_add(PROBE)),
        bytes.get(virt..virt.saturating_add(PROBE)),
    ) else {
        return false;
    };
    at_raw.iter().all(|&b| b == 0) && at_virt.iter().any(|&b| b != 0)
}

/// What the container headers at the start of the image say.
struct Headers {
    container: Container,
    arch: Arch,
    little_endian: bool,
    ptr_size: usize,
    /// The PE image base, or the lowest ELF PT_LOAD page.
    image_base: u64,
    /// PE sections. `addr` is the relative virtual address, and `file_offset`
    /// the raw data pointer the file had. Empty for an ELF, whose section
    /// table is not mapped.
    sections: Vec<Section>,
}

/// A pcHeader found in the dump, with the moduledata relation its layout
/// implies.
struct Candidate {
    offset: usize,
    ptr_size: usize,
    little_endian: bool,
    quantum: u8,
    /// The moduledata's word `word` holds its first word plus `delta`.
    word: usize,
    delta: u64,
}

fn pe_headers(bytes: &[u8]) -> Option<Headers> {
    let u16_at = |at: usize| -> Option<u16> {
        Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
    };
    let u32_at = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    };
    if bytes.get(0..2) != Some(b"MZ") {
        return None;
    }
    let pe = u32_at(0x3c)? as usize;
    if !(0x40..0x1000).contains(&pe) || bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return None;
    }
    let arch = match u16_at(pe + 4)? {
        goblin::pe::header::COFF_MACHINE_X86_64 => Arch::X86_64,
        goblin::pe::header::COFF_MACHINE_X86 => Arch::X86,
        goblin::pe::header::COFF_MACHINE_ARM64 => Arch::Aarch64,
        goblin::pe::header::COFF_MACHINE_ARM | goblin::pe::header::COFF_MACHINE_ARMNT => Arch::Arm,
        _ => Arch::Other,
    };
    let nsections = u16_at(pe + 6)? as usize;
    let optional = pe + 24;
    let (ptr_size, image_base) = match u16_at(optional)? {
        0x10b => (4, u32_at(optional + 28)? as u64),
        0x20b => (8, read_uint_at(bytes, optional + 24, 8, true)?),
        _ => return None,
    };
    let table = optional + u16_at(pe + 20)? as usize;
    let mut sections = Vec::new();
    for i in 0..nsections.min(96) {
        let at = table + i * 40;
        let raw_name = bytes.get(at..at + 8)?;
        let end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
        let virtual_size = u32_at(at + 8)? as u64;
        let rva = u32_at(at + 12)? as u64;
        let raw_size = u32_at(at + 16)? as usize;
        let raw_offset = u32_at(at + 20)? as usize;
        let characteristics = u32_at(at + 36)?;
        sections.push(Section {
            kind: classify_pe_section(&name, characteristics),
            name,
            file_offset: raw_offset,
            file_size: raw_size,
            addr: rva,
            // A section the linker gave no virtual size spans its raw data.
            vmsize: match virtual_size {
                0 => raw_size as u64,
                size => size,
            },
        });
    }
    Some(Headers {
        container: Container::Pe,
        arch,
        little_endian: true,
        ptr_size,
        image_base,
        sections,
    })
}

fn elf_headers(bytes: &[u8]) -> Option<Headers> {
    let seg = segments::read(bytes)?;
    let lowest = seg.loads.iter().map(|ph| ph.p_vaddr).min()?;
    Some(Headers {
        container: Container::Elf,
        arch: super::elf_arch(seg.e_machine, seg.is_64, seg.little_endian),
        little_endian: seg.little_endian,
        ptr_size: if seg.is_64 { 8 } else { 4 },
        image_base: lowest & !(PAGE - 1),
        sections: Vec::new(),
    })
}

/// The pcHeaders in `bytes`: by magic first, by shape when no magic matches
/// (garble rewrites it). Text addresses are not checked: under an unknown base
/// any address may be the text.
fn candidates(bytes: &[u8], headers: Option<&Headers>) -> Vec<Candidate> {
    let anywhere = [Section {
        name: String::new(),
        kind: SectionKind::Text,
        file_offset: 0,
        file_size: 0,
        addr: 0,
        vmsize: u64::MAX,
    }];
    let orders: &[bool] = match headers {
        Some(h) if h.little_endian => &[true],
        Some(_) => &[false],
        None => &[true, false],
    };
    let mut found: Vec<(usize, bool)> = Vec::new();
    for &little_endian in orders {
        for magic in [0xffff_fff1u32, 0xffff_fff0, 0xffff_fffa, 0xffff_fffb] {
            let needle = match little_endian {
                true => magic.to_le_bytes(),
                false => magic.to_be_bytes(),
            };
            let mut at = 0;
            while let Some(pos) = bytes[at..].windows(4).position(|w| w == needle) {
                let offset = at + pos;
                if offset % 4 == 0 && pcheader_at(bytes, offset, &anywhere, little_endian).is_some()
                {
                    found.push((offset, little_endian));
                }
                if found.len() >= MAX_CANDIDATES {
                    break;
                }
                at = offset + 4;
            }
        }
    }
    if found.is_empty() {
        let little_endian = orders[0];
        let mut offset = 0;
        while offset + 8 <= bytes.len() && found.len() < MAX_CANDIDATES {
            if pcheader_at(bytes, offset, &anywhere, little_endian).is_some() {
                found.push((offset, little_endian));
            }
            offset += 8;
        }
    }
    found.sort_unstable();
    found.dedup();
    found.truncate(MAX_CANDIDATES);
    found
        .into_iter()
        .filter_map(|(offset, little_endian)| candidate(bytes, offset, little_endian))
        .collect()
}

fn candidate(bytes: &[u8], offset: usize, little_endian: bool) -> Option<Candidate> {
    let quantum = *bytes.get(offset + 6)?;
    let ptr_size = *bytes.get(offset + 7)? as usize;
    let magic = read_uint_at(bytes, offset, 4, little_endian)? as u32;
    // Go 1.2 to 1.15: the moduledata opens with the `pclntable` slice, then
    // `ftab`, whose data is the table's function table, 8 + ptrsize bytes in.
    // Go 1.16 and later open with the pcHeader pointer, then `funcnametab`,
    // the header's funcnameOffset bytes in; Go 1.18 added textStart before it.
    let (word, delta) = match magic {
        crate::pclntab::MAGIC_1_2 => (3, 8 + ptr_size as u64),
        crate::pclntab::MAGIC_1_16 => (
            1,
            read_uint_at(bytes, offset + 8 + 2 * ptr_size, ptr_size, little_endian)?,
        ),
        _ => (
            1,
            read_uint_at(bytes, offset + 8 + 3 * ptr_size, ptr_size, little_endian)?,
        ),
    };
    Some(Candidate {
        offset,
        ptr_size,
        little_endian,
        quantum,
        word,
        delta,
    })
}

/// The bases under which a word of `bytes` is a moduledata pointing at the
/// candidate pclntab. See the module comment.
fn inferred_bases(bytes: &[u8], candidate: &Candidate) -> Vec<u64> {
    let ps = candidate.ptr_size;
    let le = candidate.little_endian;
    let pclntab = candidate.offset as u64;
    let mut bases = Vec::new();
    let mut at = 0usize;
    while at + (candidate.word + 1) * ps <= bytes.len() && bases.len() < MAX_BASES {
        let here = at;
        at += ps;
        let Some(first) = read_uint_at(bytes, here, ps, le) else {
            break;
        };
        let Some(base) = first.checked_sub(pclntab) else {
            continue;
        };
        if base % PAGE != 0 || first == 0 {
            continue;
        }
        let Some(want) = first.checked_add(candidate.delta) else {
            continue;
        };
        if read_uint_at(bytes, here + candidate.word * ps, ps, le) != Some(want) {
            continue;
        }
        if !bases.contains(&base) {
            bases.push(base);
        }
    }
    bases
}

/// The image under `base`, mapped through the PE sections when there are
/// some and as one read-only region otherwise: enough for the moduledata scan,
/// which [`refine`] then replaces with the moduledata's own map.
fn image(
    bytes: Vec<u8>,
    candidate: &Candidate,
    base: u64,
    headers: Option<&Headers>,
    base_from: BaseSource,
    module: &Option<String>,
) -> GoBinary {
    let len = bytes.len();
    let sections = match headers {
        Some(h) if !h.sections.is_empty() => h
            .sections
            .iter()
            .map(|s| {
                let rva = (s.addr as usize).min(len);
                Section {
                    name: s.name.clone(),
                    kind: s.kind,
                    file_offset: rva,
                    file_size: (s.vmsize as usize).min(len - rva),
                    addr: base.saturating_add(s.addr),
                    vmsize: s.vmsize,
                }
            })
            .collect(),
        _ => vec![Section {
            name: ".image".to_string(),
            kind: SectionKind::ReadOnlyData,
            file_offset: 0,
            file_size: len,
            addr: base,
            vmsize: len as u64,
        }],
    };
    let (container, arch, little_endian, ptr_size) = match headers {
        Some(h) => (h.container, h.arch, h.little_endian, h.ptr_size),
        None => (
            Container::Elf,
            arch_from_header(candidate.quantum, candidate.ptr_size),
            candidate.little_endian,
            candidate.ptr_size,
        ),
    };
    GoBinary {
        bytes,
        container,
        arch,
        little_endian,
        ptr_size,
        sections,
        pclntab_offset: candidate.offset,
        pclntab_size: len - candidate.offset,
        pclntab_addr: base.saturating_add(candidate.offset as u64),
        text_addr: 0,
        source: Source::Mapped(Mapped {
            base,
            base_from,
            headers: headers.map(|h| h.container),
            module: module.clone(),
        }),
    }
}

/// The finished image once its moduledata is found: the text address from
/// it, and without PE sections the section map it records.
fn refine(mut bin: GoBinary, md: &ModuleData, headers: Option<&Headers>) -> GoBinary {
    let base = match &bin.source {
        Source::Mapped(mapped) => mapped.base,
        _ => 0,
    };
    let pe_sections = headers.is_some_and(|h| !h.sections.is_empty());
    if !pe_sections {
        let whole = std::mem::take(&mut bin.sections);
        bin.sections = sections_from_moduledata(md, base, bin.bytes.len());
        // The rebuilt map must still lead to the moduledata; when it does
        // not, the text over the whole image still serves.
        if ModuleData::locate(&bin).is_err() {
            let text = sections_from_moduledata(md, base, bin.bytes.len())
                .into_iter()
                .filter(|s| s.kind == SectionKind::Text);
            bin.sections = text.chain(whole).collect();
        }
    }
    if md.text != 0 {
        bin.text_addr = md.text;
    }
    if headers.is_none() {
        let (container, arch) = platform(&bin);
        bin.container = container;
        if arch != Arch::Other {
            bin.arch = arch;
        }
    }
    bin
}

/// The section map the moduledata records, cut to the bytes the dump holds:
/// text, noptrdata, data, bss and noptrbss where it puts them, and every byte
/// between them as read-only data. Types, itabs and the pclntab sit in those
/// gaps on every layout: after the text from Go's own linker, before it from
/// an external one, and Mach-O keeps the moduledata itself in a section of
/// its own.
fn sections_from_moduledata(md: &ModuleData, base: u64, len: usize) -> Vec<Section> {
    let end = base.saturating_add(len as u64);
    let mut regions: Vec<(&str, SectionKind, u64, u64)> = [
        (".text", SectionKind::Text, md.text, md.etext),
        (
            ".noptrdata",
            SectionKind::NoPtrData,
            md.noptrdata,
            md.enoptrdata,
        ),
        (".data", SectionKind::Data, md.data, md.edata),
        (".bss", SectionKind::Bss, md.bss, md.ebss),
        (".noptrbss", SectionKind::Bss, md.noptrbss, md.enoptrbss),
    ]
    .into_iter()
    .map(|(name, kind, start, stop)| (name, kind, start.max(base), stop.min(end)))
    .filter(|&(_, _, start, stop)| start < stop)
    .collect();
    regions.sort_by_key(|&(_, _, start, _)| start);

    let mut sections: Vec<Section> = Vec::new();
    let section = |name: &str, kind, start: u64, stop: u64| Section {
        name: name.to_string(),
        kind,
        file_offset: (start - base) as usize,
        file_size: (stop - start) as usize,
        addr: start,
        vmsize: stop - start,
    };
    let mut at = base;
    for (name, kind, start, stop) in regions {
        match sections.last_mut() {
            // Alignment padding between two data regions belongs to the
            // first.
            Some(last) if last.kind != SectionKind::Text && start > at && start - at < PAGE => {
                last.file_size += (start - at) as usize;
                last.vmsize += start - at;
            }
            _ if start > at => {
                sections.push(section(".rodata", SectionKind::ReadOnlyData, at, start))
            }
            _ => {}
        }
        // Overlapping regions are a moduledata read wrong; keep the first.
        let start = start.max(at);
        if start < stop {
            sections.push(section(name, kind, start, stop));
            at = stop;
        }
    }
    if at < end {
        sections.push(section(".rodata", SectionKind::ReadOnlyData, at, end));
    }
    sections
}

/// The architecture the pcHeader alone names: the PC quantum and pointer size
/// pin x86 down; quantum 4 with 8-byte pointers is arm64 here, which the build
/// info or the entry point corrects for the other 64-bit RISC targets.
fn arch_from_header(quantum: u8, ptr_size: usize) -> Arch {
    match (quantum, ptr_size) {
        (1, 8) => Arch::X86_64,
        (1, 4) => Arch::X86,
        (4, 8) => Arch::Aarch64,
        (4, 4) => Arch::Arm,
        _ => Arch::Other,
    }
}

/// The container and architecture of an image without headers, from the
/// build info's `GOOS` and `GOARCH`, else the entry point's name
/// (`_rt0_amd64_windows`). The container stands for the platform: PE for
/// Windows, Mach-O for Darwin and iOS, ELF otherwise.
fn platform(bin: &GoBinary) -> (Container, Arch) {
    let info = crate::buildinfo::BuildInfo::parse(bin).ok();
    let setting = |key: &str| {
        info.as_ref()
            .and_then(|bi| bi.setting(key))
            .map(str::to_string)
    };
    let (goos, goarch) = match (setting("GOOS"), setting("GOARCH")) {
        (Some(goos), Some(goarch)) => (Some(goos), Some(goarch)),
        _ => {
            let functions = crate::pclntab::Pclntab::parse(bin)
                .and_then(|pcln| pcln.functions())
                .unwrap_or_default();
            match crate::triage::entry_point_platform(&functions) {
                Some((goos, goarch)) => (Some(goos), Some(goarch)),
                None => (None, None),
            }
        }
    };
    let container = match goos.as_deref() {
        Some("windows") => Container::Pe,
        Some("darwin" | "ios") => Container::MachO,
        _ => Container::Elf,
    };
    let arch = match goarch.as_deref() {
        Some("amd64") => Arch::X86_64,
        Some("386") => Arch::X86,
        Some("arm64") => Arch::Aarch64,
        Some("arm") => Arch::Arm,
        Some(_) => Arch::Other,
        None => bin.arch,
    };
    (container, arch)
}

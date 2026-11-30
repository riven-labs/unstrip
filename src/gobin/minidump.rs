//! The part of a Windows minidump (`.dmp`) that holds a process's modules and
//! memory: the header, the stream directory, the module list and the two
//! memory lists, as `minidumpapiset.h` lays them out. A dump written with full
//! memory (`MiniDumpWithFullMemory`, what Task Manager, procdump `-ma` and
//! most sandboxes write) holds every module's mapped image; a smaller dump
//! holds only the regions its writer chose.

use super::{mapped, BaseSource, GoBinary, Select, Source};
use crate::error::Error;
use crate::Result;

const SIGNATURE: &[u8; 4] = b"MDMP";
const MODULE_LIST_STREAM: u32 = 4;
const MEMORY_LIST_STREAM: u32 = 5;
const MEMORY64_LIST_STREAM: u32 = 9;
/// `MINIDUMP_MODULE` is packed to 4 bytes: 108 of them.
const MODULE_SIZE: usize = 108;

/// Streams, modules and memory ranges read at most, against a hostile count.
const MAX_RECORDS: usize = 1 << 20;
/// The largest module image assembled: past any real Go program.
const MAX_IMAGE: u64 = 1 << 30;

/// The pclntab magics of Go 1.2 and later, little-endian (Windows targets are).
const PCLNTAB_MAGICS: [[u8; 4]; 4] = [
    [0xf1, 0xff, 0xff, 0xff],
    [0xf0, 0xff, 0xff, 0xff],
    [0xfa, 0xff, 0xff, 0xff],
    [0xfb, 0xff, 0xff, 0xff],
];

/// Whether `bytes` start with the minidump signature.
pub fn is_minidump(bytes: &[u8]) -> bool {
    bytes.starts_with(SIGNATURE)
}

/// A minidump's modules and memory.
pub struct Minidump<'a> {
    bytes: &'a [u8],
    modules: Vec<Module>,
    /// Sorted by address.
    ranges: Vec<Range>,
}

/// A module in the dump's module list.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Module {
    pub base: u64,
    pub size: u64,
    /// The module's path as the process loaded it.
    pub name: String,
}

/// Process memory the dump holds: `len` bytes from address `addr`, at file
/// offset `offset`.
#[derive(Debug, Clone, Copy)]
struct Range {
    addr: u64,
    offset: usize,
    len: usize,
}

impl<'a> Minidump<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if !is_minidump(bytes) {
            return Err(Error::Image(
                "not a minidump (no MDMP signature)".to_string(),
            ));
        }
        let reader = Reader(bytes);
        let truncated = || Error::Image("the minidump's stream directory is cut short".to_string());
        let streams = reader.u32(8).ok_or_else(truncated)? as usize;
        let directory = reader.u32(12).ok_or_else(truncated)? as usize;
        let mut dump = Minidump {
            bytes,
            modules: Vec::new(),
            ranges: Vec::new(),
        };
        for i in 0..streams.min(MAX_RECORDS) {
            let at = directory + i * 12;
            let (Some(kind), Some(size), Some(rva)) =
                (reader.u32(at), reader.u32(at + 4), reader.u32(at + 8))
            else {
                return Err(truncated());
            };
            let (size, rva) = (size as usize, rva as usize);
            match kind {
                MODULE_LIST_STREAM => dump.modules.extend(modules(&reader, rva)),
                MEMORY_LIST_STREAM => dump.ranges.extend(memory_list(&reader, rva)),
                MEMORY64_LIST_STREAM => dump.ranges.extend(memory64_list(&reader, rva, size)),
                _ => {}
            }
        }
        dump.ranges.retain(|r| r.len > 0);
        dump.ranges.sort_by_key(|r| r.addr);
        Ok(dump)
    }

    pub fn modules(&self) -> &[Module] {
        &self.modules
    }

    /// The modules whose memory in the dump holds a Go pclntab magic, in the
    /// module list's order. A candidate list: [`Minidump::read_module`] then
    /// reads one.
    pub fn go_modules(&self) -> Vec<&Module> {
        self.modules
            .iter()
            .filter(|m| self.holds_pclntab(m.base, m.size))
            .collect()
    }

    /// The module's image as it was mapped, `module.size` bytes from its base,
    /// with the pages the dump does not hold left zero.
    pub fn module_image(&self, module: &Module) -> Vec<u8> {
        self.memory(module.base, module.size.min(MAX_IMAGE))
    }

    /// Read `module` as a Go program, at the base the module list gives.
    pub fn read_module(&self, module: &Module) -> Result<GoBinary> {
        let image = self.module_image(module);
        let mut bin = mapped::parse(image, Some(module.base), Some(module.name.clone()))?;
        if let Source::Mapped(mapped) = &mut bin.source {
            mapped.base_from = BaseSource::ModuleList;
        }
        Ok(bin)
    }

    /// The memory the dump holds without a gap from `addr` on: a region no
    /// module covers, such as an image a loader mapped by hand.
    fn run_from(&self, addr: u64) -> Option<Vec<u8>> {
        let first = self
            .ranges
            .iter()
            .position(|r| r.addr <= addr && addr < r.addr.saturating_add(r.len as u64))?;
        let mut end = self.ranges[first]
            .addr
            .saturating_add(self.ranges[first].len as u64);
        for r in &self.ranges[first + 1..] {
            if r.addr != end || end - addr >= MAX_IMAGE {
                break;
            }
            end = end.saturating_add(r.len as u64);
        }
        Some(self.memory(addr, (end - addr).min(MAX_IMAGE)))
    }

    fn memory(&self, addr: u64, size: u64) -> Vec<u8> {
        let mut image = vec![0u8; size as usize];
        let end = addr.saturating_add(size);
        for r in &self.ranges {
            let r_end = r.addr.saturating_add(r.len as u64);
            let (from, to) = (r.addr.max(addr), r_end.min(end));
            if from >= to {
                continue;
            }
            let src = r.offset.saturating_add((from - r.addr) as usize);
            let dst = (from - addr) as usize;
            let n = (to - from) as usize;
            if let Some(data) = self.bytes.get(src..src.saturating_add(n)) {
                image[dst..dst + n].copy_from_slice(data);
            }
        }
        image
    }

    fn holds_pclntab(&self, addr: u64, size: u64) -> bool {
        let end = addr.saturating_add(size);
        self.ranges
            .iter()
            .filter(|r| r.addr < end && r.addr.saturating_add(r.len as u64) > addr)
            .filter_map(|r| self.bytes.get(r.offset..r.offset + r.len))
            .any(contains_magic)
    }

    /// The address of the first pclntab magic in memory no module covers.
    fn loose_pclntab(&self) -> Option<u64> {
        for r in &self.ranges {
            let in_module = self
                .modules
                .iter()
                .any(|m| r.addr >= m.base && r.addr < m.base.saturating_add(m.size));
            if in_module {
                continue;
            }
            let Some(data) = self.bytes.get(r.offset..r.offset + r.len) else {
                continue;
            };
            let at = data
                .chunks_exact(4)
                .position(|w| PCLNTAB_MAGICS.iter().any(|m| m == w));
            if let Some(at) = at {
                return Some(r.addr + 4 * at as u64);
            }
        }
        None
    }
}

/// Read the Go program a minidump holds, as `select` picks it.
pub(super) fn load(bytes: &[u8], select: &Select) -> Result<GoBinary> {
    let dump = Minidump::parse(bytes)?;
    if select.offset.is_some() {
        return Err(Error::Image(
            "--offset picks a program inside a file; in a minidump pick a module with --image \
             N or --base"
                .to_string(),
        ));
    }
    if let Some(base) = select.base {
        if select.image.is_some() {
            return Err(Error::Image(
                "--image and --base both pick a module; give one".to_string(),
            ));
        }
        if let Some(module) = dump.modules.iter().find(|m| m.base == base) {
            return dump.read_module(module);
        }
        let Some(memory) = dump.run_from(base) else {
            return Err(Error::Image(format!(
                "the minidump holds no memory at 0x{base:x}"
            )));
        };
        return mapped::parse(memory, Some(base), None);
    }
    let go = dump.go_modules();
    match select.image {
        Some(0) => Err(Error::Image(
            "a minidump is not a program itself; --image counts its Go modules from 1".to_string(),
        )),
        Some(n) => match go.get(n - 1) {
            Some(module) => dump.read_module(module),
            None => Err(Error::Image(format!(
                "--image {n}: the minidump has {} module{} with a Go pclntab",
                go.len(),
                if go.len() == 1 { "" } else { "s" }
            ))),
        },
        None => match go.as_slice() {
            [module] => dump.read_module(module),
            [] => Err(Error::Image(no_go_module(&dump))),
            several => {
                let list: Vec<String> = several
                    .iter()
                    .enumerate()
                    .map(|(i, m)| format!("{} {} at 0x{:x}", i + 1, file_name(&m.name), m.base))
                    .collect();
                Err(Error::Image(format!(
                    "the minidump has {} modules with a Go pclntab: {}; pick one with --image N \
                     or --base",
                    several.len(),
                    list.join(", ")
                )))
            }
        },
    }
}

fn no_go_module(dump: &Minidump<'_>) -> String {
    let mut reason = format!(
        "none of the minidump's {} modules holds a Go pclntab in the memory the dump kept",
        dump.modules.len()
    );
    match dump.loose_pclntab() {
        Some(addr) => reason.push_str(&format!(
            "; memory outside every module has one at 0x{addr:x} (an image mapped by hand is \
             not in the module list): pass --base with the address that image starts at"
        )),
        None if dump.ranges.is_empty() => {
            reason.push_str("; the dump holds no memory (write it with full memory)")
        }
        None => {}
    }
    reason
}

/// The last component of a Windows path.
pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn contains_magic(data: &[u8]) -> bool {
    // The pcHeader is pointer-aligned, so the magic is 4-byte aligned in a
    // range that starts on a page.
    data.chunks_exact(4)
        .any(|w| PCLNTAB_MAGICS.iter().any(|m| m == w))
}

fn modules(reader: &Reader<'_>, rva: usize) -> Vec<Module> {
    let count = reader.u32(rva).unwrap_or(0) as usize;
    let mut modules = Vec::new();
    for i in 0..count.min(MAX_RECORDS) {
        let at = rva + 4 + i * MODULE_SIZE;
        let (Some(base), Some(size), Some(name_rva)) =
            (reader.u64(at), reader.u32(at + 8), reader.u32(at + 20))
        else {
            break;
        };
        modules.push(Module {
            base,
            size: size as u64,
            name: reader.string(name_rva as usize).unwrap_or_default(),
        });
    }
    modules
}

/// `MINIDUMP_MEMORY_LIST`: each descriptor carries its own data location.
fn memory_list(reader: &Reader<'_>, rva: usize) -> Vec<Range> {
    let count = reader.u32(rva).unwrap_or(0) as usize;
    let mut ranges = Vec::new();
    for i in 0..count.min(MAX_RECORDS) {
        let at = rva + 4 + i * 16;
        let (Some(addr), Some(len), Some(offset)) =
            (reader.u64(at), reader.u32(at + 8), reader.u32(at + 12))
        else {
            break;
        };
        ranges.push(Range {
            addr,
            offset: offset as usize,
            len: len as usize,
        });
    }
    ranges
}

/// `MINIDUMP_MEMORY64_LIST`: the data of every range follows from one base,
/// in descriptor order.
fn memory64_list(reader: &Reader<'_>, rva: usize, size: usize) -> Vec<Range> {
    let (Some(count), Some(base)) = (reader.u64(rva), reader.u64(rva + 8)) else {
        return Vec::new();
    };
    let fits = size.saturating_sub(16) / 16;
    let mut offset = base as usize;
    let mut ranges = Vec::new();
    for i in 0..(count as usize).min(fits).min(MAX_RECORDS) {
        let at = rva + 16 + i * 16;
        let (Some(addr), Some(len)) = (reader.u64(at), reader.u64(at + 8)) else {
            break;
        };
        let len = len as usize;
        // Data past the end of the file is a dump cut short: keep what is
        // there.
        let present = len.min(reader.0.len().saturating_sub(offset));
        ranges.push(Range {
            addr,
            offset,
            len: present,
        });
        offset = offset.saturating_add(len);
    }
    ranges
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn u32(&self, at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(
            self.0.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    }

    fn u64(&self, at: usize) -> Option<u64> {
        Some(u64::from_le_bytes(
            self.0.get(at..at.checked_add(8)?)?.try_into().ok()?,
        ))
    }

    /// A `MINIDUMP_STRING`: a byte length, then UTF-16LE.
    fn string(&self, at: usize) -> Option<String> {
        let len = self.u32(at)? as usize;
        let data = self.0.get(at + 4..(at + 4).checked_add(len)?)?;
        let units: Vec<u16> = data
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cut_short_or_lying_minidump_reads_without_a_panic() {
        assert!(Minidump::parse(b"MDMP").is_err(), "no stream directory");
        // One stream of each kind, every count claiming the maximum and every
        // location pointing past the end.
        let mut b = vec![0u8; 32 + 36 + 16];
        b[0..4].copy_from_slice(SIGNATURE);
        b[8..12].copy_from_slice(&3u32.to_le_bytes());
        b[12..16].copy_from_slice(&32u32.to_le_bytes());
        for (i, kind) in [MODULE_LIST_STREAM, MEMORY_LIST_STREAM, MEMORY64_LIST_STREAM]
            .into_iter()
            .enumerate()
        {
            let at = 32 + 12 * i;
            b[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            b[at + 4..at + 8].copy_from_slice(&u32::MAX.to_le_bytes());
            b[at + 8..at + 12].copy_from_slice(&68u32.to_le_bytes());
        }
        b[68..76].copy_from_slice(&u64::MAX.to_le_bytes());
        b[76..84].copy_from_slice(&u64::MAX.to_le_bytes());
        let dump = Minidump::parse(&b).expect("the directory reads");
        assert!(dump.go_modules().is_empty());
        let module = Module {
            base: u64::MAX - 0x1000,
            size: u64::MAX,
            name: String::new(),
        };
        assert!(dump.module_image(&module).len() as u64 <= MAX_IMAGE);
        assert!(dump.run_from(0x1000).is_none());
        let err = load(&b, &Select::default()).err().map(|e| e.to_string());
        assert!(err.is_some_and(|e| e.contains("holds a Go pclntab")));
    }
}

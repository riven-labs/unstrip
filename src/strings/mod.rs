//! Strings in a Go binary's read-only data, two ways.
//!
//! [`literals`] recovers the exact string literals the program uses, each
//! as `(address, length, bytes)` with the functions that use it. Go packs
//! literals end to end with no terminator, so their bounds come from the
//! code and data that pair a pointer with a length; see the `literals`
//! module for what counts as proof. This is what `--strings` prints.
//!
//! [`extract`] is the older walker: printable runs inside the read-only
//! sections (`.rodata` and `.noptrdata` on ELF, `__rodata` and
//! `__noptrdata` on Mach-O, `.rdata` on PE). A run often holds a dozen
//! literals glued together, but it needs no instruction scanner, so it
//! also works on 386. `--strings --strings-runs` prints it.
//!
//! Garble's default mode leaves literals alone (encrypting them is its
//! separate `-literals` mode), so both survive it.

mod literals;

use serde::Serialize;

use crate::gobin::{GoBinary, Section, SectionKind};

pub use literals::{literals, Dropped, Header, Literal, Literals, Origin, Site, Use};

/// One recovered printable run, anchored to its link-time VA so callers
/// can cross-reference into xrefs / disasm.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct GoString {
    /// Link-time VA where the run starts.
    pub addr: u64,
    /// Name of the section it was found in (`.rodata`, `__rodata`, etc.)
    /// preserved verbatim from the container.
    pub section: String,
    /// The printable run, UTF-8. Containing NUL bytes are the run
    /// boundaries; this never contains them.
    pub text: String,
}

/// Options controlling extraction. `Options::default()` returns runs
/// of length >= 8 with no substring filter, what `--strings --strings-runs`
/// prints with no other flag.
#[derive(Debug, Clone)]
pub struct Options {
    /// Minimum printable-run length. Below this, runs are dropped to
    /// cut down on noise from short type-metadata fragments.
    pub min_len: usize,
    /// Maximum number of runs to emit. `None` means "all".
    pub max: Option<usize>,
    /// Substring filter; runs that do not contain it are dropped.
    /// Consistent with --filter everywhere else in unstrip.
    pub filter: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            min_len: 8,
            max: None,
            filter: None,
        }
    }
}

/// Walk every read-only section in `bin` and emit every printable-ASCII
/// run that satisfies `opts`. Runs span NUL-terminated segments of the
/// section bytes; the addresses returned are link-time VAs.
///
/// Sections walked: every section classified as
/// [`SectionKind::ReadOnlyData`] or [`SectionKind::NoPtrData`], and on a
/// binary that keeps its read-only data in the text section (Windows builds
/// from Go 1.10 and older), the text section's bytes after the last
/// function. The pclntab and the code are excluded: the pclntab carries its
/// own string table (recovered by [`crate::pclntab`]) and code holds
/// instruction bytes that occasionally form printable runs but are not
/// literals.
pub fn extract(bin: &GoBinary, opts: &Options) -> Vec<GoString> {
    let mut out = Vec::new();
    let mut regions: Vec<Region> = bin
        .sections
        .iter()
        .filter(|s| matches!(s.kind, SectionKind::ReadOnlyData | SectionKind::NoPtrData))
        .map(Region::whole)
        .collect();
    regions.extend(read_only_in_text(bin));
    for region in &regions {
        for (addr, slice) in region.pieces(bin) {
            extract_runs(slice, addr, &region.section.name, opts, &mut out);
        }
        if let Some(cap) = opts.max {
            if out.len() >= cap {
                out.truncate(cap);
                return out;
            }
        }
    }
    out
}

/// A stretch of one section that holds read-only data.
#[derive(Debug, Clone)]
pub(crate) struct Region<'a> {
    pub(crate) section: &'a Section,
    /// `[start, end)` link-time addresses inside `section`.
    pub(crate) start: u64,
    pub(crate) end: u64,
}

impl<'a> Region<'a> {
    fn whole(section: &'a Section) -> Region<'a> {
        Region {
            section,
            start: section.addr,
            end: section.addr.saturating_add(section.file_size as u64),
        }
    }

    pub(crate) fn contains(&self, addr: u64, len: u64) -> bool {
        self.start <= addr && addr.saturating_add(len) <= self.end
    }

    /// The region's file-backed bytes with the address of their first byte,
    /// in up to two pieces: the pclntab, when it sits inside, is cut out.
    pub(crate) fn pieces(&self, bin: &'a GoBinary) -> Vec<(u64, &'a [u8])> {
        let (pclntab_start, pclntab_end) = pclntab_span(bin);
        let spans = if pclntab_start != 0 && self.start < pclntab_end && pclntab_start < self.end {
            vec![
                (self.start, pclntab_start.max(self.start)),
                (pclntab_end.min(self.end), self.end),
            ]
        } else {
            vec![(self.start, self.end)]
        };
        let mut out = Vec::new();
        for (lo, hi) in spans {
            if hi <= lo {
                continue;
            }
            let Some(start) = self.section.file_offset_of(lo) else {
                continue;
            };
            let section_end = self
                .section
                .file_offset
                .saturating_add(self.section.file_size)
                .min(bin.bytes.len());
            let end = start.saturating_add((hi - lo) as usize).min(section_end);
            if let Some(bytes) = bin.bytes.get(start..end) {
                out.push((lo, bytes));
            }
        }
        out
    }
}

/// `[start, end)` of the pclntab, cut at the end of the section it starts in.
/// A table found by scanning has no recorded size, and the size taken for it
/// can run on into the sections after it.
pub(crate) fn pclntab_span(bin: &GoBinary) -> (u64, u64) {
    let start = bin.pclntab_addr;
    let mut end = start.saturating_add(bin.pclntab_size as u64);
    if let Some(section) = bin.section_for_addr(start) {
        end = end.min(section.addr.saturating_add(section.file_size as u64));
    }
    (start, end)
}

/// The read-only data a binary keeps in its text section, after the code:
/// Windows builds from Go 1.10 and older have no `.rdata`, and the linker
/// writes the strings, the type data and the pclntab into `.text` behind
/// the last function. Recognized by the pclntab or the type data
/// (`moduledata.types`) lying in a text section. None on every other build.
pub(crate) fn read_only_in_text(bin: &GoBinary) -> Option<Region<'_>> {
    let text_holding = |addr: u64| {
        bin.section_for_addr(addr)
            .filter(|s| s.kind == SectionKind::Text)
    };
    let section = match text_holding(bin.pclntab_addr) {
        Some(s) => s,
        None => {
            let md = crate::moduledata::ModuleData::locate(bin).ok()?;
            text_holding(md.types)?
        }
    };
    let pcln = crate::pclntab::Pclntab::parse(bin).ok()?;
    let code_end = pcln
        .functions_with_offsets()
        .ok()?
        .iter()
        .map(|f| f.address.saturating_add(f.size))
        .filter(|&end| section.contains_addr(end.saturating_sub(1)))
        .max()?;
    let region = Region {
        section,
        start: code_end,
        end: section.addr.saturating_add(section.file_size as u64),
    };
    if region.end <= region.start {
        return None;
    }
    Some(region)
}

/// Scan one byte slice for printable-ASCII runs.
///
/// A run ends at the first non-printable byte (anything outside
/// 0x20..=0x7E except `\t`, `\n`, `\r` which are not included to keep
/// runs compact and grep-friendly). The substring filter applies after
/// the run is otherwise accepted, so a 200-char run containing the
/// needle is kept whole, not cut down to the matching span: the
/// surrounding text is part of the identification signal.
fn extract_runs(
    slice: &[u8],
    section_addr: u64,
    section_name: &str,
    opts: &Options,
    out: &mut Vec<GoString>,
) {
    let mut i = 0usize;
    while i < slice.len() {
        let b = slice[i];
        if !is_printable(b) {
            i += 1;
            continue;
        }
        let start = i;
        while i < slice.len() && is_printable(slice[i]) {
            i += 1;
        }
        let len = i - start;
        if len < opts.min_len {
            continue;
        }
        let bytes = &slice[start..i];
        // All bytes are ASCII printable, so str::from_utf8 cannot fail.
        let text = std::str::from_utf8(bytes).expect("ASCII printable is UTF-8");
        if let Some(needle) = &opts.filter {
            if !text.contains(needle.as_str()) {
                continue;
            }
        }
        out.push(GoString {
            addr: section_addr + (start as u64),
            section: section_name.to_string(),
            text: text.to_string(),
        });
        if let Some(cap) = opts.max {
            if out.len() >= cap {
                return;
            }
        }
    }
}

#[inline]
fn is_printable(b: u8) -> bool {
    // ASCII printable, no whitespace except space. Excluding \t \n \r
    // keeps runs single-line and easy to grep.
    (0x20..=0x7E).contains(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(min_len: usize) -> Options {
        Options {
            min_len,
            ..Options::default()
        }
    }

    #[test]
    fn extracts_runs_above_min_len() {
        let mut out = Vec::new();
        // "hello" \0 "world" \0 "ab" (too short) \0 "longerstring"
        let data = b"hello\x00world\x00ab\x00longerstring\x00";
        extract_runs(data, 0x1000, ".rodata", &opts(5), &mut out);
        let texts: Vec<&str> = out.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(texts, vec!["hello", "world", "longerstring"]);
        assert_eq!(out[0].addr, 0x1000);
        assert_eq!(out[1].addr, 0x1006);
        assert_eq!(out[2].addr, 0x100f);
    }

    #[test]
    fn drops_runs_below_min_len() {
        let mut out = Vec::new();
        extract_runs(b"abc\x00abcdefgh", 0, ".rodata", &opts(8), &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].text, "abcdefgh");
    }

    #[test]
    fn nonprintable_terminates_run() {
        // 0x01 is non-printable, should end the run after "abcd".
        let data = b"abcdefgh\x01ijklmnop";
        let mut out = Vec::new();
        extract_runs(data, 0, ".rodata", &opts(4), &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].text, "abcdefgh");
        assert_eq!(out[1].text, "ijklmnop");
    }

    #[test]
    fn newline_terminates_run() {
        // \n is excluded so runs stay single-line.
        let data = b"line one is here\nline two follows here";
        let mut out = Vec::new();
        extract_runs(data, 0, ".rodata", &opts(4), &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].text, "line one is here");
        assert_eq!(out[1].text, "line two follows here");
    }

    #[test]
    fn substring_filter_drops_non_matches() {
        let mut o = opts(4);
        o.filter = Some("usage".into());
        let data = b"random text here\x00usage: foo\x00more random\x00";
        let mut out = Vec::new();
        extract_runs(data, 0, ".rodata", &o, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].text, "usage: foo");
    }

    #[test]
    fn max_cap_truncates_output() {
        let mut o = opts(4);
        o.max = Some(2);
        let data = b"first\x00second\x00third\x00fourth\x00";
        let mut out = Vec::new();
        extract_runs(data, 0, ".rodata", &o, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].text, "first");
        assert_eq!(out[1].text, "second");
    }
}

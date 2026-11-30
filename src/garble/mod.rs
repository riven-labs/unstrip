//! Garble obfuscation detection from recovered function names.
//!
//! The `output::detect_garble` entry point answers a coarse "are any of the
//! three big garble signals (rewritten pclntab magic, missing buildVersion,
//! hashed-looking user names) tripped". This module is the finer-grained
//! pass: it ignores metadata entirely and looks only at the shape of the
//! USER-space function name distribution. Real Go binaries have a long-tail
//! mix of `pkg.Func` dotted names; garble rewrites the user packages into
//! short, uniform, Go-identifier-safe hashes (`_xUmF`, `KbZxz_a`). The
//! signals are:
//!
//!   H1 dotless ratio   share of user names without a package dot
//!   H2 uniform length  mean length in [3, 9] and stdev < 2.5
//!   H3 charset shape   short identifier with underscore-or-mixed-case
//!
//! H1 + H2 together fire the verdict; H3 only nudges confidence. Falls
//! back to "indeterminate" below a 50-function sample. See the README for
//! the rationale on the thresholds.
//!
//! `detect()` here is heuristic-only and metadata-free, so it is unit-
//! testable against synthetic Function lists. The richer combined report
//! (this plus magic and buildVersion signals) lives in
//! `crate::output::detect_garble` and gates the warning emitted from
//! `--info` and `--buildinfo`.

use crate::gobin::{GoBinary, SectionKind};
use crate::pclntab::Function;

/// Minimum number of user-space functions required before the heuristic
/// will commit to a verdict. Below this the result is always "indeterminate".
pub const MIN_SAMPLE: usize = 50;

/// Verdict shape from `detect()`. `is_garbled` only fires when there were
/// enough samples AND H1 + H2 both tripped; `confidence` is 0.0 when we
/// declined for lack of evidence.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct GarbleVerdict {
    pub is_garbled: bool,
    pub confidence: f32,
    pub evidence: Vec<String>,
}

/// Run the name-shape heuristic over the recovered function set. Pure
/// function of the names; no I/O. Returns `is_garbled = false` with
/// confidence 0.0 and an "insufficient sample" evidence line when fewer
/// than `MIN_SAMPLE` user-space names are present.
pub fn detect(functions: &[Function]) -> GarbleVerdict {
    let user: Vec<&str> = functions
        .iter()
        .map(|f| f.name.as_str())
        .filter(|n| is_user_space(n))
        .collect();

    if user.len() < MIN_SAMPLE {
        return GarbleVerdict {
            is_garbled: false,
            confidence: 0.0,
            evidence: vec![format!(
                "insufficient sample: {} user-space functions (need {})",
                user.len(),
                MIN_SAMPLE
            )],
        };
    }

    let total = user.len() as f32;
    let dotless: Vec<&str> = user.iter().copied().filter(|n| !n.contains('.')).collect();
    let dotless_ratio = dotless.len() as f32 / total;
    let h1 = dotless_ratio >= 0.50;

    let lens: Vec<f32> = dotless.iter().map(|n| n.len() as f32).collect();
    let (mean_len, stdev) = mean_stdev(&lens);
    let h2 = !dotless.is_empty() && (3.0..=9.0).contains(&mean_len) && stdev < 2.5;

    let short_hits = dotless
        .iter()
        .filter(|n| looks_like_garbled_identifier(n))
        .count();
    let short_ratio = if dotless.is_empty() {
        0.0
    } else {
        short_hits as f32 / dotless.len() as f32
    };
    let h3 = short_ratio >= 0.60;

    let mut evidence = Vec::new();
    evidence.push(format!(
        "dotless user-name ratio: {:.2} ({}/{})",
        dotless_ratio,
        dotless.len(),
        user.len()
    ));
    evidence.push(format!(
        "dotless name length: mean {:.2}, stdev {:.2}",
        mean_len, stdev
    ));
    evidence.push(format!(
        "short identifier ratio: {:.2} ({}/{})",
        short_ratio,
        short_hits,
        dotless.len().max(1)
    ));

    let mut is_garbled = false;
    let confidence: f32;
    if h1 && h2 {
        is_garbled = true;
        let mut c = 0.9_f32;
        if h3 {
            c += 0.05;
            evidence.push("charset signal (H3) present".into());
        }
        confidence = c;
    } else {
        confidence = (dotless_ratio * 0.5).clamp(0.0, 0.49);
        if !h1 {
            evidence.push("H1 dotless ratio below 0.50".into());
        }
        if !h2 {
            evidence.push("H2 uniform length signal absent".into());
        }
    }

    GarbleVerdict {
        is_garbled,
        confidence: confidence.min(1.0),
        evidence,
    }
}

/// True when the name belongs to user (main / first-party) space. We filter
/// out runtime, reflect, type metadata, special compiler symbols, and any
/// import-path-shaped name (slash or double-dot), so the remaining set is
/// the surface garble actually rewrites.
fn is_user_space(name: &str) -> bool {
    if name.starts_with("runtime.")
        || name.starts_with("reflect.")
        || name.starts_with("type:")
        || name.starts_with("type..")
        || name.starts_with("go:")
        || name.starts_with("go.")
        || name.starts_with("gcWriteBarrier")
        || name.starts_with("$f64.")
        || name.starts_with("$f32.")
    {
        return false;
    }
    if name.contains('/') || name.contains("..") {
        return false;
    }
    true
}

/// Garble's hashed identifiers are Go-identifier-safe, short, and either
/// carry a leading underscore or mix case. Real short symbols (asm stubs,
/// closures) don't cluster on that pattern.
fn looks_like_garbled_identifier(name: &str) -> bool {
    let len = name.len();
    if !(3..=9).contains(&len) {
        return false;
    }
    let mut chars = name.chars();
    let first = match chars.next() {
        Some(c) => c,
        None => return false,
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    let body_ok = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !body_ok {
        return false;
    }
    let has_underscore = name.contains('_');
    let has_lower = name.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = name.chars().any(|c| c.is_ascii_uppercase());
    has_underscore || (has_lower && has_upper)
}

// ---------------------------------------------------------------------------
//
// Unified garble assessment.
//
// `detect()` above is the name-shape detector and runs metadata-free for
// unit testability. `crate::output::detect_garble` is the structural
// detector (pclntab magic + buildVersion + name hashing). On obfuscated
// binaries the two can legitimately disagree: garble's default mode
// keeps method names intact (so dotted `pkg.Method` symbols survive in
// many user packages and the dotless-ratio statistic stays low), even
// though pclntab magic and buildVersion are clearly rewritten.
//
// Surfacing two separate "is_garbled" verdicts on the same binary made
// the tool look like it was contradicting itself in two adjacent
// invocations (`--info` vs `--detect-garble`). [`assess`] is the
// reconciliation: one verdict, one confidence, plus a structured
// breakdown of every individual signal's vote so the operator can audit
// why we landed where we did.
//
// Verdict precedence (intentional, not weighted-vote):
//   1. A pclntab magic no Go release has used, with at least one other
//      signal, is garbled at confidence 1.0. The magic alone is
//      indeterminate: a corrupted byte or a new Go release trips it too.
//   2. Without the magic, all three of {buildVersion, hashed-names
//      structural ratio, name-shape verdict} fire garbled at 0.75. Two of
//      them are indeterminate, since each trips on some clean binaries.
//   3. Below that, clean, or indeterminate when too few signals could be
//      evaluated.
//
// Indeterminate exists because zero-sample, runtime-only inputs and
// otherwise-clean binaries should not be force-classified.

/// Vote of a single underlying heuristic.
#[derive(Debug, Clone, serde::Serialize)]
#[non_exhaustive]
pub struct Signal {
    /// Stable identifier for grep/CI gating (e.g. `pclntab.magic`,
    /// `runtime.build_version`, `names.hashed_ratio`,
    /// `names.shape_heuristic`).
    pub id: &'static str,
    /// Did this signal fire?
    pub fired: bool,
    /// One-sentence justification of why it did or didn't fire.
    pub detail: String,
}

/// The fused verdict surfaced by `--detect-garble` and the warning block
/// in `--info` / `--buildinfo`. One answer, one confidence, structured
/// per-signal evidence.
#[derive(Debug, Clone, serde::Serialize)]
#[non_exhaustive]
pub struct GarbleAssessment {
    /// Three-state verdict: `Garbled`, `Clean`, or `Indeterminate`. Use
    /// this for routing; use the [`GarbleAssessment::exit_code`] helper
    /// for CI gating.
    pub verdict: Verdict,
    /// Combined confidence in `[0.0, 1.0]`. 1.0 when the magic signal
    /// fires with another one; lower when the verdict rests on the
    /// weaker signals alone.
    pub confidence: f32,
    /// Every signal we evaluated, in stable order. Lets CI gate on a
    /// specific signal id rather than the fused verdict.
    pub signals: Vec<Signal>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Verdict {
    Garbled,
    Clean,
    Indeterminate,
}

impl GarbleAssessment {
    /// Exit code for `--detect-garble`:
    ///   0 = clean, 1 = garbled, 2 = indeterminate. CI scripts gate on
    /// these and the values are part of the public contract. The CLI exits 3
    /// when it cannot read the binary at all.
    pub fn exit_code(&self) -> i32 {
        match self.verdict {
            Verdict::Clean => 0,
            Verdict::Garbled => 1,
            Verdict::Indeterminate => 2,
        }
    }

    /// `true` when the fused verdict is `Garbled`. Convenience for
    /// callers that don't care about the indeterminate case.
    pub fn is_garbled(&self) -> bool {
        matches!(self.verdict, Verdict::Garbled)
    }
}

/// Fuse the structural garble report with the name-shape heuristic into
/// a single authoritative verdict. Both `--detect-garble` and the
/// garble warning block in `--info` / `--buildinfo` route through this
/// function so they always agree byte-for-byte on the verdict and the
/// per-signal evidence.
pub fn assess(
    functions: &[Function],
    go_version: Option<&str>,
    magic_is_official: bool,
) -> GarbleAssessment {
    let structural = crate::output::detect_garble(functions, go_version, magic_is_official);
    let shape = detect(functions);

    let mut signals = Vec::with_capacity(4);
    signals.push(Signal {
        id: "pclntab.magic",
        fired: structural.magic_rewritten,
        detail: if structural.magic_rewritten {
            "pclntab magic is not 0xfffffff1 / 0xfffffff0 (garble rewrites it)".into()
        } else {
            "pclntab magic matches an official Go release".into()
        },
    });
    signals.push(Signal {
        id: "runtime.build_version",
        fired: structural.version_overwritten,
        detail: if structural.version_overwritten {
            "runtime.buildVersion missing or non-standard (garble overwrites it)".into()
        } else {
            "runtime.buildVersion looks like a real Go release".into()
        },
    });
    let names_ratio_fired = structural
        .hashed_names
        .map(|(h, t)| t > 0 && (h * 5) > (t * 2))
        .unwrap_or(false);
    signals.push(Signal {
        id: "names.hashed_ratio",
        fired: names_ratio_fired,
        detail: match structural.hashed_names {
            Some((h, t)) => {
                format!("{h}/{t} user-package function names look hashed (threshold > 40%)")
            }
            None => "fewer than 20 user-space functions to evaluate".into(),
        },
    });
    signals.push(Signal {
        id: "names.shape_heuristic",
        fired: shape.is_garbled,
        detail: if shape.evidence.is_empty() {
            format!(
                "dotless-name shape heuristic (confidence {:.2})",
                shape.confidence
            )
        } else {
            // Pull the first two evidence lines — they are the
            // ratio and length numbers the heuristic actually voted
            // on.
            let mut joined = shape
                .evidence
                .iter()
                .take(2)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ");
            joined.push_str(&format!(
                "; H1+H2 verdict: {} (confidence {:.2})",
                shape.is_garbled, shape.confidence
            ));
            joined
        },
    });

    // The magic is the strongest signal, but not conclusive alone: one
    // corrupted byte, or a Go release that changes the magic as 1.16, 1.18
    // and 1.20 did, trips it on a clean binary. garble also overwrites the
    // build version and hashes the names, so with one of those it is
    // garbled; with neither (a real release in the build info, names that
    // read) the answer is indeterminate.
    let others =
        signals.iter().filter(|s| s.fired).count() - usize::from(structural.magic_rewritten);
    if structural.magic_rewritten {
        let (verdict, confidence) = match others {
            0 => (Verdict::Indeterminate, 0.0),
            _ => (Verdict::Garbled, 1.0),
        };
        return GarbleAssessment {
            verdict,
            confidence,
            signals,
        };
    }

    let fired = others;
    let evaluable = signals
        .iter()
        .filter(|s| {
            // names.hashed_ratio with `None` evidence means we did not
            // evaluate it; don't count it against indeterminacy. All
            // other signals are always evaluable.
            !(s.id == "names.hashed_ratio" && s.detail.starts_with("fewer than 20"))
        })
        .count();

    // Without the magic, the build version and the two name signals are
    // weak: a Go 1.8 build or a program with short names trips one or two
    // of them. All three make it garbled, two make it indeterminate.
    if fired >= 3 {
        GarbleAssessment {
            verdict: Verdict::Garbled,
            confidence: 0.75,
            signals,
        }
    } else if fired == 2 || evaluable < 2 {
        GarbleAssessment {
            verdict: Verdict::Indeterminate,
            confidence: 0.0,
            signals,
        }
    } else {
        GarbleAssessment {
            verdict: Verdict::Clean,
            confidence: 1.0 - (fired as f32) * 0.2,
            signals,
        }
    }
}

fn mean_stdev(xs: &[f32]) -> (f32, f32) {
    if xs.is_empty() {
        return (0.0, 0.0);
    }
    let n = xs.len() as f32;
    let mean = xs.iter().sum::<f32>() / n;
    let var = xs.iter().map(|x| (x - mean).powi(2)).sum::<f32>() / n;
    (mean, var.sqrt())
}

/// An obfuscated-to-original name dictionary recovered from a garble binary.
///
/// To keep `reflect` working, garble embeds a table mapping every obfuscated
/// reflected name back to its original, and patches the runtime name reader to
/// translate on the fly. The table is a `[]string` of `[obf, orig, obf, orig,
/// ...]` injected into the main package; even though `-s -w` strips its symbol,
/// the backing array is a run of Go string headers in a data section and the
/// keys are sorted, which is enough to find and parse it. This is the highest
/// value artifact on a garbled binary: it recovers type, field, and method
/// names that are otherwise only present as hashes.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ReflectNames {
    obf_to_orig: std::collections::HashMap<String, String>,
}

impl ReflectNames {
    pub fn len(&self) -> usize {
        self.obf_to_orig.len()
    }

    pub fn is_empty(&self) -> bool {
        self.obf_to_orig.is_empty()
    }

    /// Original name for one obfuscated token, if known.
    pub fn translate(&self, obf: &str) -> Option<&str> {
        self.obf_to_orig.get(obf).map(String::as_str)
    }

    /// Pairs in arbitrary order, for dumping the dictionary.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.obf_to_orig
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Relabel every function name in place.
    pub fn relabel_functions(&self, functions: &mut [Function]) {
        for f in functions {
            f.name = self.relabel(&f.name);
        }
    }

    /// Relabel type names and, for structs, their field names in place.
    pub fn relabel_types(&self, types: &mut [crate::types::Type]) {
        for t in types {
            t.name = self.relabel(&t.name);
            if let crate::types::KindData::Struct { fields } = &mut t.kind_data {
                for field in fields {
                    field.name = self.relabel(&field.name);
                }
            }
        }
    }

    /// Relabel the interface, concrete, and method names of each itab in place.
    pub fn relabel_itabs(&self, itabs: &mut [crate::itabs::Itab]) {
        for it in itabs {
            it.interface_name = self.relabel(&it.interface_name);
            it.concrete_name = self.relabel(&it.concrete_name);
            for m in &mut it.methods {
                m.interface_method = self.relabel(&m.interface_method);
            }
        }
    }

    /// Rewrite a qualified name, replacing each obfuscated identifier token with
    /// its original where the dictionary knows it. Tokens are the maximal
    /// `[A-Za-z0-9_]` runs, so the separators in `*pkg.Type.Method` survive and
    /// only the hashed parts change.
    pub fn relabel(&self, name: &str) -> String {
        let mut out = String::with_capacity(name.len());
        let mut tok = String::new();
        let flush = |tok: &mut String, out: &mut String| {
            if !tok.is_empty() {
                match self.obf_to_orig.get(tok.as_str()) {
                    Some(orig) => out.push_str(orig),
                    None => out.push_str(tok),
                }
                tok.clear();
            }
        };
        for ch in name.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                tok.push(ch);
            } else {
                flush(&mut tok, &mut out);
                out.push(ch);
            }
        }
        flush(&mut tok, &mut out);
        out
    }
}

/// The most pairs a name table is read with. garble's own benchmark sizes a
/// large program's table at two thousand names.
const MAX_NAME_PAIRS: u64 = 1 << 20;

/// Recover garble's obfuscated-to-original reflected-name dictionary, if the
/// binary carries one. Returns None on a non-garbled binary (no such table) or
/// when the table can't be located.
///
/// garble injects the table into the main package as
/// `var _originalNamePairs = []string{obf, orig, ...}`, so the binary holds
/// a slice header `{ptr, len, cap}` in data with `len == cap`, an even
/// count, pointing at the string headers. A table is accepted on its
/// structure, whatever its size: the slice header, every key a name garble's
/// hash makes (6 to 12 characters of its base64 alphabet, not starting with a
/// digit, exported exactly when the original is), the keys strictly
/// ascending, and a pclntab magic no Go release has used, which garble always
/// writes. garble v0.18 no longer hashes the reflect internals, so a small
/// program's table holds only a few pairs.
pub fn recover_reflect_names(bin: &GoBinary) -> Option<ReflectNames> {
    let ps = bin.pointer_size();
    if !matches!(ps, 4 | 8) {
        return None;
    }
    let magic_is_official = crate::pclntab::Pclntab::parse(bin)
        .map(|p| p.magic_is_official())
        .unwrap_or(true);
    if magic_is_official {
        return None;
    }
    let word = |b: &[u8]| -> u64 {
        let mut v = 0u64;
        for k in 0..ps {
            let byte = if bin.little_endian {
                b[k]
            } else {
                b[ps - 1 - k]
            };
            v |= (byte as u64) << (8 * k);
        }
        v
    };
    let in_data = |addr: u64| {
        bin.section_for_addr(addr).is_some_and(|s| {
            matches!(
                s.kind,
                SectionKind::Data | SectionKind::NoPtrData | SectionKind::ReadOnlyData
            )
        })
    };
    let mut best: Option<ReflectNames> = None;
    for section in &bin.sections {
        // The slice header is a pointer-holding global: writable data.
        if !matches!(section.kind, SectionKind::Data | SectionKind::NoPtrData) {
            continue;
        }
        let start = section.file_offset.min(bin.bytes.len());
        let end = section
            .file_offset
            .saturating_add(section.file_size)
            .min(bin.bytes.len());
        let bytes = &bin.bytes[start..end];
        let mut off = 0;
        while off + 3 * ps <= bytes.len() {
            let len = word(&bytes[off + ps..]);
            let cap = word(&bytes[off + 2 * ps..]);
            let shaped = len == cap && len >= 2 && len % 2 == 0 && len / 2 <= MAX_NAME_PAIRS;
            if shaped {
                let ptr = word(&bytes[off..]);
                if in_data(ptr) {
                    if let Some(names) = table_at(bin, ptr, len / 2, &word) {
                        if best.as_ref().is_none_or(|b| names.len() > b.len()) {
                            best = Some(names);
                        }
                    }
                }
            }
            off += ps;
        }
    }
    best
}

/// The name table of `n_pairs` pairs whose string headers start at `addr`,
/// when every pair has the shape garble writes.
fn table_at(
    bin: &GoBinary,
    addr: u64,
    n_pairs: u64,
    word: &dyn Fn(&[u8]) -> u64,
) -> Option<ReflectNames> {
    let ps = bin.pointer_size();
    let headers = bin.read_at_addr(addr, usize::try_from(n_pairs).ok()? * 4 * ps)?;
    let string_at = |i: usize| -> Option<&str> {
        let at = i * 2 * ps;
        let ptr = word(&headers[at..]);
        let len = word(&headers[at + ps..]);
        if len == 0 || len > 256 {
            return None;
        }
        let bytes = bin.read_at_addr(ptr, len as usize)?;
        if !bytes.iter().all(|&b| b.is_ascii_graphic() || b == b' ') {
            return None;
        }
        std::str::from_utf8(bytes).ok()
    };
    let mut obf_to_orig = std::collections::HashMap::new();
    let mut prev: Option<&str> = None;
    for i in 0..n_pairs as usize {
        let key = string_at(2 * i)?;
        let orig = string_at(2 * i + 1)?;
        if !is_garble_hash(key) || key == orig || prev.is_some_and(|p| p >= key) {
            return None;
        }
        if is_go_identifier(orig) && is_exported(key) != is_exported(orig) {
            return None;
        }
        prev = Some(key);
        obf_to_orig.insert(key.to_string(), orig.to_string());
    }
    Some(ReflectNames { obf_to_orig })
}

/// A name garble's hash makes: 6 to 12 characters of URL-safe base64 with
/// `-` turned into `a`, so `[A-Za-z0-9_]`, and never a leading digit.
fn is_garble_hash(s: &str) -> bool {
    (6..=12).contains(&s.len())
        && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_go_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_exported(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn func(name: &str) -> Function {
        Function {
            address: 0,
            name: name.to_string(),
            file: None,
            start_line: None,
            size: None,
        }
    }

    fn synthetic_normal(n: usize) -> Vec<Function> {
        // A spread of dotted user names plus the usual runtime padding.
        // Lengths and shapes vary so the variance check stays high.
        let mut out = Vec::new();
        for i in 0..n {
            out.push(func(&format!("main.handleRequest{i}")));
            out.push(func(&format!("github.com/acme/proj/api.Server{i}.Serve")));
            out.push(func(&format!("runtime.gcMark{i}")));
        }
        out
    }

    fn synthetic_garbled(n: usize) -> Vec<Function> {
        // Garble-shaped hashes: short, identifier-safe, no dots, mixed
        // case or underscored, uniform length.
        let samples = [
            "_xUmF", "KbZxz_a", "_qq3w", "Vn4Hp", "_aA1bC", "kkLmN", "_z0pQr", "Ww8eR_", "_b3LpQ",
            "Tt9_kX",
        ];
        let mut out = Vec::new();
        for i in 0..n {
            out.push(func(samples[i % samples.len()]));
        }
        // Garble still leaves runtime alone; include some so the filter
        // path is exercised.
        for i in 0..20 {
            out.push(func(&format!("runtime.gcMark{i}")));
        }
        out
    }

    #[test]
    fn declines_below_sample_threshold() {
        let funcs = synthetic_normal(5);
        let v = detect(&funcs);
        assert!(!v.is_garbled);
        assert_eq!(v.confidence, 0.0);
        assert!(v.evidence.iter().any(|e| e.contains("insufficient sample")));
    }

    #[test]
    fn normal_binary_does_not_trip() {
        let funcs = synthetic_normal(60);
        let v = detect(&funcs);
        assert!(!v.is_garbled, "verdict: {v:?}");
        assert!(v.confidence < 0.5, "confidence: {v:?}");
    }

    #[test]
    fn garbled_binary_trips_with_high_confidence() {
        let funcs = synthetic_garbled(80);
        let v = detect(&funcs);
        assert!(v.is_garbled, "verdict: {v:?}");
        assert!(v.confidence >= 0.9, "confidence: {v:?}");
        assert!(v.evidence.iter().any(|e| e.contains("dotless")));
    }

    #[test]
    fn runtime_only_is_insufficient_sample() {
        // 100 runtime names should all get filtered out, leaving zero
        // user-space samples.
        let funcs: Vec<Function> = (0..100)
            .map(|i| func(&format!("runtime.gcMark{i}")))
            .collect();
        let v = detect(&funcs);
        assert!(!v.is_garbled);
        assert!(v.evidence[0].contains("insufficient sample"));
    }

    #[test]
    fn import_paths_are_filtered_from_user_space() {
        // Names with slashes (vendor / module paths) are not user-space for
        // the purposes of this heuristic.
        assert!(!is_user_space("github.com/foo/bar.Baz"));
        assert!(!is_user_space("type:.eq.[3]int"));
        assert!(is_user_space("main.run"));
        assert!(is_user_space("_xUmF"));
    }

    #[test]
    fn charset_check_rejects_plain_lowercase_words() {
        assert!(!looks_like_garbled_identifier("hello"));
        assert!(!looks_like_garbled_identifier("server"));
        assert!(looks_like_garbled_identifier("_xUmF"));
        assert!(looks_like_garbled_identifier("KbZxz_a"));
    }

    // ---- assess() unification tests --------------------------------
    //
    // The point of `assess` is that `--detect-garble` and the warning
    // in `--info` / `--buildinfo` never disagree on the same input.
    // These tests pin the precedence the implementation depends on:
    // the magic needs one other signal; without it, all three others.

    #[test]
    fn assess_magic_alone_is_indeterminate() {
        // An unknown pclntab magic on a binary whose build info names a real
        // release and whose names read: one corrupted byte, or a Go release
        // with a new magic. Not garbled, not clean either.
        let funcs = synthetic_normal(60);
        let a = assess(&funcs, Some("go1.26.8"), /* magic_is_official */ false);
        assert_eq!(a.verdict, Verdict::Indeterminate, "{a:?}");
        assert_eq!(a.exit_code(), 2);
        let magic = a.signals.iter().find(|s| s.id == "pclntab.magic").unwrap();
        assert!(magic.fired, "magic signal must have fired");
    }

    #[test]
    fn assess_magic_with_an_overwritten_version_is_garbled() {
        let funcs = synthetic_normal(60);
        let a = assess(&funcs, None, false);
        assert_eq!(a.verdict, Verdict::Garbled);
        assert_eq!(a.confidence, 1.0);
        assert_eq!(a.exit_code(), 1);
    }

    #[test]
    fn two_weak_signals_are_indeterminate_not_garbled() {
        // No version and hashed-looking dotted names: two of the three weak
        // signals, with an official magic.
        let funcs: Vec<Function> = (0..60).map(|i| func(&format!("Hx7m{i}.Run"))).collect();
        let a = assess(&funcs, None, true);
        let fired: Vec<&str> = a.signals.iter().filter(|s| s.fired).map(|s| s.id).collect();
        assert_eq!(fired, ["runtime.build_version", "names.hashed_ratio"]);
        assert_eq!(a.verdict, Verdict::Indeterminate, "{a:?}");
    }

    #[test]
    fn initial_releases_are_real_versions() {
        for version in [
            "go1.8",
            "go1.9",
            "go1.22",
            "go1.22.3",
            "go1.21.0 X:nocoverageredesign",
        ] {
            let report = crate::output::detect_garble(&[], Some(version), true);
            assert!(!report.version_overwritten, "{version} is a real release");
        }
        for version in ["unknown", "go1.", "devel +abc"] {
            let report = crate::output::detect_garble(&[], Some(version), true);
            assert!(report.version_overwritten, "{version} is not a release");
        }
    }

    #[test]
    fn short_standard_names_do_not_look_hashed() {
        let names = [
            "main.main",
            "fmt.Println",
            "os.Exit",
            "main.run",
            "sort.Sort",
        ];
        let funcs: Vec<Function> = names.iter().cycle().take(40).map(|n| func(n)).collect();
        let report = crate::output::detect_garble(&funcs, Some("go1.22.12"), true);
        assert_eq!(report.hashed_names, Some((0, 40)));
    }

    #[test]
    fn assess_clean_binary_is_clean() {
        let funcs = synthetic_normal(60);
        let a = assess(&funcs, Some("go1.22.2"), true);
        assert_eq!(a.verdict, Verdict::Clean);
        assert_eq!(a.exit_code(), 0);
    }

    #[test]
    fn assess_majority_of_evaluable_signals_fires() {
        // No magic rewrite, but version is overwritten AND the
        // name-shape heuristic fires AND most user names look hashed.
        // All three weak signals fire, which is enough without the magic.
        let funcs = synthetic_garbled(80);
        let a = assess(&funcs, None, true);
        assert_eq!(a.verdict, Verdict::Garbled);
        assert!(a.confidence >= 0.75);
        assert_eq!(a.exit_code(), 1);
    }

    #[test]
    fn assess_signal_count_matches_emitted_signals() {
        // Stable contract for CI gating: callers grep on signal ids.
        // Adding or removing a signal here is a public-API change.
        let funcs = synthetic_normal(60);
        let a = assess(&funcs, Some("go1.22.2"), true);
        let ids: Vec<&str> = a.signals.iter().map(|s| s.id).collect();
        assert_eq!(
            ids,
            vec![
                "pclntab.magic",
                "runtime.build_version",
                "names.hashed_ratio",
                "names.shape_heuristic",
            ]
        );
    }

    #[test]
    fn assess_resolves_field_test_self_contradiction() {
        // Regression test for the field-test pain point. On the actual
        // garbled shfmt sample `--info` reported "likely garbled" with
        // three structural reasons while `--detect-garble` reported
        // `is_garbled: false, confidence: 0.01` because the name-shape
        // statistic alone disagreed. assess() must collapse these to
        // one Garbled verdict no matter which signals the caller asks
        // about. Simulated by: magic rewritten, build version wiped,
        // user names still mostly dotted (name-shape heuristic clean).
        let mut funcs = Vec::new();
        for i in 0..120 {
            // Garble default keeps method names visible, so the
            // package-half is hashed but a dot survives in the symbol.
            // Name-shape's dotless-ratio statistic stays low here.
            funcs.push(func(&format!("Hx7m{}.Method", i)));
        }
        let a = assess(&funcs, None, /* magic_is_official */ false);
        assert_eq!(
            a.verdict,
            Verdict::Garbled,
            "structural magic rewrite must dominate even when name-shape disagrees"
        );
        // The name-shape detector ran but voted clean; that's a
        // signal we surface in the breakdown, not a contradiction the
        // operator sees.
        let shape = a
            .signals
            .iter()
            .find(|s| s.id == "names.shape_heuristic")
            .unwrap();
        assert!(
            !shape.fired,
            "name-shape signal must not fire on dotted obfuscated names"
        );
    }
}

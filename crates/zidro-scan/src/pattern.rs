//! Byte patterns ("array of bytes", AOB) with wildcards, e.g.
//! `48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ??`, and the scan for them.
//!
//! A pattern byte is two hex digits, `??` (or `?`) for any byte, or a half
//! wildcard like `4?` or `?8`. The scan looks for the longest run of fixed
//! bytes with `memchr::memmem` and only then checks the rest, so wildcards
//! cost almost nothing.
//!
//! [`Pattern::text`] builds a pattern from a string, UTF-8 or UTF-16, and
//! optionally ignoring the case of ASCII letters.

use std::fmt;

use rayon::prelude::*;
use zidro_core::{ProcessHandle, Region};

use crate::{Progress, RegionFilter, ScanError};

/// Memory is read in chunks of this size, overlapping by the pattern length.
const CHUNK: u64 = 2 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    bytes: Vec<u8>,
    /// Bits that must match; 0x00 is `??`, 0xF0 is `4?`, 0xDF an ASCII
    /// letter in either case.
    masks: Vec<u8>,
    anchor: Anchor,
}

/// Where a scan looks first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Anchor {
    /// Start and length of the longest run of fully fixed bytes.
    Run(usize, usize),
    /// A letter of a case-insensitive text, at this offset, in both cases.
    Either(usize, u8, u8),
    /// No fixed byte to look for: every offset is checked.
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PatternError {
    #[error("the pattern is empty")]
    Empty,
    #[error("\"{0}\" is not a pattern byte; use two hex digits, ?? or something like 4?")]
    BadByte(String),
    #[error("the pattern needs at least one byte without wildcards")]
    AllWildcards,
}

impl Pattern {
    pub fn parse(text: &str) -> Result<Pattern, PatternError> {
        let mut bytes = Vec::new();
        let mut masks = Vec::new();
        for word in text.split_whitespace() {
            // "488B05" without spaces is fine too.
            let tokens: Vec<&str> = if word.len() > 2 && !word.contains('?') {
                (0..word.len()).step_by(2).map(|i| word.get(i..i + 2).unwrap_or(&word[i..])).collect()
            } else {
                vec![word]
            };
            for t in tokens {
                let (b, m) = parse_byte(t).ok_or_else(|| PatternError::BadByte(t.to_owned()))?;
                bytes.push(b);
                masks.push(m);
            }
        }
        Pattern::from_parts(bytes, masks)
    }

    /// A pattern from bytes, `None` standing for a wildcard.
    pub fn from_bytes(bytes: &[Option<u8>]) -> Result<Pattern, PatternError> {
        Pattern::from_parts(
            bytes.iter().map(|b| b.unwrap_or(0)).collect(),
            bytes.iter().map(|b| if b.is_some() { 0xFF } else { 0 }).collect(),
        )
    }

    /// The pattern for `text`, as UTF-8 or UTF-16 (little endian). Without
    /// `case_sensitive`, ASCII letters match in either case.
    pub fn text(text: &str, utf16: bool, case_sensitive: bool) -> Result<Pattern, PatternError> {
        let bytes: Vec<u8> =
            if utf16 { text.encode_utf16().flat_map(u16::to_le_bytes).collect() } else { text.as_bytes().to_vec() };
        let unit = if utf16 { 2 } else { 1 };
        let mut masks = vec![0xFF; bytes.len()];
        let mut bytes = bytes;
        if !case_sensitive {
            for i in (0..bytes.len()).step_by(unit) {
                let is_ascii = unit == 1 || bytes[i + 1] == 0;
                if is_ascii && bytes[i].is_ascii_alphabetic() {
                    bytes[i] = bytes[i].to_ascii_uppercase();
                    masks[i] = 0xDF;
                }
            }
        }
        Pattern::from_parts(bytes, masks)
    }

    /// A pattern with per-bit masks, which may have no fully fixed byte
    /// (a bit pattern). Finding it then checks every offset.
    pub fn masked(bytes: Vec<u8>, masks: Vec<u8>) -> Result<Pattern, PatternError> {
        match Pattern::from_parts(bytes.clone(), masks.clone()) {
            Err(PatternError::AllWildcards) if masks.iter().any(|&m| m != 0) => {
                Ok(Pattern { bytes, masks, anchor: Anchor::None })
            }
            r => r,
        }
    }

    fn from_parts(bytes: Vec<u8>, masks: Vec<u8>) -> Result<Pattern, PatternError> {
        if bytes.is_empty() {
            return Err(PatternError::Empty);
        }
        let mut best = (0, 0);
        let mut i = 0;
        while i < masks.len() {
            if masks[i] != 0xFF {
                i += 1;
                continue;
            }
            let start = i;
            while i < masks.len() && masks[i] == 0xFF {
                i += 1;
            }
            if i - start > best.1 {
                best = (start, i - start);
            }
        }
        // A run of one byte (often the 00 of UTF-16) finds too much; a letter is better.
        let letter = masks.iter().position(|&m| m == 0xDF);
        let anchor = match (best, letter) {
            ((start, len), _) if len >= 2 => Anchor::Run(start, len),
            (_, Some(i)) => Anchor::Either(i, bytes[i], bytes[i] | 0x20),
            ((start, 1), None) => Anchor::Run(start, 1),
            _ => return Err(PatternError::AllWildcards),
        };
        Ok(Pattern { bytes, masks, anchor })
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn matches(&self, data: &[u8]) -> bool {
        data.len() >= self.len() && self.bytes.iter().zip(&self.masks).zip(data).all(|((b, m), d)| d & m == b & m)
    }

    /// Offsets of every match in `data`, ascending.
    pub fn find_all(&self, data: &[u8]) -> Vec<usize> {
        let check = |i: usize, off: usize| i.checked_sub(off).filter(|&start| self.matches(&data[start..]));
        match self.anchor {
            Anchor::Run(off, len) => {
                let finder = memchr::memmem::Finder::new(&self.bytes[off..off + len]);
                finder.find_iter(data).filter_map(|i| check(i, off)).collect()
            }
            Anchor::Either(off, a, b) => memchr::memchr2_iter(a, b, data).filter_map(|i| check(i, off)).collect(),
            Anchor::None => (0..data.len()).filter(|&i| self.matches(&data[i..])).collect(),
        }
    }
}

fn parse_byte(t: &str) -> Option<(u8, u8)> {
    let c: Vec<char> = t.chars().collect();
    let nibble = |c: char| if c == '?' { Some((0, 0)) } else { c.to_digit(16).map(|d| (d as u8, 0xF)) };
    match c.as_slice() {
        ['?'] => Some((0, 0)),
        [h, l] => {
            let (hv, hm) = nibble(*h)?;
            let (lv, lm) = nibble(*l)?;
            Some((hv << 4 | lv, hm << 4 | lm))
        }
        _ => None,
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (b, m)) in self.bytes.iter().zip(&self.masks).enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            let hi = if m & 0xF0 == 0 { '?' } else { char::from_digit((b >> 4) as u32, 16).unwrap() };
            let lo = if m & 0x0F == 0 { '?' } else { char::from_digit((b & 0xF) as u32, 16).unwrap() };
            write!(f, "{}{}", hi.to_ascii_uppercase(), lo.to_ascii_uppercase())?;
        }
        Ok(())
    }
}

/// What a pattern scan found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PatternHits {
    /// Ascending; at most the limit asked for.
    pub addresses: Vec<u64>,
    /// True if there were more matches than the limit.
    pub truncated: bool,
    pub bytes_read: u64,
}

/// Scans the regions `filter` accepts for `pattern`. `limit` 0 means no limit.
pub fn scan_pattern(
    handle: &dyn ProcessHandle,
    regions: &[Region],
    pattern: &Pattern,
    filter: &RegionFilter,
    limit: usize,
    progress: &Progress,
) -> Result<PatternHits, ScanError> {
    let overlap = pattern.len() as u64 - 1;
    let mut jobs = Vec::new();
    for r in regions.iter().filter(|r| filter.accepts(r)) {
        let (mut start, mut end) = (r.base, r.end());
        if let Some((lo, hi)) = filter.range {
            start = start.max(lo);
            end = end.min(hi);
        }
        while start < end {
            let len = CHUNK.min(end - start);
            // Read a little past the chunk so matches across the boundary are found once.
            jobs.push((start, len, (len + overlap).min(end - start)));
            start += len;
        }
    }
    progress.set_total(jobs.iter().map(|j| j.1).sum());
    let found: Vec<(Vec<u64>, u64)> = jobs
        .par_iter()
        .map(|&(start, len, read_len)| {
            if progress.cancelled() {
                return (Vec::new(), 0);
            }
            let mut buf = vec![0u8; read_len as usize];
            let n = handle.read(start, &mut buf).unwrap_or(0);
            buf.truncate(n);
            progress.advance(len);
            let hits =
                pattern.find_all(&buf).into_iter().filter(|&o| (o as u64) < len).map(|o| start + o as u64).collect();
            (hits, n as u64)
        })
        .collect();
    if progress.cancelled() {
        return Err(ScanError::Cancelled);
    }
    let mut hits = PatternHits::default();
    for (addrs, read) in found {
        hits.bytes_read += read;
        hits.addresses.extend(addrs);
    }
    if limit > 0 && hits.addresses.len() > limit {
        hits.addresses.truncate(limit);
        hits.truncated = true;
    }
    Ok(hits)
}

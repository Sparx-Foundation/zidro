//! What the scanner can look for besides plain numbers: every number type at
//! once, text, byte arrays, bit patterns, groups of values at fixed
//! distances, and custom types that store a number transformed.

use std::fmt;

use crate::pattern::{Pattern, PatternError};
use crate::value::{ValueType, format_float, parse_int};

/// What a scan looks for.
#[derive(Clone, Debug, PartialEq)]
pub enum ScanType {
    Value(ValueType),
    /// Every number type at once; each hit keeps the type it matched as.
    All,
    /// Text, UTF-8 or UTF-16, optionally ignoring the case of ASCII letters.
    Text {
        utf16: bool,
        case_sensitive: bool,
    },
    /// A byte array with wildcards: `48 8B ?? 05`.
    Bytes,
    /// Bits, the last one lowest: `1010 ??01`.
    Binary,
    /// Values at fixed distances: `i32:100 f32:1.5 skip:4 u8:*`.
    Group,
    Custom(CustomType),
}

impl From<ValueType> for ScanType {
    fn from(t: ValueType) -> Self {
        ScanType::Value(t)
    }
}

impl ScanType {
    /// Short name: `i32`, `all`, `text`, `utf16`, `bytes`, `binary`, `group` or the custom type's.
    pub fn name(&self) -> String {
        match self {
            ScanType::Value(t) => t.name().to_owned(),
            ScanType::All => "all".into(),
            ScanType::Text { utf16: false, .. } => "text".into(),
            ScanType::Text { utf16: true, .. } => "utf16".into(),
            ScanType::Bytes => "bytes".into(),
            ScanType::Binary => "binary".into(),
            ScanType::Group => "group".into(),
            ScanType::Custom(c) => c.name.clone(),
        }
    }

    /// The plain number type, if it is one.
    pub fn value_type(&self) -> Option<ValueType> {
        match self {
            ScanType::Value(t) => Some(*t),
            _ => None,
        }
    }

    /// Types whose values are compared as numbers, so bigger, smaller and so on make sense.
    pub fn is_numeric(&self) -> bool {
        matches!(self, ScanType::Value(_) | ScanType::All | ScanType::Custom(_))
    }

    /// The alignment a "fast scan" uses.
    pub fn natural_align(&self) -> usize {
        match self {
            ScanType::Value(t) => t.size(),
            ScanType::Custom(c) => c.base.size(),
            ScanType::All => 4,
            ScanType::Text { utf16: true, .. } => 2,
            _ => 1,
        }
    }
}

/// How the scan found a hit, so it can be shown and edited.
#[derive(Clone, Debug, PartialEq)]
pub enum Layout {
    Value(ValueType),
    Text { utf16: bool },
    Bytes,
    Binary { bits: u32 },
    Group(Vec<GroupItem>),
    Custom(CustomType),
}

impl Layout {
    /// The bytes of a hit as text.
    pub fn format(&self, bytes: &[u8]) -> String {
        match self {
            Layout::Value(t) => {
                if bytes.len() < t.size() {
                    return "??".into();
                }
                t.format(bytes)
            }
            Layout::Text { utf16: false } => String::from_utf8_lossy(bytes).into_owned(),
            Layout::Text { utf16: true } => {
                let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                String::from_utf16_lossy(&units)
            }
            Layout::Bytes => bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "),
            Layout::Binary { bits } => {
                let mut v = 0u64;
                for (i, b) in bytes.iter().take(8).enumerate() {
                    v |= (*b as u64) << (i * 8);
                }
                (0..*bits).rev().map(|i| if v >> i & 1 == 1 { '1' } else { '0' }).collect()
            }
            Layout::Group(items) => items
                .iter()
                .filter_map(|it| {
                    let at = it.offset as usize;
                    let b = bytes.get(at..at + it.ty?.size())?;
                    Some(it.ty?.format(b))
                })
                .collect::<Vec<_>>()
                .join(", "),
            Layout::Custom(c) => c.format(bytes),
        }
    }

    /// The type to give a hit in the address list, if it is a plain number.
    pub fn value_type(&self) -> Option<ValueType> {
        match self {
            Layout::Value(t) => Some(*t),
            Layout::Group(items) => items.first().and_then(|i| i.ty),
            _ => None,
        }
    }
}

/// A number as read, keeping integers exact.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Num {
    Int(i128),
    Float(f64),
}

impl Num {
    pub fn as_f64(self) -> f64 {
        match self {
            Num::Int(v) => v as f64,
            Num::Float(v) => v,
        }
    }
}

impl ValueType {
    /// The value in `bytes` (at least `size()` long).
    pub fn number(self, bytes: &[u8]) -> Num {
        let mut a = [0u8; 8];
        a[..self.size()].copy_from_slice(&bytes[..self.size()]);
        let raw = u64::from_le_bytes(a);
        match self {
            ValueType::I8 => Num::Int(raw as u8 as i8 as i128),
            ValueType::U8 => Num::Int(raw as u8 as i128),
            ValueType::I16 => Num::Int(raw as u16 as i16 as i128),
            ValueType::U16 => Num::Int(raw as u16 as i128),
            ValueType::I32 => Num::Int(raw as u32 as i32 as i128),
            ValueType::U32 => Num::Int(raw as u32 as i128),
            ValueType::I64 => Num::Int(raw as i64 as i128),
            ValueType::U64 => Num::Int(raw as i128),
            ValueType::F32 => Num::Float(f32::from_bits(raw as u32) as f64),
            ValueType::F64 => Num::Float(f64::from_bits(raw)),
        }
    }
}

/// The range of values `text` stands for: an integer exactly, a float
/// rounded to the digits typed (`87.5` is 87.45 to 87.55).
pub(crate) fn exact_range(text: &str, float: bool) -> Option<(f64, f64)> {
    let t = text.trim();
    if !float {
        let v = parse_int::<i128>(t)? as f64;
        return Some((v, v));
    }
    let v: f64 = t.parse().ok().filter(|v: &f64| v.is_finite())?;
    let decimals = t.split_once('.').map_or(0, |(_, d)| d.len()) as i32;
    let half = 0.5 * 10f64.powi(-decimals);
    Some((v - half, v + half))
}

/// One value of a group scan.
#[derive(Clone, Debug, PartialEq)]
pub struct GroupItem {
    /// From the start of the group.
    pub offset: u32,
    /// `None` for skipped bytes.
    pub ty: Option<ValueType>,
    /// The values it accepts; `None` for any (`*`).
    pub range: Option<GroupValue>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GroupValue {
    Int(i128),
    Float(f64, f64),
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TypeError {
    #[error("\"{0}\" is not a group item; write type:value like i32:100, f32:1.5, u8:* or skip:4")]
    BadGroupItem(String),
    #[error("the group is empty")]
    EmptyGroup,
    #[error("the group needs at least one value that isn't *")]
    AnyGroup,
    #[error("\"{0}\" is not a bit pattern; use 0, 1 and ? (at most 64)")]
    BadBits(String),
    #[error(transparent)]
    Pattern(#[from] PatternError),
}

/// Parses a group: `i32:100 f32:1.5 skip:4 u8:*`. Items follow each other
/// without gaps; `skip:n` leaves out `n` bytes.
pub fn parse_group(text: &str) -> Result<Vec<GroupItem>, TypeError> {
    let mut items = Vec::new();
    let mut offset = 0u32;
    for word in text.split([' ', ',', ';']).filter(|w| !w.is_empty()) {
        let bad = || TypeError::BadGroupItem(word.to_owned());
        let (ty, value) = word.split_once(':').ok_or_else(bad)?;
        if ty.eq_ignore_ascii_case("skip") {
            let n: u32 = value.parse().map_err(|_| bad())?;
            items.push(GroupItem { offset, ty: None, range: None });
            offset += n;
            continue;
        }
        let ty = ValueType::from_name(&ty.to_ascii_lowercase()).ok_or_else(bad)?;
        let range = if value == "*" {
            None
        } else if ty.is_float() {
            let (lo, hi) = exact_range(value, true).ok_or_else(bad)?;
            Some(GroupValue::Float(lo, hi))
        } else {
            ty.encode(value).ok_or_else(bad)?;
            Some(GroupValue::Int(parse_int::<i128>(value.trim()).ok_or_else(bad)?))
        };
        items.push(GroupItem { offset, ty: Some(ty), range });
        offset += ty.size() as u32;
    }
    if items.iter().all(|i| i.ty.is_none()) {
        return Err(TypeError::EmptyGroup);
    }
    if items.iter().all(|i| i.range.is_none()) {
        return Err(TypeError::AnyGroup);
    }
    // Skips at the end don't belong to the group.
    while items.last().is_some_and(|i| i.ty.is_none()) {
        items.pop();
    }
    Ok(items)
}

/// The bytes a group covers.
pub fn group_size(items: &[GroupItem]) -> usize {
    items.iter().map(|i| i.offset as usize + i.ty.map_or(0, ValueType::size)).max().unwrap_or(0)
}

pub(crate) fn group_matches(items: &[GroupItem], bytes: &[u8]) -> bool {
    items.iter().all(|it| {
        let (Some(ty), Some(range)) = (it.ty, it.range) else { return true };
        let at = it.offset as usize;
        let Some(b) = bytes.get(at..at + ty.size()) else { return false };
        match (ty.number(b), range) {
            (Num::Int(v), GroupValue::Int(x)) => v == x,
            (n, GroupValue::Float(lo, hi)) => (lo..=hi).contains(&n.as_f64()),
            (Num::Float(v), GroupValue::Int(x)) => v == x as f64,
        }
    })
}

/// A bit pattern: `1010 ??01`, the last character the lowest bit. Returns
/// the bytes and masks (little endian) and the number of bits.
pub fn parse_bits(text: &str) -> Result<(Vec<u8>, Vec<u8>, u32), TypeError> {
    let bits: Vec<char> = text.chars().filter(|c| !c.is_whitespace() && *c != '_').collect();
    if bits.is_empty() || bits.len() > 64 || bits.iter().any(|c| !matches!(c, '0' | '1' | '?')) {
        return Err(TypeError::BadBits(text.trim().to_owned()));
    }
    let n = bits.len();
    let (mut value, mut mask) = (0u64, 0u64);
    for (i, c) in bits.iter().rev().enumerate() {
        if *c != '?' {
            mask |= 1 << i;
            if *c == '1' {
                value |= 1 << i;
            }
        }
    }
    let len = n.div_ceil(8);
    Ok((value.to_le_bytes()[..len].to_vec(), mask.to_le_bytes()[..len].to_vec(), n as u32))
}

/// The pattern a text, byte or bit scan looks for.
pub fn raw_pattern(ty: &ScanType, text: &str) -> Result<(Pattern, Layout), TypeError> {
    Ok(match ty {
        ScanType::Text { utf16, case_sensitive } => {
            (Pattern::text(text, *utf16, *case_sensitive)?, Layout::Text { utf16: *utf16 })
        }
        ScanType::Bytes => (Pattern::parse(text)?, Layout::Bytes),
        ScanType::Binary => {
            let (bytes, masks, bits) = parse_bits(text)?;
            (Pattern::masked(bytes, masks)?, Layout::Binary { bits })
        }
        _ => unreachable!("not a raw type"),
    })
}

/// A number stored transformed: `value = ((raw ^ xor) * scale) + add`, the
/// raw value optionally big endian. Covers values kept big endian, multiplied
/// (positions times 8, money in cents) or xor-ed against simple cheats.
#[derive(Clone, Debug, PartialEq)]
pub struct CustomType {
    pub name: String,
    /// The stored type.
    pub base: ValueType,
    pub big_endian: bool,
    /// Applied to the raw bits first; integers only.
    pub xor: u64,
    pub scale: f64,
    pub add: f64,
}

impl CustomType {
    pub fn new(name: impl Into<String>, base: ValueType) -> CustomType {
        CustomType { name: name.into(), base, big_endian: false, xor: 0, scale: 1.0, add: 0.0 }
    }

    /// The stored bytes in little endian, xor applied.
    fn raw(&self, bytes: &[u8]) -> Option<[u8; 8]> {
        let n = self.base.size();
        let mut a = [0u8; 8];
        a[..n].copy_from_slice(bytes.get(..n)?);
        if self.big_endian {
            a[..n].reverse();
        }
        if !self.base.is_float() {
            let x = self.xor.to_le_bytes();
            for i in 0..n {
                a[i] ^= x[i];
            }
        }
        Some(a)
    }

    pub fn decode(&self, bytes: &[u8]) -> Option<f64> {
        Some(self.base.number(&self.raw(bytes)?).as_f64() * self.scale + self.add)
    }

    pub fn format(&self, bytes: &[u8]) -> String {
        match self.decode(bytes) {
            Some(v) if v.fract() == 0.0 && v.abs() < 1e15 => format!("{v:.0}"),
            Some(v) => format_float(v),
            None => "??".into(),
        }
    }

    /// The bytes to write for `text`.
    pub fn encode(&self, text: &str) -> Option<Vec<u8>> {
        let v: f64 = text.trim().parse().ok().filter(|v: &f64| v.is_finite())?;
        if self.scale == 0.0 {
            return None;
        }
        let raw = (v - self.add) / self.scale;
        let text = if self.base.is_float() { raw.to_string() } else { format!("{}", raw.round() as i128) };
        let mut bytes = self.base.encode(&text)?;
        if !self.base.is_float() {
            let x = self.xor.to_le_bytes();
            for (i, b) in bytes.iter_mut().enumerate() {
                *b ^= x[i];
            }
        }
        if self.big_endian {
            bytes.reverse();
        }
        Some(bytes)
    }
}

impl fmt::Display for CustomType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups() {
        let g = parse_group("i32:100 f32:1.5 skip:4 u8:*").unwrap();
        assert_eq!(g.iter().map(|i| i.offset).collect::<Vec<_>>(), [0, 4, 8, 12]);
        assert_eq!(group_size(&g), 13);
        let mut bytes = vec![0u8; 13];
        bytes[..4].copy_from_slice(&100i32.to_le_bytes());
        bytes[4..8].copy_from_slice(&1.53f32.to_le_bytes());
        assert!(group_matches(&g, &bytes));
        bytes[4..8].copy_from_slice(&1.6f32.to_le_bytes());
        assert!(!group_matches(&g, &bytes));
        assert_eq!(Layout::Group(g).format(&bytes), "100, 1.6, 0");
        assert!(matches!(parse_group("i32:abc"), Err(TypeError::BadGroupItem(_))));
        assert_eq!(parse_group("i32:* u8:*"), Err(TypeError::AnyGroup));
        assert_eq!(parse_group("skip:4"), Err(TypeError::EmptyGroup));
        assert_eq!(group_size(&parse_group("i16:1 skip:8").unwrap()), 2);
    }

    #[test]
    fn bits() {
        let (b, m, n) = parse_bits("1 0000 ?101").unwrap();
        assert_eq!((b, m, n), (vec![0x05, 0x01], vec![0xF7, 0x01], 9));
        assert!(parse_bits("102").is_err());
        assert!(parse_bits("").is_err());
        assert_eq!(Layout::Binary { bits: 9 }.format(&[0x05, 0x01]), "100000101");
    }

    #[test]
    fn custom_types() {
        // Big endian i32, xor-ed, stored times 8.
        let c = CustomType { big_endian: true, xor: 0x55, scale: 0.125, ..CustomType::new("pos", ValueType::I32) };
        let bytes = c.encode("100").unwrap();
        assert_eq!(bytes, (800i32 ^ 0x55).to_be_bytes());
        assert_eq!(c.decode(&bytes), Some(100.0));
        assert_eq!(c.format(&bytes), "100");
        let f = CustomType { add: 1.0, ..CustomType::new("f", ValueType::F32) };
        assert_eq!(f.format(&f.encode("2.5").unwrap()), "2.5");
    }

    #[test]
    fn layouts() {
        assert_eq!(Layout::Text { utf16: true }.format(&[b'H', 0, b'i', 0]), "Hi");
        assert_eq!(Layout::Bytes.format(&[0xDE, 0xAD]), "DE AD");
        assert_eq!(Layout::Value(ValueType::I32).format(&[1]), "??");
    }
}

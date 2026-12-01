//! What an address list entry holds: a number, a text, a byte array or a
//! custom type, and how it is shown and written.

use rust_i18n::t;
use zidro_scan::{CustomType, ValueType};

/// Length of a new text or byte array entry.
pub const DEFAULT_LEN: usize = 16;
/// Longest text or byte array an entry shows.
pub const MAX_LEN: usize = 4096;

#[derive(Clone, Debug, PartialEq)]
pub enum EntryType {
    Value(ValueType),
    /// `len` characters (bytes for UTF-8, 16-bit units for UTF-16).
    Text {
        utf16: bool,
        len: usize,
    },
    Bytes(usize),
    Custom(CustomType),
}

impl From<ValueType> for EntryType {
    fn from(t: ValueType) -> Self {
        EntryType::Value(t)
    }
}

impl EntryType {
    /// Bytes read and frozen.
    pub fn size(&self) -> usize {
        match self {
            EntryType::Value(t) => t.size(),
            EntryType::Text { utf16, len } => len * if *utf16 { 2 } else { 1 },
            EntryType::Bytes(len) => *len,
            EntryType::Custom(c) => c.base.size(),
        }
    }

    /// Whether the entry can be shown in hex.
    pub fn is_integer(&self) -> bool {
        matches!(self, EntryType::Value(t) if !t.is_float())
    }

    /// Whether hotkeys can add to and subtract from it.
    pub fn is_number(&self) -> bool {
        matches!(self, EntryType::Value(_) | EntryType::Custom(_))
    }

    /// Whether it has a length the user picks.
    pub fn len(&self) -> Option<usize> {
        match self {
            EntryType::Text { len, .. } | EntryType::Bytes(len) => Some(*len),
            _ => None,
        }
    }

    pub fn with_len(&self, n: usize) -> EntryType {
        let n = n.clamp(1, MAX_LEN);
        match self {
            EntryType::Text { utf16, .. } => EntryType::Text { utf16: *utf16, len: n },
            EntryType::Bytes(_) => EntryType::Bytes(n),
            other => other.clone(),
        }
    }

    /// The name in files and for MCP: `i32`, `text[16]`, `utf16[8]`, `bytes[4]`, `custom:Name`.
    pub fn name(&self) -> String {
        match self {
            EntryType::Value(t) => t.name().to_owned(),
            EntryType::Text { utf16: false, len } => format!("text[{len}]"),
            EntryType::Text { utf16: true, len } => format!("utf16[{len}]"),
            EntryType::Bytes(len) => format!("bytes[{len}]"),
            EntryType::Custom(c) => format!("custom:{}", c.name),
        }
    }

    /// Reads a [`name`](Self::name); custom types are looked up in `custom`.
    pub fn from_name(name: &str, custom: &[CustomType]) -> Option<EntryType> {
        let name = name.trim();
        if let Some(n) = name.strip_prefix("custom:") {
            return custom.iter().find(|c| c.name == n).cloned().map(EntryType::Custom);
        }
        let (kind, len) = match name.split_once('[') {
            Some((k, rest)) => (k, Some(rest.strip_suffix(']')?.parse::<usize>().ok()?)),
            None => (name, None),
        };
        let len = len.unwrap_or(DEFAULT_LEN).clamp(1, MAX_LEN);
        Some(match kind.to_ascii_lowercase().as_str() {
            "text" | "string" => EntryType::Text { utf16: false, len },
            "utf16" => EntryType::Text { utf16: true, len },
            "bytes" | "aob" => EntryType::Bytes(len),
            _ => EntryType::Value(ValueType::from_name(kind)?),
        })
    }

    /// The label in the type picker.
    pub fn label(&self) -> String {
        match self {
            EntryType::Value(t) => t.name().to_owned(),
            EntryType::Text { utf16: false, len } => t!("list.type_text", n = len).into_owned(),
            EntryType::Text { utf16: true, len } => t!("list.type_utf16", n = len).into_owned(),
            EntryType::Bytes(len) => t!("list.type_bytes", n = len).into_owned(),
            EntryType::Custom(c) => c.name.clone(),
        }
    }

    /// `bytes` (at least [`size`](Self::size) long) as text; integers in hex if `hex`.
    pub fn format(&self, bytes: &[u8], hex: bool) -> String {
        match self {
            EntryType::Value(t) if hex && !t.is_float() => format!("{:X}", unsigned(&bytes[..t.size()])),
            EntryType::Value(t) => t.format(bytes),
            EntryType::Text { utf16: false, .. } => {
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                String::from_utf8_lossy(&bytes[..end]).into_owned()
            }
            EntryType::Text { utf16: true, .. } => {
                let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
                String::from_utf16_lossy(&units[..end])
            }
            EntryType::Bytes(_) => bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "),
            EntryType::Custom(c) => c.format(bytes),
        }
    }

    /// The bytes to write for `text`. Texts that are shorter than the entry
    /// get a terminating zero; longer ones are cut.
    pub fn encode(&self, text: &str, hex: bool) -> Option<Vec<u8>> {
        match self {
            EntryType::Value(t) if hex && !t.is_float() => {
                let v = u64::from_str_radix(text.trim().trim_start_matches("0x"), 16).ok()?;
                let size = t.size();
                if size < 8 && v >> (size * 8) != 0 {
                    return None;
                }
                Some(v.to_le_bytes()[..size].to_vec())
            }
            EntryType::Value(t) => t.encode(text),
            EntryType::Text { utf16, .. } => {
                let mut b: Vec<u8> = if *utf16 {
                    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
                } else {
                    text.as_bytes().to_vec()
                };
                let size = self.size();
                b.truncate(size);
                if b.len() < size {
                    b.extend(std::iter::repeat_n(0, if *utf16 { 2 } else { 1 }));
                }
                Some(b)
            }
            EntryType::Bytes(len) => {
                let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                if digits.is_empty() || !digits.len().is_multiple_of(2) || digits.len() / 2 > *len {
                    return None;
                }
                (0..digits.len()).step_by(2).map(|i| u8::from_str_radix(&digits[i..i + 2], 16).ok()).collect()
            }
            EntryType::Custom(c) => c.encode(text),
        }
    }

    /// The bytes for the current value plus `delta`, for numbers.
    pub fn add(&self, bytes: &[u8], delta: f64) -> Option<Vec<u8>> {
        match self {
            EntryType::Value(t) if t.is_float() => {
                let v: f64 = t.format(bytes).parse().ok()?;
                t.encode(&(v + delta).to_string())
            }
            EntryType::Value(t) => {
                let v: i128 = t.format(bytes).parse().ok()?;
                // Integers step by whole numbers and stop at their range.
                let size = t.size() as u32 * 8;
                let (lo, hi) = match t {
                    ValueType::I8 | ValueType::I16 | ValueType::I32 | ValueType::I64 => {
                        (-(1i128 << (size - 1)), (1i128 << (size - 1)) - 1)
                    }
                    _ => (0, (1i128 << size) - 1),
                };
                let v = (v + delta.round() as i128).clamp(lo, hi);
                t.encode(&v.to_string())
            }
            EntryType::Custom(c) => c.encode(&(c.decode(bytes)? + delta).to_string()),
            _ => None,
        }
    }
}

/// Little-endian bytes as an unsigned number.
fn unsigned(bytes: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        let custom = vec![CustomType::new("pos", ValueType::I32)];
        for t in [
            EntryType::Value(ValueType::F32),
            EntryType::Text { utf16: false, len: 12 },
            EntryType::Text { utf16: true, len: 8 },
            EntryType::Bytes(4),
            EntryType::Custom(custom[0].clone()),
        ] {
            assert_eq!(EntryType::from_name(&t.name(), &custom), Some(t));
        }
        assert_eq!(EntryType::from_name("text", &[]), Some(EntryType::Text { utf16: false, len: DEFAULT_LEN }));
        assert_eq!(EntryType::from_name("custom:gone", &[]), None);
        assert_eq!(EntryType::from_name("bytes[x]", &[]), None);
    }

    #[test]
    fn formats_and_encodes() {
        let i = EntryType::Value(ValueType::I32);
        assert_eq!(i.format(&(-1i32).to_le_bytes(), true), "FFFFFFFF");
        assert_eq!(i.encode("ff", true), Some(255i32.to_le_bytes().to_vec()));
        assert_eq!(EntryType::Value(ValueType::U8).encode("1FF", true), None);
        let t = EntryType::Text { utf16: false, len: 8 };
        assert_eq!(t.format(b"Hi\0junk!", false), "Hi");
        assert_eq!(t.encode("Hey", false), Some(b"Hey\0".to_vec()));
        assert_eq!(t.encode("far too long", false), Some(b"far too ".to_vec()));
        let w = EntryType::Text { utf16: true, len: 4 };
        assert_eq!(w.format(&[b'O', 0, b'K', 0, 0, 0, b'x', 0], false), "OK");
        let b = EntryType::Bytes(4);
        assert_eq!(b.format(&[0x48, 0x8B, 0, 1], false), "48 8B 00 01");
        assert_eq!(b.encode("48 8b", false), Some(vec![0x48, 0x8B]));
        assert_eq!(b.encode("48 8b 00 01 02", false), None);
    }

    #[test]
    fn adds() {
        let u = EntryType::Value(ValueType::U8);
        assert_eq!(u.add(&[250], 10.0), Some(vec![255]));
        assert_eq!(u.add(&[3], -5.0), Some(vec![0]));
        let i = EntryType::Value(ValueType::I32);
        assert_eq!(i.add(&100i32.to_le_bytes(), -1.0), Some(99i32.to_le_bytes().to_vec()));
        let f = EntryType::Value(ValueType::F32);
        assert_eq!(f.add(&1.5f32.to_le_bytes(), 0.25), Some(1.75f32.to_le_bytes().to_vec()));
        let c = EntryType::Custom(CustomType { scale: 10.0, ..CustomType::new("x10", ValueType::I32) });
        assert_eq!(c.add(&3i32.to_le_bytes(), 10.0), Some(4i32.to_le_bytes().to_vec()));
        assert_eq!(EntryType::Bytes(2).add(&[0, 0], 1.0), None);
    }
}

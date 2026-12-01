//! Value types the scanner understands, with parsing and formatting.

use std::fmt;

/// A numeric type to scan for. All values are little-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValueType {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
}

impl ValueType {
    pub const ALL: [ValueType; 10] = [
        ValueType::I8,
        ValueType::U8,
        ValueType::I16,
        ValueType::U16,
        ValueType::I32,
        ValueType::U32,
        ValueType::I64,
        ValueType::U64,
        ValueType::F32,
        ValueType::F64,
    ];

    pub fn size(self) -> usize {
        match self {
            ValueType::I8 | ValueType::U8 => 1,
            ValueType::I16 | ValueType::U16 => 2,
            ValueType::I32 | ValueType::U32 | ValueType::F32 => 4,
            ValueType::I64 | ValueType::U64 | ValueType::F64 => 8,
        }
    }

    /// Short name as used in files and scripts: `i32`, `f64` …
    pub fn name(self) -> &'static str {
        match self {
            ValueType::I8 => "i8",
            ValueType::U8 => "u8",
            ValueType::I16 => "i16",
            ValueType::U16 => "u16",
            ValueType::I32 => "i32",
            ValueType::U32 => "u32",
            ValueType::I64 => "i64",
            ValueType::U64 => "u64",
            ValueType::F32 => "f32",
            ValueType::F64 => "f64",
        }
    }

    pub fn from_name(name: &str) -> Option<ValueType> {
        ValueType::ALL.into_iter().find(|t| t.name() == name)
    }

    pub fn is_float(self) -> bool {
        matches!(self, ValueType::F32 | ValueType::F64)
    }

    /// Formats `bytes` (at least `size()` long) as a value of this type.
    pub fn format(self, bytes: &[u8]) -> String {
        let b = |n: usize| -> [u8; 8] {
            let mut a = [0u8; 8];
            a[..n].copy_from_slice(&bytes[..n]);
            a
        };
        match self {
            ValueType::I8 => (bytes[0] as i8).to_string(),
            ValueType::U8 => bytes[0].to_string(),
            ValueType::I16 => (u64::from_le_bytes(b(2)) as u16 as i16).to_string(),
            ValueType::U16 => (u64::from_le_bytes(b(2)) as u16).to_string(),
            ValueType::I32 => (u64::from_le_bytes(b(4)) as u32 as i32).to_string(),
            ValueType::U32 => (u64::from_le_bytes(b(4)) as u32).to_string(),
            ValueType::I64 => (u64::from_le_bytes(b(8)) as i64).to_string(),
            ValueType::U64 => u64::from_le_bytes(b(8)).to_string(),
            ValueType::F32 => format_float(f32::from_bits(u64::from_le_bytes(b(4)) as u32).into()),
            ValueType::F64 => format_float(f64::from_bits(u64::from_le_bytes(b(8)))),
        }
    }

    /// Parses `text` into the bytes to write. Integers also accept `0x` hex.
    pub fn encode(self, text: &str) -> Option<Vec<u8>> {
        let t = text.trim();
        Some(match self {
            ValueType::I8 => parse_int::<i64>(t).and_then(|v| i8::try_from(v).ok())?.to_le_bytes().to_vec(),
            ValueType::U8 => parse_int::<u64>(t).and_then(|v| u8::try_from(v).ok())?.to_le_bytes().to_vec(),
            ValueType::I16 => parse_int::<i64>(t).and_then(|v| i16::try_from(v).ok())?.to_le_bytes().to_vec(),
            ValueType::U16 => parse_int::<u64>(t).and_then(|v| u16::try_from(v).ok())?.to_le_bytes().to_vec(),
            ValueType::I32 => parse_int::<i64>(t).and_then(|v| i32::try_from(v).ok())?.to_le_bytes().to_vec(),
            ValueType::U32 => parse_int::<u64>(t).and_then(|v| u32::try_from(v).ok())?.to_le_bytes().to_vec(),
            ValueType::I64 => parse_int::<i64>(t)?.to_le_bytes().to_vec(),
            ValueType::U64 => parse_int::<u64>(t)?.to_le_bytes().to_vec(),
            ValueType::F32 => t.parse::<f32>().ok()?.to_le_bytes().to_vec(),
            ValueType::F64 => t.parse::<f64>().ok()?.to_le_bytes().to_vec(),
        })
    }
}

impl fmt::Display for ValueType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Parses decimal or `0x` hex, with an optional leading `-` for signed types.
pub(crate) fn parse_int<T: TryFrom<i128>>(s: &str) -> Option<T> {
    let (neg, digits) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let v: i128 = match digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
        Some(hex) => i128::from_str_radix(hex, 16).ok()?,
        None => digits.parse().ok()?,
    };
    T::try_from(if neg { -v } else { v }).ok()
}

/// Floats from arbitrary bytes are often tiny or huge; keep them short.
pub fn format_float(v: f64) -> String {
    if v == 0.0 || !v.is_finite() || (1e-4..1e9).contains(&v.abs()) {
        let s = format!("{v:.6}");
        if s.contains('.') { s.trim_end_matches('0').trim_end_matches('.').to_owned() } else { s }
    } else {
        format!("{v:.4e}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_and_format_round_trip() {
        for (ty, text) in [
            (ValueType::I8, "-5"),
            (ValueType::U16, "65535"),
            (ValueType::I32, "-123456"),
            (ValueType::U64, "18446744073709551615"),
            (ValueType::F32, "87.5"),
            (ValueType::F64, "-1204.33"),
        ] {
            let bytes = ty.encode(text).unwrap();
            assert_eq!(bytes.len(), ty.size());
            assert_eq!(ty.format(&bytes), text, "{ty}");
        }
    }

    #[test]
    fn encode_checks_range_and_hex() {
        assert_eq!(ValueType::U8.encode("256"), None);
        assert_eq!(ValueType::I8.encode("-129"), None);
        assert_eq!(ValueType::U32.encode("-1"), None);
        assert_eq!(ValueType::U32.encode("0x10"), Some(vec![0x10, 0, 0, 0]));
        assert_eq!(ValueType::I32.encode("abc"), None);
    }

    #[test]
    fn names() {
        for t in ValueType::ALL {
            assert_eq!(ValueType::from_name(t.name()), Some(t));
        }
    }

    #[test]
    fn floats() {
        assert_eq!(format_float(1.5), "1.5");
        assert_eq!(format_float(100.0), "100");
        assert_eq!(format_float(1e-300), "1.0000e-300");
        assert_eq!(format_float(f64::NAN), "NaN");
    }
}

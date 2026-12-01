//! The Zidro memory scanner.
//!
//! [`scan`] runs a first scan over a process's regions or a next scan over
//! earlier [`Results`]; [`Freezer`] keeps values fixed. [`scan_pattern`]
//! finds byte patterns and text, [`scan_pointers`] pointer paths. Both work on any
//! [`zidro_core::ProcessHandle`], so they don't care which adapter is in use.

mod freeze;
mod pattern;
mod pointer;
mod scan;
mod types;
mod value;

pub use freeze::Freezer;
pub use pattern::{Pattern, PatternError, PatternHits, scan_pattern};
pub use pointer::{PointerMap, PointerOptions, PointerPath, PointerScan, parse_offsets, scan_pointers};
pub use scan::{
    Compare, Hit, Progress, RegionFilter, Results, Rounding, ScanError, ScanOptions, Tri, scan, scan_against,
};
pub use types::{
    CustomType, GroupItem, GroupValue, Layout, Num, ScanType, TypeError, group_size, parse_bits, parse_group,
    raw_pattern,
};
pub use value::{ValueType, format_float};

#[cfg(test)]
mod tests;

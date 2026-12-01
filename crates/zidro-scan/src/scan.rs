//! First and next scans.
//!
//! Memory is read in chunks of up to [`CHUNK`] bytes, in parallel. Each chunk
//! keeps its hits either as a full snapshot (after an unknown-initial-value
//! scan, when every slot is a hit) or as a list of offsets with the values seen
//! by the last scan.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rayon::prelude::*;
use zidro_core::{ProcessHandle, Region, RegionKind};

use crate::pattern::Pattern;
use crate::types::{
    CustomType, GroupItem, Layout, ScanType, TypeError, group_matches, group_size, parse_group, raw_pattern,
};
use crate::value::{ValueType, parse_int};

/// Bytes per chunk. A multiple of every alignment, so slot positions only
/// depend on the chunk base.
const CHUNK: u64 = 2 << 20;

/// How to compare a slot's value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Compare {
    /// Equal to the value. Floats match when they round to the value as typed,
    /// so `87.5` finds 87.46 and 87.54.
    Exact,
    /// Anything but the value (floats: anything that doesn't round to it).
    NotEqual,
    Bigger,
    Smaller,
    /// Between the two values, both included.
    Between,
    /// Anything: a snapshot for a later changed/unchanged scan. First scan only.
    Unknown,
    Changed,
    Unchanged,
    Increased,
    Decreased,
    /// Grew by exactly the value since the scan compared with.
    IncreasedBy,
    /// Shrank by exactly the value since the scan compared with.
    DecreasedBy,
}

impl Compare {
    pub const ALL: [Compare; 12] = [
        Compare::Exact,
        Compare::NotEqual,
        Compare::Bigger,
        Compare::Smaller,
        Compare::Between,
        Compare::Unknown,
        Compare::Changed,
        Compare::Unchanged,
        Compare::Increased,
        Compare::Decreased,
        Compare::IncreasedBy,
        Compare::DecreasedBy,
    ];

    /// How many values the user has to enter: 0, 1 or 2.
    pub fn values(self) -> usize {
        match self {
            Compare::Exact
            | Compare::NotEqual
            | Compare::Bigger
            | Compare::Smaller
            | Compare::IncreasedBy
            | Compare::DecreasedBy => 1,
            Compare::Between => 2,
            _ => 0,
        }
    }

    /// Compares against the previous scan, so it can't be a first scan.
    pub fn needs_previous(self) -> bool {
        matches!(
            self,
            Compare::Changed
                | Compare::Unchanged
                | Compare::Increased
                | Compare::Decreased
                | Compare::IncreasedBy
                | Compare::DecreasedBy
        )
    }

    pub fn allowed_as_first(self) -> bool {
        !self.needs_previous()
    }

    pub fn allowed_as_next(self) -> bool {
        self != Compare::Unknown
    }
}

/// How a typed float matches the values in memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Rounding {
    /// Rounds to the value as typed: `87.5` finds 87.45 to 87.55.
    #[default]
    Rounded,
    /// Within one unit of the last digit typed: `87.5` finds 87.4 to 87.6.
    Extreme,
    /// Cut off after the digits typed: `87.5` finds 87.5 up to below 87.6.
    Truncated,
}

impl Rounding {
    pub const ALL: [Rounding; 3] = [Rounding::Rounded, Rounding::Extreme, Rounding::Truncated];
}

/// A three-state filter on one protection flag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tri {
    /// The flag must be set.
    Yes,
    /// The flag must be clear.
    No,
    /// The flag doesn't matter.
    #[default]
    Any,
}

impl Tri {
    pub fn accepts(self, flag: bool) -> bool {
        match self {
            Tri::Yes => flag,
            Tri::No => !flag,
            Tri::Any => true,
        }
    }

    /// The next state when clicked: yes, no, any, yes...
    pub fn next(self) -> Tri {
        match self {
            Tri::Yes => Tri::No,
            Tri::No => Tri::Any,
            Tri::Any => Tri::Yes,
        }
    }

    /// `Some(true)` is yes, `Some(false)` no, `None` any.
    pub fn from_option(v: Option<bool>) -> Tri {
        match v {
            Some(true) => Tri::Yes,
            Some(false) => Tri::No,
            None => Tri::Any,
        }
    }
}

/// Which memory a first scan looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionFilter {
    pub writable: Tri,
    pub executable: Tri,
    pub include_images: bool,
    /// Only addresses in `start..end`.
    pub range: Option<(u64, u64)>,
}

impl Default for RegionFilter {
    fn default() -> Self {
        RegionFilter { writable: Tri::Yes, executable: Tri::Any, include_images: true, range: None }
    }
}

impl RegionFilter {
    /// All readable memory.
    pub fn all() -> Self {
        RegionFilter { writable: Tri::Any, ..Self::default() }
    }

    pub fn accepts(&self, r: &Region) -> bool {
        r.protection.read
            && self.writable.accepts(r.protection.write)
            && self.executable.accepts(r.protection.execute)
            && (self.include_images || r.kind != RegionKind::Image)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScanOptions {
    pub ty: ScanType,
    pub compare: Compare,
    pub value: String,
    /// Upper bound for [`Compare::Between`].
    pub value2: String,
    /// Slot alignment in bytes: 1, 2, 4 or 8. The type size makes a "fast scan".
    pub align: usize,
    pub filter: RegionFilter,
    /// How typed floats match.
    pub rounding: Rounding,
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("\"{1}\" is not a valid {0} value")]
    BadValue(String, String),
    #[error("this comparison needs a previous scan")]
    NeedsPrevious,
    #[error("an unknown initial value can only be searched in a new scan")]
    UnknownNotFirst,
    #[error("the previous scan used {0}; start a new scan to change the type")]
    TypeChanged(String),
    #[error("{1} scans can't compare by \"{0:?}\"")]
    Unsupported(Compare, String),
    #[error(transparent)]
    Type(#[from] TypeError),
    #[error("alignment must be 1, 2, 4 or 8")]
    BadAlignment,
    #[error("scan cancelled")]
    Cancelled,
}

/// Shared between a running scan and whoever watches it.
#[derive(Debug, Default)]
pub struct Progress {
    done: AtomicU64,
    total: AtomicU64,
    cancel: AtomicBool,
}

impl Progress {
    /// From 0 to 1.
    pub fn fraction(&self) -> f32 {
        let total = self.total.load(Ordering::Relaxed);
        if total == 0 { 0.0 } else { self.done.load(Ordering::Relaxed) as f32 / total as f32 }
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub(crate) fn set_total(&self, total: u64) {
        self.total.store(total, Ordering::Relaxed);
        self.done.store(0, Ordering::Relaxed);
    }

    pub(crate) fn advance(&self, n: u64) {
        self.done.fetch_add(n, Ordering::Relaxed);
    }
}

/// The hits of one chunk.
#[derive(Clone, Debug)]
enum Hits {
    /// Every aligned slot below `slots` is a hit; `data` is the snapshot.
    All { data: Vec<u8>, slots: u32 },
    /// Hit offsets, ascending, and the value each had, `size` bytes per hit.
    List { offsets: Vec<u32>, values: Vec<u8> },
}

#[derive(Clone, Debug)]
struct Chunk {
    base: u64,
    hits: Hits,
}

impl Chunk {
    fn count(&self, align: usize) -> u64 {
        match &self.hits {
            Hits::All { slots, .. } => (*slots as u64).div_ceil(align as u64),
            Hits::List { offsets, .. } => offsets.len() as u64,
        }
    }
}

/// The hits of one layout: a scan for one type has one part, "all types" one per number type.
#[derive(Clone, Debug)]
struct Part {
    layout: Layout,
    /// Bytes per hit.
    size: usize,
    align: usize,
    chunks: Vec<Chunk>,
    /// Index of the first hit of each chunk.
    starts: Vec<u64>,
    total: u64,
}

impl Part {
    fn new(layout: Layout, size: usize, align: usize, chunks: Vec<Chunk>) -> Part {
        let mut starts = Vec::with_capacity(chunks.len());
        let mut total = 0;
        for c in &chunks {
            starts.push(total);
            total += c.count(align);
        }
        Part { layout, size, align, chunks, starts, total }
    }

    fn get(&self, index: u64) -> Hit<'_> {
        let c = self.starts.partition_point(|&s| s <= index) - 1;
        let chunk = &self.chunks[c];
        let j = (index - self.starts[c]) as usize;
        let size = self.size;
        let (offset, previous) = match &chunk.hits {
            Hits::All { data, .. } => {
                let o = j * self.align;
                (o, &data[o..o + size])
            }
            Hits::List { offsets, values } => (offsets[j] as usize, &values[j * size..(j + 1) * size]),
        };
        Hit { address: chunk.base + offset as u64, previous, layout: &self.layout }
    }

    /// The value this part saw at `addr`, if `addr` is one of its hits.
    fn value_at(&self, addr: u64) -> Option<&[u8]> {
        let c = self.chunks.partition_point(|c| c.base <= addr).checked_sub(1)?;
        let chunk = &self.chunks[c];
        let o = (addr - chunk.base) as usize;
        match &chunk.hits {
            Hits::All { data, slots } => {
                (o < *slots as usize && o.is_multiple_of(self.align)).then(|| &data[o..o + self.size])
            }
            Hits::List { offsets, values } => {
                let j = offsets.binary_search(&(o as u32)).ok()?;
                Some(&values[j * self.size..(j + 1) * self.size])
            }
        }
    }
}

/// One result: its address, the value the last scan saw there, and how to read it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hit<'a> {
    pub address: u64,
    pub previous: &'a [u8],
    pub layout: &'a Layout,
}

impl Hit<'_> {
    /// The previous value as text.
    pub fn format(&self) -> String {
        self.layout.format(self.previous)
    }
}

/// The results of a scan.
#[derive(Clone, Debug)]
pub struct Results {
    ty: ScanType,
    parts: Vec<Part>,
    /// Index of the first hit of each part.
    starts: Vec<u64>,
    total: u64,
    /// Bytes that were read for this scan.
    pub bytes_read: u64,
}

impl Results {
    fn new(ty: ScanType, parts: Vec<Part>, bytes_read: u64) -> Results {
        let mut starts = Vec::with_capacity(parts.len());
        let mut total = 0;
        for p in &parts {
            starts.push(total);
            total += p.total;
        }
        Results { ty, parts, starts, total, bytes_read }
    }

    /// What was scanned for.
    pub fn ty(&self) -> &ScanType {
        &self.ty
    }

    pub fn len(&self) -> u64 {
        self.total
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// The `index`-th hit: in address order within each type.
    pub fn get(&self, index: u64) -> Option<Hit<'_>> {
        if index >= self.total {
            return None;
        }
        let p = self.starts.partition_point(|&s| s <= index) - 1;
        Some(self.parts[p].get(index - self.starts[p]))
    }

    pub fn iter(&self) -> impl Iterator<Item = Hit<'_>> {
        (0..self.total).filter_map(|i| self.get(i))
    }
}

/// Runs a first scan (`previous` is `None`) or a next scan over the previous results.
pub fn scan(
    handle: &dyn ProcessHandle,
    regions: &[Region],
    options: &ScanOptions,
    previous: Option<&Results>,
    progress: &Progress,
) -> Result<Results, ScanError> {
    scan_against(handle, regions, options, previous, None, progress)
}

/// Like [`scan`], but changed, unchanged, increased and decreased compare
/// with the values of `baseline` instead of the previous scan: the first
/// scan, or one the user saved. A hit that `baseline` doesn't have drops out.
pub fn scan_against(
    handle: &dyn ProcessHandle,
    regions: &[Region],
    options: &ScanOptions,
    previous: Option<&Results>,
    baseline: Option<&Results>,
    progress: &Progress,
) -> Result<Results, ScanError> {
    if ![1, 2, 4, 8].contains(&options.align) {
        return Err(ScanError::BadAlignment);
    }
    match previous {
        None if options.compare.needs_previous() => return Err(ScanError::NeedsPrevious),
        Some(_) if options.compare == Compare::Unknown => return Err(ScanError::UnknownNotFirst),
        Some(p) if !same_kind(&p.ty, &options.ty) => return Err(ScanError::TypeChanged(p.ty.name())),
        _ => {}
    }
    if let Some(b) = baseline
        && !same_kind(&b.ty, &options.ty)
    {
        return Err(ScanError::TypeChanged(b.ty.name()));
    }
    let compare = options.compare;
    let numeric = options.ty.is_numeric();
    let unsupported = (!numeric && !matches!(compare, Compare::Exact | Compare::Changed | Compare::Unchanged))
        || (options.ty == ScanType::All && compare == Compare::Unknown);
    if unsupported {
        return Err(ScanError::Unsupported(compare, options.ty.name()));
    }
    // The baseline only matters for comparisons with an earlier value.
    let baseline = baseline.filter(|_| previous.is_some() && compare.needs_previous());
    let ctx = Ctx { handle, regions, options, progress, baseline, bytes_read: AtomicU64::new(0) };
    // Parts of the previous scan, or for a first scan the layouts to look for.
    let plan: Vec<(Layout, Option<&Part>)> = match previous {
        Some(p) => p.parts.iter().map(|part| (part.layout.clone(), Some(part))).collect(),
        None => match &options.ty {
            ScanType::All => ValueType::ALL.into_iter().map(|t| (Layout::Value(t), None)).collect(),
            ScanType::Value(t) => vec![(Layout::Value(*t), None)],
            ScanType::Custom(c) => vec![(Layout::Custom(c.clone()), None)],
            // Text, bytes, bits and groups get their layout from the value.
            _ => vec![(Layout::Bytes, None)],
        },
    };
    let all = options.ty == ScanType::All;
    let mut parts = Vec::new();
    progress.total.store(0, Ordering::Relaxed);
    progress.done.store(0, Ordering::Relaxed);
    for (layout, prev) in plan {
        let part = match (&options.ty, layout) {
            (_, Layout::Value(t)) => {
                // "All types" skips types the value isn't valid for, e.g. 1.5 for integers.
                match numeric_part(&ctx, t, prev) {
                    Err(ScanError::BadValue(..)) if all => continue,
                    r => r?,
                }
            }
            (_, Layout::Custom(c)) => {
                let pred = Pred::<f64>::new(options, &c.name)?;
                let size = c.base.size();
                let test = Custom { ty: c.clone(), pred };
                run_part(&ctx, &test, Layout::Custom(c), size, prev)?
            }
            (ScanType::Group, old) if compare != Compare::Exact => {
                let size = prev.map_or(0, |p| p.size);
                run_part(&ctx, &Raw::Same(compare == Compare::Unchanged), old, size, prev)?
            }
            (ScanType::Group, _) => {
                let items = parse_group(&options.value)?;
                let size = group_size(&items);
                let test = Raw::Group(items.clone(), compare);
                run_part(&ctx, &test, Layout::Group(items), size, prev)?
            }
            (ty, old) => {
                if compare == Compare::Exact {
                    let (pattern, layout) = raw_pattern(ty, &options.value)?;
                    let size = pattern.len();
                    run_part(&ctx, &Raw::Pattern(pattern), layout, size, prev)?
                } else {
                    let size = prev.map_or(0, |p| p.size);
                    run_part(&ctx, &Raw::Same(compare == Compare::Unchanged), old, size, prev)?
                }
            }
        };
        parts.push(part);
    }
    if progress.cancelled() {
        return Err(ScanError::Cancelled);
    }
    if all && parts.is_empty() {
        return Err(ScanError::BadValue(options.ty.name(), options.value.trim().to_owned()));
    }
    Ok(Results::new(options.ty.clone(), parts, ctx.bytes_read.into_inner()))
}

/// Whether a next scan of `new` can continue a scan of `old`.
fn same_kind(old: &ScanType, new: &ScanType) -> bool {
    match (old, new) {
        // The case of a text search may change between scans.
        (ScanType::Text { utf16: a, .. }, ScanType::Text { utf16: b, .. }) => a == b,
        (ScanType::Custom(a), ScanType::Custom(b)) => a.name == b.name,
        _ => old == new,
    }
}

struct Ctx<'a> {
    handle: &'a dyn ProcessHandle,
    regions: &'a [Region],
    options: &'a ScanOptions,
    progress: &'a Progress,
    baseline: Option<&'a Results>,
    bytes_read: AtomicU64,
}

impl Ctx<'_> {
    /// The baseline's part for `layout`. `Some(None)` when there is a
    /// baseline without that layout: nothing can be compared.
    fn baseline_part(&self, layout: &Layout) -> Option<Option<&Part>> {
        let b = self.baseline?;
        Some(b.parts.iter().find(|p| p.layout == *layout))
    }
}

fn numeric_part(ctx: &Ctx, ty: ValueType, prev: Option<&Part>) -> Result<Part, ScanError> {
    macro_rules! go {
        ($t:ty) => {{
            let pred = Pred::<$t>::new(ctx.options, ty.name())?;
            run_part(ctx, &pred, Layout::Value(ty), ty.size(), prev)
        }};
    }
    match ty {
        ValueType::I8 => go!(i8),
        ValueType::U8 => go!(u8),
        ValueType::I16 => go!(i16),
        ValueType::U16 => go!(u16),
        ValueType::I32 => go!(i32),
        ValueType::U32 => go!(u32),
        ValueType::I64 => go!(i64),
        ValueType::U64 => go!(u64),
        ValueType::F32 => go!(f32),
        ValueType::F64 => go!(f64),
    }
}

/// What a scan checks each slot with. `new` and `old` start at the slot;
/// `new` holds the bytes of this scan, `old` those of the previous one (for
/// a first scan the same).
trait Test: Sync {
    fn test(&self, new: &[u8], old: &[u8]) -> bool;
    /// Every slot matches (an unknown initial value).
    fn any(&self) -> bool {
        false
    }
    /// All matches in `data`, if this test can find them faster than slot by slot.
    fn find(&self, data: &[u8]) -> Option<Vec<usize>> {
        let _ = data;
        None
    }
}

/// A primitive the compare loops are generated for.
trait Scalar: Copy + PartialOrd + Send + Sync {
    const SIZE: usize;
    fn load(b: &[u8]) -> Self;
    fn parse(s: &str) -> Option<Self>;
    /// The range an exact match accepts.
    fn exact(s: &str, rounding: Rounding) -> Option<(Self, Self)>;
    /// `a - b`, wrapping for integers.
    fn sub(a: Self, b: Self) -> Self;
}

macro_rules! int_scalar {
    ($($t:ty),*) => {$(
        impl Scalar for $t {
            const SIZE: usize = size_of::<$t>();
            #[inline(always)]
            fn load(b: &[u8]) -> Self {
                <$t>::from_le_bytes(b[..Self::SIZE].try_into().unwrap())
            }
            fn parse(s: &str) -> Option<Self> {
                parse_int(s.trim())
            }
            fn exact(s: &str, _: Rounding) -> Option<(Self, Self)> {
                Self::parse(s).map(|v| (v, v))
            }
            #[inline(always)]
            fn sub(a: Self, b: Self) -> Self {
                a.wrapping_sub(b)
            }
        }
    )*};
}
int_scalar!(i8, u8, i16, u16, i32, u32, i64, u64);

macro_rules! float_scalar {
    ($($t:ty),*) => {$(
        impl Scalar for $t {
            const SIZE: usize = size_of::<$t>();
            #[inline(always)]
            fn load(b: &[u8]) -> Self {
                <$t>::from_le_bytes(b[..Self::SIZE].try_into().unwrap())
            }
            fn parse(s: &str) -> Option<Self> {
                s.trim().parse().ok().filter(|v: &$t| v.is_finite())
            }
            fn exact(s: &str, rounding: Rounding) -> Option<(Self, Self)> {
                let v = Self::parse(s)?;
                // One unit of the last digit typed: 0.1 for "87.5".
                let decimals = s.trim().split_once('.').map_or(0, |(_, d)| d.len()) as i32;
                let unit = (10.0 as $t).powi(-decimals);
                Some(match rounding {
                    Rounding::Rounded => (v - unit / 2.0, v + unit / 2.0),
                    Rounding::Extreme => (v - unit, v + unit),
                    // Toward zero: "87.5" is 87.5 up to below 87.6, "-2.5" down to above -2.6.
                    Rounding::Truncated if v < 0.0 => ((v - unit).next_up(), v),
                    Rounding::Truncated => (v, (v + unit).next_down()),
                })
            }
            #[inline(always)]
            fn sub(a: Self, b: Self) -> Self {
                a - b
            }
        }
    )*};
}
float_scalar!(f32, f64);

#[derive(Clone, Copy)]
enum Pred<T> {
    Range(T, T),
    Outside(T, T),
    /// `new - old` in the range.
    IncreasedBy(T, T),
    /// `old - new` in the range.
    DecreasedBy(T, T),
    Gt(T),
    Lt(T),
    Any,
    Changed,
    Unchanged,
    Increased,
    Decreased,
}

impl<T: Scalar> Pred<T> {
    fn new(o: &ScanOptions, ty: &str) -> Result<Pred<T>, ScanError> {
        let bad = |s: &str| ScanError::BadValue(ty.to_owned(), s.trim().to_owned());
        let one = || T::parse(&o.value).ok_or_else(|| bad(&o.value));
        let exact = || T::exact(&o.value, o.rounding).ok_or_else(|| bad(&o.value));
        Ok(match o.compare {
            Compare::Exact => {
                let (lo, hi) = exact()?;
                Pred::Range(lo, hi)
            }
            Compare::NotEqual => {
                let (lo, hi) = exact()?;
                Pred::Outside(lo, hi)
            }
            Compare::IncreasedBy => {
                let (lo, hi) = exact()?;
                Pred::IncreasedBy(lo, hi)
            }
            Compare::DecreasedBy => {
                let (lo, hi) = exact()?;
                Pred::DecreasedBy(lo, hi)
            }
            Compare::Bigger => Pred::Gt(one()?),
            Compare::Smaller => Pred::Lt(one()?),
            Compare::Between => {
                let (a, b) = (one()?, T::parse(&o.value2).ok_or_else(|| bad(&o.value2))?);
                if a <= b { Pred::Range(a, b) } else { Pred::Range(b, a) }
            }
            Compare::Unknown => Pred::Any,
            Compare::Changed => Pred::Changed,
            Compare::Unchanged => Pred::Unchanged,
            Compare::Increased => Pred::Increased,
            Compare::Decreased => Pred::Decreased,
        })
    }

    /// Compares values; `Changed` and `Unchanged` are left to the caller.
    #[inline(always)]
    fn test_values(self, new: T, old: T) -> bool {
        match self {
            Pred::Any | Pred::Changed | Pred::Unchanged => true,
            Pred::Range(lo, hi) => new >= lo && new <= hi,
            Pred::Outside(lo, hi) => new < lo || new > hi,
            Pred::IncreasedBy(lo, hi) => {
                let d = T::sub(new, old);
                d >= lo && d <= hi
            }
            Pred::DecreasedBy(lo, hi) => {
                let d = T::sub(old, new);
                d >= lo && d <= hi
            }
            Pred::Gt(x) => new > x,
            Pred::Lt(x) => new < x,
            Pred::Increased => new > old,
            Pred::Decreased => new < old,
        }
    }
}

impl<T: Scalar> Test for Pred<T> {
    #[inline(always)]
    fn test(&self, new: &[u8], old: &[u8]) -> bool {
        let n = T::SIZE;
        match *self {
            Pred::Changed => new[..n] != old[..n],
            Pred::Unchanged => new[..n] == old[..n],
            p => p.test_values(T::load(new), T::load(old)),
        }
    }

    fn any(&self) -> bool {
        matches!(self, Pred::Any)
    }
}

/// A custom type: the value decoded, then compared like a float.
struct Custom {
    ty: CustomType,
    pred: Pred<f64>,
}

impl Test for Custom {
    fn test(&self, new: &[u8], old: &[u8]) -> bool {
        let n = self.ty.base.size();
        match self.pred {
            Pred::Changed => new[..n] != old[..n],
            Pred::Unchanged => new[..n] == old[..n],
            p => match (self.ty.decode(new), self.ty.decode(old)) {
                (Some(a), Some(b)) => p.test_values(a, b),
                _ => false,
            },
        }
    }

    fn any(&self) -> bool {
        matches!(self.pred, Pred::Any)
    }
}

/// Text, bytes, bits and groups.
enum Raw {
    Pattern(Pattern),
    Group(Vec<GroupItem>, Compare),
    /// Changed (false) or unchanged (true) since the last scan.
    Same(bool),
}

impl Test for Raw {
    fn test(&self, new: &[u8], old: &[u8]) -> bool {
        match self {
            Raw::Pattern(p) => p.matches(new),
            Raw::Group(items, Compare::Exact) => group_matches(items, new),
            Raw::Group(items, c) => {
                let n = group_size(items);
                (new[..n] == old[..n]) == (*c == Compare::Unchanged)
            }
            Raw::Same(same) => {
                let n = new.len().min(old.len());
                (new[..n] == old[..n]) == *same
            }
        }
    }

    fn find(&self, data: &[u8]) -> Option<Vec<usize>> {
        match self {
            Raw::Pattern(p) => Some(p.find_all(data)),
            _ => None,
        }
    }
}

/// A piece of a region for the first scan: slots start in `base..base + len`.
struct Job {
    base: u64,
    len: u64,
    /// `len` plus room for the last value, clipped to the region.
    read_len: usize,
}

fn jobs(regions: &[Region], filter: &RegionFilter, size: usize, align: usize) -> Vec<Job> {
    let mut out = Vec::new();
    for r in regions.iter().filter(|r| filter.accepts(r)) {
        let (mut start, mut end) = (r.base, r.end());
        if let Some((lo, hi)) = filter.range {
            start = start.max(lo);
            end = end.min(hi);
        }
        start = start.next_multiple_of(align as u64);
        while start < end {
            let len = CHUNK.min(end - start);
            let read_len = (len + size as u64 - 1).min(r.end() - start) as usize;
            out.push(Job { base: start, len, read_len });
            start += len;
        }
    }
    out
}

/// Scans for one layout of `size` bytes per hit.
fn run_part<P: Test>(ctx: &Ctx, test: &P, layout: Layout, size: usize, prev: Option<&Part>) -> Result<Part, ScanError> {
    let progress = ctx.progress;
    let bytes_read = &ctx.bytes_read;
    let (chunks, align): (Vec<Chunk>, usize) = match prev {
        None => {
            let align = ctx.options.align.min(size.next_power_of_two()).max(1);
            let jobs = jobs(ctx.regions, &ctx.options.filter, size, align);
            progress.total.fetch_add(jobs.iter().map(|j| j.len).sum(), Ordering::Relaxed);
            let chunks = jobs
                .par_iter()
                .map_init(Vec::new, |buf, job| {
                    if progress.cancelled() {
                        return None;
                    }
                    let chunk = first_chunk(ctx.handle, job, test, align, size, buf, bytes_read);
                    progress.done.fetch_add(job.len, Ordering::Relaxed);
                    chunk
                })
                .flatten()
                .collect();
            (chunks, align)
        }
        Some(prev) => {
            let base = ctx.baseline_part(&prev.layout);
            if matches!(base, Some(None)) {
                return Ok(Part::new(layout, size, prev.align, Vec::new()));
            }
            let base = base.flatten();
            progress.total.fetch_add(prev.chunks.len() as u64, Ordering::Relaxed);
            let chunks = prev
                .chunks
                .par_iter()
                .map_init(Vec::new, |buf, chunk| {
                    if progress.cancelled() {
                        return None;
                    }
                    let old = Old { prev, base };
                    let next = next_chunk(ctx.handle, chunk, test, &old, size, buf, bytes_read);
                    progress.done.fetch_add(1, Ordering::Relaxed);
                    next
                })
                .flatten()
                .collect();
            (chunks, prev.align)
        }
    };
    Ok(Part::new(layout, size, align, chunks))
}

fn first_chunk<P: Test>(
    handle: &dyn ProcessHandle,
    job: &Job,
    test: &P,
    align: usize,
    size: usize,
    buf: &mut Vec<u8>,
    bytes_read: &AtomicU64,
) -> Option<Chunk> {
    buf.resize(job.read_len, 0);
    let n = handle.read(job.base, buf).unwrap_or(0);
    bytes_read.fetch_add(n as u64, Ordering::Relaxed);
    if n < size {
        return None;
    }
    let data = &buf[..n];
    // Slots start below `slots`, and the whole value must have been read.
    let slots = (job.len as usize).min(n - size + 1);
    if test.any() {
        let data = data[..slots - 1 + size].to_vec();
        return Some(Chunk { base: job.base, hits: Hits::All { data, slots: slots as u32 } });
    }
    let mut offsets = Vec::new();
    let mut values = Vec::new();
    match test.find(data) {
        Some(found) => {
            for o in found.into_iter().filter(|&o| o < slots && o % align == 0) {
                offsets.push(o as u32);
                values.extend_from_slice(&data[o..o + size]);
            }
        }
        None => {
            for o in (0..slots).step_by(align) {
                let v = &data[o..o + size];
                if test.test(v, v) {
                    offsets.push(o as u32);
                    values.extend_from_slice(v);
                }
            }
        }
    }
    (!offsets.is_empty()).then_some(Chunk { base: job.base, hits: Hits::List { offsets, values } })
}

/// Where a next scan finds the values it compares with.
struct Old<'a> {
    /// The previous scan; its hits are checked again.
    prev: &'a Part,
    /// The scan to compare with instead, if not the previous one.
    base: Option<&'a Part>,
}

impl Old<'_> {
    /// The old value at `addr`; `stored` is what the previous scan saw there.
    #[inline(always)]
    fn at<'b>(&'b self, addr: u64, stored: &'b [u8]) -> Option<&'b [u8]> {
        match self.base {
            Some(b) => b.value_at(addr),
            None => Some(stored),
        }
    }
}

/// Checks the hits of a chunk again: each is read anew (`size` bytes) and
/// tested against its old value.
fn next_chunk<P: Test>(
    handle: &dyn ProcessHandle,
    chunk: &Chunk,
    test: &P,
    old: &Old,
    size: usize,
    buf: &mut Vec<u8>,
    bytes_read: &AtomicU64,
) -> Option<Chunk> {
    let align = old.prev.align;
    let old_size = old.prev.size;
    let mut offsets = Vec::new();
    let mut values = Vec::new();
    let mut keep = |o: usize, v: &[u8], stored: &[u8]| {
        if let Some(was) = old.at(chunk.base + o as u64, stored)
            && test.test(v, was)
        {
            offsets.push(o as u32);
            values.extend_from_slice(v);
        }
    };
    match &chunk.hits {
        Hits::All { data: snapshot, slots } => {
            buf.resize(snapshot.len().max(*slots as usize + size), 0);
            let n = handle.read(chunk.base, buf).unwrap_or(0);
            bytes_read.fetch_add(n as u64, Ordering::Relaxed);
            let slots = (*slots as usize).min((n + 1).saturating_sub(size));
            for o in (0..slots).step_by(align) {
                keep(o, &buf[o..o + size], &snapshot[o..o + old_size]);
            }
            // Nothing dropped out (common for "unchanged" right after an unknown
            // scan): a snapshot is smaller than an offset list.
            if offsets.len() == slots.div_ceil(align) && slots > 0 {
                let data = buf[..slots - 1 + size].to_vec();
                return Some(Chunk { base: chunk.base, hits: Hits::All { data, slots: slots as u32 } });
            }
        }
        Hits::List { offsets: old_offsets, values: old_values } => {
            let first = old_offsets[0] as usize;
            let end = *old_offsets.last().unwrap() as usize + size;
            buf.resize(end - first, 0);
            let n = handle.read(chunk.base + first as u64, buf).unwrap_or(0);
            bytes_read.fetch_add(n as u64, Ordering::Relaxed);
            for (k, &o) in old_offsets.iter().enumerate() {
                let at = o as usize - first;
                if at + size > n {
                    break;
                }
                keep(o as usize, &buf[at..at + size], &old_values[k * old_size..(k + 1) * old_size]);
            }
        }
    }
    (!offsets.is_empty()).then_some(Chunk { base: chunk.base, hits: Hits::List { offsets, values } })
}

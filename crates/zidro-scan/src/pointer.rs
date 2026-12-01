//! The pointer scanner: finds chains like `[[game.exe+1F3A20]+38]+10` that
//! lead from a module (which loads at a known place) to an address on the
//! heap (which moves every run).
//!
//! It works backwards. First it maps every 8-byte value in writable memory
//! that points into writable memory. Then, starting at the target, it looks
//! up the pointers whose value lies at most `max_offset` below each address
//! of the current level; a pointer stored in a module ends a chain, any other
//! one becomes an address of the next level.

use std::collections::HashSet;
use std::fmt;
use std::io::{Read, Write};

use rayon::prelude::*;
use zidro_core::{Module, ProcessHandle, Region};

use crate::{Progress, ScanError};

const CHUNK: u64 = 2 << 20;
/// Addresses kept per level; beyond this the scan stops widening.
const MAX_NODES: usize = 1 << 21;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointerOptions {
    /// Most pointers to follow, 1 to 8.
    pub max_depth: usize,
    /// Largest offset from a pointer's value to the next address.
    pub max_offset: u64,
    /// Largest negative offset: a pointer may point this far past the next
    /// address (0 for none).
    pub max_negative: u64,
    /// Most paths to return.
    pub limit: usize,
    /// Offsets the paths must end with, the last one nearest the target;
    /// `None` takes any. `[Some(0x38), None]` keeps `[[b]+38]+…`.
    pub ends_with: Vec<Option<u64>>,
    /// Only paths that start in these modules (by name); empty for all.
    pub modules: Vec<String>,
}

impl Default for PointerOptions {
    fn default() -> Self {
        PointerOptions {
            max_depth: 4,
            max_offset: 0x1000,
            max_negative: 0,
            limit: 10_000,
            ends_with: Vec::new(),
            modules: Vec::new(),
        }
    }
}

impl PointerOptions {
    /// Whether `offset` may be the one `depth` levels away from the target (1 is nearest).
    fn allows(&self, depth: usize, offset: u64) -> bool {
        let n = self.ends_with.len();
        depth > n || self.ends_with[n - depth].is_none_or(|o| o == offset)
    }
}

/// Parses offsets a path must end with: hex numbers or `*`, separated by
/// spaces or commas, e.g. `38 * 10`. A leading `-` makes an offset negative.
pub fn parse_offsets(text: &str) -> Option<Vec<Option<u64>>> {
    text.split([' ', ','])
        .filter(|w| !w.is_empty())
        .map(|w| {
            if w == "*" || w == "?" {
                return Some(None);
            }
            let (neg, digits) = match w.strip_prefix('-') {
                Some(d) => (true, d),
                None => (false, w.strip_prefix('+').unwrap_or(w)),
            };
            let v = u64::from_str_radix(digits.trim_start_matches("0x"), 16).ok()?;
            Some(Some(if neg { v.wrapping_neg() } else { v }))
        })
        .collect()
}

/// `[module+offset]`, then for each entry of `offsets` add it, reading a
/// pointer in between: `[[module+offset]+offsets[0]]+offsets[1]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PointerPath {
    pub module: String,
    pub offset: u64,
    pub offsets: Vec<u64>,
}

impl PointerPath {
    /// Follows the path in a process as it is now.
    pub fn resolve(&self, modules: &[Module], read_ptr: &dyn Fn(u64) -> Option<u64>) -> Option<u64> {
        let base = modules.iter().find(|m| m.name.eq_ignore_ascii_case(&self.module))?.base;
        let mut addr = read_ptr(base + self.offset)?;
        for (i, &o) in self.offsets.iter().enumerate() {
            addr = addr.wrapping_add(o);
            if i + 1 < self.offsets.len() {
                addr = read_ptr(addr)?;
            }
        }
        Some(addr)
    }
}

impl PointerPath {
    /// How many pointers it reads.
    pub fn depth(&self) -> usize {
        self.offsets.len()
    }

    /// Parses what [`Display`](fmt::Display) writes: `[[game.exe+10]+38]-8`.
    pub fn parse(text: &str) -> Option<PointerPath> {
        let t = text.trim();
        let depth = t.bytes().take_while(|&b| b == b'[').count();
        let mut rest = &t[depth..];
        let close = rest.find(']')?;
        let (module, offset) = rest[..close].rsplit_once('+')?;
        let offset = u64::from_str_radix(offset, 16).ok()?;
        rest = &rest[close + 1..];
        let mut offsets = Vec::new();
        for level in 0..depth {
            let end = if level + 1 < depth { rest.find(']')? } else { rest.len() };
            let part = &rest[..end];
            offsets.push(match part.as_bytes().first() {
                None => 0,
                Some(b'+') => u64::from_str_radix(&part[1..], 16).ok()?,
                Some(b'-') => u64::from_str_radix(&part[1..], 16).ok()?.wrapping_neg(),
                _ => return None,
            });
            rest = if level + 1 < depth { &rest[end + 1..] } else { "" };
        }
        Some(PointerPath { module: module.to_owned(), offset, offsets })
    }
}

impl fmt::Display for PointerPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = format!("[{}+{:X}]", self.module, self.offset);
        for (i, &o) in self.offsets.iter().enumerate() {
            let plus = match o {
                0 => String::new(),
                o if o > i64::MAX as u64 => format!("-{:X}", o.wrapping_neg()),
                o => format!("+{o:X}"),
            };
            s = if i + 1 < self.offsets.len() { format!("[{s}{plus}]") } else { format!("{s}{plus}") };
        }
        f.write_str(&s)
    }
}

#[derive(Clone, Debug, Default)]
pub struct PointerScan {
    pub paths: Vec<PointerPath>,
    /// The limit was reached, or a level had to be cut short.
    pub truncated: bool,
    /// Pointers found in memory, for the curious.
    pub pointers: usize,
}

struct Node {
    addr: u64,
    /// Index of the node this one points towards; `u32::MAX` for the target.
    parent: u32,
    offset: u64,
}

/// Every pointer in a process's writable memory at one moment, with the
/// modules it had then. Scanning a map again needs no process, so a map
/// saved in one run can be compared with one from another.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PointerMap {
    /// (value, address), sorted by value.
    pointers: Vec<(u64, u64)>,
    modules: Vec<Module>,
    /// The address the map was made for, if any; kept in files.
    pub target: Option<u64>,
}

const MAP_MAGIC: &[u8; 8] = b"ZPMAP\0\0\x01";

impl PointerMap {
    /// Reads the pointers of a process.
    pub fn capture(
        handle: &dyn ProcessHandle,
        regions: &[Region],
        modules: &[Module],
        progress: &Progress,
    ) -> Result<PointerMap, ScanError> {
        let writable: Vec<&Region> = regions.iter().filter(|r| r.protection.read && r.protection.write).collect();
        let pointers = pointer_map(handle, &writable, progress)?;
        let modules = modules.iter().map(|m| Module { path: None, ..m.clone() }).collect();
        Ok(PointerMap { pointers, modules, target: None })
    }

    pub fn len(&self) -> usize {
        self.pointers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pointers.is_empty()
    }

    pub fn write(&self, w: &mut dyn std::io::Write) -> std::io::Result<()> {
        let mut w = std::io::BufWriter::new(w);
        w.write_all(MAP_MAGIC)?;
        w.write_all(&self.target.map_or(u64::MAX, |t| t).to_le_bytes())?;
        w.write_all(&(self.modules.len() as u64).to_le_bytes())?;
        for m in &self.modules {
            w.write_all(&(m.name.len() as u64).to_le_bytes())?;
            w.write_all(m.name.as_bytes())?;
            w.write_all(&m.base.to_le_bytes())?;
            w.write_all(&m.size.to_le_bytes())?;
        }
        w.write_all(&(self.pointers.len() as u64).to_le_bytes())?;
        for &(v, a) in &self.pointers {
            w.write_all(&v.to_le_bytes())?;
            w.write_all(&a.to_le_bytes())?;
        }
        w.flush()
    }

    pub fn read(r: &mut dyn std::io::Read) -> std::io::Result<PointerMap> {
        let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_owned());
        let mut r = std::io::BufReader::new(r);
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        if &magic != MAP_MAGIC {
            return Err(bad("not a pointer map"));
        }
        let target = Some(read_u64(&mut r)?).filter(|&t| t != u64::MAX);
        let n = read_u64(&mut r)?;
        if n > 1 << 16 {
            return Err(bad("too many modules"));
        }
        let mut modules = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let len = read_u64(&mut r)?;
            if len > 4096 {
                return Err(bad("module name too long"));
            }
            let mut name = vec![0u8; len as usize];
            r.read_exact(&mut name)?;
            let name = String::from_utf8(name).map_err(|_| bad("module name is not UTF-8"))?;
            let (base, size) = (read_u64(&mut r)?, read_u64(&mut r)?);
            modules.push(Module { name, base, size, path: None });
        }
        let n = read_u64(&mut r)?;
        if n > 1 << 32 {
            return Err(bad("too many pointers"));
        }
        let mut pointers = Vec::with_capacity(n as usize);
        let mut buf = [0u8; 16];
        for _ in 0..n {
            r.read_exact(&mut buf)?;
            let v = u64::from_le_bytes(buf[..8].try_into().unwrap());
            pointers.push((v, u64::from_le_bytes(buf[8..].try_into().unwrap())));
        }
        if !pointers.is_sorted() {
            return Err(bad("pointers out of order"));
        }
        Ok(PointerMap { pointers, modules, target })
    }

    /// Finds paths from modules to `target`.
    pub fn scan(&self, target: u64, options: &PointerOptions, progress: &Progress) -> Result<PointerScan, ScanError> {
        find_paths(&self.pointers, &self.modules, target, options, progress)
    }
}

/// Finds pointer paths from modules to `target`.
pub fn scan_pointers(
    handle: &dyn ProcessHandle,
    regions: &[Region],
    modules: &[Module],
    target: u64,
    options: &PointerOptions,
    progress: &Progress,
) -> Result<PointerScan, ScanError> {
    PointerMap::capture(handle, regions, modules, progress)?.scan(target, options, progress)
}

fn find_paths(
    map: &[(u64, u64)],
    modules: &[Module],
    target: u64,
    options: &PointerOptions,
    progress: &Progress,
) -> Result<PointerScan, ScanError> {
    let wanted =
        |m: &Module| options.modules.is_empty() || options.modules.iter().any(|n| n.eq_ignore_ascii_case(&m.name));
    let mut mods: Vec<&Module> = modules.iter().collect();
    mods.sort_by_key(|m| m.base);
    let module_of = |addr: u64| {
        let i = mods.partition_point(|m| m.base <= addr);
        i.checked_sub(1).map(|i| mods[i]).filter(|m| m.contains(addr))
    };

    let mut out = PointerScan { pointers: map.len(), ..Default::default() };
    let mut nodes = vec![Node { addr: target, parent: u32::MAX, offset: 0 }];
    let mut level = 0..1;
    let mut seen: HashSet<u64> = HashSet::from([target]);
    for depth in 1..=options.max_depth.clamp(1, 8) {
        let next_start = nodes.len();
        for n in level.clone() {
            if progress.cancelled() {
                return Err(ScanError::Cancelled);
            }
            let addr = nodes[n].addr;
            let lo = map.partition_point(|&(v, _)| v < addr.saturating_sub(options.max_offset));
            let hi = addr.saturating_add(options.max_negative);
            for &(value, at) in map[lo..].iter().take_while(|&&(v, _)| v <= hi) {
                let offset = addr.wrapping_sub(value);
                if !options.allows(depth, offset) {
                    continue;
                }
                if let Some(m) = module_of(at) {
                    // A pointer in another module ends the chain without a path.
                    if !wanted(m) || depth < options.ends_with.len() {
                        continue;
                    }
                    out.paths.push(path(&nodes, n, m, at, offset));
                    if out.paths.len() >= options.limit {
                        out.truncated = true;
                        return Ok(out);
                    }
                } else if depth < options.max_depth && seen.insert(at) {
                    if nodes.len() - next_start >= MAX_NODES {
                        out.truncated = true;
                        continue;
                    }
                    nodes.push(Node { addr: at, parent: n as u32, offset });
                }
            }
        }
        level = next_start..nodes.len();
        if level.is_empty() {
            break;
        }
    }
    Ok(out)
}

fn read_u64(r: &mut dyn std::io::Read) -> std::io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

/// The path from a pointer in `module` at `at`, through node `n`, to the target.
fn path(nodes: &[Node], mut n: usize, module: &Module, at: u64, offset: u64) -> PointerPath {
    let mut offsets = vec![offset];
    while nodes[n].parent != u32::MAX {
        offsets.push(nodes[n].offset);
        n = nodes[n].parent as usize;
    }
    PointerPath { module: module.name.clone(), offset: at - module.base, offsets }
}

/// Every aligned 8-byte value in `regions` that points into one of them, as
/// (value, address), sorted by value.
fn pointer_map(
    handle: &dyn ProcessHandle,
    regions: &[&Region],
    progress: &Progress,
) -> Result<Vec<(u64, u64)>, ScanError> {
    let mut ranges: Vec<(u64, u64)> = regions.iter().map(|r| (r.base, r.end())).collect();
    ranges.sort_unstable();
    let points_in = |v: u64| {
        let i = ranges.partition_point(|&(b, _)| b <= v);
        i > 0 && v < ranges[i - 1].1
    };
    let chunks: Vec<(u64, u64)> = regions
        .iter()
        .flat_map(|r| (r.base..r.end()).step_by(CHUNK as usize).map(move |a| (a, (r.end() - a).min(CHUNK))))
        .collect();
    progress.set_total(chunks.iter().map(|c| c.1).sum());
    let parts: Vec<Vec<(u64, u64)>> = chunks
        .par_iter()
        .map_init(Vec::new, |buf: &mut Vec<u8>, &(addr, len)| {
            if progress.cancelled() {
                return Vec::new();
            }
            buf.resize(len as usize, 0);
            let n = handle.read(addr, buf).unwrap_or(0);
            progress.advance(len);
            buf[..n - n % 8]
                .chunks_exact(8)
                .enumerate()
                .filter_map(|(i, c)| {
                    let v = u64::from_le_bytes(c.try_into().unwrap());
                    points_in(v).then_some((v, addr + i as u64 * 8))
                })
                .collect()
        })
        .collect();
    if progress.cancelled() {
        return Err(ScanError::Cancelled);
    }
    let mut map: Vec<(u64, u64)> = parts.into_iter().flatten().collect();
    map.par_sort_unstable();
    Ok(map)
}

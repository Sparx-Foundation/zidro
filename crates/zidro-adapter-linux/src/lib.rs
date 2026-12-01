//! The built-in Linux memory adapter.
//!
//! Processes come from `/proc`, regions and modules from `/proc/<pid>/maps`,
//! reads go through `process_vm_readv` and writes through `/proc/<pid>/mem`,
//! which can also write to read-only pages such as code. Both need ptrace
//! rights over the target: the same user and a permissive
//! `kernel.yama.ptrace_scope`, or root.
//!
//! Parsing `maps` is plain text work, so it lives here and is tested on every
//! platform.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use zidro_core::{HeapBlock, Module, Protection, Region, RegionKind};

#[cfg(target_os = "linux")]
mod debug;
#[cfg(target_os = "linux")]
mod engine;
#[cfg(target_os = "linux")]
mod imp;
#[cfg(target_os = "linux")]
mod inject;
#[cfg(target_os = "linux")]
pub use imp::Linux;

/// Translates a [`Protection`] to `mmap`/`mprotect` `PROT_*` bits. Unreadable
/// protections can't be requested, so read is always on.
#[cfg(target_os = "linux")]
fn prot_flags(p: Protection) -> u64 {
    inject::PROT_READ | if p.write { inject::PROT_WRITE } else { 0 } | if p.execute { inject::PROT_EXEC } else { 0 }
}

/// One line of `/proc/<pid>/maps`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Mapping {
    start: u64,
    end: u64,
    read: bool,
    write: bool,
    execute: bool,
    inode: u64,
    /// The file, or a pseudo name like `[heap]`; empty for anonymous memory.
    path: String,
}

impl Mapping {
    fn is_file(&self) -> bool {
        self.inode != 0 && self.path.starts_with('/')
    }
}

fn parse_maps(text: &str) -> Vec<Mapping> {
    text.lines().filter_map(parse_line).collect()
}

fn parse_line(line: &str) -> Option<Mapping> {
    // start-end perms offset dev inode [path]; the path may contain spaces.
    let mut rest = line;
    let mut field = || {
        rest = rest.trim_start();
        let end = rest.find(' ').unwrap_or(rest.len());
        let (f, r) = rest.split_at(end);
        rest = r;
        f
    };
    let (range, perms, _offset, _dev, inode) = (field(), field(), field(), field(), field());
    let (start, end) = range.split_once('-')?;
    let perms = perms.as_bytes();
    if perms.len() < 3 {
        return None;
    }
    let mut path = rest.trim_start().to_owned();
    // A file deleted while mapped keeps its old name plus this suffix.
    if let Some(p) = path.strip_suffix(" (deleted)") {
        path = p.to_owned();
    }
    Some(Mapping {
        start: u64::from_str_radix(start, 16).ok()?,
        end: u64::from_str_radix(end, 16).ok()?,
        read: perms[0] == b'r',
        write: perms[1] == b'w',
        execute: perms[2] == b'x',
        inode: inode.parse().ok()?,
        path,
    })
}

/// Files with code mapped from them: the executable and its shared libraries.
fn module_paths(maps: &[Mapping]) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for m in maps.iter().filter(|m| m.is_file() && m.execute) {
        if !out.contains(&m.path.as_str()) {
            out.push(&m.path);
        }
    }
    out
}

/// Readable regions. `[vvar]` and `[vsyscall]` are left out: they can't be
/// read from another process.
fn regions(maps: &[Mapping]) -> Vec<Region> {
    let modules = module_paths(maps);
    maps.iter()
        .filter(|m| m.read && m.path != "[vvar]" && m.path != "[vsyscall]" && m.end > m.start)
        .map(|m| {
            let kind = if m.is_file() && modules.contains(&m.path.as_str()) {
                RegionKind::Image
            } else if m.is_file() {
                RegionKind::Mapped
            } else {
                RegionKind::Private
            };
            Region {
                base: m.start,
                size: m.end - m.start,
                protection: Protection { read: m.read, write: m.write, execute: m.execute },
                kind,
            }
        })
        .collect()
}

/// Modules, each spanning all of its file's mappings, with `exe` first.
fn modules(maps: &[Mapping], exe: Option<&Path>) -> Vec<Module> {
    let mut span: HashMap<&str, (u64, u64)> = HashMap::new();
    for m in maps.iter().filter(|m| m.is_file()) {
        let e = span.entry(&m.path).or_insert((m.start, m.end));
        e.0 = e.0.min(m.start);
        e.1 = e.1.max(m.end);
    }
    let mut out: Vec<Module> = module_paths(maps)
        .into_iter()
        .map(|p| {
            let (base, end) = span[p];
            let path = PathBuf::from(p);
            let name = path.file_name().map_or_else(|| p.to_owned(), |n| n.to_string_lossy().into_owned());
            Module { name, base, size: end - base, path: Some(path) }
        })
        .collect();
    out.sort_by_key(|m| m.base);
    if let Some(i) = exe.and_then(|exe| out.iter().position(|m| m.path.as_deref() == Some(exe))) {
        let main = out.remove(i);
        out.insert(0, main);
    }
    out
}

/// Whether the ELF file starting with `header` is 64-bit.
/// Walks the chunks of glibc's main heap (`[heap]`), read into `mem`, which
/// starts at `base`. Each chunk is its previous chunk's size (when free) and
/// its own size with flags; a chunk is in use when the next one's
/// `PREV_INUSE` bit says so. Freed chunks in glibc's caches count as used.
fn glibc_chunks(mem: &[u8], base: u64, limit: usize) -> Vec<HeapBlock> {
    let word = |at: usize| mem.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes")));
    let mut out = Vec::new();
    let mut p = 0usize;
    while out.len() < limit {
        let Some(size) = word(p + 8).map(|s| (s & !7) as usize) else { break };
        if size < 32 || p + size > mem.len() {
            break;
        }
        let next = p + size;
        // The last chunk is the top chunk: free space at the end.
        let used = next < mem.len() && word(next + 8).is_some_and(|s| s & 1 == 1);
        out.push(HeapBlock { heap: base, addr: base + p as u64 + 16, size: size as u64 - 16, used });
        p = next;
    }
    out
}

fn is_elf64(header: &[u8]) -> bool {
    header.len() >= 5 && header[..4] == *b"\x7fELF" && header[4] == 2
}

#[cfg(test)]
mod tests {
    #[test]
    fn walks_heap_chunks() {
        let mut mem = vec![0u8; 0x100];
        let put = |m: &mut Vec<u8>, at: usize, v: u64| m[at..at + 8].copy_from_slice(&v.to_le_bytes());
        // 0x40 used, 0x30 free, 0x20 used (the next one's PREV_INUSE), top chunk.
        put(&mut mem, 0x08, 0x40 | 1);
        put(&mut mem, 0x48, 0x30 | 1);
        put(&mut mem, 0x78, 0x20);
        put(&mut mem, 0x98, 0x68 | 1);
        let b = super::glibc_chunks(&mem, 0x1000, 100);
        let got: Vec<(u64, u64, bool)> = b.iter().map(|b| (b.addr, b.size, b.used)).collect();
        assert_eq!(got, [(0x1010, 0x30, true), (0x1050, 0x20, false), (0x1080, 0x10, true), (0x10A0, 0x58, false)]);
        assert_eq!(super::glibc_chunks(&mem, 0x1000, 2).len(), 2);
    }

    use super::*;

    const MAPS: &str = "\
55d0c8a00000-55d0c8a02000 r--p 00000000 08:01 1234 /usr/bin/game
55d0c8a02000-55d0c8a05000 r-xp 00002000 08:01 1234 /usr/bin/game
55d0c8a05000-55d0c8a06000 rw-p 00005000 08:01 1234 /usr/bin/game
55d0c9000000-55d0c9021000 rw-p 00000000 00:00 0 [heap]
7f1000000000-7f1000001000 r--p 00000000 08:01 99 /usr/share/data file.bin
7f2000000000-7f2000028000 r--p 00000000 08:01 77 /usr/lib/libc.so.6
7f2000028000-7f20001bd000 r-xp 00028000 08:01 77 /usr/lib/libc.so.6
7f20001bd000-7f20001be000 ---p 001bd000 08:01 77 /usr/lib/libc.so.6
7f3000000000-7f3000021000 rw-p 00000000 00:00 0
7f4000000000-7f4000001000 r-xp 00000000 08:01 55 /tmp/plugin.so (deleted)
7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0 [stack]
7ffd00100000-7ffd00104000 r--p 00000000 00:00 0 [vvar]
7ffd00104000-7ffd00106000 r-xp 00000000 00:00 0 [vdso]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]
";

    #[test]
    fn parses_lines() {
        let maps = parse_maps(MAPS);
        assert_eq!(maps.len(), 14);
        assert_eq!(maps[4].path, "/usr/share/data file.bin");
        assert_eq!(maps[9].path, "/tmp/plugin.so");
        assert_eq!(maps[8].path, "");
        assert!(maps[1].execute && !maps[1].write);
    }

    #[test]
    fn modules_span_their_mappings() {
        let maps = parse_maps(MAPS);
        let mods = modules(&maps, Some(Path::new("/usr/bin/game")));
        let names: Vec<&str> = mods.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["game", "libc.so.6", "plugin.so"]);
        assert_eq!((mods[0].base, mods[0].size), (0x55d0c8a00000, 0x6000));
        assert_eq!(mods[1].size, 0x1be000);
    }

    #[test]
    fn region_kinds_and_filters() {
        let rs = regions(&parse_maps(MAPS));
        let kind = |base: u64| rs.iter().find(|r| r.base == base).map(|r| r.kind);
        assert_eq!(kind(0x55d0c8a05000), Some(RegionKind::Image));
        assert_eq!(kind(0x55d0c9000000), Some(RegionKind::Private));
        assert_eq!(kind(0x7f1000000000), Some(RegionKind::Mapped));
        assert_eq!(kind(0x7f20001bd000), None, "no access");
        assert_eq!(kind(0x7ffd00100000), None, "vvar");
        assert_eq!(kind(0xffffffffff600000), None, "vsyscall");
        assert!(rs.windows(2).all(|w| w[0].base < w[1].base));
    }

    #[test]
    fn elf_class() {
        assert!(is_elf64(b"\x7fELF\x02\x01\x01"));
        assert!(!is_elf64(b"\x7fELF\x01\x01\x01"));
        assert!(!is_elf64(b"MZ"));
    }
}

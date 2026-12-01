//! Symbols from a module's file on disk: the symbol tables of ELF and
//! Mach-O files, and for PE files the PDB that belongs to them. Exports read
//! from memory ([`pe`](crate::pe)) only name what a DLL exports; these name
//! the rest too.

use std::path::{Path, PathBuf};

use object::{Object, ObjectSegment, ObjectSymbol, SymbolKind};

/// Files bigger than this are not read for symbols.
const MAX_FILE: u64 = 1 << 30;

/// Names found in a module's files, as offsets from where it loads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileSymbols {
    pub list: Vec<(u64, String)>,
    /// Where they came from: the module file, or its PDB.
    pub source: Option<PathBuf>,
}

/// Reads the symbols of the module file at `path`; for PE files, from a
/// matching PDB in the file's folder, at the path the file names, or in
/// `pdb_dirs` (plain or laid out like a symbol store).
pub fn file_symbols(path: &Path, pdb_dirs: &[PathBuf]) -> FileSymbols {
    let Some(data) = read_small(path) else { return FileSymbols::default() };
    let Ok(file) = object::File::parse(&*data) else { return FileSymbols::default() };
    if let Ok(Some(cv)) = file.pdb_info() {
        let pdb = String::from_utf8_lossy(cv.path()).into_owned();
        return pdb_candidates(path, &pdb, &cv.guid(), cv.age(), pdb_dirs)
            .into_iter()
            .find_map(|p| pdb_symbols(&p, &cv.guid()).map(|list| FileSymbols { list, source: Some(p) }))
            .unwrap_or_default();
    }
    // Offsets count from the lowest segment that is in the file: where the
    // module's mapping starts.
    let base = file.segments().filter(|s| s.file_range().1 > 0).map(|s| s.address()).min().unwrap_or(0);
    let mut list: Vec<(u64, String)> = file
        .symbols()
        .chain(file.dynamic_symbols())
        .filter(|s| s.is_definition() && matches!(s.kind(), SymbolKind::Text | SymbolKind::Data) && s.address() >= base)
        .filter_map(|s| {
            let name = s.name().ok()?;
            // Mach-O prefixes C names with an underscore.
            let name = match file.format() {
                object::BinaryFormat::MachO => name.strip_prefix('_').unwrap_or(name),
                _ => name,
            };
            (!name.is_empty()).then(|| (s.address() - base, name.to_owned()))
        })
        .collect();
    list.sort();
    list.dedup();
    let source = (!list.is_empty()).then(|| path.to_owned());
    FileSymbols { list, source }
}

fn read_small(path: &Path) -> Option<Vec<u8>> {
    let len = std::fs::metadata(path).ok()?.len();
    (len <= MAX_FILE).then(|| std::fs::read(path).ok()).flatten()
}

/// Where a PDB may be: as named, next to the module, in each folder of
/// `dirs`, and there in symbol store layout (`name.pdb/GUIDAGE/name.pdb`).
fn pdb_candidates(module: &Path, pdb: &str, guid: &[u8; 16], age: u32, dirs: &[PathBuf]) -> Vec<PathBuf> {
    // The stored path is from the build machine, often with backslashes.
    let name = pdb.rsplit(['\\', '/']).next().unwrap_or(pdb).to_owned();
    let mut out = vec![PathBuf::from(pdb)];
    if let Some(dir) = module.parent() {
        out.push(dir.join(&name));
    }
    let key = format!("{}{age:X}", guid_text(guid));
    for d in dirs {
        out.push(d.join(&name));
        out.push(d.join(&name).join(&key).join(&name));
    }
    out
}

/// A GUID as symbol stores write it: the first three fields little endian.
fn guid_text(g: &[u8; 16]) -> String {
    let mut b = *g;
    b[..4].reverse();
    b[4..6].reverse();
    b[6..8].reverse();
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// The public symbols of a PDB, if it is the one with `guid`.
fn pdb_symbols(path: &Path, guid: &[u8; 16]) -> Option<Vec<(u64, String)>> {
    use pdb::FallibleIterator;
    let file = std::fs::File::open(path).ok()?;
    let mut pdb = pdb::PDB::open(file).ok()?;
    if pdb.pdb_information().ok()?.guid.to_bytes_le() != *guid {
        return None;
    }
    let map = pdb.address_map().ok()?;
    let symbols = pdb.global_symbols().ok()?;
    let mut iter = symbols.iter();
    let mut list = Vec::new();
    while let Ok(Some(s)) = iter.next() {
        if let Ok(pdb::SymbolData::Public(p)) = s.parse()
            && let Some(rva) = p.offset.to_rva(&map)
        {
            list.push((rva.0 as u64, p.name.to_string().into_owned()));
        }
    }
    list.sort();
    list.dedup();
    Some(list)
}

/// Local folders named in `_NT_SYMBOL_PATH`: `srv*C:\sym*https://…` gives
/// `C:\sym`, `cache*C:\c` gives `C:\c`, a plain entry is a folder.
pub fn symbol_path_dirs(var: &str) -> Vec<PathBuf> {
    var.split(';')
        .filter_map(|e| {
            let parts: Vec<&str> = e.split('*').collect();
            let dir = match parts.first()?.to_ascii_lowercase().as_str() {
                "srv" | "symsrv" | "cache" => parts.iter().skip(1).find(|p| !p.contains("://") && !p.is_empty())?,
                _ if parts.len() == 1 => parts[0],
                _ => return None,
            };
            (!dir.trim().is_empty()).then(|| PathBuf::from(dir.trim()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_paths() {
        let dirs = symbol_path_dirs(r"srv*C:\sym*https://msdl.microsoft.com/download/symbols;D:\mine;cache*E:\c;;");
        assert_eq!(dirs, [PathBuf::from(r"C:\sym"), PathBuf::from(r"D:\mine"), PathBuf::from(r"E:\c")]);
    }

    #[test]
    fn guids_as_symbol_stores_write_them() {
        let raw = [0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        assert_eq!(guid_text(&raw), "00112233445566778899AABBCCDDEEFF");
        let c = pdb_candidates(Path::new("/g/game.exe"), r"C:\build\game.pdb", &raw, 2, &[PathBuf::from("/s")]);
        assert!(c.contains(&PathBuf::from("/g/game.pdb")));
        assert!(c.contains(&PathBuf::from("/s/game.pdb/00112233445566778899AABBCCDDEEFF2/game.pdb")));
    }

    #[test]
    fn reads_its_own_elf_symbols() {
        // The test binary itself is an ELF (or Mach-O) file with a symbol table.
        let exe = std::env::current_exe().unwrap();
        let found = file_symbols(&exe, &[]);
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            assert!(
                found.list.iter().any(|(_, n)| n.contains("reads_its_own_elf_symbols")),
                "{} symbols",
                found.list.len()
            );
            assert_eq!(found.source.as_deref(), Some(exe.as_path()));
        }
        assert_eq!(file_symbols(Path::new("/does/not/exist"), &[]), FileSymbols::default());
    }
}

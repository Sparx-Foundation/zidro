use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use zidro_core::Module;

use crate::files::{FileSymbols, file_symbols};
use crate::{Read, pe};

/// How far past an export an address may be and still be named after it.
/// Beyond that it's likely a different, unexported function.
const MAX_OFFSET: u64 = 0x1000;

/// Where a name comes from. Of several names for one address, the first
/// kind in this order is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SymbolKind {
    /// Given by the user.
    Label,
    /// From the module's export table in memory.
    Export,
    /// From the module's file or its PDB.
    File,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub addr: u64,
    /// Index into [`Symbols::modules`].
    pub module: usize,
    pub name: String,
    pub kind: SymbolKind,
}

/// Symbols read from module files, by path, so a reload doesn't parse them again.
#[derive(Default)]
pub struct FileSymbolCache(Mutex<HashMap<PathBuf, Arc<FileSymbols>>>);

impl FileSymbolCache {
    pub fn get(&self, path: &Path, pdb_dirs: &[PathBuf]) -> Arc<FileSymbols> {
        if let Some(s) = self.0.lock().expect("cache lock").get(path) {
            return s.clone();
        }
        let s = Arc::new(file_symbols(path, pdb_dirs));
        self.0.lock().expect("cache lock").insert(path.to_owned(), s.clone());
        s
    }
}

/// Named addresses in all modules of a process (exports, symbols from
/// module files, user labels), with their entry points.
#[derive(Clone, Debug, Default)]
pub struct Symbols {
    /// Module names, in the order of the module list they were loaded from.
    pub modules: Vec<String>,
    /// Entry point of each module, if its header could be read.
    pub entry_points: Vec<Option<u64>>,
    /// Sorted by address.
    list: Vec<Symbol>,
}

impl Symbols {
    pub fn load(read: Read, modules: &[Module]) -> Symbols {
        let mut s = Symbols::default();
        for (i, m) in modules.iter().enumerate() {
            s.modules.push(m.name.clone());
            let headers = pe::headers(read, m.base);
            s.entry_points.push(headers.filter(|h| h.entry_point != 0).map(|h| m.base + h.entry_point as u64));
            for e in pe::exports(read, m.base) {
                s.list.push(Symbol { addr: m.base + e.rva as u64, module: i, name: e.name, kind: SymbolKind::Export });
            }
        }
        s.sort();
        s
    }

    /// Adds what module files and their PDBs name, skipping names an export
    /// already gives the same address.
    pub fn add_files(&mut self, modules: &[Module], cache: &FileSymbolCache, pdb_dirs: &[PathBuf]) {
        for (i, m) in modules.iter().enumerate() {
            let Some(path) = &m.path else { continue };
            let file = cache.get(path, pdb_dirs);
            for (off, name) in &file.list {
                let addr = m.base.wrapping_add(*off);
                if *off < m.size && !self.has(addr, name) {
                    self.list.push(Symbol { addr, module: i, name: name.clone(), kind: SymbolKind::File });
                }
            }
        }
        self.sort();
    }

    /// Adds user labels, as `(address, name)`; addresses outside every module are skipped.
    pub fn add_labels(&mut self, modules: &[Module], labels: impl IntoIterator<Item = (u64, String)>) {
        for (addr, name) in labels {
            if let Some(i) = modules.iter().position(|m| m.contains(addr)) {
                self.list.push(Symbol { addr, module: i, name, kind: SymbolKind::Label });
            }
        }
        self.sort();
    }

    fn has(&self, addr: u64, name: &str) -> bool {
        let i = self.list.partition_point(|s| s.addr < addr);
        self.list[i..].iter().take_while(|s| s.addr == addr).any(|s| s.name == name)
    }

    fn sort(&mut self) {
        self.list.sort_by_key(|x| (x.addr, x.kind));
    }

    /// How many symbols came from each source.
    pub fn count(&self, kind: SymbolKind) -> usize {
        self.list.iter().filter(|s| s.kind == kind).count()
    }

    pub fn len(&self) -> usize {
        self.list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    pub fn get(&self, i: usize) -> Option<&Symbol> {
        self.list.get(i)
    }

    /// All symbols, sorted by address.
    pub fn iter(&self) -> impl Iterator<Item = &Symbol> {
        self.list.iter()
    }

    /// `module!name`
    pub fn full_name(&self, s: &Symbol) -> String {
        format!("{}!{}", self.modules[s.module], s.name)
    }

    /// The symbol exactly at `addr`.
    pub fn at(&self, addr: u64) -> Option<&Symbol> {
        let i = self.list.partition_point(|s| s.addr < addr);
        self.list.get(i).filter(|s| s.addr == addr)
    }

    /// `module!name` or `module!name+off` for an address at or shortly after
    /// an export of the module that contains it.
    pub fn name(&self, addr: u64, modules: &[Module]) -> Option<String> {
        let last = self.list.partition_point(|s| s.addr <= addr).checked_sub(1)?;
        // Of several names for one address (`NtClose`, `ZwClose`), use the
        // same one as `at`.
        let s = self.at(self.list[last].addr)?;
        let off = addr - s.addr;
        let same_module = modules.get(s.module).is_some_and(|m| m.contains(addr));
        (same_module && off < MAX_OFFSET).then(|| match off {
            0 => self.full_name(s),
            off => format!("{}+{off:X}", self.full_name(s)),
        })
    }

    /// The address of `module!name`; the module name is matched case-insensitively.
    pub fn find(&self, module: &str, name: &str) -> Option<u64> {
        let m = self.modules.iter().position(|m| m.eq_ignore_ascii_case(module))?;
        // A label wins over another symbol of the same name.
        self.list.iter().filter(|s| s.module == m && s.name == name).min_by_key(|s| s.kind).map(|s| s.addr)
    }
}

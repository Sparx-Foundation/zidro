//! An attached process and what is known about its memory layout.

use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use zidro_core::address::{EvalError, Expr};
use zidro_core::{Module, ProcessHandle, ProcessInfo, Region, RegionKind};
use zidro_disasm::{FileSymbolCache, Symbols};
use zidro_scan::Freezer;

use crate::notes::{Note, NoteEdit, Notes};

pub struct Session {
    pub process: ProcessInfo,
    pub adapter: String,
    pub handle: Arc<dyn ProcessHandle>,
    pub regions: Vec<Region>,
    pub modules: Vec<Module>,
    /// Exports, file symbols and user labels of the modules, with their entry points.
    pub symbols: Arc<Symbols>,
    /// Counts up whenever `symbols` changes, for views that cache what they show of it.
    pub symbols_generation: u64,
    /// Exports and file symbols, without the labels.
    base_symbols: Symbols,
    /// File symbols being read in the background, after a reload.
    pending: Option<mpsc::Receiver<Symbols>>,
    files: Arc<FileSymbolCache>,
    /// The user's labels and comments.
    pub notes: Notes,
    /// Stopped with [`set_suspended`](Self::set_suspended); resumed on detach.
    pub suspended: bool,
    /// The speed the speedhack runs the process's clock at, if it is on.
    pub speed: Option<f64>,
    pub freezer: Freezer,
    /// Modules analyzed for zigil searches, on first use.
    pub zigil: Arc<zidro_zigil::ModuleCache>,
    /// Cross reference indexes of modules, built on first use.
    pub xrefs: Arc<zidro_disasm::XrefCache>,
}

impl Session {
    pub fn new(process: ProcessInfo, adapter: String, handle: Box<dyn ProcessHandle>) -> Self {
        let handle: Arc<dyn ProcessHandle> = handle.into();
        let freezer = Freezer::new(handle.clone(), Duration::from_millis(50));
        let mut s = Session {
            process,
            adapter,
            handle,
            regions: Vec::new(),
            modules: Vec::new(),
            symbols: Default::default(),
            symbols_generation: 0,
            base_symbols: Default::default(),
            pending: None,
            files: Default::default(),
            notes: Notes::load(),
            suspended: false,
            speed: None,
            freezer,
            zigil: Default::default(),
            xrefs: Default::default(),
        };
        s.reload_maps();
        s
    }

    /// Re-reads regions and modules, which change as the target allocates and loads libraries.
    pub fn reload_maps(&mut self) {
        // A failed listing leaves the view empty rather than failing the attach.
        self.regions = self.handle.regions().unwrap_or_default();
        self.modules = self.handle.modules().unwrap_or_default();
        self.base_symbols = Symbols::load(&|a, b| self.handle.read(a, b).unwrap_or(0), &self.modules);
        self.apply_notes();
        // Module files and PDBs can be large: read them without holding up the window.
        let (tx, rx) = mpsc::channel();
        let (mut symbols, modules, files) = (self.base_symbols.clone(), self.modules.clone(), self.files.clone());
        std::thread::spawn(move || {
            symbols.add_files(&modules, &files, &pdb_dirs());
            let _ = tx.send(symbols);
        });
        self.pending = Some(rx);
        self.zigil.clear();
        self.xrefs.clear();
    }

    /// Stops or resumes all threads of the process.
    pub fn set_suspended(&mut self, on: bool) -> Result<(), String> {
        if on == self.suspended {
            return Ok(());
        }
        let r = if on { self.handle.suspend() } else { self.handle.resume() };
        r.map_err(|e| e.to_string())?;
        self.suspended = on;
        Ok(())
    }

    /// Turns the speedhack on at `speed`, or off with `None` (the clock runs
    /// at the real rate again, without a jump; the hooks stay).
    pub fn set_speed(&mut self, speed: Option<f64>) -> Result<(), String> {
        let handle = &*self.handle;
        match speed {
            Some(v) => zidro_inject::speed::set(handle, v).map(drop),
            // Nothing to turn off where the speedhack was never set.
            None => match zidro_inject::speed::status(handle) {
                Ok(Some(_)) => zidro_inject::speed::set(handle, 1.0).map(drop),
                Ok(None) => Ok(()),
                Err(e) => Err(e),
            },
        }
        .map_err(|e| e.to_string())?;
        self.speed = speed;
        Ok(())
    }

    /// Takes over the speed a script or the MCP server may have set.
    pub fn refresh_speed(&mut self) {
        if let Ok(st) = zidro_inject::speed::status(&*self.handle) {
            self.speed = st.map(|s| s.speed).filter(|&v| v != 1.0);
        }
    }

    /// Takes the hooks out again; the clock jumps back to the real time.
    pub fn remove_speedhack(&mut self) -> Result<usize, String> {
        let n = zidro_inject::speed::remove(&*self.handle).map_err(|e| e.to_string())?;
        self.speed = None;
        Ok(n)
    }

    /// Takes the file symbols once they are read; true while they still are.
    pub fn poll_symbols(&mut self) -> bool {
        let Some(rx) = &self.pending else { return false };
        match rx.try_recv() {
            Ok(s) => {
                self.base_symbols = s;
                self.apply_notes();
                self.pending = None;
                false
            }
            Err(mpsc::TryRecvError::Empty) => true,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending = None;
                false
            }
        }
    }

    fn apply_notes(&mut self) {
        let mut s = self.base_symbols.clone();
        s.add_labels(&self.modules, self.notes.labels(&self.modules));
        self.symbols = Arc::new(s);
        self.symbols_generation += 1;
    }

    /// The label and comment at `addr`.
    pub fn note(&self, addr: u64) -> Option<&Note> {
        self.notes.get(&self.modules, addr)
    }

    /// Changes the label or comment at `addr`, saves them and renames the address.
    pub fn set_note(&mut self, addr: u64, edit: NoteEdit) -> Result<(), String> {
        self.notes.set(&self.modules, addr, edit)?;
        self.apply_notes();
        Ok(())
    }

    /// The analysis caches scripts share with the window.
    pub fn caches(&self) -> zidro_script::Caches {
        zidro_script::Caches {
            zigil: self.zigil.clone(),
            xrefs: self.xrefs.clone(),
            files: self.files.clone(),
            pdb_dirs: pdb_dirs(),
        }
    }

    /// Waits for the file symbols; for tests and the MCP server.
    pub fn wait_symbols(&mut self) {
        if let Some(rx) = self.pending.take()
            && let Ok(s) = rx.recv()
        {
            self.base_symbols = s;
            self.apply_notes();
        }
    }

    /// What the MCP server works with: cheap clones of the handle and maps.
    pub fn target(&self) -> crate::mcp::Target {
        crate::mcp::Target {
            info: self.process.clone(),
            adapter: self.adapter.clone(),
            handle: self.handle.clone(),
            regions: self.regions.clone(),
            modules: self.modules.clone(),
            symbols: self.symbols.clone(),
            comments: self.notes.comments(&self.modules),
            caches: self.caches(),
        }
    }

    /// Evaluates an address expression against this process.
    pub fn resolve(&self, expr: &Expr) -> Result<u64, EvalError> {
        expr.eval_with(&self.modules, &|m, n| self.symbols.find(m, n), &|a| self.handle.read_pointer(a).ok())
    }

    /// Reads `len` bytes, or `None` if they aren't all readable.
    pub fn read_vec(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut b = vec![0; len];
        self.handle.read_exact(addr, &mut b).ok().map(|_| b)
    }

    /// `module!symbol+off`, `module+off`, or the plain address.
    pub fn label(&self, addr: u64) -> String {
        self.symbols.name(addr, &self.modules).unwrap_or_else(|| match self.modules.iter().find(|m| m.contains(addr)) {
            Some(m) => format!("{}+{:X}", m.name, addr - m.base),
            None => format!("{addr:X}"),
        })
    }

    /// Reads up to `buf.len()` bytes and returns how many were readable
    /// without a gap. Continues across region boundaries, where some adapters
    /// stop.
    pub fn read_some(&self, addr: u64, buf: &mut [u8]) -> usize {
        let mut done = 0;
        while done < buf.len() {
            match self.handle.read(addr + done as u64, &mut buf[done..]) {
                Ok(n) if n > 0 => done += n,
                _ => break,
            }
        }
        done
    }

    /// `module+offset` for addresses in a module, otherwise the region kind.
    pub fn describe(&self, addr: u64) -> Option<String> {
        if let Some(m) = self.modules.iter().find(|m| m.contains(addr)) {
            return Some(format!("{}+{:X}", m.name, addr - m.base));
        }
        let i = self.regions.partition_point(|r| r.base <= addr).checked_sub(1)?;
        let r = &self.regions[i];
        r.contains(addr).then(|| match r.kind {
            RegionKind::Image => rust_i18n::t!("memory.kind_image").into_owned(),
            RegionKind::Mapped => rust_i18n::t!("memory.kind_mapped").into_owned(),
            RegionKind::Private => rust_i18n::t!("memory.kind_private").into_owned(),
        })
    }
}

impl Drop for Session {
    /// A process must not stay stopped, or on a changed clock, after we let
    /// go of it.
    fn drop(&mut self) {
        if self.suspended {
            let _ = self.handle.resume();
        }
        if self.speed.is_some() {
            let _ = zidro_inject::speed::set(&*self.handle, 1.0);
        }
    }
}

/// Where PDBs are looked for besides next to the module: the `symbols`
/// folder in the config folder and the local folders of `_NT_SYMBOL_PATH`.
pub fn pdb_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = crate::mcp::config_dir().map(|d| d.join("symbols")).into_iter().collect();
    if let Ok(v) = std::env::var("_NT_SYMBOL_PATH") {
        dirs.extend(zidro_disasm::symbol_path_dirs(&v));
    }
    dirs
}

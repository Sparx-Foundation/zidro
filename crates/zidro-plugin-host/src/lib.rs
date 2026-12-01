//! Loads plugins and wraps them as [`MemoryAdapter`]s.
//!
//! A plugin is trusted native code: it runs with all of Zidro's rights and a
//! crash in it takes Zidro down. Plugins are only loaded from the plugin folder
//! the user controls.

use std::ffi::{CStr, c_char, c_void};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use libloading::Library;
use zidro_core::{
    AdapterInfo, Capabilities, Error, MemoryAdapter, Module, ProcessHandle, ProcessInfo, Protection, Region,
    RegionKind, Result,
};
use zidro_plugin_api::*;

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("cannot load the library: {0}")]
    Library(#[from] libloading::Error),
    #[error("the plugin does not support plugin API version {ZIDRO_PLUGIN_API_VERSION}")]
    Refused,
    #[error("the plugin was built for plugin API version {0}, this Zidro supports {ZIDRO_PLUGIN_API_VERSION}")]
    Version(u32),
    #[error("the plugin is not a memory adapter (kind {0})")]
    Kind(u32),
}

/// File extension of native libraries on this platform.
pub const LIBRARY_EXTENSION: &str = std::env::consts::DLL_EXTENSION;

/// A memory adapter provided by a plugin.
pub struct PluginAdapter {
    table: &'static ZidroAdapterV1,
    path: Option<PathBuf>,
    /// Keeps the library loaded while this adapter or any handle from it lives.
    library: Option<Arc<Library>>,
}

impl PluginAdapter {
    /// Loads the plugin library at `path`.
    ///
    /// # Safety
    /// Loading a library runs its initialisation code, and the plugin must
    /// follow the contract in `zidro_plugin.h`.
    pub unsafe fn load(path: &Path) -> Result<PluginAdapter, LoadError> {
        // SAFETY: the caller accepts running the plugin's code.
        let lib = unsafe { Library::new(path)? };
        // SAFETY: the symbol has the documented signature.
        let entry: ZidroPluginEntry = unsafe { *lib.get::<ZidroPluginEntry>(ENTRY_SYMBOL)? };
        // SAFETY: as above; `lib` is kept alive by the adapter.
        let mut adapter = unsafe { PluginAdapter::from_entry(entry, Some(path.to_owned()))? };
        adapter.library = Some(Arc::new(lib));
        Ok(adapter)
    }

    /// Wraps an entry function that's already in memory (a plugin linked in
    /// statically, or one loaded by the caller).
    ///
    /// # Safety
    /// The table `entry` returns must stay valid for the rest of the program
    /// (or as long as the library is kept loaded) and follow the plugin contract.
    pub unsafe fn from_entry(entry: ZidroPluginEntry, path: Option<PathBuf>) -> Result<PluginAdapter, LoadError> {
        // SAFETY: guaranteed by the caller.
        let table = unsafe { entry(ZIDRO_PLUGIN_API_VERSION).as_ref() }.ok_or(LoadError::Refused)?;
        if table.api_version == 0 || (table.struct_size as usize) < size_of::<ZidroAdapterV1>() {
            return Err(LoadError::Version(table.api_version));
        }
        if table.kind != ZIDRO_KIND_MEMORY_ADAPTER {
            return Err(LoadError::Kind(table.kind));
        }
        Ok(PluginAdapter { table, path, library: None })
    }

    /// Where the plugin was loaded from.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn error(&self, code: i32, handle: *mut c_void) -> Error {
        // SAFETY: part of the plugin contract.
        let msg = unsafe { text((self.table.last_error)(self.table.ctx, handle)) };
        to_error(code, msg)
    }
}

/// Loads every library in `dir`. A missing folder is not an error; it just has no plugins.
pub fn load_dir(dir: &Path) -> Vec<(PathBuf, Result<PluginAdapter, LoadError>)> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == LIBRARY_EXTENSION))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            // SAFETY: plugins in the user's plugin folder are trusted by design.
            let r = unsafe { PluginAdapter::load(&p) };
            (p, r)
        })
        .collect()
}

fn to_error(code: i32, msg: Option<String>) -> Error {
    let msg = msg.unwrap_or_else(|| format!("plugin error {code}"));
    match code {
        ZIDRO_ERR_NOT_FOUND => Error::Other(msg),
        ZIDRO_ERR_ACCESS => Error::AccessDenied(msg),
        ZIDRO_ERR_UNSUPPORTED => Error::Other(msg),
        _ => Error::Other(msg),
    }
}

/// # Safety
/// `p` is NULL or a NUL-terminated string.
unsafe fn text(p: *const c_char) -> Option<String> {
    // SAFETY: guaranteed by the caller.
    (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
}

impl MemoryAdapter for PluginAdapter {
    fn info(&self) -> AdapterInfo {
        let t = self.table;
        // SAFETY: the strings live as long as the table.
        let s = |p| unsafe { text(p) }.unwrap_or_default();
        AdapterInfo {
            name: s(t.name),
            version: s(t.version),
            description: s(t.description),
            capabilities: Capabilities {
                write: t.caps & ZIDRO_CAP_WRITE != 0,
                modules: t.caps & ZIDRO_CAP_MODULES != 0,
                change_protection: t.caps & ZIDRO_CAP_CHANGE_PROTECTION != 0,
                // The plugin C ABI has no allocate entry points yet, so plugin
                // adapters don't advertise it.
                allocate: false,
            },
        }
    }

    fn processes(&self) -> Result<Vec<ProcessInfo>> {
        unsafe extern "C" fn cb(user: *mut c_void, p: *const ZidroProcess) -> i32 {
            // SAFETY: `user` is the Vec below, `p` is valid during the call.
            let (out, p) = unsafe { (&mut *(user as *mut Vec<ProcessInfo>), &*p) };
            // SAFETY: plugin contract.
            let (name, path) = unsafe { (text(p.name).unwrap_or_default(), text(p.path)) };
            out.push(ProcessInfo { pid: p.pid, name, path: path.map(PathBuf::from) });
            0
        }
        let mut out = Vec::new();
        // SAFETY: plugin contract.
        let code = unsafe { (self.table.list_processes)(self.table.ctx, cb, &mut out as *mut _ as *mut c_void) };
        if code != ZIDRO_OK {
            return Err(self.error(code, std::ptr::null_mut()));
        }
        Ok(out)
    }

    fn open(&self, pid: u32) -> Result<Box<dyn ProcessHandle>> {
        let mut handle = std::ptr::null_mut();
        // SAFETY: plugin contract.
        let code = unsafe { (self.table.open)(self.table.ctx, pid, &mut handle) };
        if code != ZIDRO_OK || handle.is_null() {
            return Err(match code {
                ZIDRO_ERR_NOT_FOUND => Error::ProcessNotFound { pid },
                _ => self.error(code, std::ptr::null_mut()),
            });
        }
        Ok(Box::new(PluginProcess { table: self.table, handle, pid, _library: self.library.clone() }))
    }
}

struct PluginProcess {
    table: &'static ZidroAdapterV1,
    handle: *mut c_void,
    pid: u32,
    _library: Option<Arc<Library>>,
}

// SAFETY: the plugin contract requires handles to be usable from any thread.
unsafe impl Send for PluginProcess {}
unsafe impl Sync for PluginProcess {}

impl PluginProcess {
    fn error(&self, code: i32, addr: u64, len: usize) -> Error {
        if code == ZIDRO_ERR_ADDRESS {
            return Error::InvalidAddress { addr, len };
        }
        if code == ZIDRO_ERR_UNSUPPORTED {
            return Error::Unsupported("this operation");
        }
        // SAFETY: plugin contract.
        to_error(code, unsafe { text((self.table.last_error)(self.table.ctx, self.handle)) })
    }
}

impl ProcessHandle for PluginProcess {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
        let mut n = 0;
        // SAFETY: plugin contract; `buf` is valid for `buf.len()` bytes.
        let code = unsafe { (self.table.read)(self.handle, addr, buf.as_mut_ptr(), buf.len(), &mut n) };
        if code != ZIDRO_OK {
            return Err(self.error(code, addr, buf.len()));
        }
        Ok(n.min(buf.len()))
    }

    fn write(&self, addr: u64, data: &[u8]) -> Result<usize> {
        if self.table.caps & ZIDRO_CAP_WRITE == 0 {
            return Err(Error::Unsupported("writing"));
        }
        let mut n = 0;
        // SAFETY: plugin contract.
        let code = unsafe { (self.table.write)(self.handle, addr, data.as_ptr(), data.len(), &mut n) };
        if code != ZIDRO_OK {
            return Err(self.error(code, addr, data.len()));
        }
        Ok(n.min(data.len()))
    }

    fn regions(&self) -> Result<Vec<Region>> {
        unsafe extern "C" fn cb(user: *mut c_void, r: *const ZidroRegion) -> i32 {
            // SAFETY: `user` is the Vec below, `r` is valid during the call.
            let (out, r) = unsafe { (&mut *(user as *mut Vec<Region>), &*r) };
            out.push(Region {
                base: r.base,
                size: r.size,
                protection: Protection {
                    read: r.protection & ZIDRO_PROT_READ != 0,
                    write: r.protection & ZIDRO_PROT_WRITE != 0,
                    execute: r.protection & ZIDRO_PROT_EXECUTE != 0,
                },
                kind: match r.kind {
                    ZIDRO_REGION_IMAGE => RegionKind::Image,
                    ZIDRO_REGION_MAPPED => RegionKind::Mapped,
                    _ => RegionKind::Private,
                },
            });
            0
        }
        let mut out = Vec::new();
        // SAFETY: plugin contract.
        let code = unsafe { (self.table.regions)(self.handle, cb, &mut out as *mut _ as *mut c_void) };
        if code != ZIDRO_OK {
            return Err(self.error(code, 0, 0));
        }
        // The contract asks for ascending order; don't rely on it.
        out.sort_by_key(|r: &Region| r.base);
        Ok(out)
    }

    fn modules(&self) -> Result<Vec<Module>> {
        if self.table.caps & ZIDRO_CAP_MODULES == 0 {
            return Ok(Vec::new());
        }
        unsafe extern "C" fn cb(user: *mut c_void, m: *const ZidroModule) -> i32 {
            // SAFETY: `user` is the Vec below, `m` is valid during the call.
            let (out, m) = unsafe { (&mut *(user as *mut Vec<Module>), &*m) };
            // SAFETY: plugin contract.
            let (name, path) = unsafe { (text(m.name).unwrap_or_default(), text(m.path)) };
            out.push(Module { name, base: m.base, size: m.size, path: path.map(PathBuf::from) });
            0
        }
        let mut out = Vec::new();
        // SAFETY: plugin contract.
        let code = unsafe { (self.table.modules)(self.handle, cb, &mut out as *mut _ as *mut c_void) };
        if code != ZIDRO_OK {
            return Err(self.error(code, 0, 0));
        }
        Ok(out)
    }
}

impl Drop for PluginProcess {
    fn drop(&mut self) {
        // SAFETY: the handle came from `open` and is closed once.
        unsafe { (self.table.close)(self.handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo() -> PluginAdapter {
        // SAFETY: the demo plugin is linked into the test binary and lives forever.
        unsafe { PluginAdapter::from_entry(zidro_plugin_demo::zidro_plugin_entry, None) }.unwrap()
    }

    #[test]
    fn info_and_processes() {
        let a = demo();
        let info = a.info();
        assert_eq!(info.name, "Demo");
        assert!(info.capabilities.write && info.capabilities.modules);
        let list = a.processes().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "demo-game.exe");
    }

    #[test]
    fn read_write_regions_modules_through_the_c_abi() {
        let a = demo();
        let pid = a.processes().unwrap()[0].pid;
        let p = a.open(pid).unwrap();
        let modules = p.modules().unwrap();
        assert_eq!(modules[0].name, "demo-game.exe");
        let regions = p.regions().unwrap();
        assert!(regions.iter().any(|r| r.kind == RegionKind::Image && r.protection.execute));

        // The player pointer in the module's data leads to the heap.
        let player = p.read_pointer(modules[0].base + zidro_plugin_demo::PLAYER_POINTER).unwrap();
        assert!(regions.iter().any(|r| r.contains(player) && r.kind == RegionKind::Private));
        p.write(player + 4, &1234u32.to_le_bytes()).unwrap();
        let mut b = [0u8; 4];
        p.read_exact(player + 4, &mut b).unwrap();
        assert_eq!(u32::from_le_bytes(b), 1234);

        // Errors come back as typed errors with the plugin's message.
        assert!(matches!(p.read(0x10, &mut b), Err(Error::InvalidAddress { addr: 0x10, .. })));
        assert!(matches!(a.open(4242), Err(Error::ProcessNotFound { pid: 4242 })));
    }
}

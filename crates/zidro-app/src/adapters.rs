//! The memory adapters to choose from: the built-in one for this platform and
//! the plugins in the plugin folder.

use std::path::PathBuf;
use std::sync::Arc;

use zidro_core::{AdapterInfo, MemoryAdapter};

pub struct Entry {
    pub adapter: Arc<dyn MemoryAdapter>,
    pub info: AdapterInfo,
    /// Where a plugin was loaded from; `None` for built-in adapters.
    pub path: Option<PathBuf>,
}

pub struct Adapters {
    pub list: Vec<Entry>,
    /// Plugins that failed to load, with the reason.
    pub failed: Vec<(PathBuf, String)>,
    pub selected: usize,
    pub dir: PathBuf,
}

impl Adapters {
    pub fn load() -> Adapters {
        let mut a = Adapters { list: Vec::new(), failed: Vec::new(), selected: 0, dir: plugin_dir() };
        a.reload_plugins();
        a
    }

    /// Reloads the plugin folder. Sessions keep their plugin loaded until they end.
    pub fn reload_plugins(&mut self) {
        let previous = self.current().map(|e| e.info.name.clone());
        self.list = builtin().into_iter().map(|a| entry(a, None)).collect();
        self.failed.clear();
        for (path, result) in zidro_plugin_host::load_dir(&self.dir) {
            match result {
                Ok(p) => self.list.push(entry(Arc::new(p), Some(path))),
                Err(e) => self.failed.push((path, e.to_string())),
            }
        }
        self.selected = previous.and_then(|n| self.list.iter().position(|e| e.info.name == n)).unwrap_or(0);
    }

    pub fn current(&self) -> Option<&Entry> {
        self.list.get(self.selected)
    }

    /// Opens the plugin folder in the system's file manager, creating it if needed.
    pub fn open_folder(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        open_in_file_manager(&self.dir)
    }
}

/// Opens a folder in the system's file manager.
pub fn open_in_file_manager(dir: &std::path::Path) -> std::io::Result<()> {
    let program = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    std::process::Command::new(program).arg(dir).spawn().map(drop)
}

fn entry(adapter: Arc<dyn MemoryAdapter>, path: Option<PathBuf>) -> Entry {
    Entry { info: adapter.info(), adapter, path }
}

/// The built-in adapters for this platform.
fn builtin() -> Vec<Arc<dyn MemoryAdapter>> {
    #[cfg(windows)]
    return vec![Arc::new(zidro_adapter_winapi::WinApi::new())];
    #[cfg(target_os = "linux")]
    return vec![Arc::new(zidro_adapter_linux::Linux::new())];
    #[cfg(target_os = "macos")]
    return vec![Arc::new(zidro_adapter_macos::MacOs::new())];
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    Vec::new()
}

/// `ZIDRO_PLUGIN_DIR`, or the `plugins` folder next to the executable.
fn plugin_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("ZIDRO_PLUGIN_DIR") {
        return dir.into();
    }
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.join("plugins")))
        .unwrap_or_else(|| PathBuf::from("plugins"))
}

//! An MCP (Model Context Protocol) server, so that AI assistants such as
//! Claude can use Zidro: attach, scan, read and write memory, disassemble,
//! set breakpoints and run scripts.
//!
//! It runs inside the app and shares its session, so the user sees what the
//! assistant does: the attached process, the address list and the
//! breakpoints are the window's own. It speaks the streamable HTTP transport
//! on `http://127.0.0.1:<port>/mcp`; `zidro mcp` bridges stdio to it for
//! clients that only start local commands.

pub mod bridge;
pub mod http;
pub mod protocol;
pub mod tools;

#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use eframe::egui;
use serde::{Deserialize, Serialize};

pub use tools::Target;

use crate::app::App;

pub const DEFAULT_PORT: u16 = 47823;

/// How long a tool waits for the window to answer.
const JOB_TIMEOUT: Duration = Duration::from_secs(10);

/// Saved in the settings folder, so the server comes back after a restart
/// and `zidro mcp` knows the port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub enabled: bool,
    pub port: u16,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { enabled: false, port: DEFAULT_PORT }
    }
}

impl Settings {
    fn path() -> Option<PathBuf> {
        Some(config_dir()?.join("mcp.json"))
    }

    pub fn load() -> Settings {
        Settings::path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let path = Settings::path().ok_or_else(|| std::io::Error::other("no settings folder"))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(self).unwrap_or_default())
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.port)
    }

    /// The command that adds this server to Claude Code.
    pub fn claude_command(&self) -> String {
        format!("claude mcp add --transport http zidro {}", self.url())
    }
}

/// Zidro's settings folder: `ZIDRO_CONFIG_DIR`, else `%APPDATA%\zidro`,
/// `~/Library/Application Support/zidro` or `$XDG_CONFIG_HOME/zidro`.
pub fn config_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("ZIDRO_CONFIG_DIR") {
        return Some(dir.into());
    }
    let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let base = if cfg!(windows) {
        var("APPDATA")?
    } else if cfg!(target_os = "macos") {
        var("HOME")?.join("Library/Application Support")
    } else {
        var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|h| h.join(".config")))?
    };
    Some(base.join("zidro"))
}

/// Work the server hands to the window, which owns the session.
pub type Job = Box<dyn FnOnce(&mut App, &egui::Context) + Send>;

/// The tools' view of the app: every call becomes a job that the window runs
/// in its next [`eframe::App::logic`], which also runs while it's minimized.
pub struct AppHost {
    jobs: Sender<Job>,
    ctx: egui::Context,
}

impl AppHost {
    pub fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut App, &egui::Context) -> T + Send + 'static,
    ) -> Result<T, String> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.jobs
            .send(Box::new(move |app, ctx| {
                let _ = tx.send(f(app, ctx));
            }))
            .map_err(|_| "Zidro is closing".to_owned())?;
        self.ctx.request_repaint();
        rx.recv_timeout(JOB_TIMEOUT)
            .map_err(|_| "Zidro's window did not answer in time; is a file dialog open?".to_owned())
    }
}

/// The server's state in the app: settings, the running server and the job queue.
pub struct Mcp {
    pub settings: Settings,
    server: Option<http::Server>,
    /// Why the server couldn't start.
    pub error: Option<String>,
    jobs_tx: Sender<Job>,
    jobs: Receiver<Job>,
}

impl Mcp {
    pub fn new(ctx: &egui::Context) -> Mcp {
        let (jobs_tx, jobs) = mpsc::channel();
        let mut mcp = Mcp { settings: Settings::load(), server: None, error: None, jobs_tx, jobs };
        mcp.apply(ctx);
        mcp
    }

    pub fn is_running(&self) -> bool {
        self.server.is_some()
    }

    /// Starts or stops the server to match the settings.
    pub fn apply(&mut self, ctx: &egui::Context) {
        let wanted = self.settings.enabled.then_some(self.settings.port);
        if self.server.as_ref().map(|s| s.port) == wanted {
            return;
        }
        self.server = None;
        self.error = None;
        if let Some(port) = wanted {
            let host = AppHost { jobs: self.jobs_tx.clone(), ctx: ctx.clone() };
            let tools = Arc::new(tools::Tools::new(Arc::new(host)));
            match http::Server::start(port, tools) {
                Ok(s) => self.server = Some(s),
                Err(e) => self.error = Some(e),
            }
        }
    }

    /// Changes the settings, saves them and starts or stops the server.
    pub fn set(&mut self, ctx: &egui::Context, settings: Settings) {
        if settings == self.settings {
            return;
        }
        self.settings = settings;
        self.apply(ctx);
        if let Err(e) = self.settings.save() {
            self.error = Some(e.to_string());
        }
    }

    /// The jobs that arrived since the last call.
    pub fn take_jobs(&self) -> Vec<Job> {
        self.jobs.try_iter().collect()
    }
}

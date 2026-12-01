//! JavaScript scripting for Zidro, on QuickJS.
//!
//! A script runs on its own thread with its own JS runtime. It talks to the
//! outside world through [`Event`]s (console output, notifications, addresses
//! for the address list) and can be stopped at any time: QuickJS checks the
//! stop flag regularly, so even `while (true) {}` ends.
//!
//! The API scripts see is defined in `prelude.js` on top of a small set of
//! native functions (`api.rs`); `zidro.d.ts` describes it for editors.

mod api;
pub mod overlay;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use overlay::Link;

use rquickjs::{CaughtError, Context, Module, Runtime};
use zidro_core::{MemoryAdapter, ProcessHandle, ProcessInfo};
use zidro_scan::{Progress, ValueType};

/// TypeScript definitions of the script API, for editor autocomplete.
pub const TYPE_DEFINITIONS: &str = include_str!("../zidro.d.ts");
/// Editor settings for the scripts folder, so that editors such as VS Code
/// pick up [`TYPE_DEFINITIONS`] for every script in it.
pub const EDITOR_CONFIG: &str = include_str!("../jsconfig.json");

const PRELUDE: &str = include_str!("prelude.js");
/// QuickJS memory limit per script.
const MEMORY_LIMIT: usize = 1 << 30;
const STACK_SIZE: usize = 16 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Log(Level, String),
    /// `ui.notify(text)`
    Notify(String),
    /// `ui.addAddress(...)`: put an address into the address list.
    AddAddress {
        address: String,
        ty: ValueType,
        description: String,
        freeze: Option<String>,
    },
    /// The last event of every script.
    Done(Outcome),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Finished,
    /// An uncaught exception, with its message and stack.
    Failed(String),
    Stopped,
}

/// What a script can reach.
#[derive(Clone, Default)]
pub struct Env {
    /// Adapters `zidro.attach` tries, in order.
    pub adapters: Vec<Arc<dyn MemoryAdapter>>,
    /// The process the UI is attached to, as `zidro.current`.
    pub current: Option<Current>,
    /// The folder of the script file. With it, `import` loads other scripts
    /// relative to the script (`import "./features/esp.js"`); without it,
    /// imports fail.
    pub dir: Option<PathBuf>,
}

/// The process the UI is attached to.
#[derive(Clone)]
pub struct Current {
    pub info: ProcessInfo,
    pub handle: Arc<dyn ProcessHandle>,
    /// The UI's analysis caches, so a script doesn't redo work the UI or an
    /// earlier script already did.
    pub caches: Caches,
}

/// Per-process analysis that takes a while: zigil images, xref indexes and
/// symbols read from module files.
#[derive(Clone, Default)]
pub struct Caches {
    pub zigil: Arc<zidro_zigil::ModuleCache>,
    pub xrefs: Arc<zidro_disasm::XrefCache>,
    pub files: Arc<zidro_disasm::FileSymbolCache>,
    /// Where PDBs are looked for.
    pub pdb_dirs: Vec<std::path::PathBuf>,
}

/// State shared between a running script and whoever controls it.
struct Control {
    stop: AtomicBool,
    /// The scan the script is running, so stopping can cancel it.
    scan: Mutex<Option<Arc<Progress>>>,
}

impl Control {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
}

/// A script running on its own thread.
pub struct Script {
    control: Arc<Control>,
    link: Arc<Link>,
    events: Receiver<Event>,
    thread: Option<JoinHandle<()>>,
}

impl Script {
    /// Starts `source`; `name` appears in error messages and stack traces.
    pub fn start(name: &str, source: String, env: Env) -> Script {
        let control = Arc::new(Control { stop: AtomicBool::new(false), scan: Mutex::new(None) });
        let (tx, events) = mpsc::channel();
        let link = Arc::new(Link::default());
        let (c, l, name) = (control.clone(), link.clone(), name.to_owned());
        let thread = std::thread::Builder::new()
            .name(format!("script {name}"))
            .stack_size(STACK_SIZE)
            .spawn(move || {
                let outcome = run(&name, source, env, &c, l, &tx);
                let _ = tx.send(Event::Done(outcome));
            })
            .expect("spawn script thread");
        Script { control, link, events, thread: Some(thread) }
    }

    /// Modules, overlay frames and input of the script.
    pub fn link(&self) -> &Arc<Link> {
        &self.link
    }

    /// Asks the script to stop; it ends with [`Outcome::Stopped`].
    pub fn stop(&self) {
        self.control.stop.store(true, Ordering::Relaxed);
        if let Some(p) = self.control.scan.lock().unwrap().as_ref() {
            p.cancel();
        }
    }

    /// Events since the last call, without waiting.
    pub fn poll(&self) -> Vec<Event> {
        self.events.try_iter().collect()
    }

    /// Waits for the next event; `None` once the script is done and all events are read.
    pub fn next(&self) -> Option<Event> {
        self.events.recv().ok()
    }

    pub fn is_running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
}

impl Drop for Script {
    fn drop(&mut self) {
        self.stop();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Runs a script to the end on this thread, handing every event to `on_event`.
pub fn run_blocking(name: &str, source: String, env: Env, mut on_event: impl FnMut(Event)) -> Outcome {
    let script = Script::start(name, source, env);
    let mut outcome = Outcome::Finished;
    while let Some(e) = script.next() {
        if let Event::Done(o) = &e {
            outcome = o.clone();
        }
        on_event(e);
    }
    outcome
}

fn run(
    name: &str,
    source: String,
    env: Env,
    control: &Arc<Control>,
    link: Arc<Link>,
    events: &Sender<Event>,
) -> Outcome {
    let setup = || -> rquickjs::Result<(Runtime, Context)> {
        let rt = Runtime::new()?;
        rt.set_memory_limit(MEMORY_LIMIT);
        rt.set_max_stack_size(STACK_SIZE - (1 << 20));
        let c = control.clone();
        rt.set_interrupt_handler(Some(Box::new(move || c.stopped())));
        let ctx = Context::full(&rt)?;
        Ok((rt, ctx))
    };
    let (rt, ctx) = match setup() {
        Ok(x) => x,
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    // With a folder, the module is named by its path so that relative
    // imports resolve next to it.
    let name = match &env.dir {
        Some(dir) => {
            rt.set_loader(Files, Files);
            dir.join(name).to_string_lossy().into_owned()
        }
        None => name.to_owned(),
    };
    ctx.with(|ctx| {
        let result = api::install(&ctx, env, control.clone(), events.clone(), link).and_then(|state| {
            let r = (|| {
                ctx.eval::<(), _>(PRELUDE)?;
                Module::evaluate(ctx.clone(), name.as_str(), source)?.finish::<()>()?;
                frames(&ctx, &state, control)
            })();
            // A persistent value must not outlive the runtime.
            state.release();
            r
        });
        match result {
            Ok(()) => Outcome::Finished,
            Err(_) if control.stopped() => Outcome::Stopped,
            Err(e) => Outcome::Failed(describe(CaughtError::from_error(&ctx, e))),
        }
    })
}

/// Resolves and loads `import`ed scripts from files: relative names
/// (`./x.js`, `../lib/y`) against the importing script's folder, `.js` added
/// when missing.
struct Files;

impl rquickjs::loader::Resolver for Files {
    fn resolve<'js>(&mut self, _ctx: &rquickjs::Ctx<'js>, base: &str, name: &str) -> rquickjs::Result<String> {
        if !(name.starts_with("./") || name.starts_with("../")) {
            return Err(rquickjs::Error::new_resolving(base, name));
        }
        let dir = Path::new(base).parent().unwrap_or(Path::new(""));
        let mut path = dir.join(name);
        if path.extension().is_none() {
            path.set_extension("js");
        }
        // Collapse "." and ".." so one file has one module name.
        let mut clean = PathBuf::new();
        for part in path.components() {
            match part {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    clean.pop();
                }
                other => clean.push(other),
            }
        }
        if clean.is_file() {
            Ok(clean.to_string_lossy().into_owned())
        } else {
            Err(rquickjs::Error::new_resolving(base, name))
        }
    }
}

impl rquickjs::loader::Loader for Files {
    fn load<'js>(
        &mut self,
        ctx: &rquickjs::Ctx<'js>,
        name: &str,
    ) -> rquickjs::Result<rquickjs::Module<'js, rquickjs::module::Declared>> {
        let source = std::fs::read(name).map_err(|_| rquickjs::Error::new_loading(name))?;
        rquickjs::Module::declare(ctx.clone(), name, source)
    }
}

/// Keeps a script that uses modules or the overlay running: one frame per
/// tick until it is stopped. Returns at once for other scripts.
fn frames(ctx: &rquickjs::Ctx<'_>, state: &api::State, control: &Control) -> rquickjs::Result<()> {
    let mut last = Instant::now();
    loop {
        let start = Instant::now();
        let dt = start.duration_since(last).as_secs_f64();
        last = start;
        if !state.frame(ctx, dt)? {
            return Ok(());
        }
        let next = start + Duration::from_secs_f64(1.0 / state.fps.get());
        while Instant::now() < next {
            if control.stopped() {
                return Err(rquickjs::Error::Exception);
            }
            std::thread::sleep((next - Instant::now()).min(Duration::from_millis(5)));
        }
    }
}

/// The message and stack of an uncaught exception.
fn describe(e: CaughtError<'_>) -> String {
    match e {
        CaughtError::Exception(ex) => {
            let message = ex.message().unwrap_or_default();
            let stack = ex.stack().unwrap_or_default();
            let stack = stack.trim_end();
            if stack.is_empty() { message } else { format!("{message}\n{stack}") }
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests;

//! `zidro run <script.js> [--attach <name or PID>]`: runs a script without
//! the window and prints its console to the terminal.

use std::io::Write;

use rust_i18n::t;
use zidro_script::{Caches, Current, Env, Event, Level, Outcome};

use crate::adapters::Adapters;

/// Runs the command line in `args` (after `run`) and returns the exit code.
pub fn run(args: &[String]) -> i32 {
    attach_console();
    let mut script = None;
    let mut target = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--attach" | "-a" => target = it.next().cloned(),
            "--help" | "-h" => {
                println!("{}", t!("cli.usage"));
                return 0;
            }
            _ if script.is_none() => script = Some(a.clone()),
            _ => {
                eprintln!("{}", t!("cli.usage"));
                return 2;
            }
        }
    }
    let Some(path) = script else {
        eprintln!("{}", t!("cli.usage"));
        return 2;
    };
    let source = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{path}: {e}");
            return 2;
        }
    };

    let adapters = Adapters::load();
    for (file, error) in &adapters.failed {
        eprintln!("{}", t!("attach.plugin_failed", file = file.display(), error = error));
    }
    let list: Vec<_> = adapters.list.iter().map(|e| e.adapter.clone()).collect();
    let current = match target {
        Some(t) => match attach(&list, &t) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("{e}");
                return 1;
            }
        },
        None => None,
    };

    let name = std::path::Path::new(&path).file_name().map_or(path.clone(), |n| n.to_string_lossy().into_owned());
    let outcome = zidro_script::run_blocking(
        &name,
        source,
        Env { adapters: list, current, dir: std::path::Path::new(&path).parent().map(|d| d.to_path_buf()) },
        |e| match e {
            Event::Log(Level::Info, text) | Event::Notify(text) => println!("{text}"),
            Event::Log(_, text) => eprintln!("{text}"),
            Event::AddAddress { address, ty, description, .. } => {
                println!("{}", t!("cli.address", address = address, ty = ty, description = description))
            }
            Event::Done(_) => {}
        },
    );
    let _ = std::io::stdout().flush();
    match outcome {
        Outcome::Finished => 0,
        Outcome::Failed(e) => {
            eprintln!("{e}");
            1
        }
        Outcome::Stopped => 130,
    }
}

/// Attaches to a process by PID or name with the first adapter that has it.
fn attach(adapters: &[std::sync::Arc<dyn zidro_core::MemoryAdapter>], target: &str) -> Result<Current, String> {
    let pid = target.parse::<u32>().ok();
    for a in adapters {
        let Ok(list) = a.processes() else { continue };
        if let Some(p) = list.into_iter().find(|p| Some(p.pid) == pid || p.name.eq_ignore_ascii_case(target)) {
            let handle = a.open(p.pid).map_err(|e| t!("attach.failed", name = p.name, error = e).into_owned())?;
            return Ok(Current { info: p, handle: handle.into(), caches: Caches::default() });
        }
    }
    Err(t!("cli.not_found", target = target).into_owned())
}

/// Release builds on Windows have no console of their own; use the one
/// `zidro run` was started from.
#[cfg(windows)]
fn attach_console() {
    use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
    // SAFETY: plain call without pointers; failing (e.g. already attached) is fine.
    unsafe {
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
fn attach_console() {}

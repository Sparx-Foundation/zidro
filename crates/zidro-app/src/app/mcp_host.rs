//! What the MCP tools do to the window's state. Each call runs as a job on
//! the window's thread, between frames.

use rust_i18n::t;
use zidro_core::ProcessInfo;

use super::Tab;
use crate::mcp::tools::{Adapters, BreakpointOp, BreakpointState, Host, ListEntry, SpeedOp, Step, View};
use crate::mcp::{AppHost, Target};
use crate::notes::NoteEdit;
use crate::toast;

impl Host for AppHost {
    fn target(&self) -> Result<Option<Target>, String> {
        self.run(|app, _| {
            app.session.as_mut().map(|s| {
                // Tools see the file symbols too, not just the exports.
                s.wait_symbols();
                s.target()
            })
        })
    }

    fn adapters(&self) -> Result<(Adapters, usize), String> {
        self.run(|app, _| {
            let list = app.adapters.list.iter().map(|e| (e.info.name.clone(), e.adapter.clone())).collect();
            (list, app.adapters.selected)
        })
    }

    fn attach(&self, adapter: usize, process: ProcessInfo) -> Result<(), String> {
        self.run(move |app, ctx| {
            if adapter < app.adapters.list.len() {
                app.adapters.selected = adapter;
            }
            let name = process.name.clone();
            app.open_session(ctx, process)?;
            toast::show(ctx, toast::Kind::Info, t!("toast.mcp_attached", name = name));
            Ok(())
        })?
    }

    fn detach(&self) -> Result<(), String> {
        self.run(|app, ctx| {
            if app.session.is_some() {
                app.detach();
                toast::show(ctx, toast::Kind::Info, t!("toast.detached"));
            }
        })
    }

    fn reload_maps(&self) -> Result<(), String> {
        self.run(|app, _| {
            if let Some(s) = &mut app.session {
                s.reload_maps();
            }
        })
    }

    fn list(&self) -> Result<Vec<ListEntry>, String> {
        self.run(|app, _| {
            let list = &app.list;
            list.entries
                .iter()
                .enumerate()
                .map(|(i, e)| ListEntry {
                    description: e.description.clone(),
                    address: e.address.clone(),
                    ty: e.ty.clone(),
                    frozen: e.frozen.clone(),
                    group: e.group,
                    depth: e.depth,
                    resolved: app.session.as_ref().and_then(|s| list.resolve(s, i).ok()),
                })
                .collect()
        })
    }

    fn list_add(&self, entry: ListEntry) -> Result<(), String> {
        self.run(move |app, _| {
            if entry.description.is_empty() {
                app.list.add(entry.address, entry.ty);
            } else {
                app.list.add_described(entry.description, entry.address, entry.ty);
            }
            if let Some(e) = app.list.entries.last_mut() {
                e.frozen = entry.frozen;
            }
        })
    }

    fn list_remove(&self, index: usize) -> Result<(), String> {
        self.run(move |app, _| {
            if index >= app.list.entries.len() {
                return Err(format!("there is no entry {index}"));
            }
            app.list.remove_entry(index);
            Ok(())
        })?
    }

    fn list_set_frozen(&self, index: usize, value: Option<Vec<u8>>) -> Result<(), String> {
        self.run(move |app, _| {
            let e = app.list.entries.get_mut(index).ok_or_else(|| format!("there is no entry {index}"))?;
            if e.group {
                return Err(format!("entry {index} is a group"));
            }
            e.frozen = value;
            Ok(())
        })?
    }

    fn breakpoints(&self, op: BreakpointOp) -> Result<BreakpointState, String> {
        self.run(move |app, ctx| {
            if app.session.is_none() {
                return Err("no process attached".to_owned());
            }
            let b = &mut app.disasm.breakpoints;
            match op {
                BreakpointOp::Get => {}
                BreakpointOp::Set(addr) => b.add(addr)?,
                BreakpointOp::Remove(addr) => {
                    if !b.has(addr) {
                        return Err(format!("there is no breakpoint at {addr:X}"));
                    }
                    b.remove(addr);
                }
                BreakpointOp::Pause(on) => b.set_pause(on),
                BreakpointOp::Resume => b.resume(),
                BreakpointOp::Step(step) => {
                    let Some(s) = &app.session else { unreachable!() };
                    if b.stop().is_none() {
                        return Err("no thread is held at a breakpoint".to_owned());
                    }
                    match step {
                        Step::Into => b.step_into(),
                        Step::Over => b.step_over(s),
                        Step::Out => b.step_out(s),
                    }
                }
                BreakpointOp::Condition(addr, text) => {
                    if !b.has(addr) {
                        return Err(format!("there is no breakpoint at {addr:X}"));
                    }
                    b.set_condition(addr, &text)?;
                }
            }
            // Start or restart the debugger now rather than next frame, so errors show up in the answer.
            if let Some(s) = &app.session
                && app.disasm.poll(ctx, s).is_some()
            {
                app.tab = Tab::Disassembler;
            }
            let b = &app.disasm.breakpoints;
            Ok(BreakpointState {
                list: b.list.iter().map(|bp| (bp.addr, bp.hits, bp.last)).collect(),
                pause: b.pauses(),
                paused: b.paused(),
                error: b.error().map(str::to_owned),
            })
        })?
    }

    fn set_suspended(&self, on: bool) -> Result<(), String> {
        self.run(move |app, _| match &mut app.session {
            Some(s) => s.set_suspended(on),
            None => Err("no process attached".to_owned()),
        })?
    }

    fn speedhack(&self, op: SpeedOp) -> Result<Option<zidro_inject::speed::SpeedStatus>, String> {
        self.run(move |app, _| {
            let Some(s) = &mut app.session else { return Err("no process attached".to_owned()) };
            match op {
                SpeedOp::Status => s.refresh_speed(),
                SpeedOp::Set(v) => s.set_speed(Some(v))?,
                SpeedOp::Remove => {
                    s.remove_speedhack()?;
                }
            }
            zidro_inject::speed::status(&*s.handle).map_err(|e| e.to_string())
        })?
    }

    fn set_note(&self, addr: u64, edit: NoteEdit) -> Result<(), String> {
        self.run(move |app, _| match &mut app.session {
            Some(s) => s.set_note(addr, edit),
            None => Err("no process attached".to_owned()),
        })?
    }

    fn show(&self, addr: u64, view: View) -> Result<(), String> {
        self.run(move |app, _| {
            let Some(session) = &app.session else { return Err("no process attached".to_owned()) };
            match view {
                View::Memory => {
                    if !app.memory.go_to(session, addr) {
                        return Err(format!("{addr:X} is not in a memory region"));
                    }
                    app.tab = Tab::Memory;
                }
                View::Disassembler => {
                    app.disasm.go_to(addr);
                    app.tab = Tab::Disassembler;
                }
            }
            Ok(())
        })?
    }
}

//! Breakpoints on instructions in the disassembler and the debugger behind
//! them: hardware breakpoints (at most four, invisible to the program) and
//! software ones (`int3`, any number), each with an optional condition. They
//! count hits and keep the registers of the last one, or hold the thread at
//! a hit. A held thread can be stepped (into, over, out), its registers and
//! flags changed, and its stack and call stack looked at.

use std::time::{Duration, Instant};

use eframe::egui::{self, RichText, Sense, Vec2};
use rust_i18n::t;
use zidro_core::condition::Condition;
use zidro_core::debug::{self, BreakKind, Debugger, Stop, StopReason};
use zidro_core::{MAX_BREAKPOINTS, Registers, ThreadInfo, WatchHit};
use zidro_disasm::{Flow, call_before, call_stack, decode};

use crate::session::Session;
use crate::theme::{self, medium, mono};

pub struct Breakpoint {
    pub addr: u64,
    pub kind: BreakKind,
    pub condition: Option<Condition>,
    pub hits: u64,
    pub last: Option<WatchHit>,
}

/// The parts of the debugger panel.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Tab {
    #[default]
    Registers,
    Stack,
    Calls,
    Threads,
}

#[derive(Default)]
pub struct Breakpoints {
    pub list: Vec<Breakpoint>,
    debugger: Option<Box<dyn Debugger>>,
    /// Hold the thread at every hit.
    pause: bool,
    error: Option<String>,
    /// The list or the pause setting changed: the debugger gets the new list.
    dirty: bool,
    /// Where a thread was held last frame.
    held_at: Option<(u32, u64, StopReason)>,
    /// The condition being typed for the selected breakpoint.
    condition_text: Option<(u64, String)>,
    condition_error: Option<String>,
    /// The register being edited: its index in `Registers::list` and the text.
    editing: Option<(usize, String)>,
    tab: Tab,
    threads: Vec<ThreadInfo>,
    threads_read: Option<Instant>,
}

/// What the breakpoint and debugger panels asked for.
pub enum Request {
    None,
    GoTo(u64),
    Memory(u64),
}

/// Flags shown as checkboxes, by bit.
const FLAGS: [(&str, u32); 8] =
    [("CF", 0), ("PF", 2), ("AF", 4), ("ZF", 6), ("SF", 7), ("TF", 8), ("DF", 10), ("OF", 11)];

/// How many qwords the stack view shows.
const STACK_SLOTS: usize = 64;

impl Breakpoints {
    pub fn has(&self, addr: u64) -> bool {
        self.list.iter().any(|b| b.addr == addr)
    }

    /// Sets a breakpoint at `addr`, or removes the one there.
    pub fn toggle(&mut self, addr: u64) {
        if self.has(addr) {
            self.remove(addr);
        } else if let Err(e) = self.add(addr) {
            self.error = Some(e);
        }
    }

    fn hardware_count(&self) -> usize {
        self.list.iter().filter(|b| b.kind == BreakKind::Hardware).count()
    }

    /// Sets a breakpoint at `addr`, unless there is one already: in
    /// hardware while debug registers are free, in software after that.
    pub fn add(&mut self, addr: u64) -> Result<(), String> {
        if self.has(addr) {
            return Ok(());
        }
        let kind = if self.hardware_count() < MAX_BREAKPOINTS { BreakKind::Hardware } else { BreakKind::Software };
        self.list.push(Breakpoint { addr, kind, condition: None, hits: 0, last: None });
        self.dirty = true;
        Ok(())
    }

    /// Switches a breakpoint between hardware and software.
    pub fn set_kind(&mut self, addr: u64, kind: BreakKind) -> Result<(), String> {
        if kind == BreakKind::Hardware && self.hardware_count() >= MAX_BREAKPOINTS {
            return Err(t!("breakpoints.too_many", n = MAX_BREAKPOINTS).into_owned());
        }
        if let Some(b) = self.list.iter_mut().find(|b| b.addr == addr) {
            b.kind = kind;
            self.dirty = true;
        }
        Ok(())
    }

    /// Sets or (with empty text) clears the condition of a breakpoint.
    pub fn set_condition(&mut self, addr: u64, text: &str) -> Result<(), String> {
        let condition = if text.trim().is_empty() {
            None
        } else {
            Some(Condition::parse(text).map_err(|e| t!("breakpoints.bad_condition", error = e.to_string()))?)
        };
        if let Some(b) = self.list.iter_mut().find(|b| b.addr == addr) {
            b.condition = condition;
            self.dirty = true;
        }
        Ok(())
    }

    /// Whether the process is held at every hit.
    pub fn pauses(&self) -> bool {
        self.pause
    }

    pub fn set_pause(&mut self, pause: bool) {
        if pause != self.pause {
            self.pause = pause;
            self.dirty = !self.list.is_empty();
        }
    }

    /// Why the debugger couldn't start or stopped.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn remove(&mut self, addr: u64) {
        self.list.retain(|b| b.addr != addr);
        self.dirty = true;
    }

    /// The thread the debugger holds.
    pub fn stop(&self) -> Option<Stop> {
        self.debugger.as_ref().and_then(|d| d.stopped())
    }

    /// The hit the process is held at.
    pub fn paused(&self) -> Option<WatchHit> {
        self.stop().map(|s| WatchHit { thread: s.thread, registers: s.registers })
    }

    /// Whether the debugger is attached.
    pub fn active(&self) -> bool {
        self.debugger.is_some()
    }

    pub fn resume(&mut self) {
        if let Some(d) = &mut self.debugger {
            d.resume();
        }
    }

    pub fn step_into(&mut self) {
        if let Some(d) = &mut self.debugger {
            d.step();
        }
    }

    /// Runs a call (or `rep` string instruction) as one step; anything else is a step into.
    pub fn step_over(&mut self, session: &Session) {
        let Some(stop) = self.stop() else { return };
        let regs = stop.registers;
        let mut bytes = [0u8; 15];
        let n = session.read_some(regs.rip, &mut bytes);
        let bytes = self.unpatched(regs.rip, &bytes[..n]);
        let Some(d) = &mut self.debugger else { return };
        match decode(&bytes, regs.rip, 1).first() {
            Some(insn) if insn.flow == Flow::Call || insn.mnemonic.starts_with("rep") => {
                d.run_to(insn.end(), regs.rsp);
            }
            _ => d.step(),
        }
    }

    /// Runs until the current function returns to its caller.
    pub fn step_out(&mut self, session: &Session) {
        let Some(stop) = self.stop() else { return };
        let read = |a: u64, b: &mut [u8]| session.read_some(a, b);
        let is_code = |a: u64| is_code(session, a);
        match call_stack(&read, &is_code, stop.registers.rsp, 0x4000, 1).first() {
            Some(f) => {
                if let Some(d) = &mut self.debugger {
                    d.run_to(f.ret, f.slot + 8);
                }
            }
            None => self.error = Some(t!("breakpoints.no_return").into_owned()),
        }
    }

    /// `bytes` read at `addr` with the original bytes in place of the debugger's `int3`s.
    pub fn unpatched(&self, addr: u64, bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        if let Some(d) = &self.debugger {
            for (a, b) in d.originals() {
                if let Some(off) = a.checked_sub(addr).map(|o| o as usize).filter(|&o| o < out.len()) {
                    out[off] = b;
                }
            }
        }
        out
    }

    fn specs(&self) -> Vec<debug::Breakpoint> {
        self.list
            .iter()
            .map(|b| debug::Breakpoint {
                addr: b.addr,
                kind: b.kind,
                condition: b.condition.clone(),
                pause: self.pause,
            })
            .collect()
    }

    /// Passes changes to the debugger (starting or stopping it) and collects
    /// hits. Returns the address a thread was just stopped at, to show it.
    pub fn poll(&mut self, ctx: &egui::Context, session: &Session) -> Option<u64> {
        if std::mem::take(&mut self.dirty) {
            self.error = None;
            let specs = self.specs();
            if self.list.is_empty() {
                // Dropping the debugger removes its breakpoints and lets a held thread go.
                self.debugger = None;
            } else if let Some(d) = &mut self.debugger {
                if let Err(e) = d.set_breakpoints(specs) {
                    self.error = Some(e.to_string());
                }
            } else {
                match session.handle.debug(specs) {
                    Ok(d) => self.debugger = Some(d),
                    Err(e) => self.error = Some(e.to_string()),
                }
            }
        }
        let d = self.debugger.as_mut()?;
        for hit in d.take_hits() {
            if let Some(b) = self.list.iter_mut().find(|b| b.addr == hit.registers.rip) {
                b.hits += 1;
                b.last = Some(hit);
            }
        }
        if let Some(e) = d.error() {
            self.error = Some(e);
            self.debugger = None;
            self.held_at = None;
            return None;
        }
        ctx.request_repaint_after(Duration::from_millis(50));
        let held = d.stopped().map(|s| (s.thread, s.registers.rip, s.reason));
        let fresh = held.filter(|_| held != self.held_at).map(|(_, rip, _)| rip);
        if held.is_none() {
            self.editing = None;
        }
        self.held_at = held;
        fresh
    }

    /// The breakpoint section of the inspector, for the selected instruction.
    pub fn panel(&mut self, ui: &mut egui::Ui, session: &Session, selected: Option<u64>) -> Request {
        let mut request = Request::None;
        ui.add_space(10.0);
        ui.label(RichText::new(t!("breakpoints.title")).font(medium(12.0)).color(theme::MUTED));
        if let Some(addr) = selected {
            let label = if self.has(addr) { t!("breakpoints.remove") } else { t!("breakpoints.set") };
            if ui.button(label).on_hover_text(t!("breakpoints.toggle_hint")).clicked() {
                self.toggle(addr);
            }
            if let Some(i) = self.list.iter().position(|b| b.addr == addr) {
                self.selected_controls(ui, i);
            }
        }
        let mut pause = self.pause;
        if ui.checkbox(&mut pause, t!("breakpoints.pause")).on_hover_text(t!("breakpoints.pause_hint")).changed() {
            self.set_pause(pause);
        }
        if let Some(e) = &self.error {
            ui.add(egui::Label::new(RichText::new(e).size(12.0).color(theme::ERROR)).wrap());
        }

        if let Some(stop) = self.stop() {
            let at = session.label(stop.registers.rip);
            let text = match stop.reason {
                StopReason::Breakpoint(_) => t!("breakpoints.paused", addr = at, thread = stop.thread),
                StopReason::Step | StopReason::Arrived => t!("breakpoints.stepped", addr = at, thread = stop.thread),
            };
            ui.label(RichText::new(text).size(12.0).color(theme::WARM));
            if ui.button(t!("breakpoints.show")).clicked() {
                request = Request::GoTo(stop.registers.rip);
            }
        }

        let mut remove = None;
        for b in &self.list {
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("×").on_hover_text(t!("breakpoints.delete")).clicked() {
                        remove = Some(b.addr);
                    }
                    ui.label(RichText::new(t!("breakpoints.hits", n = b.hits)).size(12.0).color(theme::MUTED));
                    let (kind, hint) = match b.kind {
                        BreakKind::Hardware => ("HW", t!("breakpoints.hardware_hint")),
                        BreakKind::Software => ("SW", t!("breakpoints.software_hint")),
                    };
                    ui.label(RichText::new(kind).font(mono(10.0)).color(theme::FAINT)).on_hover_text(hint);
                    if let Some(c) = &b.condition {
                        ui.label(RichText::new("?").font(mono(11.0)).color(theme::WARM))
                            .on_hover_text(t!("breakpoints.condition_is", condition = c.text()));
                    }
                    let text = RichText::new(session.label(b.addr)).font(mono(12.0)).color(theme::ACCENT);
                    let link = ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(egui::Label::new(text).truncate().sense(Sense::click()))
                    });
                    if link.inner.clicked() {
                        request = Request::GoTo(b.addr);
                    }
                });
            });
        }
        if let Some(a) = remove {
            self.remove(a);
        }
        if self.list.is_empty() {
            ui.label(RichText::new(t!("breakpoints.hint")).size(12.0).color(theme::FAINT));
        }

        // The last hit of the selected breakpoint, when no thread is held.
        if self.stop().is_none()
            && let Some(hit) = selected.and_then(|a| self.list.iter().find(|b| b.addr == a)).and_then(|b| b.last)
        {
            ui.add_space(4.0);
            ui.label(RichText::new(t!("breakpoints.registers", thread = hit.thread)).size(12.0).color(theme::MUTED));
            register_grid(ui, &hit.registers);
        }
        request
    }

    /// Kind and condition of the breakpoint on the selected instruction.
    fn selected_controls(&mut self, ui: &mut egui::Ui, i: usize) {
        let (addr, kind) = (self.list[i].addr, self.list[i].kind);
        ui.horizontal(|ui| {
            ui.label(RichText::new(t!("breakpoints.kind")).size(12.0).color(theme::MUTED));
            for (k, label, hint) in [
                (BreakKind::Hardware, t!("breakpoints.hardware"), t!("breakpoints.hardware_hint")),
                (BreakKind::Software, t!("breakpoints.software"), t!("breakpoints.software_hint")),
            ] {
                if ui.selectable_label(kind == k, label).on_hover_text(hint).clicked()
                    && kind != k
                    && let Err(e) = self.set_kind(addr, k)
                {
                    self.error = Some(e);
                }
            }
        });
        if self.condition_text.as_ref().is_none_or(|(a, _)| *a != addr) {
            let text = self.list[i].condition.as_ref().map(|c| c.text().to_owned()).unwrap_or_default();
            self.condition_text = Some((addr, text));
            self.condition_error = None;
        }
        let (_, text) = self.condition_text.as_mut().expect("set above");
        let edit = ui.add(
            egui::TextEdit::singleline(text)
                .font(mono(12.0))
                .hint_text(t!("breakpoints.condition_hint"))
                .desired_width(f32::INFINITY),
        );
        let edit = edit.on_hover_text(t!("breakpoints.condition_help"));
        if edit.lost_focus() {
            let text = text.clone();
            self.condition_error = self.set_condition(addr, &text).err();
        }
        if let Some(e) = &self.condition_error {
            ui.add(egui::Label::new(RichText::new(e).size(12.0).color(theme::ERROR)).wrap());
        }
    }

    /// The bar above the listing while the debugger runs: state and step buttons.
    pub fn toolbar(&mut self, ui: &mut egui::Ui, session: &Session) {
        let stop = self.stop();
        ui.horizontal(|ui| {
            let held = stop.is_some();
            let (text, color) = match stop {
                Some(s) => (t!("breakpoints.held_short", thread = s.thread), theme::WARM),
                None => (t!("breakpoints.running"), theme::OK),
            };
            ui.label(RichText::new(text).size(12.0).color(color));
            ui.add_space(8.0);
            let buttons = [
                (t!("breakpoints.resume"), t!("breakpoints.resume_hint")),
                (t!("breakpoints.step_into"), t!("breakpoints.step_into_hint")),
                (t!("breakpoints.step_over"), t!("breakpoints.step_over_hint")),
                (t!("breakpoints.step_out"), t!("breakpoints.step_out_hint")),
            ];
            for (i, (label, hint)) in buttons.into_iter().enumerate() {
                let b = if i == 0 {
                    ui.add_enabled(held, theme::primary_button(label))
                } else {
                    ui.add_enabled(held, egui::Button::new(label))
                };
                if b.on_hover_text(hint).clicked() {
                    match i {
                        0 => self.resume(),
                        1 => self.step_into(),
                        2 => self.step_over(session),
                        _ => self.step_out(session),
                    }
                }
            }
        });
    }

    /// Registers, stack, call stack and threads of the held thread.
    pub fn debug_panel(&mut self, ui: &mut egui::Ui, session: &Session) -> Request {
        let mut request = Request::None;
        let tabs = [
            (Tab::Registers, t!("breakpoints.tab_registers").into_owned()),
            (Tab::Stack, t!("breakpoints.tab_stack").into_owned()),
            (Tab::Calls, t!("breakpoints.tab_calls").into_owned()),
            (Tab::Threads, t!("breakpoints.tab_threads").into_owned()),
        ];
        theme::segmented(ui, "debugger-tab", &mut self.tab, &tabs);
        ui.add_space(6.0);
        let stop = self.stop();
        if self.tab == Tab::Threads {
            self.thread_list(ui, session, stop);
            return request;
        }
        let Some(stop) = stop else {
            ui.label(RichText::new(t!("breakpoints.not_held")).size(12.0).color(theme::FAINT));
            return request;
        };
        egui::ScrollArea::vertical().id_salt("debugger-panel").auto_shrink([false, false]).show(ui, |ui| {
            match self.tab {
                Tab::Registers => self.registers(ui, stop),
                Tab::Stack => request = stack_view(ui, session, stop.registers.rsp),
                Tab::Calls => request = calls_view(ui, session, stop.registers),
                Tab::Threads => {}
            }
        });
        request
    }

    fn registers(&mut self, ui: &mut egui::Ui, stop: Stop) {
        let mut regs = stop.registers;
        let mut changed = false;
        ui.label(RichText::new(t!("breakpoints.edit_hint")).size(11.0).color(theme::FAINT));
        let names = regs.list();
        ui.spacing_mut().item_spacing = Vec2::new(12.0, 4.0);
        ui.spacing_mut().interact_size.y = 18.0;
        egui::Grid::new("debugger-registers").num_columns(6).show(ui, |ui| {
            for (n, (name, value)) in names.into_iter().enumerate() {
                ui.label(RichText::new(name).font(mono(12.0)).color(theme::MUTED));
                match &mut self.editing {
                    Some((i, text)) if *i == n => {
                        let edit = ui.add(egui::TextEdit::singleline(text).font(mono(12.0)).desired_width(130.0));
                        edit.request_focus();
                        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                            self.editing = None;
                        } else if edit.lost_focus() {
                            let digits = text.trim().trim_start_matches("0x").replace(['_', ' '], "");
                            if let Ok(v) = u64::from_str_radix(&digits, 16) {
                                set_register(&mut regs, n, v);
                                changed = true;
                            }
                            self.editing = None;
                        }
                    }
                    _ => {
                        let r = ui.add(
                            egui::Label::new(RichText::new(format!("{value:016X}")).font(mono(12.0)))
                                .sense(Sense::click()),
                        );
                        if r.clicked() {
                            self.editing = Some((n, format!("{value:X}")));
                        }
                    }
                }
                if n % 3 == 2 {
                    ui.end_row();
                }
            }
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            for (name, bit) in FLAGS {
                let mut on = regs.rflags & (1 << bit) != 0;
                if ui.checkbox(&mut on, RichText::new(name).font(mono(12.0))).changed() {
                    regs.rflags ^= 1 << bit;
                    changed = true;
                }
            }
        });
        if changed && let Some(d) = &mut self.debugger {
            d.set_registers(regs);
        }
    }

    fn thread_list(&mut self, ui: &mut egui::Ui, session: &Session, stop: Option<Stop>) {
        if self.threads_read.is_none_or(|t| t.elapsed() > Duration::from_secs(1)) {
            self.threads = session.handle.threads().unwrap_or_default();
            self.threads_read = Some(Instant::now());
        }
        if self.threads.is_empty() {
            ui.label(RichText::new(t!("breakpoints.no_threads")).size(12.0).color(theme::FAINT));
            return;
        }
        egui::ScrollArea::vertical().id_salt("debugger-threads").auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("debugger-thread-grid").num_columns(3).spacing(Vec2::new(16.0, 4.0)).show(ui, |ui| {
                for t in &self.threads {
                    let held = stop.is_some_and(|s| s.thread == t.id);
                    let color = if held { theme::WARM } else { theme::TEXT };
                    ui.label(RichText::new(t.id.to_string()).font(mono(12.0)).color(color));
                    ui.label(RichText::new(t.name.as_deref().unwrap_or("")).size(12.0).color(theme::MUTED));
                    if held {
                        ui.label(RichText::new(t!("breakpoints.thread_held")).size(12.0).color(theme::WARM));
                    } else {
                        ui.label("");
                    }
                    ui.end_row();
                }
            });
        });
    }
}

fn set_register(regs: &mut Registers, index: usize, v: u64) {
    let r = regs;
    let slot = match index {
        0 => &mut r.rax,
        1 => &mut r.rbx,
        2 => &mut r.rcx,
        3 => &mut r.rdx,
        4 => &mut r.rsi,
        5 => &mut r.rdi,
        6 => &mut r.rbp,
        7 => &mut r.rsp,
        8 => &mut r.r8,
        9 => &mut r.r9,
        10 => &mut r.r10,
        11 => &mut r.r11,
        12 => &mut r.r12,
        13 => &mut r.r13,
        14 => &mut r.r14,
        15 => &mut r.r15,
        16 => &mut r.rip,
        _ => &mut r.rflags,
    };
    *slot = v;
}

fn is_code(session: &Session, addr: u64) -> bool {
    let i = session.regions.partition_point(|r| r.base <= addr);
    i > 0 && session.regions[i - 1].contains(addr) && session.regions[i - 1].protection.execute
}

/// Registers as a read-only grid.
fn register_grid(ui: &mut egui::Ui, regs: &Registers) {
    ui.spacing_mut().item_spacing = Vec2::new(12.0, 2.0);
    ui.spacing_mut().interact_size.y = 16.0;
    egui::Grid::new("bp-registers").num_columns(4).show(ui, |ui| {
        for (n, (name, value)) in regs.list().into_iter().enumerate() {
            ui.label(RichText::new(name).font(mono(11.0)).color(theme::MUTED));
            ui.label(RichText::new(format!("{value:016X}")).font(mono(11.0)));
            if n % 2 == 1 {
                ui.end_row();
            }
        }
    });
}

/// The qwords from `rsp` on, with what they point to.
fn stack_view(ui: &mut egui::Ui, session: &Session, rsp: u64) -> Request {
    let mut request = Request::None;
    ui.spacing_mut().interact_size.y = 16.0;
    let mut buf = vec![0u8; STACK_SLOTS * 8];
    let n = session.read_some(rsp, &mut buf) / 8;
    let read = |a: u64, b: &mut [u8]| session.read_some(a, b);
    egui::Grid::new("debugger-stack").num_columns(3).spacing(Vec2::new(16.0, 2.0)).show(ui, |ui| {
        for i in 0..n {
            let at = rsp + i as u64 * 8;
            let v = u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
            let slot = ui.add(
                egui::Label::new(
                    RichText::new(format!("rsp+{:<3X} {at:012X}", i * 8)).font(mono(12.0)).color(theme::MUTED),
                )
                .sense(Sense::click()),
            );
            if slot.on_hover_text(t!("breakpoints.show_in_memory")).clicked() {
                request = Request::Memory(at);
            }
            ui.label(RichText::new(format!("{v:016X}")).font(mono(12.0)));
            let code = is_code(session, v);
            let note = if code && call_before(&read, v).is_some() {
                t!("breakpoints.return_to", target = session.label(v)).into_owned()
            } else if code || session.modules.iter().any(|m| m.contains(v)) {
                session.label(v)
            } else {
                String::new()
            };
            let r = ui.add(
                egui::Label::new(RichText::new(note).font(mono(12.0)).color(if code {
                    theme::ACCENT
                } else {
                    theme::FAINT
                }))
                .sense(Sense::click()),
            );
            if code && r.clicked() {
                request = Request::GoTo(v);
            }
            ui.end_row();
        }
    });
    request
}

/// Where the held thread is, and the return addresses on its stack.
fn calls_view(ui: &mut egui::Ui, session: &Session, regs: Registers) -> Request {
    let mut request = Request::None;
    let read = |a: u64, b: &mut [u8]| session.read_some(a, b);
    let is_code = |a: u64| is_code(session, a);
    let frames = call_stack(&read, &is_code, regs.rsp, 0x4000, 64);
    ui.spacing_mut().interact_size.y = 16.0;
    ui.label(RichText::new(t!("breakpoints.calls_hint")).size(11.0).color(theme::FAINT));
    egui::Grid::new("debugger-calls").num_columns(3).spacing(Vec2::new(16.0, 3.0)).show(ui, |ui| {
        let rows = std::iter::once((None, regs.rip)).chain(frames.iter().map(|f| (Some(f.slot), f.ret)));
        for (i, (slot, addr)) in rows.enumerate() {
            ui.label(RichText::new(i.to_string()).font(mono(12.0)).color(theme::FAINT));
            let r = ui.add(
                egui::Label::new(RichText::new(session.label(addr)).font(mono(12.0)).color(theme::ACCENT))
                    .sense(Sense::click()),
            );
            if r.clicked() {
                request = Request::GoTo(addr);
            }
            let where_ = slot.map(|s| t!("breakpoints.frame_slot", slot = format!("{s:X}")).into_owned());
            ui.label(RichText::new(where_.unwrap_or_default()).size(11.0).color(theme::MUTED));
            ui.end_row();
        }
    });
    request
}

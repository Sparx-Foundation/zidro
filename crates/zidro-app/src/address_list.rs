//! The address list: saved addresses with descriptions, live values and freezing,
//! stored as `.zidro` files.

use std::path::{Path, PathBuf};

use eframe::egui::{self, Align, Layout, Margin, Rect, RichText, Sense, Vec2};
use egui_extras::{Column, TableBuilder};
use rust_i18n::t;
use serde::{Deserialize, Serialize};
use zidro_core::address::Expr;
use zidro_scan::ValueType;

use crate::anim::{self, Flashes};
use crate::entry_type::{self, EntryType};
use crate::hotkeys::{self, Hotkey};
use crate::selection::Selection;
use crate::session::Session;
use crate::theme::{self, medium, mono, semibold};
use crate::toast;

const ROW_HEIGHT: f32 = 32.0;
/// Indent per group level in the description column.
const INDENT: f32 = 18.0;

pub struct Entry {
    pub description: String,
    /// An address expression, e.g. `[game.exe+1F3A20]+38`. One starting with
    /// `+` or `-` is relative to the closest group or entry above it that has
    /// an address. Groups may have none.
    pub address: String,
    pub ty: EntryType,
    /// The value being kept, while frozen.
    pub frozen: Option<Vec<u8>>,
    /// Integers are shown and typed in hex.
    pub hex: bool,
    /// A group header: it holds the entries below it that are indented further.
    pub group: bool,
    /// How many groups it is in.
    pub depth: usize,
    /// A group whose entries are hidden.
    pub collapsed: bool,
    pub hotkeys: Vec<Hotkey>,
    /// When the entry was added (egui time), to highlight it briefly.
    /// [`Entry::NEW`] until the list is next shown.
    born: f64,
}

impl Entry {
    /// `born` of an entry that hasn't been shown yet.
    const NEW: f64 = f64::NAN;

    pub fn new(description: String, address: String, ty: impl Into<EntryType>) -> Entry {
        Entry {
            description,
            address,
            ty: ty.into(),
            frozen: None,
            hex: false,
            group: false,
            depth: 0,
            collapsed: false,
            hotkeys: Vec::new(),
            born: Entry::NEW,
        }
    }

    fn new_group(description: String, depth: usize) -> Entry {
        Entry { group: true, depth, ..Entry::new(description, String::new(), ValueType::I32) }
    }

    fn format(&self, bytes: &[u8]) -> String {
        self.ty.format(bytes, self.hex)
    }

    fn encode(&self, text: &str) -> Option<Vec<u8>> {
        self.ty.encode(text, self.hex)
    }
}

/// Where another view should show an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Goto {
    Memory(u64),
    Disassembler(u64),
}

/// A cell that can be edited in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Description,
    Address,
    Value,
    /// The length of a text or byte array, in the type column.
    Length,
}

struct Edit {
    /// The entry, by index in `entries`.
    row: usize,
    field: Field,
    text: String,
    /// Whether the field has been given focus yet.
    focused: bool,
}

/// What a context menu entry or a shortcut does to the selected rows.
#[derive(Clone, Debug)]
enum Action {
    Edit(Field),
    SetType(EntryType),
    ToggleFreeze,
    ToggleHex,
    Hotkeys,
    Group,
    Ungroup,
    CopyAddress,
    CopyValue,
    CopyDescription,
    Goto(fn(u64) -> Goto),
    FindPointers,
    Watch(zidro_core::WatchKind),
    Delete,
}

#[derive(Default)]
pub struct AddressList {
    pub entries: Vec<Entry>,
    /// The entries shown, by index: those not inside a collapsed group.
    /// Selection and keyboard work on positions in this list.
    view: Vec<usize>,
    file: Option<PathBuf>,
    editing: Option<Edit>,
    selected: Selection,
    /// The keyboard goes to this list: it was clicked last.
    active: bool,
    /// Row (position in `view`) to scroll into view on the next frame.
    scroll_to: Option<usize>,
    message: Option<String>,
    /// Lights up values that change while they are on screen.
    flashes: Flashes,
    /// Tracks held keys for hotkeys.
    watcher: hotkeys::Watcher,
    held: Option<hotkeys::Held>,
    /// The hotkey dialog, while it is open.
    hotkey_editor: Option<hotkeys::Editor>,
    /// "Find pointers" was picked on a row; the app opens the pointer scan.
    pub pointer_request: Option<crate::pointers::Request>,
    /// "Find out what writes/accesses" was picked; the app starts the watch.
    pub watch_request: Option<crate::accesses::Request>,
    /// "Browse memory" or "Disassemble" was picked here or in the scanner.
    pub goto: Option<Goto>,
}

/// The `.zidro` file format. Version 2 added groups, hotkeys, hex display
/// and the text, byte array and custom types.
#[derive(Serialize, Deserialize)]
struct File {
    version: u32,
    entries: Vec<FileEntry>,
}

#[derive(Serialize, Deserialize)]
struct FileEntry {
    description: String,
    address: String,
    #[serde(rename = "type")]
    ty: String,
    /// The definition of a custom type, so the file works without it saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    custom: Option<crate::custom_types::Saved>,
    #[serde(default, skip_serializing_if = "is_false")]
    hex: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    group: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    depth: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    collapsed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    hotkeys: Vec<Hotkey>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Shortcut keys, shown next to their menu entries.
pub mod keys {
    use eframe::egui::{Key, KeyboardShortcut, Modifiers};

    pub const COPY: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::C);
    pub const SELECT_ALL: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::A);
    pub const BROWSE: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::B);
    pub const DISASSEMBLE: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::D);
    pub const ENTER: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::Enter);
    pub const RENAME: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::F2);
    pub const FREEZE: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::Space);
    pub const ACCESSES: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::F5);
    pub const WRITES: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::F6);
    pub const DELETE: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::Delete);
    pub const GROUP: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::G);

    /// Whether `shortcut` was pressed; consumes it. The platform's copy
    /// shortcut arrives as a copy event instead of a key press.
    pub fn pressed(input: &mut eframe::egui::InputState, shortcut: &KeyboardShortcut) -> bool {
        if *shortcut == COPY {
            let before = input.events.len();
            input.events.retain(|e| !matches!(e, eframe::egui::Event::Copy));
            if input.events.len() != before {
                return true;
            }
        }
        input.consume_shortcut(shortcut)
    }
}

/// A menu entry with its shortcut on the right.
pub fn menu_item(ui: &mut egui::Ui, text: impl Into<String>, key: Option<egui::KeyboardShortcut>) -> bool {
    let mut b = egui::Button::new(text.into());
    if let Some(k) = key {
        b = b.shortcut_text(ui.ctx().format_shortcut(&k));
    }
    ui.add(b).clicked()
}

/// Tracks whether a list gets the keyboard: it does after a click inside it,
/// until a click lands somewhere else.
pub fn track_active(ui: &egui::Ui, active: &mut bool) {
    if ui.input(|i| i.pointer.any_pressed()) && !ui.ctx().any_popup_open() {
        *active = ui.ui_contains_pointer();
    }
}

/// Arrow keys over a list of `n` rows; returns the row moved to. Each key
/// event carries its own modifiers, so Shift is read from there.
pub fn arrow_keys(ui: &egui::Ui, selected: &mut Selection, n: u64) -> Option<u64> {
    let presses: Vec<(i64, bool)> = ui.input(|i| {
        i.events
            .iter()
            .filter_map(|e| match e {
                egui::Event::Key { key, pressed: true, modifiers, .. } => {
                    let delta = match key {
                        egui::Key::ArrowUp => -1,
                        egui::Key::ArrowDown => 1,
                        egui::Key::PageUp => -10,
                        egui::Key::PageDown => 10,
                        _ => return None,
                    };
                    Some((delta, modifiers.shift))
                }
                _ => None,
            })
            .collect()
    });
    let mut to = None;
    for (delta, shift) in presses {
        to = selected.step(delta, n, shift);
    }
    to
}

impl AddressList {
    pub fn add(&mut self, address: String, ty: impl Into<EntryType>) {
        let description = t!("list.no_description").into_owned();
        self.entries.push(Entry::new(description, address, ty));
    }

    pub fn add_described(&mut self, description: String, address: String, ty: impl Into<EntryType>) {
        self.entries.push(Entry::new(description, address, ty));
    }

    pub fn frozen_count(&self) -> usize {
        self.entries.iter().filter(|e| e.frozen.is_some()).count()
    }

    /// Hands the frozen values to the session's freezer; call once per frame.
    pub fn sync_freezer(&self, session: &Session) {
        let frozen = (0..self.entries.len())
            .filter_map(|i| {
                let bytes = self.entries[i].frozen.clone()?;
                Some((self.resolve(session, i).ok()?, bytes))
            })
            .collect();
        session.freezer.set(frozen);
    }

    /// Where entry `i` is. Relative addresses (`+8`) count from the closest
    /// entry above in an enclosing group (or the group itself) that has an address.
    pub fn resolve(&self, session: &Session, i: usize) -> Result<u64, String> {
        let text = self.entries[i].address.trim();
        if text.is_empty() {
            return Err(t!("list.no_address").into_owned());
        }
        let (sign, rest) = match text.as_bytes()[0] {
            b'+' => (1, &text[1..]),
            b'-' => (-1, &text[1..]),
            _ => (0, text),
        };
        let x = Expr::parse(rest).map_err(|e| e.to_string())?;
        let v = session.resolve(&x).map_err(|e| e.to_string())?;
        if sign == 0 {
            return Ok(v);
        }
        let base = self.base(session, i).ok_or_else(|| t!("list.no_base").into_owned())?;
        Ok(if sign > 0 { base.wrapping_add(v) } else { base.wrapping_sub(v) })
    }

    /// What a relative address of entry `i` counts from: the closest
    /// enclosing group with an address.
    fn base(&self, session: &Session, i: usize) -> Option<u64> {
        let mut depth = self.entries[i].depth;
        for j in (0..i).rev() {
            let e = &self.entries[j];
            if e.depth >= depth {
                continue;
            }
            depth = e.depth;
            if !e.address.trim().is_empty() {
                return self.resolve(session, j).ok();
            }
            if depth == 0 {
                break;
            }
        }
        None
    }

    /// The address and current bytes of an entry, if it resolves.
    fn read_entry(&self, session: &Session, i: usize) -> (Option<u64>, Option<Vec<u8>>) {
        let e = &self.entries[i];
        if e.group && e.address.trim().is_empty() {
            return (None, None);
        }
        let addr = self.resolve(session, i).ok();
        (addr, addr.filter(|_| !e.group).and_then(|a| session.read_vec(a, e.ty.size())))
    }

    /// The entries in a group, after it: those indented further.
    fn subtree(&self, i: usize) -> std::ops::Range<usize> {
        let d = self.entries[i].depth;
        let end = (i + 1..self.entries.len()).find(|&j| self.entries[j].depth <= d).unwrap_or(self.entries.len());
        i..end
    }

    /// Rebuilds the rows shown: everything outside collapsed groups.
    fn update_view(&mut self) {
        self.view.clear();
        let mut hide_below = usize::MAX;
        for (i, e) in self.entries.iter().enumerate() {
            if e.depth > hide_below {
                continue;
            }
            hide_below = usize::MAX;
            self.view.push(i);
            if e.group && e.collapsed {
                hide_below = e.depth;
            }
        }
    }

    /// The entries the selection covers when acting on view row `row`.
    fn targets(&self, row: usize) -> Vec<usize> {
        self.selected.targets(row as u64).into_iter().filter_map(|r| self.view.get(r as usize).copied()).collect()
    }

    /// `rows` with the entries of selected groups, each once and in order.
    fn with_children(&self, rows: &[usize]) -> Vec<usize> {
        let mut out: Vec<usize> = rows.iter().flat_map(|&i| self.subtree(i)).collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Removes one entry, and what is in it if it is a group.
    pub fn remove_entry(&mut self, i: usize) {
        self.remove(&[i]);
    }

    /// Removes entries (and what is in them).
    fn remove(&mut self, rows: &[usize]) {
        for &i in self.with_children(rows).iter().rev() {
            self.entries.remove(i);
        }
        self.editing = None;
        self.hotkey_editor = None;
        self.selected.clear();
    }

    /// Puts `rows` (with their contents) in a new group where the first is.
    fn group(&mut self, rows: &[usize]) {
        let all = self.with_children(rows);
        let Some(&first) = all.first() else { return };
        let depth = self.entries[first].depth;
        // Take them out, keeping their nesting relative to the shallowest.
        let mut moved: Vec<Entry> = Vec::new();
        for &i in all.iter().rev() {
            moved.push(self.entries.remove(i));
        }
        moved.reverse();
        let top = moved.iter().map(|e| e.depth).min().unwrap_or(depth);
        for e in &mut moved {
            e.depth = depth + 1 + (e.depth - top);
        }
        let at = first.min(self.entries.len());
        let mut group = Entry::new_group(t!("list.new_group").into_owned(), depth);
        group.born = Entry::NEW;
        self.entries.splice(at..at, std::iter::once(group).chain(moved));
        self.editing = Some(Edit { row: at, field: Field::Description, text: String::new(), focused: false });
        if let Some(e) = &mut self.editing {
            e.text = self.entries[at].description.clone();
        }
        self.selected.clear();
    }

    /// Dissolves groups: their entries move one level out.
    fn ungroup(&mut self, rows: &[usize]) {
        for &i in rows.iter().rev() {
            if !self.entries.get(i).is_some_and(|e| e.group) {
                continue;
            }
            let inner = self.subtree(i);
            for j in inner.start + 1..inner.end {
                self.entries[j].depth -= 1;
            }
            self.entries.remove(i);
        }
        self.editing = None;
        self.selected.clear();
    }

    /// Starts editing a cell of entry `i`, with its current text.
    fn start_edit(&mut self, session: &Session, i: usize, field: Field) {
        let e = &self.entries[i];
        let text = match field {
            Field::Description => e.description.clone(),
            Field::Address => e.address.clone(),
            Field::Value if e.group => return,
            Field::Value => match self.read_entry(session, i).1 {
                Some(b) => e.format(&b),
                None => return,
            },
            Field::Length => match e.ty.len() {
                Some(n) => n.to_string(),
                None => return,
            },
        };
        self.editing = Some(Edit { row: i, field, text, focused: false });
    }

    /// Freezes the entries, or unfreezes them; groups pass it to what is in them.
    fn set_frozen(&mut self, session: &Session, rows: &[usize], on: bool) {
        for i in self.with_children(rows) {
            if self.entries[i].group {
                continue;
            }
            let value = if on { self.read_entry(session, i).1 } else { None };
            self.entries[i].frozen = value;
        }
    }

    /// Whether entry `i`, or anything in it, is frozen.
    fn is_frozen(&self, i: usize) -> bool {
        self.subtree(i).any(|j| self.entries[j].frozen.is_some())
    }

    /// Runs `action` on view row `row`, or on the whole selection if `row` is in it.
    fn run(&mut self, ctx: &egui::Context, session: &Session, row: usize, action: Action) {
        let Some(&i) = self.view.get(row) else { return };
        let rows = self.targets(row);
        let resolved = |list: &Self, j: usize| list.read_entry(session, j).0;
        // Copies one line per row.
        let copy = |f: &dyn Fn(usize) -> Option<String>| {
            let lines: Vec<String> = rows.iter().filter_map(|&j| f(j)).collect();
            if !lines.is_empty() {
                toast::copied(ctx, lines.len());
                ctx.copy_text(lines.join("\n"));
            }
        };
        match action {
            Action::Edit(field) => self.start_edit(session, i, field),
            Action::SetType(ty) => {
                for &j in &rows {
                    let e = &mut self.entries[j];
                    if !e.group {
                        e.hex &= ty.is_integer();
                        e.ty = ty.clone();
                        e.frozen = None;
                    }
                }
            }
            Action::ToggleFreeze => {
                let on = !self.is_frozen(i);
                self.set_frozen(session, &rows, on);
            }
            Action::ToggleHex => {
                let on = !self.entries[i].hex;
                for &j in &rows {
                    let e = &mut self.entries[j];
                    if e.ty.is_integer() {
                        e.hex = on;
                    }
                }
            }
            Action::Hotkeys => {
                let e = &self.entries[i];
                let name = e.description.clone();
                let number = e.ty.is_number();
                self.hotkey_editor = Some(hotkeys::Editor::new(i, name, number, e.group, e.hotkeys.clone()));
            }
            Action::Group => self.group(&rows),
            Action::Ungroup => self.ungroup(&rows),
            Action::CopyAddress => {
                copy(&|j| Some(resolved(self, j).map_or_else(|| self.entries[j].address.clone(), |a| format!("{a:X}"))))
            }
            Action::CopyValue => copy(&|j| {
                let bytes = self.read_entry(session, j).1?;
                Some(self.entries[j].format(&bytes))
            }),
            Action::CopyDescription => copy(&|j| Some(self.entries[j].description.clone())),
            Action::Goto(to) => {
                if let Some(a) = resolved(self, i) {
                    self.goto = Some(to(a));
                }
            }
            Action::FindPointers => {
                if let Some(a) = resolved(self, i) {
                    let e = &self.entries[i];
                    self.pointer_request = Some(crate::pointers::Request {
                        address: format!("{a:X}"),
                        ty: e.ty.clone(),
                        description: e.description.clone(),
                    });
                }
            }
            Action::Watch(kind) => {
                if let Some(address) = resolved(self, i) {
                    let size = self.entries[i].ty.size().clamp(1, 8);
                    self.watch_request = Some(crate::accesses::Request { address, size, kind });
                }
            }
            Action::Delete => self.remove(&rows),
        }
    }

    /// The shortcut pressed this frame, if the list has the keyboard.
    fn shortcut(&mut self, ui: &egui::Ui) -> Option<Action> {
        if !self.active || ui.memory(|m| m.focused().is_some()) || ui.ctx().any_popup_open() {
            return None;
        }
        let n = self.view.len() as u64;
        if ui.input_mut(|i| i.consume_shortcut(&keys::SELECT_ALL)) {
            self.selected.all(n);
            return None;
        }
        if let Some(row) = arrow_keys(ui, &mut self.selected, n) {
            self.scroll_to = Some(row as usize);
            return None;
        }
        let table = [
            (keys::ENTER, Action::Edit(Field::Value)),
            (keys::RENAME, Action::Edit(Field::Description)),
            (keys::FREEZE, Action::ToggleFreeze),
            (keys::COPY, Action::CopyAddress),
            (keys::BROWSE, Action::Goto(Goto::Memory)),
            (keys::DISASSEMBLE, Action::Goto(Goto::Disassembler)),
            (keys::ACCESSES, Action::Watch(zidro_core::WatchKind::Access)),
            (keys::WRITES, Action::Watch(zidro_core::WatchKind::Write)),
            (keys::GROUP, Action::Group),
            (keys::DELETE, Action::Delete),
        ];
        ui.input_mut(|i| table.into_iter().find(|(k, _)| keys::pressed(i, k)).map(|(_, a)| a))
    }

    /// Runs the entries' hotkeys; call once per frame, on every tab.
    pub fn hotkeys(&mut self, ctx: &egui::Context, session: &Session) {
        let held = self.watcher.poll(ctx);
        let capturing = self.hotkey_editor.as_ref().is_some_and(|e| e.capturing());
        // Keys typed into a field are text, not hotkeys.
        let typing = ctx.memory(|m| m.focused().is_some());
        let mut fired = Vec::new();
        if !capturing && !typing {
            for (i, e) in self.entries.iter().enumerate() {
                for h in &e.hotkeys {
                    if held.fired(h) {
                        fired.push((i, h.clone()));
                    }
                }
            }
        }
        if self.entries.iter().any(|e| !e.hotkeys.is_empty()) || self.hotkey_editor.is_some() {
            // Keys are polled, so keep looking while there are hotkeys.
            ctx.request_repaint_after(std::time::Duration::from_millis(30));
        }
        self.held = Some(held);
        for (i, h) in fired {
            self.fire(session, i, &h);
        }
    }

    fn fire(&mut self, session: &Session, i: usize, h: &Hotkey) {
        use hotkeys::Action as A;
        match h.action {
            A::Toggle => {
                let on = !self.is_frozen(i);
                self.set_frozen(session, &[i], on);
            }
            A::Freeze => self.set_frozen(session, &[i], true),
            A::Unfreeze => self.set_frozen(session, &[i], false),
            A::Set | A::Increase | A::Decrease => {
                let e = &self.entries[i];
                let (Some(addr), Some(now)) = self.read_entry(session, i) else { return };
                let bytes = match h.action {
                    A::Set => e.encode(&h.value),
                    _ => {
                        let step: f64 = h.value.trim().replace(',', ".").parse().unwrap_or(1.0);
                        e.ty.add(&now, if h.action == A::Increase { step } else { -step })
                    }
                };
                let Some(bytes) = bytes else { return };
                if session.handle.write(addr, &bytes).is_ok() && e.frozen.is_some() {
                    let mut kept = now;
                    let n = bytes.len().min(kept.len());
                    kept[..n].copy_from_slice(&bytes[..n]);
                    self.entries[i].frozen = Some(kept);
                }
            }
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, session: &Session) {
        track_active(ui, &mut self.active);
        self.update_view();
        if self.selected.cursor().is_some_and(|c| c as usize >= self.view.len()) {
            self.selected.clear();
        }
        if let Some(action) = self.shortcut(ui)
            && let Some(row) = self.selected.cursor()
        {
            self.run(ui.ctx(), session, row as usize, action);
            self.update_view();
        }
        self.hotkey_dialog(ui.ctx());
        // Entries added since the last frame: show them and let them glow.
        let now = ui.input(|i| i.time);
        for (i, e) in self.entries.iter_mut().enumerate() {
            if e.born.is_nan() {
                e.born = now;
                self.scroll_to = self.view.iter().position(|&v| v == i);
            }
        }
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.add_space(16.0);
            ui.label(RichText::new(t!("list.title")).font(semibold(15.0)));
            let name = self.file.as_deref().and_then(Path::file_name).map(|n| n.to_string_lossy().into_owned());
            if let Some(name) = name {
                ui.label(RichText::new(name).size(12.0).color(theme::MUTED));
            }
            if self.selected.len() > 1 {
                let n = t!("list.selected", n = self.selected.len());
                ui.label(RichText::new(n).size(12.0).color(theme::ACCENT));
            }
            if let Some(m) = &self.message {
                ui.label(RichText::new(m).size(12.0).color(theme::ERROR));
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(16.0);
                let button = |text| egui::Button::new(RichText::new(text).size(12.0)).min_size(Vec2::new(0.0, 30.0));
                if ui.add(button(t!("list.save"))).clicked() {
                    self.save();
                    if let (None, Some(path)) = (&self.message, &self.file) {
                        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        toast::success(ui.ctx(), t!("list.saved", name = name));
                    }
                }
                if ui.add(button(t!("list.open"))).clicked() {
                    self.open();
                }
                if ui.add(button(t!("list.add_group"))).on_hover_text(t!("list.add_group_hint")).clicked() {
                    let i = self.entries.len();
                    self.entries.push(Entry::new_group(t!("list.new_group").into_owned(), 0));
                    let text = self.entries[i].description.clone();
                    self.editing = Some(Edit { row: i, field: Field::Description, text, focused: false });
                }
                if ui.add(button(t!("list.add"))).clicked() {
                    self.add(String::new(), ValueType::I32);
                    let i = self.entries.len() - 1;
                    self.selected.clear();
                    self.editing = Some(Edit { row: i, field: Field::Address, text: String::new(), focused: false });
                }
            });
        });
        ui.add_space(4.0);
        self.update_view();
        self.table(ui, session);
    }

    fn hotkey_dialog(&mut self, ctx: &egui::Context) {
        let (Some(editor), Some(held)) = (&mut self.hotkey_editor, &self.held) else { return };
        if let Some(keep) = editor.ui(ctx, held) {
            if keep && let Some(e) = self.entries.get_mut(editor.entry) {
                e.hotkeys = std::mem::take(&mut editor.list);
            }
            self.hotkey_editor = None;
        }
    }

    fn table(&mut self, ui: &mut egui::Ui, session: &Session) {
        let mut clicked = None;
        let mut action = None;
        let mut double = None;
        let mut double_clicked = false;
        let mut toggle_collapse = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        // Compact widgets so checkbox, text fields and type picker line up in a row.
        ui.spacing_mut().interact_size.y = 24.0;
        ui.spacing_mut().button_padding = Vec2::new(10.0, 2.0);
        // Clicks belong to the row, not to text selection in its labels.
        ui.style_mut().interaction.selectable_labels = false;
        self.flashes.begin();
        // Rows added a moment ago, and how strongly they still glow.
        let mut fresh_rows: Vec<(Rect, f32)> = Vec::new();
        let mut table = TableBuilder::new(ui)
            .id_salt("address-list")
            .sense(Sense::click())
            // Without rows the resize lines would only cut through the hint below.
            .resizable(!self.entries.is_empty())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(96.0))
            .column(Column::initial(240.0).at_least(80.0).clip(true))
            .column(Column::initial(240.0).at_least(100.0).clip(true))
            .column(Column::initial(130.0).at_least(90.0).clip(true))
            .column(Column::remainder().at_least(100.0).clip(true))
            .min_scrolled_height(0.0);
        if let Some(row) = self.scroll_to.take() {
            table = table.scroll_to_row(row, None);
        }
        let view = self.view.clone();
        table
            .header(30.0, |mut h| {
                for k in
                    ["list.col_freeze", "list.col_description", "list.col_address", "list.col_type", "list.col_value"]
                {
                    h.col(|ui| {
                        ui.add_space(12.0);
                        ui.label(RichText::new(t!(k).to_uppercase()).font(medium(11.0)).color(theme::MUTED));
                    });
                }
            })
            .body(|mut body| {
                for (pos, &i) in view.iter().enumerate() {
                    body.row(ROW_HEIGHT, |mut row| {
                        let group = self.entries[i].group;
                        let has_address = !self.entries[i].address.trim().is_empty();
                        let resolved =
                            if group && !has_address { Err(String::new()) } else { self.resolve(session, i) };
                        let ty = self.entries[i].ty.clone();
                        let current =
                            resolved.as_ref().ok().filter(|_| !group).and_then(|&a| session.read_vec(a, ty.size()));
                        row.set_selected(self.selected.contains(pos as u64));
                        let mut hovered = None;
                        // The part of the row that the scroll area shows.
                        let mut shown = egui::Rangef::NOTHING;
                        let (_, freeze) = row.col(|ui| {
                            shown = ui.clip_rect().y_range();
                            ui.add_space(12.0);
                            let mut on = self.is_frozen(i);
                            if ui.checkbox(&mut on, "").changed() {
                                action = Some((pos, Action::ToggleFreeze));
                            }
                        });
                        row.col(|ui| {
                            ui.add_space(12.0 + INDENT * self.entries[i].depth as f32);
                            if group && fold_arrow(ui, self.entries[i].collapsed).clicked() {
                                toggle_collapse = Some(i);
                            }
                            if !self.edit_cell(ui, session, i, Field::Description) {
                                let text = RichText::new(&self.entries[i].description);
                                ui.label(if group { text.font(medium(13.0)) } else { text });
                                if !self.entries[i].hotkeys.is_empty() {
                                    let keys: Vec<String> =
                                        self.entries[i].hotkeys.iter().map(Hotkey::display).collect();
                                    ui.label(RichText::new(keys.join(" · ")).font(mono(11.0)).color(theme::FAINT));
                                }
                            }
                            if ui.rect_contains_pointer(ui.max_rect()) {
                                hovered = Some(Field::Description);
                            }
                        });
                        row.col(|ui| {
                            if !self.edit_cell(ui, session, i, Field::Address) {
                                ui.add_space(12.0);
                                let r = ui.label(RichText::new(&self.entries[i].address).font(mono(13.0)));
                                match &resolved {
                                    Err(e) if !e.is_empty() => {
                                        r.on_hover_text(e);
                                    }
                                    // A relative address shows where it lands.
                                    Ok(a) if self.entries[i].address.trim_start().starts_with(['+', '-']) => {
                                        ui.label(
                                            RichText::new(format!("→ {a:X}")).font(mono(11.0)).color(theme::FAINT),
                                        );
                                    }
                                    _ => {}
                                }
                            }
                            if ui.rect_contains_pointer(ui.max_rect()) {
                                hovered = Some(Field::Address);
                            }
                        });
                        let (_, ty_cell) = row.col(|ui| {
                            if group || self.edit_cell(ui, session, i, Field::Length) {
                                return;
                            }
                            ui.add_space(4.0);
                            let mut picked = None;
                            let label = if self.entries[i].hex { format!("{} hex", ty.label()) } else { ty.label() };
                            let r = egui::ComboBox::from_id_salt(("entry-type", i))
                                .selected_text(label)
                                .width(110.0)
                                .height(560.0)
                                .show_ui(ui, |ui| {
                                    if let Some(t) = type_menu(ui, &ty) {
                                        picked = Some(t);
                                    }
                                });
                            if let Some(t) = picked
                                && t != ty
                            {
                                action = Some((pos, Action::SetType(t)));
                            }
                            if r.response.clicked() {
                                clicked = Some(pos);
                            }
                        });
                        row.col(|ui| {
                            if group {
                                return;
                            }
                            // Keyed by row and address, so retargeting a row doesn't flash.
                            let key = resolved.as_ref().map_or(u64::MAX, |a| a ^ ((i as u64) << 48));
                            let glow = self.flashes.observe(ui.ctx(), key, current.as_deref());
                            if !self.edit_cell(ui, session, i, Field::Value) {
                                if glow > 0.0 {
                                    let mut cell = ui.max_rect().shrink2(Vec2::new(2.0, 4.0));
                                    cell.set_width(cell.width().min(crate::scanner::GLOW_WIDTH));
                                    ui.painter().rect_filled(cell, 4.0, theme::WARM.gamma_multiply(0.22 * glow));
                                }
                                ui.add_space(12.0);
                                let (text, color) = match &current {
                                    Some(b) => (self.entries[i].format(b), theme::TEXT),
                                    None => ("??".to_owned(), theme::FAINT),
                                };
                                ui.label(RichText::new(text).font(mono(13.0)).color(color));
                            }
                            if ui.rect_contains_pointer(ui.max_rect()) {
                                hovered = Some(Field::Value);
                            }
                        });
                        let r = row.response().union(freeze).union(ty_cell);
                        let fresh = anim::fade(&r.ctx, self.entries[i].born);
                        if fresh > 0.0 {
                            let band = Rect::from_x_y_ranges(r.rect.x_range(), r.rect.y_range().intersection(shown));
                            fresh_rows.push((band, fresh));
                        }
                        if r.clicked() || (r.secondary_clicked() && !self.selected.contains(pos as u64)) {
                            clicked = Some(pos);
                        }
                        if r.double_clicked() {
                            double_clicked = true;
                        }
                        if r.double_clicked()
                            && let Some(f) = hovered
                        {
                            double = Some((i, f));
                        }
                        let state = MenuState {
                            frozen: self.is_frozen(i),
                            has_value: current.is_some(),
                            resolves: resolved.is_ok(),
                            group,
                            hex: self.entries[i].ty.is_integer().then_some(self.entries[i].hex),
                            has_len: ty.len().is_some(),
                            ty: ty.clone(),
                        };
                        r.on_hover_text(t!("list.edit_hint")).context_menu(|ui| {
                            if let Some(a) = row_menu(ui, &state) {
                                action = Some((pos, a));
                            }
                        });
                    });
                }
            });
        for (band, fresh) in fresh_rows {
            ui.painter().rect_filled(band, 0.0, theme::ACCENT.gamma_multiply(0.18 * fresh));
        }
        if self.entries.is_empty() {
            ui.add_space(20.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(t!("list.empty")).size(12.0).color(theme::MUTED));
            });
        }
        if let Some(i) = toggle_collapse {
            self.entries[i].collapsed ^= true;
            self.selected.clear();
        }
        let now = ui.input(|inp| inp.time);
        if let Some(pos) = clicked {
            let mods = ui.input(|inp| inp.modifiers);
            self.selected.press(pos as u64, mods, now);
            self.active = true;
        }
        if double_clicked {
            self.selected.double_clicked();
        }
        if self.selected.tick(now) {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
        }
        if let Some((i, field)) = double {
            if self.entries[i].group && field != Field::Description && field != Field::Address {
                self.entries[i].collapsed ^= true;
            } else {
                self.start_edit(session, i, field);
            }
        }
        if let Some((pos, a)) = action {
            self.active = true;
            self.run(ui.ctx(), session, pos, a);
        }
    }

    /// Shows the editor if `field` of entry `i` is being edited; returns
    /// whether it did. Enter commits, Escape or a click elsewhere cancels.
    fn edit_cell(&mut self, ui: &mut egui::Ui, session: &Session, i: usize, field: Field) -> bool {
        let Some(edit) = &mut self.editing else { return false };
        if edit.row != i || edit.field != field {
            return false;
        }
        let font = if field == Field::Description { egui::FontId::proportional(13.0) } else { mono(13.0) };
        let r = ui.add(
            egui::TextEdit::singleline(&mut edit.text)
                .font(font)
                .desired_width(ui.available_width() - 8.0)
                .margin(Margin::symmetric(8, 2)),
        );
        // Focus once; asking every frame would keep the field from ever
        // losing it, so Escape and clicking elsewhere couldn't leave it.
        if !edit.focused {
            r.request_focus();
            edit.focused = true;
            return true;
        }
        if !r.has_focus() {
            let enter = r.lost_focus() && ui.input(|inp| inp.key_pressed(egui::Key::Enter));
            let text = std::mem::take(&mut edit.text);
            self.editing = None;
            self.active = true;
            if enter {
                match field {
                    Field::Description => self.entries[i].description = text,
                    Field::Address => {
                        self.entries[i].address = text.trim().to_owned();
                        self.entries[i].frozen = None;
                    }
                    Field::Value => self.write_value(session, i, &text),
                    Field::Length => match text.trim().parse::<usize>() {
                        Ok(n) if n > 0 => {
                            let e = &mut self.entries[i];
                            e.ty = e.ty.with_len(n);
                            e.frozen = None;
                        }
                        _ => self.message = Some(t!("list.bad_length").into_owned()),
                    },
                }
            }
        }
        true
    }

    /// Writes `text` to entry `i`, or to every selected entry if `i` is one of them.
    fn write_value(&mut self, session: &Session, i: usize, text: &str) {
        self.message = None;
        let pos = self.view.iter().position(|&v| v == i).unwrap_or(usize::MAX);
        let rows = if pos == usize::MAX { vec![i] } else { self.targets(pos) };
        for j in rows {
            if self.entries[j].group {
                continue;
            }
            let Some(bytes) = self.entries[j].encode(text) else {
                self.message = Some(t!("list.bad_value", ty = self.entries[j].ty.label()).into_owned());
                continue;
            };
            let (Some(addr), now) = self.read_entry(session, j) else { continue };
            if let Err(e) = session.handle.write(addr, &bytes) {
                self.message = Some(e.to_string());
            }
            if self.entries[j].frozen.is_some() {
                // Texts may be shorter than the entry; keep the rest as it was.
                let mut kept = now.unwrap_or_else(|| bytes.clone());
                let n = bytes.len().min(kept.len());
                kept[..n].copy_from_slice(&bytes[..n]);
                self.entries[j].frozen = Some(kept);
            }
        }
    }

    fn save(&mut self) {
        let path = match &self.file {
            Some(p) => p.clone(),
            None => {
                match rfd::FileDialog::new().add_filter("Zidro", &["zidro"]).set_file_name("table.zidro").save_file() {
                    Some(p) => p,
                    None => return,
                }
            }
        };
        match std::fs::write(&path, to_json(&self.entries)) {
            Ok(()) => {
                self.file = Some(path);
                self.message = None;
            }
            Err(e) => self.message = Some(e.to_string()),
        }
    }

    fn open(&mut self) {
        let Some(path) = rfd::FileDialog::new().add_filter("Zidro", &["zidro"]).pick_file() else { return };
        match load(&path) {
            Ok(entries) => {
                self.entries = entries;
                self.file = Some(path);
                self.editing = None;
                self.hotkey_editor = None;
                self.message = None;
                self.selected.clear();
            }
            Err(e) => self.message = Some(e),
        }
    }
}

fn to_json(entries: &[Entry]) -> String {
    let file = File {
        version: 2,
        entries: entries
            .iter()
            .map(|e| FileEntry {
                description: e.description.clone(),
                address: e.address.clone(),
                ty: if e.group { "group".into() } else { e.ty.name() },
                custom: match &e.ty {
                    EntryType::Custom(c) if !e.group => Some(c.into()),
                    _ => None,
                },
                hex: e.hex,
                group: e.group,
                depth: e.depth,
                collapsed: e.collapsed,
                hotkeys: e.hotkeys.clone(),
            })
            .collect(),
    };
    serde_json::to_string_pretty(&file).expect("plain data serializes")
}

fn load(path: &Path) -> Result<Vec<Entry>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    from_json(&text)
}

fn from_json(text: &str) -> Result<Vec<Entry>, String> {
    let file: File = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let mut depth_before = None::<usize>;
    file.entries
        .into_iter()
        .map(|f| {
            let custom: Vec<_> = f.custom.and_then(crate::custom_types::Saved::into_type).into_iter().collect();
            let ty = if f.group {
                ValueType::I32.into()
            } else {
                EntryType::from_name(&f.ty, &custom).ok_or_else(|| t!("list.bad_type", ty = f.ty).into_owned())?
            };
            // A depth can grow by one level at a time, and only below a group.
            let max = depth_before.map_or(0, |d| d + 1);
            let depth = f.depth.min(max);
            depth_before = Some(if f.group { depth } else { depth.saturating_sub(1) });
            Ok(Entry {
                hex: f.hex && ty.is_integer(),
                group: f.group,
                depth,
                collapsed: f.collapsed,
                hotkeys: f.hotkeys,
                born: f64::NEG_INFINITY,
                ..Entry::new(f.description, f.address, ty)
            })
        })
        .collect()
}

/// The triangle that folds a group: pointing right when folded, down when open.
fn fold_arrow(ui: &mut egui::Ui, collapsed: bool) -> egui::Response {
    let (rect, r) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
    let color = if r.hovered() { theme::TEXT } else { theme::MUTED };
    paint_fold(ui.painter(), rect.center(), !collapsed, color);
    r.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(t!("list.collapse_hint"))
}

/// A fold triangle at `c`: pointing down when `open`, right otherwise.
pub fn paint_fold(p: &egui::Painter, c: egui::Pos2, open: bool, color: egui::Color32) {
    let points = if open {
        vec![c + Vec2::new(-4.5, -2.5), c + Vec2::new(4.5, -2.5), c + Vec2::new(0.0, 3.5)]
    } else {
        vec![c + Vec2::new(-2.5, -4.5), c + Vec2::new(3.5, 0.0), c + Vec2::new(-2.5, 4.5)]
    };
    p.add(egui::Shape::convex_polygon(points, color, egui::Stroke::NONE));
}

/// The types an entry can have; returns the one picked.
pub fn type_menu(ui: &mut egui::Ui, current: &EntryType) -> Option<EntryType> {
    let mut picked = None;
    ui.spacing_mut().button_padding.y = 3.0;
    ui.spacing_mut().interact_size.y = 22.0;
    ui.spacing_mut().item_spacing.y = 2.0;
    for t in ValueType::ALL {
        let ty = EntryType::Value(t);
        if ui.selectable_label(*current == ty, crate::scanner::type_label(t)).clicked() {
            picked = Some(ty);
        }
    }
    ui.separator();
    let len = current.len().unwrap_or(entry_type::DEFAULT_LEN);
    for ty in [EntryType::Text { utf16: false, len }, EntryType::Text { utf16: true, len }, EntryType::Bytes(len)] {
        let same = std::mem::discriminant(current) == std::mem::discriminant(&ty) && current.name() == ty.name();
        if ui.selectable_label(same, ty.label()).clicked() {
            picked = Some(ty);
        }
    }
    let custom = crate::custom_types::load();
    if !custom.is_empty() {
        ui.separator();
        for c in custom {
            let ty = EntryType::Custom(c);
            if ui.selectable_label(*current == ty, ty.label()).clicked() {
                picked = Some(ty);
            }
        }
    }
    picked
}

/// What the row menu needs to know about the row.
struct MenuState {
    frozen: bool,
    has_value: bool,
    resolves: bool,
    group: bool,
    /// Whether hex is on, for integer entries.
    hex: Option<bool>,
    has_len: bool,
    ty: EntryType,
}

/// The row context menu; returns the picked action.
fn row_menu(ui: &mut egui::Ui, s: &MenuState) -> Option<Action> {
    use zidro_core::WatchKind;
    let mut picked = None;
    let item = |ui: &mut egui::Ui, enabled: bool, key: &str, shortcut, action: Action| {
        ui.add_enabled_ui(enabled, |ui| menu_item(ui, t!(key), shortcut)).inner.then_some(action)
    };
    if !s.group {
        picked = picked.or(item(ui, s.has_value, "list.menu_value", Some(keys::ENTER), Action::Edit(Field::Value)));
    }
    picked = picked.or(item(ui, true, "list.menu_description", Some(keys::RENAME), Action::Edit(Field::Description)));
    picked = picked.or(item(ui, true, "list.menu_address", None, Action::Edit(Field::Address)));
    let freeze = if s.frozen { "list.menu_unfreeze" } else { "list.menu_freeze" };
    picked = picked.or(item(ui, s.group || s.has_value || s.frozen, freeze, Some(keys::FREEZE), Action::ToggleFreeze));
    picked = picked.or(item(ui, true, "list.menu_hotkeys", None, Action::Hotkeys));
    if !s.group {
        ui.menu_button(t!("list.menu_type"), |ui| {
            if let Some(t) = type_menu(ui, &s.ty) {
                picked = Some(Action::SetType(t));
            }
        });
        if s.has_len {
            picked = picked.or(item(ui, true, "list.menu_length", None, Action::Edit(Field::Length)));
        }
        if let Some(on) = s.hex {
            let mut hex = on;
            if ui.checkbox(&mut hex, t!("list.menu_hex")).clicked() {
                picked = Some(Action::ToggleHex);
            }
        }
    }
    ui.separator();
    picked = picked.or(item(ui, true, "list.menu_group", Some(keys::GROUP), Action::Group));
    if s.group {
        picked = picked.or(item(ui, true, "list.menu_ungroup", None, Action::Ungroup));
    }
    ui.separator();
    picked = picked.or(item(ui, true, "list.menu_copy_address", Some(keys::COPY), Action::CopyAddress));
    if !s.group {
        picked = picked.or(item(ui, s.has_value, "list.menu_copy_value", None, Action::CopyValue));
    }
    picked = picked.or(item(ui, true, "list.menu_copy_description", None, Action::CopyDescription));
    ui.separator();
    picked = picked.or(item(ui, s.resolves, "list.menu_browse", Some(keys::BROWSE), Action::Goto(Goto::Memory)));
    picked = picked.or(item(
        ui,
        s.resolves,
        "list.menu_disassemble",
        Some(keys::DISASSEMBLE),
        Action::Goto(Goto::Disassembler),
    ));
    if !s.group {
        picked = picked.or(item(ui, s.resolves, "pointers.find", None, Action::FindPointers));
        picked = picked.or(item(
            ui,
            s.resolves,
            "accesses.find_accesses",
            Some(keys::ACCESSES),
            Action::Watch(WatchKind::Access),
        ));
        picked = picked.or(item(
            ui,
            s.resolves,
            "accesses.find_writes",
            Some(keys::WRITES),
            Action::Watch(WatchKind::Write),
        ));
    }
    ui.separator();
    picked = picked.or(item(ui, true, "list.menu_delete", Some(keys::DELETE), Action::Delete));
    if picked.is_some() {
        ui.close();
    }
    picked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_round_trip() {
        let dir = std::env::temp_dir().join(format!("zidro-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.zidro");
        let mut list = AddressList::default();
        list.add("[game.exe+10]+8".into(), ValueType::F32);
        list.entries[0].description = "Health".into();
        list.file = Some(path.clone());
        list.save();
        let loaded = load(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].description, "Health");
        assert_eq!(loaded[0].address, "[game.exe+10]+8");
        assert_eq!(loaded[0].ty, ValueType::F32.into());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn groups_hotkeys_and_types_round_trip() {
        let custom = zidro_scan::CustomType { scale: 0.5, ..zidro_scan::CustomType::new("half", ValueType::I16) };
        let mut list = AddressList::default();
        list.entries.push(Entry::new_group("Player".into(), 0));
        list.entries[0].address = "[game.exe+10]".into();
        list.add_described("Name".into(), "+20".into(), EntryType::Text { utf16: true, len: 12 });
        list.add_described("Gold".into(), "+8".into(), ValueType::U32);
        list.add_described("Pos".into(), "+40".into(), EntryType::Custom(custom.clone()));
        list.add_described("Code".into(), "game.exe+1000".into(), EntryType::Bytes(6));
        for e in &mut list.entries[1..4] {
            e.depth = 1;
        }
        list.entries[2].hex = true;
        list.entries[2].hotkeys.push(Hotkey {
            keys: vec!["Ctrl".into(), "F1".into()],
            action: hotkeys::Action::Increase,
            value: "100".into(),
        });
        list.entries[0].collapsed = true;
        let back = from_json(&to_json(&list.entries)).unwrap();
        assert_eq!(back.len(), 5);
        assert!(back[0].group && back[0].collapsed && back[0].address == "[game.exe+10]");
        assert_eq!(back[1].ty, EntryType::Text { utf16: true, len: 12 });
        assert!(back[2].hex && back[2].hotkeys == list.entries[2].hotkeys);
        assert_eq!(back[3].ty, EntryType::Custom(custom));
        assert_eq!(back[4].ty, EntryType::Bytes(6));
        assert_eq!(back.iter().map(|e| e.depth).collect::<Vec<_>>(), [0, 1, 1, 1, 0]);
        // Version 1 files still load.
        let v1 = r#"{"version":1,"entries":[{"description":"HP","address":"1000","type":"i32"}]}"#;
        assert_eq!(from_json(v1).unwrap()[0].ty, ValueType::I32.into());
        // Broken nesting is repaired: nothing can be deeper than one level below its group.
        let deep = r#"{"version":2,"entries":[{"description":"x","address":"1","type":"u8","depth":3}]}"#;
        assert_eq!(from_json(deep).unwrap()[0].depth, 0);
    }

    #[test]
    fn grouping_and_views() {
        let mut list = AddressList::default();
        for n in ["a", "b", "c", "d"] {
            list.add_described(n.into(), "1000".into(), ValueType::U8);
        }
        list.group(&[1, 2]);
        let names = |l: &AddressList| l.entries.iter().map(|e| (e.description.clone(), e.depth)).collect::<Vec<_>>();
        let group = t!("list.new_group").into_owned();
        assert_eq!(
            names(&list),
            [("a".into(), 0), (group.clone(), 0), ("b".into(), 1), ("c".into(), 1), ("d".into(), 0)]
        );
        assert_eq!(list.subtree(1), 1..4);
        list.entries[1].collapsed = true;
        list.update_view();
        assert_eq!(list.view, [0, 1, 4]);
        // Nested groups move with their contents.
        list.group(&[1, 4]);
        assert_eq!(list.entries.iter().map(|e| e.depth).collect::<Vec<_>>(), [0, 0, 1, 2, 2, 1]);
        list.ungroup(&[1]);
        assert_eq!(list.entries.iter().map(|e| e.depth).collect::<Vec<_>>(), [0, 0, 1, 1, 0]);
        list.remove(&[1]);
        assert_eq!(names(&list), [("a".into(), 0), ("d".into(), 0)]);
    }
}

//! The structure dissector: memory from an address as fields. Without a
//! layout it guesses one from the bytes; edited layouts get a name and are
//! saved in `structures.json`. Pointer fields expand in place, into a saved
//! structure or a guessed one. Several instances show side by side, with
//! differing values marked, and values that just changed light up.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, Rect, RichText, Sense, Stroke, Vec2, pos2};
use rust_i18n::t;
use serde::{Deserialize, Serialize};
use zidro_core::Module;
use zidro_core::address::Expr;
use zidro_scan::ValueType;

use crate::entry_type::EntryType;
use crate::session::Session;
use crate::theme::{self, medium, mono};

const ROW_HEIGHT: f32 = 22.0;
/// Bytes guessed for a structure without a layout, and for expanded pointers.
const ROOT_GUESS: u64 = 0x400;
const CHILD_GUESS: u64 = 0x100;
const INDENT: f32 = 18.0;
/// Pointers followed at most; deeper is better done by going to the pointer.
const MAX_DEPTH: usize = 6;
/// How long a changed value stays lit.
const FLASH: Duration = Duration::from_millis(1500);
/// Most instances shown at once.
const MAX_INSTANCES: usize = 6;

/// What a field holds.
#[derive(Clone, Debug, PartialEq)]
pub enum FieldType {
    Pointer,
    Data(EntryType),
}

impl FieldType {
    pub fn size(&self) -> u64 {
        match self {
            FieldType::Pointer => 8,
            FieldType::Data(t) => t.size().max(1) as u64,
        }
    }

    /// The name in files: `pointer`, or an [`EntryType`] name.
    pub fn name(&self) -> String {
        match self {
            FieldType::Pointer => "pointer".into(),
            FieldType::Data(t) => t.name(),
        }
    }

    pub fn from_name(name: &str, custom: &[zidro_scan::CustomType]) -> Option<FieldType> {
        match name {
            "pointer" | "ptr" => Some(FieldType::Pointer),
            n => EntryType::from_name(n, custom).map(FieldType::Data),
        }
    }

    fn label(&self) -> String {
        match self {
            FieldType::Pointer => t!("structure.pointer").into_owned(),
            FieldType::Data(t) => t.label(),
        }
    }

    fn i(t: ValueType) -> FieldType {
        FieldType::Data(EntryType::Value(t))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    pub offset: u64,
    pub name: String,
    pub ty: FieldType,
    /// For pointers: the structure it points to, by name; `None` guesses.
    pub target: Option<String>,
}

impl Field {
    fn new(offset: u64, ty: FieldType) -> Field {
        Field { offset, name: String::new(), ty, target: None }
    }

    fn end(&self) -> u64 {
        self.offset + self.ty.size()
    }
}

/// A layout: fields sorted by offset, not overlapping, without gaps.
#[derive(Clone, Debug, PartialEq)]
pub struct Structure {
    pub name: String,
    pub size: u64,
    pub fields: Vec<Field>,
}

impl Structure {
    /// A layout from known fields (offset, name, type); gaps are filled.
    pub fn from_fields(name: String, size: u64, fields: Vec<(u64, String, FieldType)>) -> Structure {
        let fields = fields.into_iter().map(|(offset, name, ty)| Field { offset, name, ty, target: None }).collect();
        let mut s = Structure { name, size, fields };
        s.normalize(None);
        s
    }

    /// A layout guessed from `bytes` (unreadable bytes past their end).
    pub fn guess(bytes: &[u8], size: u64, is_mapped: &dyn Fn(u64) -> bool) -> Structure {
        let mut fields = Vec::new();
        for off in (0..size).step_by(8) {
            let slot: Option<[u8; 8]> = bytes.get(off as usize..off as usize + 8).map(|b| b.try_into().unwrap());
            let pair = |t| [Field::new(off, FieldType::i(t)), Field::new(off + 4, FieldType::i(t))];
            match slot.map(|b| guess(&b, is_mapped)) {
                Some(Guess::Pointer) => fields.push(Field::new(off, FieldType::Pointer)),
                Some(Guess::I32) => fields.extend(pair(ValueType::I32)),
                Some(Guess::F32) => fields.extend(pair(ValueType::F32)),
                Some(Guess::Text) => {
                    fields.push(Field::new(off, FieldType::Data(EntryType::Text { utf16: false, len: 8 })))
                }
                Some(Guess::Zero) | None => fields.push(Field::new(off, FieldType::i(ValueType::I64))),
            }
        }
        Structure { name: String::new(), size, fields }
    }

    /// Sorts the fields, drops those `keep` overlaps, and fills gaps.
    fn normalize(&mut self, keep: Option<u64>) {
        self.fields.sort_by_key(|f| f.offset);
        if let Some(at) = keep
            && let Some(k) = self.fields.iter().position(|f| f.offset == at)
        {
            let (lo, hi) = (self.fields[k].offset, self.fields[k].end());
            let mut i = 0;
            self.fields.retain(|f| {
                let ok = i == k || f.end() <= lo || f.offset >= hi;
                i += 1;
                ok
            });
        }
        // Earlier fields win any other overlap.
        let mut end = 0;
        self.fields.retain(|f| {
            let ok = f.offset >= end;
            if ok {
                end = f.end();
            }
            ok
        });
        self.size = self.size.max(end);
        let mut filled = Vec::new();
        let mut at = 0;
        for f in self.fields.drain(..).chain(std::iter::once(Field::new(self.size, FieldType::i(ValueType::U8)))) {
            filled.extend(fill(at, f.offset));
            at = f.end();
            if f.offset < self.size {
                filled.push(f);
            }
        }
        self.fields = filled;
    }

    /// Changes the type of the field at `offset`, taking over the bytes of
    /// fields it now covers.
    pub fn set_type(&mut self, offset: u64, ty: FieldType) {
        if let Some(f) = self.fields.iter_mut().find(|f| f.offset == offset) {
            if ty != FieldType::Pointer {
                f.target = None;
            }
            f.ty = ty;
            self.normalize(Some(offset));
        }
    }

    /// Inserts 4 bytes before the field at `offset`, moving the rest down.
    pub fn insert(&mut self, offset: u64) {
        for f in &mut self.fields {
            if f.offset >= offset {
                f.offset += 4;
            }
        }
        self.size += 4;
        self.normalize(None);
    }

    /// Removes the field at `offset`; its bytes become filler.
    pub fn delete(&mut self, offset: u64) {
        self.fields.retain(|f| f.offset != offset);
        self.normalize(None);
    }

    pub fn resize(&mut self, size: u64) {
        self.size = size.max(1);
        self.fields.retain(|f| f.end() <= self.size);
        self.normalize(None);
    }
}

/// Unnamed fields covering `from..to`: aligned i32 where they fit.
fn fill(mut from: u64, to: u64) -> Vec<Field> {
    let mut out = Vec::new();
    while from < to {
        let t = if from.is_multiple_of(4) && to - from >= 4 {
            ValueType::I32
        } else if from.is_multiple_of(2) && to - from >= 2 {
            ValueType::I16
        } else {
            ValueType::U8
        };
        let f = Field::new(from, FieldType::i(t));
        from = f.end();
        out.push(f);
    }
    out
}

/// A structure as stored in JSON.
#[derive(Serialize, Deserialize)]
struct SavedStructure {
    name: String,
    size: u64,
    fields: Vec<SavedField>,
}

#[derive(Serialize, Deserialize)]
struct SavedField {
    offset: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(rename = "type")]
    ty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
}

fn path() -> Option<std::path::PathBuf> {
    Some(crate::mcp::config_dir()?.join("structures.json"))
}

pub fn load() -> Vec<Structure> {
    let Some(text) = path().and_then(|p| std::fs::read_to_string(p).ok()) else { return Vec::new() };
    from_json(&text, &crate::custom_types::load())
}

fn save(structures: &[Structure]) -> std::io::Result<()> {
    let path = path().ok_or_else(|| std::io::Error::other("no settings folder"))?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, to_json(structures))
}

fn to_json(structures: &[Structure]) -> String {
    let saved: Vec<SavedStructure> = structures
        .iter()
        .map(|s| SavedStructure {
            name: s.name.clone(),
            size: s.size,
            fields: s
                .fields
                .iter()
                .map(|f| SavedField {
                    offset: f.offset,
                    name: f.name.clone(),
                    ty: f.ty.name(),
                    target: f.target.clone(),
                })
                .collect(),
        })
        .collect();
    serde_json::to_string_pretty(&saved).unwrap_or_default()
}

fn from_json(text: &str, custom: &[zidro_scan::CustomType]) -> Vec<Structure> {
    let saved: Vec<SavedStructure> = serde_json::from_str(text).unwrap_or_default();
    saved
        .into_iter()
        .map(|s| {
            let fields = s
                .fields
                .into_iter()
                .filter_map(|f| {
                    let ty = FieldType::from_name(&f.ty, custom)?;
                    Some(Field { offset: f.offset, name: f.name, ty, target: f.target })
                })
                .collect();
            let mut s = Structure { name: s.name, size: s.size, fields };
            s.normalize(None);
            s
        })
        .collect()
}

/// Which layout a field belongs to, for edits.
#[derive(Clone, Debug, PartialEq)]
enum Owner {
    /// The structure at the base.
    Root,
    /// A saved structure that a pointer leads to.
    Named(String),
    /// A guessed structure behind a pointer: not editable.
    Guessed,
}

/// One visible row.
struct Row {
    /// Offsets from the base; every one but the last goes through a pointer.
    path: Vec<u64>,
    field: Field,
    owner: Owner,
    /// The field's address and bytes in each instance.
    cells: Vec<Option<(u64, Option<Vec<u8>>)>>,
}

enum Edit {
    Type(Owner, u64, FieldType),
    Target(Owner, u64, Option<String>),
    Rename(Owner, u64, String),
    /// Leaves a name as it was.
    StopRenaming,
    Insert(Owner, u64),
    Delete(Owner, u64),
}

/// The layout at the base.
#[derive(Clone, Debug, PartialEq)]
enum Root {
    Guess,
    /// An edited layout not saved yet.
    Draft(Structure),
    Named(String),
}

/// A value cell: instance and field path.
type Cell = (usize, Vec<u64>);
/// A cell's last bytes, and when they last changed.
type Seen = (Vec<u8>, Option<Instant>);

pub struct StructView {
    pub base: Option<u64>,
    /// Other instances shown next to the base: as typed, and where they are.
    others: Vec<(String, u64)>,
    other_input: String,
    library: Vec<Structure>,
    root: Root,
    /// The name typed for saving or renaming.
    name_input: String,
    /// Paths of expanded pointer fields.
    expanded: HashSet<Vec<u64>>,
    /// The last bytes of each cell, and when they last changed.
    seen: HashMap<Cell, Seen>,
    /// The row whose name is being typed, the text so far, and whether the
    /// field has had the focus yet.
    renaming: Option<(Vec<u64>, String, bool)>,
    message: Option<String>,
    /// Set by a double-click: expression, type and description for the address list.
    pub add: Option<(String, EntryType, String)>,
}

impl Default for StructView {
    fn default() -> Self {
        StructView {
            base: None,
            others: Vec::new(),
            other_input: String::new(),
            library: load(),
            root: Root::Guess,
            name_input: String::new(),
            expanded: HashSet::new(),
            seen: HashMap::new(),
            renaming: None,
            message: None,
            add: None,
        }
    }
}

impl StructView {
    /// Shows the structure at `addr`, forgetting what was expanded.
    pub fn set_base(&mut self, addr: u64) {
        if self.base != Some(addr) {
            self.base = Some(addr);
            self.expanded.clear();
            self.seen.clear();
        }
    }

    /// Shows `layout` at `addr`, as an unsaved draft.
    pub fn show_layout(&mut self, addr: u64, layout: Structure) {
        self.set_base(addr);
        self.name_input = layout.name.clone();
        self.root = Root::Draft(layout);
    }

    fn instances(&self) -> Vec<u64> {
        self.base.into_iter().chain(self.others.iter().map(|o| o.1)).collect()
    }

    fn named(&self, name: &str) -> Option<&Structure> {
        self.library.iter().find(|s| s.name == name)
    }

    /// The root layout, guessing from the base if there is none.
    fn root_layout(&self, session: &Session) -> Structure {
        match &self.root {
            Root::Draft(s) => s.clone(),
            Root::Named(n) => match self.named(n) {
                Some(s) => s.clone(),
                None => self.guess_at(session, self.base.unwrap_or(0), ROOT_GUESS),
            },
            Root::Guess => self.guess_at(session, self.base.unwrap_or(0), ROOT_GUESS),
        }
    }

    fn guess_at(&self, session: &Session, addr: u64, size: u64) -> Structure {
        let mut buf = vec![0u8; size as usize];
        let n = session.read_some(addr, &mut buf);
        buf.truncate(n);
        Structure::guess(&buf, size, &|v| session.regions.iter().any(|r| r.contains(v)))
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, session: &Session) {
        let Some(base) = self.base else {
            ui.label(RichText::new(t!("structure.pick")).color(theme::MUTED));
            return;
        };
        self.toolbar(ui, session);
        if let Some(m) = &self.message {
            ui.label(RichText::new(m).size(12.0).color(theme::MUTED));
        }
        ui.add_space(4.0);
        let rows = self.rows(session);
        let n = rows.first().map_or(1, |r| r.cells.len());
        let width = ui.available_width();
        let value_x = 330.0;
        let col_w = ((width - value_x) / n as f32).max(170.0);
        let (head, _) = ui.allocate_exact_size(Vec2::new(width, ROW_HEIGHT), Sense::hover());
        let p = ui.painter();
        let y = head.center().y;
        for (x, key) in [(0.0, "structure.offset"), (90.0, "structure.name"), (220.0, "structure.type")] {
            p.text(pos2(head.left() + x, y), Align2::LEFT_CENTER, t!(key), medium(12.0), theme::MUTED);
        }
        for (i, addr) in self.instances().iter().enumerate() {
            let label = if i == 0 { t!("structure.value").into_owned() } else { format!("{addr:X}") };
            let x = head.left() + value_x + i as f32 * col_w;
            p.text(pos2(x, y), Align2::LEFT_CENTER, label, medium(12.0), theme::MUTED);
        }
        p.hline(head.x_range(), head.bottom() + 2.0, Stroke::new(1.0, theme::LINE));
        ui.add_space(4.0);
        ui.spacing_mut().item_spacing.y = 0.0;
        let now = Instant::now();
        let mut toggle = None;
        let mut add = None;
        let mut edit = None;
        let mut open_at = None;
        let names: Vec<String> = self.library.iter().map(|s| s.name.clone()).collect();
        egui::ScrollArea::vertical().id_salt("structure").auto_shrink(false).show_rows(
            ui,
            ROW_HEIGHT,
            rows.len(),
            |ui, range| {
                for row in &rows[range] {
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, ROW_HEIGHT), Sense::click());
                    let p = ui.painter_at(rect);
                    if resp.hovered() {
                        p.rect_filled(rect, 4.0, theme::RAISED);
                    }
                    let y = rect.center().y;
                    let indent = (row.path.len() - 1) as f32 * INDENT;
                    let f = &row.field;
                    if f.ty == FieldType::Pointer {
                        let open = self.expanded.contains(&row.path);
                        let r = Rect::from_center_size(pos2(rect.left() + indent + 6.0, y), Vec2::splat(16.0));
                        crate::address_list::paint_fold(&p, r.center(), open, theme::ACCENT);
                        if resp.clicked() && resp.interact_pointer_pos().is_some_and(|pos| r.expand(4.0).contains(pos))
                        {
                            toggle = Some(row.path.clone());
                        }
                    }
                    let offset = format!("+{:03X}", f.offset);
                    p.text(pos2(rect.left() + indent + 16.0, y), Align2::LEFT_CENTER, offset, mono(12.0), theme::MUTED);
                    let name_rect = Rect::from_min_max(
                        pos2(rect.left() + 90.0, rect.top() + 1.0),
                        pos2(rect.left() + 214.0, rect.bottom() - 1.0),
                    );
                    match &mut self.renaming {
                        Some((path, text, focused)) if *path == row.path => {
                            let field =
                                egui::TextEdit::singleline(text).font(mono(12.0)).margin(egui::Margin::symmetric(4, 1));
                            let r = ui.put(name_rect, field);
                            if !*focused {
                                r.request_focus();
                                *focused = true;
                            }
                            if r.lost_focus() {
                                // Escape drops the change.
                                let changed = text.trim() != f.name;
                                edit = Some(match ui.input(|i| i.key_pressed(egui::Key::Escape)) || !changed {
                                    true => Edit::StopRenaming,
                                    false => Edit::Rename(row.owner.clone(), f.offset, text.trim().to_owned()),
                                });
                            }
                        }
                        _ => {
                            p.text(
                                name_rect.left_center(),
                                Align2::LEFT_CENTER,
                                &f.name,
                                egui::FontId::proportional(12.5),
                                theme::TEXT,
                            );
                        }
                    }
                    let mut ty = f.ty.label();
                    if let Some(t) = &f.target {
                        ty = format!("→ {t}");
                    }
                    p.text(
                        pos2(rect.left() + 220.0, y),
                        Align2::LEFT_CENTER,
                        ty,
                        egui::FontId::proportional(11.5),
                        theme::FAINT,
                    );
                    let first = row
                        .cells
                        .first()
                        .and_then(|c| c.as_ref())
                        .and_then(|c| c.1.as_ref())
                        .map(|b| format_value(&f.ty, b, session));
                    for (i, cell) in row.cells.iter().enumerate() {
                        let x = rect.left() + value_x + i as f32 * col_w;
                        let Some((addr, bytes)) = cell else {
                            p.text(pos2(x, y), Align2::LEFT_CENTER, "—", mono(12.0), theme::FAINT);
                            continue;
                        };
                        let key = (i, row.path.clone());
                        let changed = self.seen.get(&key).and_then(|s| s.1).filter(|t| now - *t < FLASH);
                        if let Some(t) = changed {
                            let fade = 1.0 - (now - t).as_secs_f32() / FLASH.as_secs_f32();
                            let cell = Rect::from_min_max(
                                pos2(x - 6.0, rect.top() + 2.0),
                                pos2(x + col_w - 12.0, rect.bottom() - 2.0),
                            );
                            p.rect_filled(cell, 3.0, theme::WARM.gamma_multiply(0.25 * fade));
                        }
                        let (text, mut color) = match bytes {
                            Some(b) => (
                                format_value(&f.ty, b, session),
                                if f.ty == FieldType::Pointer { theme::ACCENT } else { theme::TEXT },
                            ),
                            None => ("??".into(), theme::FAINT),
                        };
                        if i > 0 && first.as_ref().is_some_and(|v| *v != text) {
                            color = theme::WARM;
                        }
                        p.text(pos2(x, y), Align2::LEFT_CENTER, text, mono(12.0), color);
                        if n == 1 {
                            p.text(
                                pos2(rect.right() - 8.0, y),
                                Align2::RIGHT_CENTER,
                                format!("{addr:X}"),
                                mono(11.0),
                                theme::FAINT,
                            );
                        }
                    }
                    if resp.double_clicked() && self.renaming.is_none() {
                        let ty = match &f.ty {
                            FieldType::Pointer => EntryType::Value(ValueType::U64),
                            FieldType::Data(t) => t.clone(),
                        };
                        add = Some((expression(&session.modules, base, &row.path), ty, f.name.clone()));
                    }
                    resp.on_hover_text(t!("structure.row_hint")).context_menu(|ui| {
                        if let Some(e) = field_menu(ui, row, &names) {
                            match e {
                                MenuPick::Length(e) => {
                                    edit = Some(e);
                                    return;
                                }
                                MenuPick::Edit(e) => edit = Some(e),
                                MenuPick::Rename => self.renaming = Some((row.path.clone(), f.name.clone(), false)),
                                MenuPick::Open => {
                                    open_at = row
                                        .cells
                                        .first()
                                        .and_then(|c| c.as_ref())
                                        .and_then(|c| c.1.as_ref())
                                        .and_then(|b| pointer_value(b));
                                }
                                MenuPick::Add => {
                                    let ty = match &f.ty {
                                        FieldType::Pointer => EntryType::Value(ValueType::U64),
                                        FieldType::Data(t) => t.clone(),
                                    };
                                    add = Some((expression(&session.modules, base, &row.path), ty, f.name.clone()));
                                }
                            }
                            ui.close();
                        }
                    });
                }
            },
        );
        self.track(&rows, now);
        if let Some(path) = toggle
            && !self.expanded.remove(&path)
        {
            self.expanded.insert(path);
        }
        if let Some(e) = edit {
            if matches!(e, Edit::Rename(..) | Edit::StopRenaming) {
                self.renaming = None;
            }
            self.apply(e, session);
        }
        if let Some(a) = add {
            self.add = Some(a);
        }
        if let Some(a) = open_at {
            self.set_base(a);
            self.root = Root::Guess;
        }
    }

    /// Notes which cells changed since the last frame.
    fn track(&mut self, rows: &[Row], now: Instant) {
        for row in rows {
            for (i, cell) in row.cells.iter().enumerate() {
                let Some((_, Some(bytes))) = cell else { continue };
                let key = (i, row.path.clone());
                match self.seen.get_mut(&key) {
                    Some((old, when)) if old != bytes => {
                        *old = bytes.clone();
                        *when = Some(now);
                    }
                    Some(_) => {}
                    None => {
                        self.seen.insert(key, (bytes.clone(), None));
                    }
                }
            }
        }
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, session: &Session) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(t!("structure.layout")).font(medium(12.0)).color(theme::MUTED));
            let current = match &self.root {
                Root::Guess => t!("structure.guess").into_owned(),
                Root::Draft(_) => t!("structure.draft").into_owned(),
                Root::Named(n) => n.clone(),
            };
            let mut pick = None;
            egui::ComboBox::from_id_salt("structure-layout").selected_text(current).width(180.0).show_ui(ui, |ui| {
                if ui.selectable_label(self.root == Root::Guess, t!("structure.guess")).clicked() {
                    pick = Some(Root::Guess);
                }
                for s in &self.library {
                    let on = self.root == Root::Named(s.name.clone());
                    if ui.selectable_label(on, &s.name).clicked() {
                        pick = Some(Root::Named(s.name.clone()));
                    }
                }
            });
            if let Some(r) = pick {
                self.name_input = match &r {
                    Root::Named(n) => n.clone(),
                    _ => String::new(),
                };
                self.root = r;
                self.seen.clear();
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.name_input)
                    .hint_text(t!("structure.name_hint"))
                    .desired_width(150.0),
            );
            let save_label =
                if matches!(self.root, Root::Named(_)) { t!("structure.rename") } else { t!("structure.save") };
            if ui.button(save_label).on_hover_text(t!("structure.save_hint")).clicked() {
                self.save_root(session);
            }
            if let Root::Named(n) = self.root.clone()
                && ui.button(t!("structure.delete")).clicked()
            {
                self.library.retain(|s| s.name != n);
                for s in &mut self.library {
                    for f in &mut s.fields {
                        if f.target.as_deref() == Some(n.as_str()) {
                            f.target = None;
                        }
                    }
                }
                self.root = Root::Guess;
                self.persist();
            }
            let size = match &self.root {
                Root::Draft(s) => Some(s.size),
                Root::Named(n) => self.named(n).map(|s| s.size),
                Root::Guess => None,
            };
            if let Some(mut size) = size {
                ui.label(RichText::new(t!("structure.size")).font(medium(12.0)).color(theme::MUTED));
                if ui
                    .add(
                        egui::DragValue::new(&mut size)
                            .range(1..=0x10000)
                            .speed(4.0)
                            .hexadecimal(1, false, true)
                            .update_while_editing(false),
                    )
                    .changed()
                {
                    self.edit_layout(&Owner::Root, session, |s| s.resize(size));
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new(t!("structure.compare")).font(medium(12.0)).color(theme::MUTED));
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.other_input)
                    .hint_text(t!("structure.compare_hint"))
                    .font(mono(12.0))
                    .desired_width(200.0),
            );
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button(t!("structure.compare_add")).clicked() || enter) && !self.other_input.trim().is_empty() {
                match Expr::parse(&self.other_input)
                    .map_err(|e| e.to_string())
                    .and_then(|e| session.resolve(&e).map_err(|e| e.to_string()))
                {
                    Ok(_) if self.others.len() + 1 >= MAX_INSTANCES => {
                        self.message = Some(t!("structure.too_many", n = MAX_INSTANCES).into_owned())
                    }
                    Ok(a) => {
                        self.others.push((self.other_input.trim().to_owned(), a));
                        self.other_input.clear();
                        self.message = None;
                    }
                    Err(e) => self.message = Some(e),
                }
            }
            let mut remove = None;
            for (i, (text, _)) in self.others.iter().enumerate() {
                if ui.small_button(format!("{text}  ×")).on_hover_text(t!("structure.compare_remove")).clicked() {
                    remove = Some(i);
                }
            }
            if let Some(i) = remove {
                self.others.remove(i);
                self.seen.clear();
            }
        });
    }

    /// Saves the root layout under the typed name, or renames it.
    fn save_root(&mut self, session: &Session) {
        let name = self.name_input.trim().to_owned();
        if name.is_empty() {
            self.message = Some(t!("structure.no_name").into_owned());
            return;
        }
        let taken = self.library.iter().any(|s| s.name == name);
        match self.root.clone() {
            Root::Named(old) if old == name => return,
            Root::Named(old) => {
                if taken {
                    self.message = Some(t!("structure.name_taken").into_owned());
                    return;
                }
                for s in &mut self.library {
                    if s.name == old {
                        s.name = name.clone();
                    }
                    for f in &mut s.fields {
                        if f.target.as_deref() == Some(old.as_str()) {
                            f.target = Some(name.clone());
                        }
                    }
                }
            }
            root => {
                if taken {
                    self.message = Some(t!("structure.name_taken").into_owned());
                    return;
                }
                let mut s = match root {
                    Root::Draft(s) => s,
                    _ => self.root_layout(session),
                };
                s.name = name.clone();
                self.library.push(s);
            }
        }
        self.root = Root::Named(name.clone());
        self.persist();
        if self.message.is_none() {
            self.message = Some(t!("structure.saved", name = name).into_owned());
        }
    }

    fn persist(&mut self) {
        self.message =
            save(&self.library).err().map(|e| t!("structure.save_failed", error = e.to_string()).into_owned());
    }

    /// Changes the layout `owner` names; a guessed root becomes a draft first.
    fn edit_layout(&mut self, owner: &Owner, session: &Session, change: impl FnOnce(&mut Structure)) {
        match owner {
            Owner::Guessed => {}
            Owner::Root => match &mut self.root {
                Root::Draft(s) => change(s),
                Root::Named(n) => {
                    let n = n.clone();
                    self.edit_layout(&Owner::Named(n), session, change);
                }
                Root::Guess => {
                    let mut s = self.root_layout(session);
                    change(&mut s);
                    self.root = Root::Draft(s);
                }
            },
            Owner::Named(n) => {
                if let Some(s) = self.library.iter_mut().find(|s| s.name == *n) {
                    change(s);
                    self.persist();
                }
            }
        }
    }

    fn apply(&mut self, edit: Edit, session: &Session) {
        match edit {
            Edit::Type(o, off, ty) => self.edit_layout(&o, session, |s| s.set_type(off, ty)),
            Edit::Target(o, off, target) => self.edit_layout(&o, session, |s| {
                if let Some(f) = s.fields.iter_mut().find(|f| f.offset == off) {
                    f.target = target;
                }
            }),
            Edit::Rename(o, off, name) => self.edit_layout(&o, session, |s| {
                if let Some(f) = s.fields.iter_mut().find(|f| f.offset == off) {
                    f.name = name;
                }
            }),
            Edit::StopRenaming => return,
            Edit::Insert(o, off) => self.edit_layout(&o, session, |s| s.insert(off)),
            Edit::Delete(o, off) => self.edit_layout(&o, session, |s| s.delete(off)),
        }
        self.seen.clear();
    }

    /// The visible rows, expanded pointers followed by their fields.
    fn rows(&self, session: &Session) -> Vec<Row> {
        let mut rows = Vec::new();
        let layout = self.root_layout(session);
        let addrs: Vec<Option<u64>> = self.instances().into_iter().map(Some).collect();
        self.push_fields(session, &layout, Owner::Root, &addrs, &[], &mut rows);
        rows
    }

    fn push_fields(
        &self,
        session: &Session,
        layout: &Structure,
        owner: Owner,
        addrs: &[Option<u64>],
        prefix: &[u64],
        rows: &mut Vec<Row>,
    ) {
        let blocks: Vec<Option<(u64, Vec<u8>, usize)>> = addrs
            .iter()
            .map(|a| {
                a.map(|a| {
                    let mut buf = vec![0u8; layout.size as usize];
                    let n = session.read_some(a, &mut buf);
                    (a, buf, n)
                })
            })
            .collect();
        for f in &layout.fields {
            let mut path = prefix.to_vec();
            path.push(f.offset);
            let (lo, hi) = (f.offset as usize, f.end() as usize);
            let cells: Vec<Option<(u64, Option<Vec<u8>>)>> = blocks
                .iter()
                .map(|b| b.as_ref().map(|(a, buf, n)| (a + f.offset, (hi <= *n).then(|| buf[lo..hi].to_vec()))))
                .collect();
            let expanded = f.ty == FieldType::Pointer && path.len() < MAX_DEPTH && self.expanded.contains(&path);
            let targets: Vec<Option<u64>> =
                cells.iter().map(|c| c.as_ref().and_then(|c| c.1.as_ref()).and_then(|b| pointer_value(b))).collect();
            rows.push(Row { path: path.clone(), field: f.clone(), owner: owner.clone(), cells });
            if expanded {
                let (child, owner) = match f.target.as_deref().and_then(|n| self.named(n)) {
                    Some(s) => (s.clone(), Owner::Named(s.name.clone())),
                    None => {
                        let first = targets.iter().flatten().next().copied().unwrap_or(0);
                        (self.guess_at(session, first, CHILD_GUESS), Owner::Guessed)
                    }
                };
                self.push_fields(session, &child, owner, &targets, &path, rows);
            }
        }
    }
}

enum MenuPick {
    Edit(Edit),
    /// An edit that keeps the menu open, such as dragging the length.
    Length(Edit),
    Rename,
    Open,
    Add,
}

fn field_menu(ui: &mut egui::Ui, row: &Row, names: &[String]) -> Option<MenuPick> {
    let f = &row.field;
    let owner = row.owner.clone();
    let mut pick = None;
    if owner != Owner::Guessed {
        if ui.button(t!("structure.menu_rename")).clicked() {
            pick = Some(MenuPick::Rename);
        }
        ui.menu_button(t!("structure.menu_type"), |ui| {
            if ui.selectable_label(f.ty == FieldType::Pointer, t!("structure.pointer")).clicked() {
                pick = Some(MenuPick::Edit(Edit::Type(owner.clone(), f.offset, FieldType::Pointer)));
            }
            ui.separator();
            let current = match &f.ty {
                FieldType::Data(t) => t.clone(),
                FieldType::Pointer => EntryType::Value(ValueType::U64),
            };
            if let Some(t) = crate::address_list::type_menu(ui, &current) {
                pick = Some(MenuPick::Edit(Edit::Type(owner.clone(), f.offset, FieldType::Data(t))));
            }
        });
        if let FieldType::Data(t) = &f.ty
            && let Some(len) = t.len()
        {
            let mut n = len;
            ui.horizontal(|ui| {
                ui.label(t!("list.menu_length"));
                let mut changed = ui
                    .add(egui::DragValue::new(&mut n).range(1..=crate::entry_type::MAX_LEN).update_while_editing(false))
                    .changed();
                for preset in [8, 16, 32, 64] {
                    if ui.selectable_label(n == preset, preset.to_string()).clicked() {
                        n = preset;
                        changed = true;
                    }
                }
                if changed {
                    pick = Some(MenuPick::Length(Edit::Type(owner.clone(), f.offset, FieldType::Data(t.with_len(n)))));
                }
            });
        }
        if f.ty == FieldType::Pointer {
            ui.menu_button(t!("structure.menu_target"), |ui| {
                if ui.selectable_label(f.target.is_none(), t!("structure.guess")).clicked() {
                    pick = Some(MenuPick::Edit(Edit::Target(owner.clone(), f.offset, None)));
                }
                for n in names {
                    if ui.selectable_label(f.target.as_ref() == Some(n), n).clicked() {
                        pick = Some(MenuPick::Edit(Edit::Target(owner.clone(), f.offset, Some(n.clone()))));
                    }
                }
            });
        }
        if ui.button(t!("structure.menu_insert")).clicked() {
            pick = Some(MenuPick::Edit(Edit::Insert(owner.clone(), f.offset)));
        }
        if ui.button(t!("structure.menu_delete")).clicked() {
            pick = Some(MenuPick::Edit(Edit::Delete(owner.clone(), f.offset)));
        }
        ui.separator();
    }
    if f.ty == FieldType::Pointer && ui.button(t!("structure.menu_open")).clicked() {
        pick = Some(MenuPick::Open);
    }
    if ui.button(t!("structure.menu_add")).clicked() {
        pick = Some(MenuPick::Add);
    }
    pick
}

/// An address-list expression for a field; the first address is written
/// relative to its module so it survives a restart.
fn expression(modules: &[Module], base: u64, path: &[u64]) -> String {
    let first = base + path[0];
    let mut s = match modules.iter().find(|m| m.contains(first)) {
        Some(m) => format!("{}+{:X}", m.name, first - m.base),
        None => format!("{first:X}"),
    };
    for &o in &path[1..] {
        s = if o == 0 { format!("[{s}]") } else { format!("[{s}]+{o:X}") };
    }
    s
}

/// What 8 bytes look like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guess {
    Pointer,
    I32,
    F32,
    Text,
    Zero,
}

/// A guess at what 8 bytes hold.
pub fn guess(b: &[u8; 8], is_mapped: &dyn Fn(u64) -> bool) -> Guess {
    let v = u64::from_le_bytes(*b);
    if v == 0 {
        return Guess::Zero;
    }
    if v >= 0x10000 && is_mapped(v) {
        return Guess::Pointer;
    }
    let printable = b.iter().take_while(|&&c| c.is_ascii_graphic() || c == b' ').count();
    if printable >= 4 && b[printable..].iter().all(|&c| c == 0 || c.is_ascii_graphic() || c == b' ') {
        return Guess::Text;
    }
    let lo = f32::from_le_bytes(b[..4].try_into().unwrap());
    let hi = f32::from_le_bytes(b[4..].try_into().unwrap());
    let plausible = |f: f32| f == 0.0 || (f.is_finite() && (1e-3..1e7).contains(&f.abs()));
    let ints_small = |x: i32| x.unsigned_abs() < 0x100_0000;
    let (li, hi_i) = (i32::from_le_bytes(b[..4].try_into().unwrap()), i32::from_le_bytes(b[4..].try_into().unwrap()));
    // A float that is not also a small integer, e.g. 12.5 rather than 0x41480000.
    let floaty = |f: f32, i: i32| f != 0.0 && plausible(f) && !ints_small(i);
    if (floaty(lo, li) || floaty(hi, hi_i)) && plausible(lo) && plausible(hi) {
        return Guess::F32;
    }
    Guess::I32
}

/// The pointer in a field's first 8 bytes.
fn pointer_value(b: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(..8)?.try_into().ok()?))
}

fn format_value(ty: &FieldType, bytes: &[u8], session: &Session) -> String {
    match ty {
        FieldType::Pointer => format!("→ {}", session.label(u64::from_le_bytes(bytes[..8].try_into().unwrap()))),
        FieldType::Data(EntryType::Text { .. }) => format!("\"{}\"", ty_format(ty, bytes)),
        _ => ty_format(ty, bytes),
    }
}

fn ty_format(ty: &FieldType, bytes: &[u8]) -> String {
    match ty {
        FieldType::Pointer => format!("{:X}", u64::from_le_bytes(bytes[..8].try_into().unwrap())),
        FieldType::Data(t) => t.format(bytes, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guesses() {
        let mapped = |v: u64| (0x2_0000_0000..0x2_0010_0000).contains(&v);
        assert_eq!(guess(&0x2_0000_04A0u64.to_le_bytes(), &mapped), Guess::Pointer);
        assert_eq!(guess(&[100, 0, 0, 0, 57, 5, 0, 0], &mapped), Guess::I32);
        let mut f = [0u8; 8];
        f[..4].copy_from_slice(&12.5f32.to_le_bytes());
        f[4..].copy_from_slice(&(-3.0f32).to_le_bytes());
        assert_eq!(guess(&f, &mapped), Guess::F32);
        assert_eq!(guess(b"Hero\0\0\0\0", &mapped), Guess::Text);
        assert_eq!(guess(&[0; 8], &mapped), Guess::Zero);
    }

    fn layout(s: &Structure) -> Vec<(u64, String)> {
        s.fields.iter().map(|f| (f.offset, f.ty.name())).collect()
    }

    #[test]
    fn guessed_layouts_split_fields() {
        let mut bytes = Vec::new();
        bytes.extend([100, 0, 0, 0, 30, 0, 0, 0]);
        bytes.extend(0x2_0000_0010u64.to_le_bytes());
        bytes.extend(b"Spieler\0");
        let s = Structure::guess(&bytes, 0x20, &|v| v >> 32 == 2);
        let want = [(0, "i32"), (4, "i32"), (8, "pointer"), (0x10, "text[8]"), (0x18, "i64")];
        assert_eq!(layout(&s), want.map(|(o, n)| (o, n.to_owned())));
    }

    #[test]
    fn edits_keep_the_layout_whole() {
        let mut s = Structure::guess(&[0; 16], 16, &|_| false);
        assert_eq!(layout(&s), [(0, "i64".to_owned()), (8, "i64".to_owned())]);
        // A smaller type leaves filler behind it.
        s.set_type(0, FieldType::i(ValueType::U8));
        assert_eq!(layout(&s)[..4], [(0, "u8".into()), (1, "u8".into()), (2, "i16".into()), (4, "i32".into())]);
        // A bigger one takes over what it covers.
        s.set_type(4, FieldType::i(ValueType::F64));
        assert_eq!(layout(&s)[3..], [(4, "f64".into()), (12, "i32".into())]);
        s.insert(4);
        assert_eq!(
            (s.size, layout(&s)[3..].to_vec()),
            (20, vec![(4, "i32".into()), (8, "f64".into()), (16, "i32".into())])
        );
        s.delete(8);
        assert_eq!(layout(&s)[3..], [(4, "i32".into()), (8, "i32".into()), (12, "i32".into()), (16, "i32".into())]);
        s.resize(10);
        assert_eq!((s.size, layout(&s).last().cloned()), (10, Some((8, "i16".into()))));
    }

    #[test]
    fn structures_round_trip_through_json() {
        let mut s = Structure::guess(&[0; 16], 16, &|_| false);
        s.name = "Spieler".into();
        s.set_type(8, FieldType::Pointer);
        s.fields[1].target = Some("Spieler".into());
        s.fields[0].name = "Leben".into();
        s.set_type(0, FieldType::Data(EntryType::Text { utf16: true, len: 2 }));
        let back = from_json(&to_json(std::slice::from_ref(&s)), &[]);
        assert_eq!(back, [s]);
        assert!(from_json("nope", &[]).is_empty());
    }

    #[test]
    fn expressions() {
        assert_eq!(expression(&[], 0x1000, &[0x18]), "1018");
        assert_eq!(expression(&[], 0x1000, &[0x18, 0]), "[1018]");
        assert_eq!(expression(&[], 0x1000, &[0x18, 0x8, 0x10]), "[[1018]+8]+10");
        let game = Module { name: "game.exe".into(), base: 0x1000, size: 0x100, path: None };
        assert_eq!(expression(&[game], 0x1000, &[0x18, 0x8]), "[game.exe+18]+8");
    }
}

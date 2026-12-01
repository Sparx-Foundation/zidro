//! The Mono dissector: the classes of a Unity game's scripts, with their
//! fields, static values, methods and instances, read from outside.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, Receiver};

use eframe::egui::{self, Align2, Margin, RichText, Sense, Stroke, Vec2, pos2};
use rust_i18n::t;
use zidro_mono::{Class, ClassRef, Error, Field, Kind, Mono};
use zidro_scan::ValueType;

use crate::entry_type::EntryType;
use crate::session::Session;
use crate::structure::{FieldType, Structure};
use crate::theme::{self, medium, mono};

const ROW_HEIGHT: f32 = 26.0;
/// Most instances listed.
const MAX_INSTANCES: usize = 1000;

/// The address-list type a field's value is shown and added as.
pub fn kind_type(kind: Kind) -> Option<EntryType> {
    Some(
        match kind {
            Kind::Bool | Kind::U8 => ValueType::U8,
            Kind::I8 => ValueType::I8,
            Kind::Char | Kind::U16 => ValueType::U16,
            Kind::I16 => ValueType::I16,
            Kind::I32 => ValueType::I32,
            Kind::U32 => ValueType::U32,
            Kind::I64 => ValueType::I64,
            Kind::U64 | Kind::Pointer | Kind::String | Kind::Object => ValueType::U64,
            Kind::F32 => ValueType::F32,
            Kind::F64 => ValueType::F64,
            Kind::ValueType | Kind::Other => return None,
        }
        .into(),
    )
}

/// A class's instance fields as a structure for the structure view.
pub fn class_structure(class: &Class) -> Structure {
    let mut fields = vec![(0, "vtable".to_owned(), FieldType::Pointer), (8, "monitor".to_owned(), FieldType::Pointer)];
    for f in class.fields.iter().filter(|f| !f.is_static && !f.is_const && f.offset >= 16) {
        let ty = match f.kind {
            Kind::Pointer | Kind::String | Kind::Object => FieldType::Pointer,
            k => match kind_type(k) {
                Some(t) => FieldType::Data(t),
                None => continue,
            },
        };
        fields.push((f.offset as u64, f.name.clone(), ty));
    }
    let size = class.instance_size.filter(|&s| s > 0).map_or(0, |s| s as u64);
    Structure::from_fields(class.full_name(), size, fields)
}

enum State {
    Loading(Receiver<Result<Mono, Error>>),
    Ready(Arc<Mono>),
    Failed(String),
}

/// Instances being searched, or found.
struct Instances {
    vtable: u64,
    running: Option<(Receiver<Vec<u64>>, Arc<AtomicBool>)>,
    list: Vec<u64>,
}

pub struct MonoWindow {
    pub open: bool,
    state: State,
    /// All classes of all assemblies: assembly index and class.
    classes: Vec<(usize, ClassRef)>,
    /// Shown classes: indexes into `classes`, with the filter and assembly they're for.
    shown: Option<(String, Option<usize>, Vec<usize>)>,
    assembly: Option<usize>,
    filter: String,
    class: Option<Class>,
    /// Classes shown before, for "back".
    history: Vec<u64>,
    instances: Option<Instances>,
    /// The object whose field values are shown.
    instance: Option<u64>,
    /// Set by a double-click: address, type and description for the address list.
    pub add: Option<(String, EntryType, String)>,
    /// Set by "open as structure": the address and the layout.
    pub structure: Option<(u64, Structure)>,
    /// Set by "show in memory".
    pub show_memory: Option<u64>,
}

impl MonoWindow {
    /// Starts reading the process's Mono runtime in the background.
    pub fn new(session: &mut Session) -> MonoWindow {
        // Mono's functions are only named by the module file on Linux and macOS.
        session.wait_symbols();
        let (tx, rx) = mpsc::channel();
        let (handle, modules, symbols) = (session.handle.clone(), session.modules.clone(), session.symbols.clone());
        std::thread::spawn(move || {
            let _ = tx.send(Mono::attach(handle, &modules, &symbols));
        });
        MonoWindow {
            open: true,
            state: State::Loading(rx),
            classes: Vec::new(),
            shown: None,
            assembly: None,
            filter: String::new(),
            class: None,
            history: Vec::new(),
            instances: None,
            instance: None,
            add: None,
            structure: None,
            show_memory: None,
        }
    }

    fn poll(&mut self) {
        if let State::Loading(rx) = &self.state
            && let Ok(r) = rx.try_recv()
        {
            self.state = match r {
                Ok(m) => State::Ready(Arc::new(m)),
                Err(e) => State::Failed(error_text(&e)),
            };
            self.load_classes();
        }
        if let Some(i) = &mut self.instances
            && let Some((rx, _)) = &i.running
            && let Ok(list) = rx.try_recv()
        {
            i.list = list;
            i.running = None;
        }
    }

    fn mono(&self) -> Option<&Arc<Mono>> {
        match &self.state {
            State::Ready(m) => Some(m),
            _ => None,
        }
    }

    fn load_classes(&mut self) {
        let Some(m) = self.mono() else { return };
        let classes = m
            .assemblies()
            .iter()
            .enumerate()
            .flat_map(|(i, a)| m.classes(a.image).into_iter().map(move |c| (i, c)))
            .collect();
        self.classes = classes;
        self.shown = None;
    }

    fn refresh(&mut self) {
        if let State::Ready(m) = &mut self.state
            && let Some(m) = Arc::get_mut(m)
        {
            m.refresh();
        }
        self.load_classes();
        if let Some(c) = &self.class {
            let addr = c.addr;
            self.select(addr, false);
        }
    }

    fn select(&mut self, addr: u64, remember: bool) {
        let Some(m) = self.mono() else { return };
        let class = m.class(addr);
        if remember
            && let Some(c) = &self.class
            && c.addr != addr
        {
            self.history.push(c.addr);
        }
        if self.class.as_ref().map(|c| c.addr) != Some(addr) {
            self.instances = None;
            self.instance = None;
        }
        self.class = class;
    }

    pub fn show(&mut self, ctx: &egui::Context, session: &Session) {
        self.poll();
        let mut open = self.open;
        egui::Window::new(t!("mono.title"))
            .open(&mut open)
            .collapsible(false)
            .default_size(Vec2::new(1080.0, 640.0))
            .frame(egui::Frame::window(&ctx.global_style()).inner_margin(Margin::same(20)))
            .show(ctx, |ui| self.contents(ui, session));
        // Closed with the X, or stepped aside for the structure or memory view.
        self.open &= open;
        if matches!(self.state, State::Loading(_)) || self.instances.as_ref().is_some_and(|i| i.running.is_some()) {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }

    fn contents(&mut self, ui: &mut egui::Ui, session: &Session) {
        ui.spacing_mut().item_spacing.y = 10.0;
        let rt = match &self.state {
            State::Loading(_) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(t!("mono.loading")).color(theme::MUTED));
                });
                return;
            }
            State::Failed(e) => {
                ui.label(RichText::new(e).color(theme::ERROR));
                ui.label(RichText::new(t!("mono.failed_hint")).size(12.0).color(theme::FAINT));
                return;
            }
            State::Ready(m) => m.clone(),
        };
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(t!(
                    "mono.status",
                    module = rt.module,
                    assemblies = rt.assemblies().len(),
                    classes = self.classes.len()
                ))
                .size(12.0)
                .color(theme::MUTED),
            );
            if ui.button(t!("mono.refresh")).on_hover_text(t!("mono.refresh_hint")).clicked() {
                self.refresh();
            }
        });
        let height = ui.available_height().max(300.0);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(330.0, height), egui::Layout::top_down(egui::Align::Min), |ui| {
                self.class_list(ui, &rt);
            });
            ui.separator();
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), height),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    egui::ScrollArea::vertical().id_salt("mono-class").auto_shrink(false).show(ui, |ui| {
                        self.class_details(ui, session, &rt);
                    });
                },
            );
        });
    }

    fn class_list(&mut self, ui: &mut egui::Ui, rt: &Mono) {
        ui.spacing_mut().item_spacing.y = 8.0;
        let names: Vec<String> = rt.assemblies().iter().map(|a| a.name.clone()).collect();
        let current =
            self.assembly.and_then(|i| names.get(i).cloned()).unwrap_or_else(|| t!("mono.all_assemblies").into_owned());
        egui::ComboBox::from_id_salt("mono-assembly").width(320.0).selected_text(current).show_ui(ui, |ui| {
            ui.selectable_value(&mut self.assembly, None, t!("mono.all_assemblies"));
            for (i, n) in names.iter().enumerate() {
                ui.selectable_value(&mut self.assembly, Some(i), n);
            }
        });
        ui.add(
            egui::TextEdit::singleline(&mut self.filter)
                .hint_text(t!("mono.filter"))
                .desired_width(320.0)
                .margin(Margin::symmetric(10, 7)),
        );
        let key = (self.filter.trim().to_lowercase(), self.assembly);
        if self.shown.as_ref().is_none_or(|(f, a, _)| (f, *a) != (&key.0, key.1)) {
            let list = self
                .classes
                .iter()
                .enumerate()
                .filter(|(_, (a, c))| {
                    key.1.is_none_or(|x| x == *a) && (key.0.is_empty() || c.full_name().to_lowercase().contains(&key.0))
                })
                .map(|(i, _)| i)
                .collect();
            self.shown = Some((key.0, key.1, list));
        }
        let shown = &self.shown.as_ref().expect("just built").2;
        ui.label(RichText::new(t!("mono.classes", n = shown.len())).size(12.0).color(theme::FAINT));
        let selected = self.class.as_ref().map(|c| c.addr);
        let mut pick = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical().id_salt("mono-classes").auto_shrink(false).show_rows(
            ui,
            38.0,
            shown.len(),
            |ui, range| {
                for &i in &shown[range] {
                    let c = &self.classes[i].1;
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 38.0), Sense::click());
                    let p = ui.painter_at(rect);
                    p.rect_filled(
                        rect.shrink2(Vec2::new(0.0, 2.0)),
                        6.0,
                        theme::row_fill(ui, &resp, selected == Some(c.addr)),
                    );
                    p.text(
                        pos2(rect.left() + 10.0, rect.top() + 13.0),
                        Align2::LEFT_CENTER,
                        &c.name,
                        mono(12.5),
                        theme::TEXT,
                    );
                    let ns = if c.namespace.is_empty() { "–" } else { c.namespace.as_str() };
                    p.text(
                        pos2(rect.left() + 10.0, rect.top() + 28.0),
                        Align2::LEFT_CENTER,
                        ns,
                        mono(11.0),
                        theme::FAINT,
                    );
                    if resp.clicked() {
                        pick = Some(c.addr);
                    }
                }
            },
        );
        if let Some(a) = pick {
            self.select(a, true);
        }
    }

    fn class_details(&mut self, ui: &mut egui::Ui, session: &Session, rt: &Arc<Mono>) {
        let Some(class) = self.class.clone() else {
            ui.label(RichText::new(t!("mono.select")).color(theme::FAINT));
            return;
        };
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.horizontal(|ui| {
            let back = ui.add_enabled(!self.history.is_empty(), egui::Button::new("←"));
            if back.on_hover_text(t!("mono.back")).clicked()
                && let Some(a) = self.history.pop()
            {
                self.select(a, false);
            }
            ui.label(RichText::new(class.full_name()).font(medium(15.0)).color(theme::TEXT));
        });
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 14.0;
            if let Some(p) = &class.parent {
                ui.label(RichText::new(t!("mono.parent")).size(12.0).color(theme::MUTED));
                if ui.link(RichText::new(p.full_name()).font(mono(12.0))).clicked() {
                    self.select(p.addr, true);
                }
            }
            if let Some(s) = class.instance_size {
                ui.label(RichText::new(t!("mono.size", n = format!("0x{s:X}"))).size(12.0).color(theme::MUTED));
            }
            let addr = |a: Option<u64>| a.map_or_else(|| "–".into(), |a| format!("{a:X}"));
            ui.label(RichText::new(t!("mono.vtable", addr = addr(class.vtable))).size(12.0).color(theme::MUTED));
            ui.label(RichText::new(t!("mono.statics", addr = addr(class.static_data))).size(12.0).color(theme::MUTED));
        });
        self.instance_bar(ui, rt, &class);
        self.fields(ui, session, rt, &class);
        ui.add_space(6.0);
        let methods = &class.methods;
        ui.label(RichText::new(t!("mono.methods", n = methods.len())).font(medium(12.0)).color(theme::MUTED));
        if methods.is_empty() {
            ui.label(RichText::new(t!("mono.no_methods")).size(12.0).color(theme::FAINT));
        }
        for m in methods {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{:08X}", m.token)).font(mono(12.0)).color(theme::FAINT));
                ui.label(RichText::new(&m.name).font(mono(12.5)));
            });
        }
    }

    fn instance_bar(&mut self, ui: &mut egui::Ui, rt: &Arc<Mono>, class: &Class) {
        ui.horizontal(|ui| {
            let running = self.instances.as_ref().is_some_and(|i| i.running.is_some());
            if running {
                ui.spinner();
                ui.label(RichText::new(t!("mono.searching")).size(12.0).color(theme::ACCENT));
                if ui.button(t!("mono.stop")).clicked()
                    && let Some((_, cancel)) = self.instances.as_ref().and_then(|i| i.running.as_ref())
                {
                    cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            } else {
                let can = class.vtable.is_some();
                let b = ui.add_enabled(can, theme::primary_button(t!("mono.find_instances")));
                let b = if can {
                    b.on_hover_text(t!("mono.find_instances_hint"))
                } else {
                    b.on_disabled_hover_text(t!("mono.no_vtable"))
                };
                if b.clicked()
                    && let Some(vtable) = class.vtable
                {
                    let (tx, rx) = mpsc::channel();
                    let cancel = Arc::new(AtomicBool::new(false));
                    let (m, c, stop) = (rt.clone(), class.clone(), cancel.clone());
                    std::thread::spawn(move || {
                        let _ = tx.send(m.instances(&c, MAX_INSTANCES, &stop));
                    });
                    self.instances = Some(Instances { vtable, running: Some((rx, cancel)), list: Vec::new() });
                    self.instance = None;
                }
            }
            if let Some(obj) = self.instance {
                // These show their result behind the window: step aside; reopening brings it back as it was.
                if ui.button(t!("mono.as_structure")).on_hover_text(t!("mono.as_structure_hint")).clicked() {
                    self.structure = Some((obj, class_structure(class)));
                    self.open = false;
                }
                if ui.button(t!("mono.show_in_memory")).clicked() {
                    self.show_memory = Some(obj);
                    self.open = false;
                }
            }
        });
        let Some(inst) = &self.instances else { return };
        if inst.running.is_some() || inst.vtable != class.vtable.unwrap_or(0) {
            return;
        }
        if inst.list.is_empty() {
            ui.label(RichText::new(t!("mono.no_instances")).size(12.0).color(theme::FAINT));
            return;
        }
        let more = if inst.list.len() >= MAX_INSTANCES { "+" } else { "" };
        ui.label(
            RichText::new(t!("mono.instances", n = format!("{}{more}", inst.list.len())))
                .size(12.0)
                .color(theme::MUTED),
        );
        let mut pick = None;
        ui.horizontal_wrapped(|ui| {
            for &obj in inst.list.iter().take(60) {
                let text = RichText::new(format!("{obj:X}")).font(mono(12.0));
                if ui.selectable_label(self.instance == Some(obj), text).clicked() {
                    pick = Some(obj);
                }
            }
        });
        if pick.is_some() {
            self.instance = pick;
        }
    }

    fn fields(&mut self, ui: &mut egui::Ui, session: &Session, rt: &Arc<Mono>, class: &Class) {
        ui.label(RichText::new(t!("mono.fields", n = class.fields.len())).font(medium(12.0)).color(theme::MUTED));
        let value_hint = if self.instance.is_some() { t!("mono.values_instance") } else { t!("mono.values_static") };
        ui.label(RichText::new(value_hint).size(12.0).color(theme::FAINT));
        let cols = [0.0, 64.0, 230.0, 390.0];
        let (head, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 20.0), Sense::hover());
        let p = ui.painter();
        for (x, key) in cols.iter().zip(["mono.col_offset", "mono.col_type", "mono.col_name", "mono.col_value"]) {
            p.text(
                pos2(head.left() + 8.0 + x, head.center().y),
                Align2::LEFT_CENTER,
                t!(key),
                medium(12.0),
                theme::MUTED,
            );
        }
        p.hline(head.x_range(), head.bottom() + 2.0, Stroke::new(1.0, theme::LINE));
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut open = None;
        for f in &class.fields {
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::click());
            let p = ui.painter_at(rect);
            if resp.hovered() {
                p.rect_filled(rect, 4.0, theme::RAISED);
            }
            let (x, y) = (rect.left() + 8.0, rect.center().y);
            let offset = if f.is_const {
                "const".into()
            } else if f.is_static {
                format!("s+{:X}", f.offset)
            } else {
                format!("+{:X}", f.offset)
            };
            p.text(pos2(x, y), Align2::LEFT_CENTER, offset, mono(12.5), theme::FAINT);
            p.text(pos2(x + cols[1], y), Align2::LEFT_CENTER, &f.type_name, mono(12.5), theme::ACCENT);
            let inherited = !f.is_static && f.declared_in != class.full_name();
            p.text(
                pos2(x + cols[2], y),
                Align2::LEFT_CENTER,
                &f.name,
                mono(12.5),
                if inherited { theme::MUTED } else { theme::TEXT },
            );
            let at = self.field_address(class, f);
            let value = at.map(|a| value_text(&|a, n| session.read_vec(a, n), rt, f, a)).unwrap_or_default();
            p.text(pos2(x + cols[3], y), Align2::LEFT_CENTER, &value, mono(12.5), theme::TEXT);
            let mut hint = t!("mono.row_hint").into_owned();
            if inherited {
                hint = format!("{} · {hint}", t!("mono.inherited", class = f.declared_in));
            }
            let resp = resp.on_hover_text(hint);
            if resp.double_clicked()
                && let (Some(a), Some(ty)) = (at, kind_type(f.kind))
            {
                let what = format!("{}.{}", class.name, f.name);
                self.add = Some((format!("{a:X}"), ty, what));
            }
            resp.context_menu(|ui| {
                if let Some(a) = at {
                    if let Some(ty) = kind_type(f.kind)
                        && ui.button(t!("mono.add_to_list")).clicked()
                    {
                        self.add = Some((format!("{a:X}"), ty, format!("{}.{}", class.name, f.name)));
                        ui.close();
                    }
                    if ui.button(t!("mono.show_in_memory")).clicked() {
                        self.show_memory = Some(a);
                        self.open = false;
                        ui.close();
                    }
                    if matches!(f.kind, Kind::Object | Kind::String)
                        && let Some(obj) =
                            session.read_vec(a, 8).map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
                        && obj != 0
                        && let Some(c) = rt.class_of(obj)
                        && ui.button(t!("mono.open_object", class = c.full_name())).clicked()
                    {
                        open = Some((c.addr, obj));
                        ui.close();
                    }
                }
            });
        }
        if let Some((k, obj)) = open {
            self.select(k, true);
            self.instance = Some(obj);
        }
    }

    /// Where a field's value is: in the shown instance, or the static data.
    fn field_address(&self, class: &Class, f: &Field) -> Option<u64> {
        if f.is_const {
            None
        } else if f.is_static {
            class.static_data.map(|s| s + f.offset as u64)
        } else {
            self.instance.map(|o| o + f.offset as u64)
        }
    }
}

/// A field's value at `at` as text: strings quoted, objects with their class.
pub fn value_text(read: &dyn Fn(u64, usize) -> Option<Vec<u8>>, rt: &Mono, f: &Field, at: u64) -> String {
    let read = |n| read(at, n);
    match f.kind {
        Kind::String | Kind::Object => {
            let Some(p) = read(8).map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes"))) else {
                return "??".into();
            };
            if p == 0 {
                return "null".into();
            }
            if f.kind == Kind::String
                && let Some(s) = rt.read_string(p)
            {
                return format!("{s:?}");
            }
            match rt.class_of(p) {
                Some(c) => format!("{p:X} ({})", c.full_name()),
                None => format!("{p:X}"),
            }
        }
        Kind::Bool => read(1).map_or("??".into(), |b| (b[0] != 0).to_string()),
        Kind::Char => read(2).map_or("??".into(), |b| {
            char::from_u32(u16::from_le_bytes([b[0], b[1]]) as u32).map_or("?".into(), |c| format!("{c:?}"))
        }),
        k => match kind_type(k) {
            Some(ty) => read(ty.size()).map_or("??".into(), |b| ty.format(&b, k == Kind::Pointer)),
            None => String::new(),
        },
    }
}

fn error_text(e: &Error) -> String {
    match e {
        Error::NoMono => t!("mono.no_mono").into_owned(),
        Error::Il2Cpp => t!("mono.il2cpp").into_owned(),
        Error::NoDomain => t!("mono.no_domain").into_owned(),
        Error::Layout(what) => t!("mono.layout", what = what).into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, offset: i32, kind: Kind, is_static: bool) -> Field {
        Field {
            name: name.into(),
            offset,
            kind,
            type_name: String::new(),
            is_static,
            is_const: false,
            declared_in: String::new(),
        }
    }

    #[test]
    fn classes_become_structures() {
        let class = Class {
            namespace: "Demo".into(),
            name: "Player".into(),
            instance_size: Some(0x28),
            fields: vec![
                field("name", 0x10, Kind::String, false),
                field("health", 0x18, Kind::I32, false),
                field("speed", 0x20, Kind::F64, false),
                field("Count", 0, Kind::I32, true),
            ],
            ..Class::default()
        };
        let s = class_structure(&class);
        assert_eq!((s.name.as_str(), s.size), ("Demo.Player", 0x28));
        let named: Vec<(u64, &str)> =
            s.fields.iter().filter(|f| !f.name.is_empty()).map(|f| (f.offset, f.name.as_str())).collect();
        assert_eq!(named, [(0, "vtable"), (8, "monitor"), (0x10, "name"), (0x18, "health"), (0x20, "speed")]);
        assert_eq!(s.fields.iter().find(|f| f.name == "name").unwrap().ty, FieldType::Pointer);
    }
}

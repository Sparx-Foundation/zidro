//! The pointer scan window: finds module-based paths to an address, narrows
//! them down after a restart (by address or by value), and adds them to the
//! address list. Results can be saved to and opened from `.zptr` files.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Instant;

use eframe::egui::{self, Align, Align2, Layout, Margin, RichText, Sense, Vec2, pos2};
use rust_i18n::t;
use serde::{Deserialize, Serialize};
use zidro_core::Module;
use zidro_core::address::Expr;
use zidro_scan::{PointerMap, PointerOptions, PointerPath, PointerScan, Progress, ScanError, parse_offsets};

use crate::address_list::AddressList;
use crate::entry_type::EntryType;
use crate::scanner::progress_bar;
use crate::session::Session;
use crate::theme::{self, medium, mono};

const ROW_HEIGHT: f32 = 26.0;
/// Narrowing steps kept for undo.
const MAX_UNDO: usize = 20;

/// What a background job finished with.
enum Done {
    Scan(PointerScan),
    /// A pointer map was saved, with this many pointers.
    MapSaved(usize),
    /// The paths a saved map leads to its target.
    Compared(Vec<PointerPath>),
}

/// `Err(None)` is a cancelled job.
type Job = (Arc<Progress>, Receiver<Result<Done, Option<String>>>, Instant);

fn job_error(e: ScanError) -> Option<String> {
    match e {
        ScanError::Cancelled => None,
        e => Some(crate::scanner::scan_error(&e)),
    }
}

/// What the address list asked to find pointers to.
pub struct Request {
    pub address: String,
    pub ty: EntryType,
    pub description: String,
}

/// Keeps the paths that lead to `addr` now.
pub fn keep_leading_to(
    paths: &mut Vec<PointerPath>,
    modules: &[Module],
    read_ptr: &dyn Fn(u64) -> Option<u64>,
    addr: u64,
) {
    paths.retain(|p| p.resolve(modules, read_ptr) == Some(addr));
}

/// Whether bytes hold a value.
pub type ValueTest = Box<dyn Fn(&[u8]) -> bool>;

/// A test for the bytes at the end of a path: whether they hold `text` as a
/// `ty`. Floats match when they round to the digits typed (`2.5` keeps
/// 2.46 to 2.54). `None` if `text` isn't a `ty`.
pub fn value_test(ty: &EntryType, text: &str) -> Option<ValueTest> {
    let text = text.trim();
    let near = |v: f64| {
        let decimals = text.split_once(['.', ',']).map_or(0, |(_, d)| d.len()) as i32;
        let tolerance = 0.5 * 10f64.powi(-decimals) + 1e-9;
        move |w: f64| (w - v).abs() <= tolerance
    };
    let number = || text.replace(',', ".").parse::<f64>().ok().filter(|v| v.is_finite());
    match ty {
        EntryType::Value(t) if t.is_float() => {
            let (t, ok) = (*t, near(number()?));
            Some(Box::new(move |b| t.format(b).parse().is_ok_and(&ok)))
        }
        EntryType::Custom(c) => {
            let (c, ok) = (c.clone(), near(number()?));
            Some(Box::new(move |b| c.decode(b).is_some_and(&ok)))
        }
        EntryType::Text { .. } => {
            let (ty, text) = (ty.clone(), text.to_owned());
            Some(Box::new(move |b| ty.format(b, false) == text))
        }
        _ => {
            let want = ty.encode(text, false)?;
            Some(Box::new(move |b| b.starts_with(&want)))
        }
    }
}

/// Keeps the paths whose value passes `test`.
pub fn keep_with_value(
    paths: &mut Vec<PointerPath>,
    modules: &[Module],
    read_ptr: &dyn Fn(u64) -> Option<u64>,
    read: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
    size: usize,
    test: &dyn Fn(&[u8]) -> bool,
) {
    paths.retain(|p| p.resolve(modules, read_ptr).and_then(|a| read(a, size)).is_some_and(|b| test(&b)));
}

/// A `.zptr` file.
#[derive(Serialize, Deserialize)]
struct Saved {
    version: u32,
    target: String,
    #[serde(rename = "type")]
    ty: String,
    #[serde(default)]
    description: String,
    paths: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Narrow {
    Address,
    Value,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    Found,
    Shortest,
    Module,
}

/// Paths found or opened, and how they are shown.
struct Found {
    paths: Vec<PointerPath>,
    texts: Vec<String>,
    /// Indices into `paths` that pass the text filter, in the chosen order.
    view: Vec<usize>,
    pointers: usize,
    truncated: bool,
    /// How long the scan took; `None` for opened files.
    seconds: Option<f32>,
    /// Path lists before each narrowing step, the oldest first.
    earlier: Vec<Vec<PointerPath>>,
}

impl Found {
    fn new(paths: Vec<PointerPath>, pointers: usize, truncated: bool, seconds: Option<f32>) -> Found {
        let mut f =
            Found { paths, texts: Vec::new(), view: Vec::new(), pointers, truncated, seconds, earlier: Vec::new() };
        f.texts = f.paths.iter().map(ToString::to_string).collect();
        f
    }

    fn set_paths(&mut self, paths: Vec<PointerPath>) {
        self.texts = paths.iter().map(ToString::to_string).collect();
        self.paths = paths;
    }

    /// Runs a narrowing step, keeping the paths before it for undo.
    fn narrow(&mut self, step: impl FnOnce(&mut Vec<PointerPath>)) {
        let mut paths = self.paths.clone();
        step(&mut paths);
        let before = std::mem::take(&mut self.paths);
        self.earlier.push(before);
        if self.earlier.len() > MAX_UNDO {
            self.earlier.remove(0);
        }
        self.set_paths(paths);
    }

    fn undo(&mut self) {
        if let Some(paths) = self.earlier.pop() {
            self.set_paths(paths);
        }
    }

    fn update_view(&mut self, filter: &str, sort: Sort) {
        let filter = filter.trim().to_lowercase();
        self.view = (0..self.paths.len())
            .filter(|&i| filter.is_empty() || self.texts[i].to_lowercase().contains(&filter))
            .collect();
        match sort {
            Sort::Found => {}
            Sort::Shortest => self.view.sort_by_key(|&i| (self.paths[i].depth(), self.texts[i].len())),
            Sort::Module => self.view.sort_by(|&a, &b| {
                let (pa, pb) = (&self.paths[a], &self.paths[b]);
                (pa.module.to_lowercase(), pa.offset, pa.depth()).cmp(&(
                    pb.module.to_lowercase(),
                    pb.offset,
                    pb.depth(),
                ))
            }),
        }
    }
}

pub struct PointerWindow {
    pub open: bool,
    target: String,
    ty: EntryType,
    description: String,
    depth: usize,
    max_offset: u64,
    max_negative: u64,
    limit: usize,
    /// Offsets the paths must end with, as typed.
    ends_with: String,
    /// Modules the paths must start in, comma-separated.
    modules: String,
    running: Option<Job>,
    found: Option<Found>,
    narrow: Narrow,
    /// The address or value the paths should lead to now.
    narrow_to: String,
    filter: String,
    sort: Sort,
    /// The view needs computing again.
    dirty: bool,
    error: Option<String>,
    /// A short note on what a job did, such as a saved map.
    notice: Option<String>,
}

impl PointerWindow {
    pub fn new(request: Request) -> Self {
        let defaults = PointerOptions::default();
        PointerWindow {
            open: true,
            target: request.address,
            ty: request.ty,
            description: request.description,
            depth: defaults.max_depth,
            max_offset: defaults.max_offset,
            max_negative: defaults.max_negative,
            limit: defaults.limit,
            ends_with: String::new(),
            modules: String::new(),
            running: None,
            found: None,
            narrow: Narrow::Address,
            narrow_to: String::new(),
            filter: String::new(),
            sort: Sort::Found,
            dirty: true,
            error: None,
            notice: None,
        }
    }

    pub fn show(&mut self, ctx: &egui::Context, session: &Session, list: &mut AddressList) {
        self.poll(ctx);
        let mut open = self.open;
        egui::Window::new(t!("pointers.title"))
            .open(&mut open)
            .collapsible(false)
            .default_size(Vec2::new(820.0, 600.0))
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(egui::Frame::window(&ctx.global_style()).inner_margin(Margin::same(20)))
            .show(ctx, |ui| self.contents(ui, session, list));
        self.open = open;
        if !open && let Some((p, _, _)) = &self.running {
            p.cancel();
        }
    }

    fn options(&mut self, ui: &mut egui::Ui) {
        let label = |ui: &mut egui::Ui, text: std::borrow::Cow<str>| {
            ui.label(RichText::new(text).font(medium(12.0)).color(theme::MUTED));
        };
        egui::Grid::new("pointer-options").num_columns(6).spacing(Vec2::new(10.0, 8.0)).show(ui, |ui| {
            label(ui, t!("pointers.target"));
            ui.add(egui::TextEdit::singleline(&mut self.target).font(mono(13.0)).min_size(Vec2::new(200.0, 0.0)));
            label(ui, t!("pointers.depth"));
            ui.add(egui::DragValue::new(&mut self.depth).range(1..=8));
            label(ui, t!("pointers.max_offset"));
            ui.add(
                egui::DragValue::new(&mut self.max_offset).range(8..=0x10000).speed(8.0).hexadecimal(1, false, true),
            );
            ui.end_row();
            label(ui, t!("pointers.ends_with"));
            ui.add(
                egui::TextEdit::singleline(&mut self.ends_with)
                    .font(mono(13.0))
                    .hint_text(t!("pointers.ends_with_hint"))
                    .min_size(Vec2::new(200.0, 0.0)),
            )
            .on_hover_text(t!("pointers.ends_with_tip"));
            label(ui, t!("pointers.limit"));
            ui.add(egui::DragValue::new(&mut self.limit).range(1..=1_000_000).speed(100.0));
            label(ui, t!("pointers.max_negative"));
            ui.add(
                egui::DragValue::new(&mut self.max_negative).range(0..=0x1000).speed(8.0).hexadecimal(1, false, true),
            )
            .on_hover_text(t!("pointers.max_negative_tip"));
            ui.end_row();
            label(ui, t!("pointers.modules"));
            ui.add(
                egui::TextEdit::singleline(&mut self.modules)
                    .font(mono(13.0))
                    .hint_text(t!("pointers.modules_hint"))
                    .min_size(Vec2::new(200.0, 0.0)),
            );
            ui.end_row();
        });
    }

    fn contents(&mut self, ui: &mut egui::Ui, session: &Session, list: &mut AddressList) {
        ui.spacing_mut().item_spacing.y = 10.0;
        self.options(ui);
        ui.horizontal(|ui| {
            if self.running.is_some() {
                if ui.button(t!("scan.cancel")).clicked()
                    && let Some((p, _, _)) = &self.running
                {
                    p.cancel();
                }
            } else if ui.add(theme::primary_button(t!("pointers.scan"))).clicked() {
                self.start(session);
            }
            if ui.button(t!("pointers.open")).clicked() {
                self.open_file();
            }
            let idle = self.running.is_none();
            if ui
                .add_enabled(idle, egui::Button::new(t!("pointers.save_map")))
                .on_hover_text(t!("pointers.save_map_hint"))
                .clicked()
            {
                self.save_map(session);
            }
            ui.label(RichText::new(t!("pointers.hint")).size(12.0).color(theme::FAINT));
        });
        if let Some((p, _, _)) = &self.running {
            progress_bar(ui, p.fraction());
        }
        if let Some(e) = &self.error {
            ui.label(RichText::new(e).size(12.0).color(theme::ERROR));
        } else if let Some(n) = &self.notice {
            ui.label(RichText::new(n).size(12.0).color(theme::MUTED));
        }
        if self.found.is_none() {
            return;
        }
        self.summary(ui);
        self.narrowing(ui, session);
        self.filter_row(ui);
        if std::mem::take(&mut self.dirty)
            && let Some(f) = &mut self.found
        {
            f.update_view(&self.filter, self.sort);
        }
        self.paths(ui, session, list);
    }

    fn summary(&mut self, ui: &mut egui::Ui) {
        let Some(f) = &mut self.found else { return };
        let mut summary = match f.seconds {
            Some(s) => t!("pointers.found", n = f.paths.len(), pointers = f.pointers, seconds = format!("{s:.2}")),
            None => t!("pointers.opened", n = f.paths.len()),
        }
        .into_owned();
        if f.truncated {
            summary += &format!(" · {}", t!("pointers.truncated"));
        }
        let (mut undo, mut save, mut compare) = (false, false, false);
        let idle = self.running.is_none();
        ui.horizontal(|ui| {
            ui.label(RichText::new(summary).size(12.0).color(theme::MUTED));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                save = ui.button(t!("pointers.save")).clicked();
                compare = ui
                    .add_enabled(idle, egui::Button::new(t!("pointers.compare_map")))
                    .on_hover_text(t!("pointers.compare_map_hint"))
                    .clicked();
                let steps = f.earlier.len();
                undo = ui
                    .add_enabled(steps > 0, egui::Button::new(t!("pointers.undo")))
                    .on_hover_text(t!("pointers.undo_hint", n = steps))
                    .clicked();
            });
        });
        if undo {
            f.undo();
            self.dirty = true;
        }
        if save {
            self.save_file();
        }
        if compare {
            self.compare_map();
        }
    }

    /// After a restart: find the value again and keep the paths that lead to it.
    fn narrowing(&mut self, ui: &mut egui::Ui, session: &Session) {
        let mut keep = false;
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("pointer-narrow")
                .selected_text(match self.narrow {
                    Narrow::Address => t!("pointers.by_address"),
                    Narrow::Value => t!("pointers.by_value", ty = self.ty.label()),
                })
                .width(170.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.narrow, Narrow::Address, t!("pointers.by_address"));
                    ui.selectable_value(&mut self.narrow, Narrow::Value, t!("pointers.by_value", ty = self.ty.label()));
                });
            let hint = match self.narrow {
                Narrow::Address => t!("pointers.filter_hint"),
                Narrow::Value => t!("pointers.value_hint"),
            };
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.narrow_to).hint_text(hint).font(mono(13.0)).desired_width(240.0),
            );
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            keep = ui.button(t!("pointers.keep")).clicked() || enter;
        });
        if !keep {
            return;
        }
        let Some(f) = &mut self.found else { return };
        let read_ptr = |a| session.handle.read_pointer(a).ok();
        match self.narrow {
            Narrow::Address => {
                match Expr::parse(&self.narrow_to)
                    .map_err(|e| e.to_string())
                    .and_then(|e| session.resolve(&e).map_err(|e| e.to_string()))
                {
                    Ok(addr) => {
                        f.narrow(|p| keep_leading_to(p, &session.modules, &read_ptr, addr));
                        self.error = None;
                    }
                    Err(e) => self.error = Some(e),
                }
            }
            Narrow::Value => match value_test(&self.ty, &self.narrow_to) {
                Some(test) => {
                    let read = |a, n| session.read_vec(a, n);
                    let size = self.ty.size();
                    f.narrow(|p| keep_with_value(p, &session.modules, &read_ptr, &read, size, &test));
                    self.error = None;
                }
                None => self.error = Some(t!("pointers.bad_value", ty = self.ty.label()).into_owned()),
            },
        }
        self.dirty = true;
    }

    fn filter_row(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text(t!("pointers.text_filter"))
                    .font(mono(13.0))
                    .desired_width(240.0),
            );
            if edit.changed() {
                self.dirty = true;
            }
            ui.label(RichText::new(t!("pointers.sort")).font(medium(12.0)).color(theme::MUTED));
            let label = |s: Sort| match s {
                Sort::Found => t!("pointers.sort_found"),
                Sort::Shortest => t!("pointers.sort_shortest"),
                Sort::Module => t!("pointers.sort_module"),
            };
            let before = self.sort;
            egui::ComboBox::from_id_salt("pointer-sort").selected_text(label(self.sort)).width(150.0).show_ui(
                ui,
                |ui| {
                    for s in [Sort::Found, Sort::Shortest, Sort::Module] {
                        ui.selectable_value(&mut self.sort, s, label(s));
                    }
                },
            );
            if self.sort != before {
                self.dirty = true;
            }
            if let Some(f) = &self.found
                && f.view.len() != f.paths.len()
            {
                ui.label(RichText::new(t!("pointers.shown", n = f.view.len())).size(12.0).color(theme::FAINT));
            }
        });
    }

    fn paths(&mut self, ui: &mut egui::Ui, session: &Session, list: &mut AddressList) {
        let Some(f) = &self.found else { return };
        if f.paths.is_empty() {
            ui.label(RichText::new(t!("pointers.none")).size(12.0).color(theme::FAINT));
            return;
        }
        let mut add = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        let size = self.ty.size().clamp(1, 64);
        egui::ScrollArea::vertical().id_salt("pointer-paths").auto_shrink(false).show_rows(
            ui,
            ROW_HEIGHT,
            f.view.len(),
            |ui, range| {
                for &i in &f.view[range] {
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::click());
                    let p = ui.painter_at(rect);
                    if resp.hovered() {
                        p.rect_filled(rect, 4.0, theme::RAISED);
                    }
                    let y = rect.center().y;
                    let text = &f.texts[i];
                    p.text(pos2(rect.left() + 8.0, y), Align2::LEFT_CENTER, text, mono(13.0), theme::TEXT);
                    let now = f.paths[i].resolve(&session.modules, &|a| session.handle.read_pointer(a).ok());
                    let now = match now {
                        None => "??".to_owned(),
                        Some(a) => match session.read_vec(a, size) {
                            Some(b) => format!("→ {a:X} = {}", self.ty.format(&b, false)),
                            None => format!("→ {a:X} = ??"),
                        },
                    };
                    p.text(pos2(rect.right() - 8.0, y), Align2::RIGHT_CENTER, now, mono(12.0), theme::MUTED);
                    if resp.on_hover_text(t!("pointers.add_hint")).double_clicked() {
                        add = Some(text.clone());
                    }
                }
            },
        );
        if let Some(text) = add {
            if self.description.is_empty() {
                list.add(text, self.ty.clone());
            } else {
                list.add_described(self.description.clone(), text, self.ty.clone());
            }
        }
    }

    fn scan_options(&self) -> Result<PointerOptions, String> {
        let ends_with = parse_offsets(&self.ends_with).ok_or_else(|| t!("pointers.bad_offsets").into_owned())?;
        let modules = self.modules.split([',', ' ']).filter(|m| !m.is_empty()).map(str::to_owned).collect();
        Ok(PointerOptions {
            max_depth: self.depth,
            max_offset: self.max_offset,
            max_negative: self.max_negative,
            limit: self.limit,
            ends_with,
            modules,
        })
    }

    /// The target address and options, or an error shown in the window.
    fn prepare(&mut self, session: &Session) -> Option<(u64, PointerOptions)> {
        let target = Expr::parse(&self.target)
            .map_err(|e| e.to_string())
            .and_then(|e| session.resolve(&e).map_err(|e| e.to_string()));
        let (target, options) = match (target, self.scan_options()) {
            (Ok(a), Ok(o)) => (a, o),
            (Err(e), _) | (_, Err(e)) => {
                self.error = Some(e);
                return None;
            }
        };
        if let Some(m) =
            options.modules.iter().find(|m| !session.modules.iter().any(|s| s.name.eq_ignore_ascii_case(m)))
        {
            self.error = Some(t!("pointers.no_module", name = m.clone()).into_owned());
            return None;
        }
        Some((target, options))
    }

    /// Runs `work` on a thread with the session's process.
    fn spawn(
        &mut self,
        session: &Session,
        work: impl FnOnce(
            &dyn zidro_core::ProcessHandle,
            &[zidro_core::Region],
            &[zidro_core::Module],
            &Progress,
        ) -> Result<Done, Option<String>>
        + Send
        + 'static,
    ) {
        let (handle, regions, modules) =
            (Arc::clone(&session.handle), session.regions.clone(), session.modules.clone());
        let progress = Arc::new(Progress::default());
        let p = progress.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work(&*handle, &regions, &modules, &p));
        });
        self.running = Some((progress, rx, Instant::now()));
        self.error = None;
        self.notice = None;
    }

    fn start(&mut self, session: &Session) {
        let Some((target, options)) = self.prepare(session) else { return };
        self.spawn(session, move |handle, regions, modules, p| {
            let map = PointerMap::capture(handle, regions, modules, p).map_err(job_error)?;
            map.scan(target, &options, p).map(Done::Scan).map_err(job_error)
        });
    }

    /// Saves the process's pointers now, for comparing with a later run.
    fn save_map(&mut self, session: &Session) {
        let Some((target, _)) = self.prepare(session) else { return };
        let Some(path) = rfd::FileDialog::new()
            .add_filter(t!("pointers.map_kind"), &["zpmap"])
            .set_file_name("pointer.zpmap")
            .save_file()
        else {
            return;
        };
        self.spawn(session, move |handle, regions, modules, p| {
            let mut map = PointerMap::capture(handle, regions, modules, p).map_err(job_error)?;
            map.target = Some(target);
            let mut file = std::fs::File::create(&path).map_err(|e| Some(e.to_string()))?;
            map.write(&mut file).map_err(|e| Some(e.to_string()))?;
            Ok(Done::MapSaved(map.len()))
        });
    }

    /// Scans a saved map for paths to the address it was saved for, and
    /// keeps the paths found in both.
    fn compare_map(&mut self) {
        let options = match self.scan_options() {
            Ok(o) => o,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        let Some(path) = rfd::FileDialog::new().add_filter(t!("pointers.map_kind"), &["zpmap"]).pick_file() else {
            return;
        };
        let progress = Arc::new(Progress::default());
        let p = progress.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let run = || {
                let mut file = std::fs::File::open(&path).map_err(|e| Some(e.to_string()))?;
                let map = PointerMap::read(&mut file).map_err(|e| Some(e.to_string()))?;
                let target = map.target.ok_or_else(|| Some(t!("pointers.map_no_target").into_owned()))?;
                map.scan(target, &options, &p).map(|s| Done::Compared(s.paths)).map_err(job_error)
            };
            let _ = tx.send(run());
        });
        self.running = Some((progress, rx, Instant::now()));
        self.error = None;
        self.notice = None;
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some((_, rx, started)) = &self.running else { return };
        match rx.try_recv() {
            Err(TryRecvError::Empty) => ctx.request_repaint_after(std::time::Duration::from_millis(50)),
            Err(TryRecvError::Disconnected) => {
                self.running = None;
                self.error = Some(t!("scan.crashed").into_owned());
            }
            Ok(result) => {
                let seconds = started.elapsed().as_secs_f32();
                self.running = None;
                match result {
                    Ok(Done::Scan(scan)) => {
                        self.found = Some(Found::new(scan.paths, scan.pointers, scan.truncated, Some(seconds)));
                        self.dirty = true;
                    }
                    Ok(Done::MapSaved(n)) => self.notice = Some(t!("pointers.map_saved", n = n).into_owned()),
                    Ok(Done::Compared(other)) => {
                        if let Some(f) = &mut self.found {
                            let other: std::collections::HashSet<PointerPath> = other.into_iter().collect();
                            let before = f.paths.len();
                            f.narrow(|p| p.retain(|x| other.contains(x)));
                            self.notice =
                                Some(t!("pointers.compared", kept = f.paths.len(), before = before).into_owned());
                            self.dirty = true;
                        }
                    }
                    Err(None) => {}
                    Err(Some(e)) => self.error = Some(e),
                }
            }
        }
    }

    fn save_file(&mut self) {
        let Some(f) = &self.found else { return };
        let Some(path) = rfd::FileDialog::new()
            .add_filter(t!("pointers.file_kind"), &["zptr"])
            .set_file_name("pointer.zptr")
            .save_file()
        else {
            return;
        };
        let saved = Saved {
            version: 1,
            target: self.target.clone(),
            ty: self.ty.name(),
            description: self.description.clone(),
            paths: f.texts.clone(),
        };
        let json = serde_json::to_string_pretty(&saved).unwrap_or_default();
        if let Err(e) = std::fs::write(&path, json) {
            self.error = Some(t!("pointers.save_failed", error = e.to_string()).into_owned());
        }
    }

    fn open_file(&mut self) {
        let Some(path) = rfd::FileDialog::new().add_filter(t!("pointers.file_kind"), &["zptr"]).pick_file() else {
            return;
        };
        match std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|text| self.load(&text)) {
            Ok(()) => self.error = None,
            Err(e) => self.error = Some(t!("pointers.open_failed", error = e).into_owned()),
        }
    }

    /// Takes the paths, target and type of a `.zptr` file.
    fn load(&mut self, text: &str) -> Result<(), String> {
        let saved: Saved = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let paths: Vec<PointerPath> = saved.paths.iter().filter_map(|p| PointerPath::parse(p)).collect();
        if paths.len() < saved.paths.len() {
            return Err(t!("pointers.bad_paths", n = saved.paths.len() - paths.len()).into_owned());
        }
        if let Some(ty) = EntryType::from_name(&saved.ty, &crate::custom_types::load()) {
            self.ty = ty;
        }
        self.target = saved.target;
        self.description = saved.description;
        self.found = Some(Found::new(paths, 0, false, None));
        self.dirty = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zidro_scan::ValueType;

    #[test]
    fn value_tests() {
        let i = EntryType::Value(ValueType::I32);
        let t = value_test(&i, "100").unwrap();
        assert!(t(&100i32.to_le_bytes()) && !t(&101i32.to_le_bytes()));
        assert!(value_test(&i, "abc").is_none());
        let f = EntryType::Value(ValueType::F32);
        let t = value_test(&f, "2.5").unwrap();
        assert!(t(&2.46f32.to_le_bytes()) && t(&2.54f32.to_le_bytes()) && !t(&2.6f32.to_le_bytes()));
        let t = value_test(&f, "3").unwrap();
        assert!(t(&3.4f32.to_le_bytes()) && !t(&3.6f32.to_le_bytes()));
        let s = EntryType::Text { utf16: false, len: 8 };
        let t = value_test(&s, "Hi").unwrap();
        assert!(t(b"Hi\0xxxxx") && !t(b"Hip\0xxxx"));
    }

    #[test]
    fn narrowing_and_files() {
        let modules = [Module { name: "game.exe".into(), base: 0x1000, size: 0x1000, path: None }];
        // game.exe+10 -> 0x5000, game.exe+20 -> 0x6000
        let read_ptr = |a| match a {
            0x1010 => Some(0x5000),
            0x1020 => Some(0x6000),
            _ => None,
        };
        let read = |a: u64, n: usize| Some(((a as u32) / 0x1000).to_le_bytes()[..n].to_vec());
        let paths =
            vec![PointerPath::parse("[game.exe+10]+8").unwrap(), PointerPath::parse("[game.exe+20]+8").unwrap()];
        let mut f = Found::new(paths, 0, false, None);
        f.narrow(|p| keep_leading_to(p, &modules, &read_ptr, 0x6008));
        assert_eq!(f.texts, ["[game.exe+20]+8"]);
        f.undo();
        assert_eq!(f.paths.len(), 2);
        let test = value_test(&EntryType::Value(ValueType::I32), "5").unwrap();
        f.narrow(|p| keep_with_value(p, &modules, &read_ptr, &read, 4, &test));
        assert_eq!(f.texts, ["[game.exe+10]+8"]);
        f.undo();
        f.update_view("+20", Sort::Found);
        assert_eq!(f.view, [1]);
        f.update_view("", Sort::Module);
        assert_eq!(f.view, [0, 1]);

        let mut w = PointerWindow::new(Request {
            address: "0".into(),
            ty: EntryType::Value(ValueType::U8),
            description: String::new(),
        });
        let file = r#"{"version":1,"target":"6008","type":"i32","description":"HP","paths":["[game.exe+20]+8"]}"#;
        w.load(file).unwrap();
        assert_eq!((w.target.as_str(), w.description.as_str(), w.ty.name()), ("6008", "HP", "i32".to_owned()));
        assert_eq!(w.found.as_ref().unwrap().texts, ["[game.exe+20]+8"]);
        assert!(w.load(r#"{"version":1,"target":"","type":"i32","paths":["nope"]}"#).is_err());
    }
}

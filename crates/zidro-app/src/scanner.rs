//! The Scanner tab: scan form, results and the address list.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Color32, Layout, Margin, RichText, Sense, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use rust_i18n::t;
use zidro_core::Module;
use zidro_scan::{
    Compare, CustomType, Layout as HitLayout, PatternError, Progress, RegionFilter, Results, Rounding, ScanError,
    ScanOptions, ScanType, TypeError, ValueType,
};

use crate::address_list::{self, AddressList, Goto, keys, menu_item};
use crate::anim::{self, Flashes};
use crate::entry_type::EntryType;
use crate::selection::Selection;
use crate::session::Session;
use crate::theme::{self, medium, mono, semibold};
use crate::toast;

const ROW_HEIGHT: f32 = 28.0;
/// The table shows at most this many results; scroll positions get imprecise beyond.
const MAX_ROWS: u64 = 100_000;
/// The glow behind a value that just changed is at most this wide.
pub const GLOW_WIDTH: f32 = 146.0;

struct Running {
    /// A next scan: the results it narrows go on the undo stack.
    next: bool,
    progress: Arc<Progress>,
    result: Receiver<Result<Results, ScanError>>,
    started: Instant,
    label: String,
}

/// What changed, unchanged, increased … compare with.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Against {
    Previous,
    First,
    /// One of the saved scans.
    Saved(usize),
}

struct LastScan {
    seconds: f64,
    bytes: u64,
}

pub struct ScannerView {
    ty: ScanType,
    /// Saved custom types, offered in the type list.
    custom: Vec<CustomType>,
    /// The custom type dialog, while it is open.
    editor: Option<crate::custom_types::Editor>,
    compare: Compare,
    value: String,
    value2: String,
    align: usize,
    filter: RegionFilter,
    range: (String, String),
    limit_range: bool,
    results: Option<Arc<Results>>,
    /// The results before each next scan, for undo and to compare with the first.
    earlier: Vec<Arc<Results>>,
    /// Results the user kept to compare with later, by name.
    saved: Vec<(String, Arc<Results>)>,
    against: Against,
    rounding: Rounding,
    history: Vec<(String, u64)>,
    running: Option<Running>,
    last: Option<LastScan>,
    error: Option<String>,
    selected: Selection,
    /// The keyboard goes to the results: they were clicked last.
    active: bool,
    /// Row to scroll into view on the next frame.
    scroll_to: Option<usize>,
    /// Lights up values that change while they are on screen.
    flashes: Flashes,
    /// Scans started; a new one gets a fresh progress bar.
    runs: u32,
    /// The value field still wants the keyboard: the view is new.
    focus_value: bool,
}

impl Default for ScannerView {
    fn default() -> Self {
        ScannerView {
            ty: ScanType::Value(ValueType::I32),
            custom: crate::custom_types::load(),
            editor: None,
            compare: Compare::Exact,
            value: String::new(),
            value2: String::new(),
            align: 4,
            filter: RegionFilter::default(),
            range: (String::new(), String::new()),
            limit_range: false,
            results: None,
            earlier: Vec::new(),
            saved: Vec::new(),
            against: Against::Previous,
            rounding: Rounding::Rounded,
            history: Vec::new(),
            running: None,
            last: None,
            error: None,
            selected: Selection::default(),
            active: false,
            scroll_to: None,
            flashes: Flashes::default(),
            runs: 0,
            focus_value: true,
        }
    }
}

impl ScannerView {
    pub fn ui(&mut self, ui: &mut egui::Ui, session: &Session, list: &mut AddressList) {
        self.poll(ui.ctx());
        if let Some(editor) = &mut self.editor
            && let Some(done) = editor.ui(ui.ctx(), &mut self.custom)
        {
            self.editor = None;
            match done {
                Some(c) => self.set_type(ScanType::Custom(c)),
                // A deleted type can't stay selected.
                None => {
                    if let ScanType::Custom(c) = &self.ty
                        && !self.custom.iter().any(|t| t.name == c.name)
                    {
                        self.set_type(ScanType::Value(ValueType::I32));
                    }
                }
            }
        }
        // The form takes the full height on the right; results and address list share the rest.
        egui::Panel::right("scan-form")
            .default_size(360.0)
            .size_range(300.0..=640.0)
            .resizable(true)
            .frame(theme::panel(theme::PANEL).inner_margin(Margin::same(16)))
            .show(ui, |ui| self.form(ui, session));
        egui::Panel::bottom("address-list")
            .default_size(240.0)
            .size_range(120.0..=(ui.available_height() - 160.0).max(120.0))
            .resizable(true)
            .frame(theme::panel(theme::BG))
            .show(ui, |ui| {
                list.ui(ui, session);
                // Fill the panel, so its height is what the user dragged it to.
                ui.allocate_space(ui.available_size());
            });
        egui::CentralPanel::default().frame(theme::panel(theme::BG)).show(ui, |ui| self.results(ui, session, list));
        ui.ctx().request_repaint_after(anim::LIVE_REFRESH);
    }

    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// One line for the status bar.
    pub fn status(&self) -> Option<String> {
        if self.running.is_some() {
            return Some(t!("scan.running").into_owned());
        }
        let last = self.last.as_ref()?;
        Some(
            t!(
                "scan.status",
                n = self.history.len(),
                seconds = format!("{:.2}", last.seconds),
                size = format_bytes(last.bytes)
            )
            .into_owned(),
        )
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some(run) = &self.running else { return };
        match run.result.try_recv() {
            Err(TryRecvError::Empty) => ctx.request_repaint_after(Duration::from_millis(50)),
            Err(TryRecvError::Disconnected) => {
                self.running = None;
                self.error = Some(t!("scan.crashed").into_owned());
            }
            Ok(result) => {
                let run = self.running.take().unwrap();
                match result {
                    Ok(r) => {
                        self.last =
                            Some(LastScan { seconds: run.started.elapsed().as_secs_f64(), bytes: r.bytes_read });
                        self.history.push((run.label, r.len()));
                        let old = self.results.replace(Arc::new(r));
                        if run.next {
                            self.earlier.extend(old);
                        }
                        self.flashes.clear();
                        self.selected.clear();
                        self.error = None;
                    }
                    Err(ScanError::Cancelled) => {}
                    Err(e) => self.error = Some(scan_error(&e)),
                }
            }
        }
    }

    /// Fills the address range with a module's.
    fn module_picker(&mut self, ui: &mut egui::Ui, session: &Session) {
        let range = |m: &Module| (format!("{:X}", m.base), format!("{:X}", m.base + m.size));
        let current = session.modules.iter().find(|m| range(m) == self.range).map(|m| m.name.as_str());
        let mut pick = None;
        egui::ComboBox::from_id_salt("scan-range-module")
            .selected_text(current.map_or_else(|| t!("scan.range_module").into_owned(), str::to_owned))
            .width(ui.available_width())
            .height(320.0)
            .show_ui(ui, |ui| {
                for m in &session.modules {
                    if ui.selectable_label(current == Some(m.name.as_str()), &m.name).clicked() {
                        pick = Some(m);
                    }
                }
            });
        if let Some(m) = pick {
            self.range = range(m);
            // A module's memory is image memory; scanning it needs images included.
            self.filter.include_images = true;
        }
    }

    fn start(&mut self, session: &Session, next: bool) {
        let mut filter = self.filter;
        filter.range = None;
        if self.limit_range && !next {
            let parse = |s: &str| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok();
            match (parse(&self.range.0), parse(&self.range.1)) {
                (Some(a), Some(b)) if a < b => filter.range = Some((a, b)),
                _ => {
                    self.error = Some(t!("scan.bad_range").into_owned());
                    return;
                }
            }
        }
        let options = ScanOptions {
            ty: self.ty.clone(),
            compare: self.compare,
            value: self.value.clone(),
            value2: self.value2.clone(),
            align: self.align,
            filter,
            rounding: self.rounding,
        };
        let previous = if next { self.results.clone() } else { None };
        let baseline = if next && self.compare.needs_previous() { self.baseline() } else { None };
        if !next {
            self.history.clear();
            self.results = None;
            self.earlier.clear();
            self.saved.clear();
            self.against = Against::Previous;
        }
        let mut label =
            format!("{} {}", compare_label(self.compare).to_lowercase(), self.value_text()).trim().to_owned();
        if baseline.is_some() {
            label = format!("{label} ({})", self.against_label(self.against));
        }
        let progress = Arc::new(Progress::default());
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = session.handle.clone();
        let regions = session.regions.clone();
        let p = progress.clone();
        std::thread::spawn(move || {
            let r = zidro_scan::scan_against(
                handle.as_ref(),
                &regions,
                &options,
                previous.as_deref(),
                baseline.as_deref(),
                &p,
            );
            let _ = tx.send(r);
        });
        self.running = Some(Running { next, progress, result: rx, started: Instant::now(), label });
        self.runs += 1;
        self.error = None;
    }

    fn set_type(&mut self, ty: ScanType) {
        self.align = ty.natural_align();
        self.ty = ty;
        if !supports(&self.ty, self.compare) {
            self.compare = Compare::Exact;
        }
    }

    /// The results changes are compared with, if not the previous scan's.
    fn baseline(&self) -> Option<Arc<Results>> {
        match self.against {
            Against::Previous => None,
            Against::First => self.earlier.first().cloned(),
            Against::Saved(i) => self.saved.get(i).map(|(_, r)| r.clone()),
        }
    }

    fn against_label(&self, a: Against) -> String {
        match a {
            Against::Previous => t!("scan.against_previous").into_owned(),
            Against::First => t!("scan.against_first").into_owned(),
            Against::Saved(i) => self.saved.get(i).map_or_else(String::new, |(name, _)| name.clone()),
        }
    }

    /// Goes back to the results before the last next scan.
    fn undo(&mut self) {
        if let Some(r) = self.earlier.pop() {
            self.results = Some(r);
            self.history.pop();
            self.flashes.clear();
            self.selected.clear();
            self.error = None;
            if self.against == Against::First && self.earlier.is_empty() {
                self.against = Against::Previous;
            }
        }
    }

    /// Keeps the current results to compare with later.
    fn save_results(&mut self, ctx: &egui::Context) {
        let Some(r) = &self.results else { return };
        let name = t!("scan.saved_name", n = self.saved.len() + 1).into_owned();
        toast::success(ctx, t!("scan.saved_toast", name = name.clone()));
        self.saved.push((name, r.clone()));
        self.against = Against::Saved(self.saved.len() - 1);
    }

    fn value_text(&self) -> String {
        match self.compare.values() {
            1 => self.value.trim().to_owned(),
            2 => format!("{} … {}", self.value.trim(), self.value2.trim()),
            _ => String::new(),
        }
    }

    fn form(&mut self, ui: &mut egui::Ui, session: &Session) {
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.label(RichText::new(t!("scan.title")).font(semibold(15.0)));
        // A next scan compares with results of the same type and alignment.
        let can_continue = self.results.as_ref().is_some_and(|r| same_kind(r.ty(), &self.ty));
        let busy = self.running.is_some();

        let mut submitted = false;
        // Always shown, so the form doesn't jump; disabled when the comparison takes no value.
        field_label(ui, &t!("scan.value"));
        ui.add_enabled_ui(self.compare.values() > 0, |ui| {
            ui.horizontal(|ui| {
                let two = self.compare.values() == 2;
                let w = if two { (ui.available_width() - 8.0) / 2.0 } else { ui.available_width() };
                let (enter, first) = value_edit(ui, &mut self.value, w);
                submitted |= enter;
                // Typing a value is the first thing to do here.
                if std::mem::take(&mut self.focus_value) {
                    first.request_focus();
                }
                if two {
                    submitted |= value_edit(ui, &mut self.value2, w).0;
                }
            });
        });

        ui.columns(2, |cols| {
            field_label(&mut cols[0], &t!("scan.type"));
            // The type is fixed once there are results to compare with.
            cols[0].add_enabled_ui(!busy, |ui| {
                let mut pick = None;
                egui::ComboBox::from_id_salt("scan-type")
                    .selected_text(scan_type_label(&self.ty))
                    .width(ui.available_width())
                    .height(720.0)
                    .wrap_mode(egui::TextWrapMode::Truncate)
                    .show_ui(ui, |ui| {
                        // Compact rows, so all types fit without scrolling.
                        ui.spacing_mut().button_padding.y = 3.0;
                        ui.spacing_mut().interact_size.y = 22.0;
                        ui.spacing_mut().item_spacing.y = 2.0;
                        let mut item = |ui: &mut egui::Ui, ty: ScanType| {
                            if ui.selectable_label(same_kind(&self.ty, &ty), scan_type_label(&ty)).clicked() {
                                pick = Some(ty);
                            }
                        };
                        for ty in ValueType::ALL {
                            item(ui, ScanType::Value(ty));
                        }
                        ui.separator();
                        item(ui, ScanType::All);
                        item(ui, ScanType::Text { utf16: false, case_sensitive: false });
                        item(ui, ScanType::Text { utf16: true, case_sensitive: false });
                        item(ui, ScanType::Bytes);
                        item(ui, ScanType::Binary);
                        item(ui, ScanType::Group);
                        ui.separator();
                        for c in self.custom.clone() {
                            item(ui, ScanType::Custom(c));
                        }
                        if ui.selectable_label(false, t!("scan.type_new_custom")).clicked() {
                            self.editor = Some(crate::custom_types::Editor::new());
                        }
                    });
                if let Some(ty) = pick {
                    self.set_type(ty);
                }
            });
            field_label(&mut cols[1], &t!("scan.alignment"));
            cols[1].add_enabled_ui(!busy, |ui| {
                egui::ComboBox::from_id_salt("scan-align")
                    .selected_text(self.align.to_string())
                    .width(ui.available_width())
                    .show_ui(ui, |ui| {
                        for a in [1, 2, 4, 8] {
                            ui.selectable_value(&mut self.align, a, a.to_string());
                        }
                    });
            });
        });

        match &mut self.ty {
            ScanType::Text { case_sensitive, .. } => {
                ui.add_enabled_ui(!busy, |ui| ui.checkbox(case_sensitive, t!("scan.case_sensitive")));
            }
            ScanType::Custom(c) => {
                let c = c.clone();
                ui.horizontal(|ui| {
                    let text = t!("scan.custom_info", base = c.base.name(), scale = c.scale, add = c.add);
                    ui.label(RichText::new(text).size(12.0).color(theme::MUTED));
                    if theme::small_button(ui, t!("scan.custom_edit")).clicked()
                        && let Some(i) = self.custom.iter().position(|t| t.name == c.name)
                    {
                        self.editor = Some(crate::custom_types::Editor::edit(i, &self.custom[i]));
                    }
                });
            }
            _ => {}
        }
        if let Some(hint) = value_hint(&self.ty) {
            ui.add(egui::Label::new(RichText::new(hint).size(12.0).color(theme::FAINT)).wrap());
        }

        field_label(ui, &t!("scan.compare"));
        // Comparisons with the previous scan need results of the same type.
        self.compare_picker(ui, can_continue);
        if self.compare.needs_previous() && can_continue {
            self.against_picker(ui, busy);
        }
        if self.compare.values() > 0 && rounds(&self.ty) {
            ui.add_enabled_ui(!busy, |ui| self.rounding_picker(ui));
        }

        field_label(ui, &t!("scan.memory"));
        // These only apply to new scans; a next scan rereads the previous hits.
        ui.add_enabled_ui(!busy, |ui| {
            // Checkbox rows sit closer together than fields do.
            ui.spacing_mut().interact_size.y = 22.0;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 16.0;
                theme::tri_checkbox(ui, &mut self.filter.writable, t!("scan.writable"));
                theme::tri_checkbox(ui, &mut self.filter.executable, t!("scan.executable"));
            });
            ui.checkbox(&mut self.filter.include_images, t!("scan.include_images"));
            ui.checkbox(&mut self.limit_range, t!("scan.limit_range"));
            if self.limit_range {
                self.module_picker(ui, session);
                ui.horizontal(|ui| {
                    let w = (ui.available_width() - 8.0) / 2.0;
                    for (text, hint) in [(&mut self.range.0, "scan.range_from"), (&mut self.range.1, "scan.range_to")] {
                        ui.add(
                            egui::TextEdit::singleline(text)
                                .hint_text(t!(hint))
                                .font(mono(12.0))
                                .desired_width(w)
                                .margin(Margin::symmetric(10, 6)),
                        );
                    }
                });
            }
        });

        ui.add_space(4.0);
        ui.columns(2, |cols| {
            let w = cols[0].available_width();
            let new = egui::Button::new(t!("scan.new_scan")).min_size(Vec2::new(w, 36.0));
            if cols[0].add_enabled(!busy, new).clicked() {
                if self.compare.allowed_as_first() {
                    self.start(session, false);
                } else {
                    self.compare = Compare::Exact;
                    self.error = Some(t!("scan.needs_previous").into_owned());
                }
            }
            let next_ok = can_continue && !busy && self.compare.allowed_as_next();
            let next = theme::primary_button(t!("scan.next_scan")).min_size(Vec2::new(w, 36.0));
            if cols[1].add_enabled(next_ok, next).clicked() {
                self.start(session, true);
            }
        });
        // Enter in the value field runs the obvious scan.
        if submitted && !busy {
            if can_continue && self.compare.allowed_as_next() {
                self.start(session, true);
            } else if self.compare.allowed_as_first() {
                self.start(session, false);
            }
        }

        if let Some(run) = &self.running {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(12.0).color(theme::ACCENT));
                ui.label(RichText::new(t!("scan.running")).size(12.0).color(theme::MUTED));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if theme::small_button(ui, t!("scan.cancel")).clicked() {
                        run.progress.cancel();
                    }
                });
            });
            // Eased, so the bar glides between the scanner's progress reports.
            let id = egui::Id::unique(("scan-progress", self.runs));
            progress_bar(ui, anim::follow(ui.ctx(), id, run.progress.fraction(), 0.15));
        } else if let Some(last) = &self.last {
            ui.horizontal(|ui| {
                ui.label(RichText::new(t!("scan.last_scan")).size(12.0).color(theme::MUTED));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let text = format!("{:.2} s · {}", last.seconds, format_bytes(last.bytes));
                    ui.label(RichText::new(text).font(mono(12.0)).color(theme::MUTED));
                });
            });
            progress_bar(ui, 1.0);
        }
        if let Some(e) = &self.error {
            ui.label(RichText::new(e).size(12.0).color(theme::ERROR));
        }

        if !self.history.is_empty() {
            ui.add_space(4.0);
            ui.separator();
            ui.horizontal(|ui| {
                field_label(ui, &t!("scan.history"));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let can_save = self.results.is_some() && !busy;
                    if ui
                        .add_enabled(can_save, egui::Button::new(t!("scan.save")).small())
                        .on_hover_text(t!("scan.save_hint"))
                        .clicked()
                    {
                        self.save_results(ui.ctx());
                    }
                    let can_undo = !self.earlier.is_empty() && !busy;
                    if ui
                        .add_enabled(can_undo, egui::Button::new(t!("scan.undo")).small())
                        .on_hover_text(t!("scan.undo_hint"))
                        .clicked()
                    {
                        self.undo();
                    }
                });
            });
            egui::ScrollArea::vertical().id_salt("history").show(ui, |ui| {
                let last = self.history.len() - 1;
                for (i, (label, count)) in self.history.iter().enumerate() {
                    let text = format!("{} · {label} → {}", i + 1, thousands(*count));
                    let color = if i == last { theme::TEXT } else { theme::MUTED };
                    ui.label(RichText::new(text).font(mono(12.0)).color(color));
                }
            });
        }
    }

    /// Which scan changes are compared with: the previous, the first or a saved one.
    fn against_picker(&mut self, ui: &mut egui::Ui, busy: bool) {
        if self.against == Against::First && self.earlier.is_empty() {
            self.against = Against::Previous;
        }
        let mut options = vec![Against::Previous];
        if !self.earlier.is_empty() {
            options.push(Against::First);
        }
        options.extend((0..self.saved.len()).map(Against::Saved));
        ui.horizontal(|ui| {
            ui.label(RichText::new(t!("scan.against")).size(12.0).color(theme::MUTED));
            ui.add_enabled_ui(!busy, |ui| {
                egui::ComboBox::from_id_salt("scan-against")
                    .selected_text(self.against_label(self.against))
                    .width(ui.available_width())
                    .show_ui(ui, |ui| {
                        for a in options {
                            let label = self.against_label(a);
                            ui.selectable_value(&mut self.against, a, label);
                        }
                    });
            });
        });
    }

    fn rounding_picker(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(t!("scan.rounding")).size(12.0).color(theme::MUTED))
                .on_hover_text(t!("scan.rounding_hint"));
            egui::ComboBox::from_id_salt("scan-rounding")
                .selected_text(rounding_label(self.rounding))
                .width(ui.available_width())
                .show_ui(ui, |ui| {
                    for r in Rounding::ALL {
                        ui.selectable_value(&mut self.rounding, r, rounding_label(r));
                    }
                });
        });
    }

    fn compare_picker(&mut self, ui: &mut egui::Ui, has_results: bool) {
        egui::Frame::new().fill(theme::BG).stroke(Stroke::new(1.0, theme::LINE)).corner_radius(8).inner_margin(4).show(
            ui,
            |ui| {
                ui.spacing_mut().item_spacing = Vec2::splat(4.0);
                let w = (ui.available_width() - 8.0) / 3.0;
                for row in Compare::ALL.chunks(3) {
                    ui.horizontal(|ui| {
                        for &c in row {
                            // Changed, unchanged … need something to compare with; text
                            // and the like only compare exactly or by change.
                            let allowed = (has_results || c.allowed_as_first()) && supports(&self.ty, c);
                            let on = self.compare == c;
                            let color = match (on, allowed) {
                                (true, _) => theme::TEXT,
                                (false, true) => theme::MUTED,
                                (false, false) => theme::FAINT,
                            };
                            let chosen = anim::toggle(ui.ctx(), egui::Id::unique(("compare", c as u8)), on, anim::FAST);
                            let b = egui::Button::new(RichText::new(compare_label(c)).font(medium(12.0)).color(color))
                                .fill(anim::mix(Color32::TRANSPARENT, theme::SELECTED, chosen))
                                .stroke(Stroke::NONE)
                                .corner_radius(6)
                                .min_size(Vec2::new(w, 30.0));
                            if ui.add_enabled(allowed, b).clicked() {
                                self.compare = c;
                            }
                        }
                    });
                }
            },
        );
        if (!has_results && !self.compare.allowed_as_first()) || !supports(&self.ty, self.compare) {
            self.compare = Compare::Exact;
        }
    }

    fn results(&mut self, ui: &mut egui::Ui, session: &Session, list: &mut AddressList) {
        let mut add_selected = false;
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            ui.add_space(16.0);
            ui.label(RichText::new(t!("scan.results")).font(semibold(15.0)));
            let count = self.results.as_ref().map_or(0, |r| r.len());
            // Counts down to the new number, which shows how much a scan narrowed things.
            let shown = anim::count(ui.ctx(), egui::Id::unique("scan-count"), count, 0.4);
            ui.label(RichText::new(thousands(shown)).font(mono(13.0)).color(theme::ACCENT));
            if let Some(r) = &self.results {
                let n = self.history.len();
                let info =
                    t!("scan.after", n = n, ty = scan_type_label(r.ty()), compare = self.history[n - 1].0.clone());
                ui.label(RichText::new(info).size(12.0).color(theme::MUTED));
                if r.len() > MAX_ROWS {
                    let note = t!("scan.showing_first", n = thousands(MAX_ROWS));
                    ui.label(RichText::new(note).size(12.0).color(theme::FAINT));
                }
            }
            if self.selected.len() > 1 {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_space(16.0);
                    let label = t!("scan.add_selected", n = self.selected.len());
                    if ui.button(label).clicked() {
                        add_selected = true;
                    }
                });
            }
        });
        ui.add_space(6.0);
        let Some(results) = self.results.clone() else {
            ui.add_space((ui.available_height() / 2.0 - 50.0).max(24.0));
            ui.vertical_centered(|ui| {
                if self.running.is_some() {
                    ui.add(egui::Spinner::new().size(20.0).color(theme::ACCENT));
                    ui.add_space(8.0);
                    ui.label(RichText::new(t!("scan.running")).color(theme::MUTED));
                } else {
                    ui.label(RichText::new(t!("scan.empty_title")).font(semibold(15.0)));
                    ui.add_space(4.0);
                    ui.label(RichText::new(t!("scan.empty")).color(theme::MUTED));
                }
            });
            return;
        };
        if results.is_empty() {
            // Nothing survived the last scan: say so instead of showing an empty table.
            ui.add_space((ui.available_height() / 2.0 - 50.0).max(24.0));
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(t!("scan.no_hits_title")).font(semibold(15.0)));
                ui.add_space(4.0);
                ui.label(RichText::new(t!("scan.no_hits")).color(theme::MUTED));
            });
            return;
        }
        let all = *results.ty() == ScanType::All;
        let rows = results.len().min(MAX_ROWS) as usize;
        let mut add: Vec<u64> = Vec::new();
        let mut clicked = None;
        let mut double_clicked = false;
        let mut action = None;
        address_list::track_active(ui, &mut self.active);
        if self.active && ui.memory(|m| m.focused().is_none()) && !ui.ctx().any_popup_open() {
            if ui.input_mut(|i| i.consume_shortcut(&keys::SELECT_ALL)) {
                self.selected.all(rows as u64);
            }
            if let Some(row) = address_list::arrow_keys(ui, &mut self.selected, rows as u64) {
                self.scroll_to = Some(row as usize);
            }
            let table = [
                (keys::ENTER, ResultAction::Add),
                (keys::COPY, ResultAction::CopyAddress),
                (keys::BROWSE, ResultAction::Goto(Goto::Memory)),
                (keys::DISASSEMBLE, ResultAction::Goto(Goto::Disassembler)),
            ];
            if let Some(a) = ui.input_mut(|i| table.into_iter().find(|(k, _)| keys::pressed(i, k)).map(|(_, a)| a))
                && let Some(i) = self.selected.cursor()
            {
                action = Some((i, a));
            }
        }
        if add_selected {
            add = self.selected.rows().collect();
        }
        ui.spacing_mut().item_spacing.y = 0.0;
        // Clicks belong to the row, not to text selection in its labels.
        ui.style_mut().interaction.selectable_labels = false;
        self.flashes.begin();
        let mut table = TableBuilder::new(ui)
            .id_salt("results")
            .sense(Sense::click())
            .resizable(true)
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::initial(190.0).at_least(120.0).clip(true))
            .column(Column::initial(150.0).at_least(60.0).clip(true))
            .column(Column::initial(150.0).at_least(60.0).clip(true))
            .column(Column::remainder().at_least(60.0).clip(true))
            .min_scrolled_height(0.0);
        if let Some(row) = self.scroll_to.take() {
            table = table.scroll_to_row(row, None);
        }
        table
            .header(32.0, |mut h| {
                for k in ["scan.col_address", "scan.col_value", "scan.col_previous", "scan.col_region"] {
                    h.col(|ui| {
                        ui.add_space(12.0);
                        ui.label(RichText::new(t!(k).to_uppercase()).font(medium(11.0)).color(theme::MUTED));
                    });
                }
            })
            .body(|body| {
                body.rows(ROW_HEIGHT, rows, |mut row| {
                    let i = row.index() as u64;
                    let Some(hit) = results.get(i) else { return };
                    row.set_selected(self.selected.contains(i));
                    let now = session.read_vec(hit.address, hit.previous.len());
                    let changed = now.as_deref().is_some_and(|b| b != hit.previous);
                    row.col(|ui| {
                        ui.add_space(12.0);
                        ui.label(RichText::new(format!("{:016X}", hit.address)).font(mono(13.0)));
                    });
                    row.col(|ui| {
                        let glow = self.flashes.observe(ui.ctx(), hit.address, now.as_deref());
                        if glow > 0.0 {
                            let mut cell = ui.max_rect().shrink2(Vec2::new(2.0, 3.0));
                            cell.set_width(cell.width().min(GLOW_WIDTH));
                            ui.painter().rect_filled(cell, 4.0, theme::WARM.gamma_multiply(0.22 * glow));
                        }
                        ui.add_space(12.0);
                        let (text, color) = match &now {
                            Some(b) => (hit.layout.format(b), if changed { theme::WARM } else { theme::TEXT }),
                            None => ("??".into(), theme::FAINT),
                        };
                        ui.label(RichText::new(text).font(mono(13.0)).color(color));
                    });
                    row.col(|ui| {
                        ui.add_space(12.0);
                        ui.label(RichText::new(hit.format()).font(mono(13.0)).color(theme::MUTED));
                    });
                    row.col(|ui| {
                        ui.add_space(12.0);
                        let mut region = session.describe(hit.address).unwrap_or_default();
                        // "All types": which type the value matched as.
                        if all && let Some(t) = hit.layout.value_type() {
                            region = format!("{} · {region}", t.name());
                        }
                        ui.label(RichText::new(region).size(12.0).color(theme::MUTED));
                    });
                    let r = row.response();
                    if r.clicked() || (r.secondary_clicked() && !self.selected.contains(i)) {
                        clicked = Some(i);
                    }
                    if r.double_clicked() {
                        double_clicked = true;
                        add = self.selected.targets(i);
                    }
                    r.on_hover_text(t!("scan.add_hint")).context_menu(|ui| {
                        let items = [
                            (t!("scan.menu_add"), Some(keys::ENTER), ResultAction::Add),
                            (t!("list.menu_copy_address"), Some(keys::COPY), ResultAction::CopyAddress),
                            (t!("list.menu_copy_value"), None, ResultAction::CopyValue),
                            (t!("list.menu_browse"), Some(keys::BROWSE), ResultAction::Goto(Goto::Memory)),
                            (
                                t!("list.menu_disassemble"),
                                Some(keys::DISASSEMBLE),
                                ResultAction::Goto(Goto::Disassembler),
                            ),
                        ];
                        for (n, (text, key, a)) in items.into_iter().enumerate() {
                            if n == 2 || n == 3 {
                                ui.separator();
                            }
                            if menu_item(ui, text, key) {
                                action = Some((i, a));
                                ui.close();
                            }
                        }
                    });
                });
            });
        let now = ui.input(|inp| inp.time);
        if let Some(i) = clicked {
            let mods = ui.input(|inp| inp.modifiers);
            self.selected.press(i, mods, now);
            self.active = true;
        }
        if double_clicked {
            self.selected.double_clicked();
        }
        if self.selected.tick(now) {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
        }
        if let Some((i, a)) = action {
            self.active = true;
            let targets = self.selected.targets(i);
            let hits = || targets.iter().filter_map(|&j| results.get(j));
            match a {
                ResultAction::Add => add = targets.clone(),
                ResultAction::CopyAddress => {
                    ui.ctx().copy_text(hits().map(|h| format!("{:X}", h.address)).collect::<Vec<_>>().join("\n"));
                    toast::copied(ui.ctx(), targets.len());
                }
                ResultAction::CopyValue => {
                    let values = hits().map(|h| {
                        session.read_vec(h.address, h.previous.len()).map_or("??".into(), |b| h.layout.format(&b))
                    });
                    ui.ctx().copy_text(values.collect::<Vec<_>>().join("\n"));
                    toast::copied(ui.ctx(), targets.len());
                }
                ResultAction::Goto(to) => {
                    if let Some(h) = results.get(i) {
                        list.goto = Some(to(h.address));
                    }
                }
            }
        }
        for i in add {
            if let Some(hit) = results.get(i) {
                let address = format!("{:X}", hit.address);
                let len = hit.previous.len();
                let ty = match hit.layout {
                    HitLayout::Value(t) => EntryType::Value(*t),
                    HitLayout::Custom(c) => EntryType::Custom(c.clone()),
                    HitLayout::Text { utf16 } => {
                        EntryType::Text { utf16: *utf16, len: if *utf16 { len / 2 } else { len } }
                    }
                    HitLayout::Bytes | HitLayout::Binary { .. } | HitLayout::Group(_) => EntryType::Bytes(len),
                };
                match ty {
                    EntryType::Value(_) | EntryType::Custom(_) => list.add(address, ty),
                    // Text and bytes are described by what was found.
                    _ => {
                        list.add_described(format!("{}: {}", scan_type_label(results.ty()), hit.format()), address, ty)
                    }
                }
            }
        }
    }
}

/// What a result row's context menu or a shortcut does.
#[derive(Clone, Copy)]
enum ResultAction {
    Add,
    CopyAddress,
    CopyValue,
    Goto(fn(u64) -> Goto),
}

fn field_label(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).font(medium(12.0)).color(theme::MUTED));
}

/// A value field; returns whether Enter was pressed in it, and its response.
fn value_edit(ui: &mut egui::Ui, text: &mut String, width: f32) -> (bool, egui::Response) {
    let r =
        ui.add(egui::TextEdit::singleline(text).font(mono(13.0)).desired_width(width).margin(Margin::symmetric(10, 8)));
    (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)), r)
}

pub fn progress_bar(ui: &mut egui::Ui, fraction: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 4.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 2.0, theme::RAISED);
    let mut done = rect;
    done.set_width(rect.width() * fraction.clamp(0.0, 1.0));
    p.rect_filled(done, 2.0, theme::ACCENT);
}

pub fn type_label(ty: ValueType) -> String {
    match ty.size() {
        1 => t!("scan.type_bytes1", name = ty.name()),
        n => t!("scan.type_bytes", n = n, name = ty.name()),
    }
    .into_owned()
}

/// How a scan type is called in the type list.
pub fn scan_type_label(ty: &ScanType) -> String {
    match ty {
        ScanType::Value(v) => type_label(*v),
        ScanType::All => t!("scan.type_all").into_owned(),
        ScanType::Text { utf16: false, .. } => t!("scan.type_text").into_owned(),
        ScanType::Text { utf16: true, .. } => t!("scan.type_utf16").into_owned(),
        ScanType::Bytes => t!("scan.type_aob").into_owned(),
        ScanType::Binary => t!("scan.type_binary").into_owned(),
        ScanType::Group => t!("scan.type_group").into_owned(),
        ScanType::Custom(c) => t!("scan.type_custom", name = c.name).into_owned(),
    }
}

/// Same type, ignoring settings that may change between scans (the case of a text search).
fn same_kind(a: &ScanType, b: &ScanType) -> bool {
    match (a, b) {
        (ScanType::Text { utf16: x, .. }, ScanType::Text { utf16: y, .. }) => x == y,
        (ScanType::Custom(x), ScanType::Custom(y)) => x.name == y.name,
        _ => a == b,
    }
}

/// Whether a type can be compared this way.
fn supports(ty: &ScanType, c: Compare) -> bool {
    match ty {
        ScanType::All => c != Compare::Unknown,
        t if t.is_numeric() => true,
        _ => matches!(c, Compare::Exact | Compare::Changed | Compare::Unchanged),
    }
}

/// Whether typed values of this type are floats, which match after rounding.
fn rounds(ty: &ScanType) -> bool {
    match ty {
        ScanType::Value(t) => t.is_float(),
        ScanType::All | ScanType::Custom(_) => true,
        _ => false,
    }
}

fn rounding_label(r: Rounding) -> String {
    match r {
        Rounding::Rounded => t!("scan.round_rounded"),
        Rounding::Extreme => t!("scan.round_extreme"),
        Rounding::Truncated => t!("scan.round_truncated"),
    }
    .into_owned()
}

/// What to type for types whose values aren't plain numbers.
fn value_hint(ty: &ScanType) -> Option<String> {
    Some(
        match ty {
            ScanType::All => t!("scan.hint_all"),
            ScanType::Bytes => t!("scan.hint_aob"),
            ScanType::Binary => t!("scan.hint_binary"),
            ScanType::Group => t!("scan.hint_group"),
            _ => return None,
        }
        .into_owned(),
    )
}

fn compare_label(c: Compare) -> String {
    match c {
        Compare::Exact => t!("scan.cmp_exact"),
        Compare::NotEqual => t!("scan.cmp_not_equal"),
        Compare::IncreasedBy => t!("scan.cmp_increased_by"),
        Compare::DecreasedBy => t!("scan.cmp_decreased_by"),
        Compare::Bigger => t!("scan.cmp_bigger"),
        Compare::Smaller => t!("scan.cmp_smaller"),
        Compare::Between => t!("scan.cmp_between"),
        Compare::Unknown => t!("scan.cmp_unknown"),
        Compare::Changed => t!("scan.cmp_changed"),
        Compare::Unchanged => t!("scan.cmp_unchanged"),
        Compare::Increased => t!("scan.cmp_increased"),
        Compare::Decreased => t!("scan.cmp_decreased"),
    }
    .into_owned()
}

/// `1234567` → `1,234,567`.
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn format_bytes(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} GB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{:.0} MB", n as f64 / (1u64 << 20) as f64),
        n => format!("{} KB", n.div_ceil(1024)),
    }
}

/// A scan error in the user's language.
pub fn scan_error(e: &ScanError) -> String {
    match e {
        ScanError::BadValue(ty, value) => t!("scan.err_bad_value", value = value, ty = ty),
        ScanError::NeedsPrevious => t!("scan.needs_previous"),
        ScanError::UnknownNotFirst => t!("scan.err_unknown_not_first"),
        ScanError::TypeChanged(ty) => t!("scan.err_type_changed", ty = ty),
        ScanError::Unsupported(..) => t!("scan.err_unsupported"),
        ScanError::BadAlignment => t!("scan.err_alignment"),
        ScanError::Cancelled => t!("scan.cancel"),
        ScanError::Type(TypeError::BadGroupItem(w)) => t!("scan.err_group_item", item = w),
        ScanError::Type(TypeError::EmptyGroup) => t!("scan.err_group_empty"),
        ScanError::Type(TypeError::AnyGroup) => t!("scan.err_group_any"),
        ScanError::Type(TypeError::BadBits(w)) => t!("scan.err_bits", bits = w),
        ScanError::Type(TypeError::Pattern(PatternError::Empty)) => t!("scan.err_empty"),
        ScanError::Type(TypeError::Pattern(PatternError::BadByte(b))) => t!("scan.err_byte", byte = b),
        ScanError::Type(TypeError::Pattern(PatternError::AllWildcards)) => t!("scan.err_wildcards"),
    }
    .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn number_formatting() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1_204_311), "1,204,311");
        assert_eq!(format_bytes(3 << 30), "3.0 GB");
    }
}

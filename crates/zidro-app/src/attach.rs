//! The Attach dialog: pick a process and the memory adapter to reach it with.

use eframe::egui::{self, Align, Layout, Margin, RichText, Sense, Stroke, Vec2};
use rust_i18n::t;
use zidro_core::{MemoryAdapter, ProcessInfo};

use crate::adapters::Adapters;
use crate::theme::{self, medium, mono, semibold};

const ROW_HEIGHT: f32 = 30.0;
const PID_WIDTH: f32 = 70.0;
const NAME_WIDTH: f32 = 200.0;

/// What the user did in the dialog this frame.
pub enum Action {
    None,
    Close,
    Attach(ProcessInfo),
    Detach,
    ReloadPlugins,
    OpenPluginFolder,
}

#[derive(Default)]
pub struct AttachDialog {
    processes: Vec<ProcessInfo>,
    filter: String,
    selected: Option<u32>,
    error: Option<String>,
    loaded: bool,
}

impl AttachDialog {
    /// Reloads the process list on the next frame.
    pub fn reset(&mut self) {
        self.loaded = false;
        self.error = None;
    }

    /// Shows an error from a failed attach.
    pub fn set_error(&mut self, error: String) {
        self.error = Some(error);
    }

    fn refresh(&mut self, adapter: &dyn MemoryAdapter) {
        self.loaded = true;
        match adapter.processes() {
            Ok(mut list) => {
                list.sort_by_cached_key(|p| (p.name.to_lowercase(), p.pid));
                self.processes = list;
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn visible(&self) -> Vec<&ProcessInfo> {
        let f = self.filter.trim().to_lowercase();
        self.processes
            .iter()
            .filter(|p| f.is_empty() || p.name.to_lowercase().contains(&f) || p.pid.to_string().starts_with(&f))
            .collect()
    }

    /// `attached` is the pid of the current session, if any.
    pub fn show(&mut self, ctx: &egui::Context, adapters: &mut Adapters, attached: Option<u32>) -> Action {
        let selected = adapters.selected;
        let adapter = adapters.current().map(|e| e.adapter.clone());
        let adapter = adapter.as_deref();
        if let Some(a) = adapter
            && !self.loaded
        {
            self.refresh(a);
        }
        let mut action = Action::None;
        let modal = theme::modal(ctx, "attach", egui::Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            ui.set_width(860.0);
            ui.spacing_mut().item_spacing = Vec2::ZERO;
            section(ui, Margin::symmetric(20, 16), true, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t!("attach.title")).font(semibold(16.0)));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::close_button(ui).clicked() {
                            action = Action::Close;
                        }
                    });
                });
            });
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(540.0);
                    section(ui, Margin::symmetric(20, 16), false, |ui| match adapter {
                        Some(a) => self.process_list(ui, a, &mut action),
                        None => {
                            ui.label(RichText::new(t!("attach.no_adapter")).color(theme::MUTED));
                        }
                    });
                });
                let r = ui.min_rect();
                ui.painter().vline(r.right(), r.y_range(), Stroke::new(1.0, theme::LINE));
                ui.vertical(|ui| {
                    section(ui, Margin::symmetric(20, 16), false, |ui| adapter_list(ui, adapters, &mut action));
                });
            });
            let r = ui.min_rect();
            ui.painter().hline(r.x_range(), r.bottom(), Stroke::new(1.0, theme::LINE));
            section(ui, Margin::symmetric(20, 14), false, |ui| self.footer(ui, attached, &mut action));
        });
        if adapters.selected != selected {
            self.processes.clear();
            self.reset();
        }
        if modal.should_close() && matches!(action, Action::None) {
            action = Action::Close;
        }
        action
    }

    fn process_list(&mut self, ui: &mut egui::Ui, adapter: &dyn MemoryAdapter, action: &mut Action) {
        ui.spacing_mut().item_spacing.y = 12.0;
        ui.horizontal(|ui| {
            ui.label(RichText::new(t!("attach.process")).font(medium(12.0)).color(theme::MUTED));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::reload_button(ui).on_hover_text(t!("attach.refresh")).clicked() {
                    self.refresh(adapter);
                }
            });
        });
        let search = ui.add(
            egui::TextEdit::singleline(&mut self.filter)
                .hint_text(t!("attach.search"))
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(10, 8)),
        );
        if !self.loaded || ui.memory(|m| m.focused().is_none()) {
            search.request_focus();
        }

        let visible: Vec<ProcessInfo> = self.visible().into_iter().cloned().collect();
        // Keep a valid selection while filtering, so Enter attaches the top match.
        if !visible.iter().any(|p| Some(p.pid) == self.selected) {
            self.selected = visible.first().map(|p| p.pid);
        }
        let mut chosen = None;
        egui::Frame::new().stroke(Stroke::new(1.0, theme::LINE)).corner_radius(10).show(ui, |ui| {
            ui.spacing_mut().item_spacing = Vec2::ZERO;
            header_row(ui);
            egui::ScrollArea::vertical().max_height(400.0).min_scrolled_height(400.0).auto_shrink(false).show_rows(
                ui,
                ROW_HEIGHT,
                visible.len(),
                |ui, range| {
                    if visible.is_empty() {
                        ui.add_space(150.0);
                        ui.vertical_centered(|ui| {
                            let text = if self.processes.is_empty() {
                                t!("attach.no_processes")
                            } else {
                                t!("attach.no_match", filter = self.filter.trim())
                            };
                            ui.label(RichText::new(text).color(theme::MUTED));
                        });
                    }
                    for p in &visible[range] {
                        let r = process_row(ui, p, Some(p.pid) == self.selected);
                        if r.clicked() {
                            self.selected = Some(p.pid);
                        }
                        if r.double_clicked() {
                            chosen = Some(p.clone());
                        }
                    }
                },
            );
        });
        if ui.input(|i| i.key_pressed(egui::Key::Enter))
            && let Some(p) = visible.iter().find(|p| Some(p.pid) == self.selected)
        {
            chosen = Some(p.clone());
        }
        if let Some(p) = chosen {
            *action = Action::Attach(p);
        }
        ui.label(RichText::new(t!("attach.only_64bit")).size(12.0).color(theme::FAINT));
    }

    fn footer(&mut self, ui: &mut egui::Ui, attached: Option<u32>, action: &mut Action) {
        ui.spacing_mut().item_spacing.x = 8.0;
        ui.horizontal(|ui| {
            if let Some(e) = &self.error {
                ui.label(RichText::new(e).color(theme::ERROR));
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let target = self.processes.iter().find(|p| Some(p.pid) == self.selected);
                let label = match target {
                    Some(p) => t!("attach.attach_to", name = p.name),
                    None => t!("attach.attach"),
                };
                let button = ui.add_enabled(target.is_some(), theme::primary_button(label));
                if button.clicked()
                    && let Some(p) = target
                {
                    *action = Action::Attach(p.clone());
                }
                if ui.add(egui::Button::new(t!("attach.cancel")).min_size(Vec2::new(0.0, 36.0))).clicked() {
                    *action = Action::Close;
                }
                if attached.is_some()
                    && ui.add(egui::Button::new(t!("attach.detach")).min_size(Vec2::new(0.0, 36.0))).clicked()
                {
                    *action = Action::Detach;
                }
            });
        });
    }
}

/// A padded block of the dialog; `rule` draws the line under it.
fn section(ui: &mut egui::Ui, margin: Margin, rule: bool, add: impl FnOnce(&mut egui::Ui)) {
    let r = egui::Frame::new().inner_margin(margin).show(ui, add).response.rect;
    if rule {
        ui.painter().hline(ui.max_rect().x_range(), r.bottom(), Stroke::new(1.0, theme::LINE));
    }
}

fn header_row(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::hover());
    let p = ui.painter();
    let font = medium(12.0);
    let y = rect.center().y;
    for (x, text) in [
        (12.0, t!("attach.name")),
        (12.0 + NAME_WIDTH, t!("attach.pid")),
        (12.0 + NAME_WIDTH + PID_WIDTH, t!("attach.path")),
    ] {
        p.text(egui::pos2(rect.left() + x, y), egui::Align2::LEFT_CENTER, text, font.clone(), theme::MUTED);
    }
    p.hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, theme::LINE));
}

fn process_row(ui: &mut egui::Ui, p: &ProcessInfo, selected: bool) -> egui::Response {
    let (rect, r) = ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::click());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, theme::row_fill(ui, &r, selected));
    let y = rect.center().y;
    let at = |x: f32| egui::pos2(rect.left() + x, y);
    let name = clip(ui, &p.name, medium(13.0), NAME_WIDTH - 16.0);
    painter.text(at(12.0), egui::Align2::LEFT_CENTER, name, medium(13.0), theme::TEXT);
    painter.text(at(12.0 + NAME_WIDTH), egui::Align2::LEFT_CENTER, p.pid.to_string(), mono(12.0), theme::MUTED);
    let path = p.path.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
    let path_width = rect.width() - NAME_WIDTH - PID_WIDTH - 24.0;
    let path = clip(ui, &path, egui::FontId::proportional(12.0), path_width);
    painter.text(
        at(12.0 + NAME_WIDTH + PID_WIDTH),
        egui::Align2::LEFT_CENTER,
        path,
        egui::FontId::proportional(12.0),
        theme::MUTED,
    );
    r
}

/// Shortens `text` with "…" so it fits into `width`.
fn clip(ui: &egui::Ui, text: &str, font: egui::FontId, width: f32) -> String {
    let fits = |s: &str| ui.fonts_mut(|f| f.layout_no_wrap(s.to_owned(), font.clone(), theme::TEXT).size().x) <= width;
    if fits(text) {
        return text.to_owned();
    }
    let chars: Vec<char> = text.chars().collect();
    let (mut lo, mut hi) = (0, chars.len());
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if fits(&format!("{}…", chars[..mid].iter().collect::<String>())) { lo = mid } else { hi = mid - 1 }
    }
    format!("{}…", chars[..lo].iter().collect::<String>())
}

fn adapter_list(ui: &mut egui::Ui, adapters: &mut Adapters, action: &mut Action) {
    ui.set_width(ui.available_width());
    ui.spacing_mut().item_spacing.y = 10.0;
    ui.label(RichText::new(t!("attach.adapter")).font(medium(12.0)).color(theme::MUTED));
    let mut pick = None;
    for (i, e) in adapters.list.iter().enumerate() {
        let on = i == adapters.selected;
        let id = ui.scope_id().with(("adapter", i));
        let chosen = crate::anim::toggle(ui.ctx(), id.with("on"), on, crate::anim::NORMAL);
        let hovered = ui.ctx().read_response(id).is_some_and(|r| r.hovered());
        let lift = crate::anim::toggle(ui.ctx(), id.with("hover"), hovered && !on, crate::anim::FAST);
        let fill = crate::anim::mix(crate::anim::mix(theme::SURFACE, theme::RAISED, lift), theme::ACCENT_BG, chosen);
        let line = crate::anim::mix(crate::anim::mix(theme::LINE, theme::FAINT, lift), theme::ACCENT, chosen);
        let r = egui::Frame::new()
            .fill(fill)
            .stroke(Stroke::new(1.0, line))
            .corner_radius(10)
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&e.info.name).font(semibold(13.0)));
                    if e.path.is_some() {
                        ui.add_space(6.0);
                        ui.label(RichText::new(format!("v{}", e.info.version)).font(mono(11.0)).color(theme::MUTED));
                    }
                });
                let text = match &e.path {
                    None => t!("attach.builtin", description = e.info.description).into_owned(),
                    Some(p) => {
                        let file = p.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
                        t!("attach.plugin", description = e.info.description, file = file).into_owned()
                    }
                };
                ui.add(egui::Label::new(RichText::new(text).size(12.0).color(theme::MUTED)).wrap());
            })
            .response;
        let r = ui.interact(r.rect, id, Sense::click());
        if let Some(p) = &e.path {
            r.clone().on_hover_text(p.display().to_string());
        }
        if r.clicked() {
            pick = Some(i);
        }
    }
    if let Some(i) = pick {
        adapters.selected = i;
    }
    for (path, error) in &adapters.failed {
        let file = path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        let text = t!("attach.plugin_failed", file = file, error = error);
        ui.add(egui::Label::new(RichText::new(text).size(12.0).color(theme::ERROR)).wrap());
    }
    if adapters.list.is_empty() {
        ui.label(RichText::new(t!("attach.no_adapter")).size(12.0).color(theme::MUTED));
    }
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        if theme::small_button(ui, t!("attach.open_plugin_folder")).clicked() {
            *action = Action::OpenPluginFolder;
        }
        if theme::small_button(ui, t!("attach.reload_plugins")).clicked() {
            *action = Action::ReloadPlugins;
        }
    });
    let r = ui.available_rect_before_wrap();
    ui.painter().hline(r.x_range(), r.top(), Stroke::new(1.0, theme::LINE));
    ui.add_space(12.0);
    ui.label(RichText::new(t!("attach.adapter_hint")).size(12.0).color(theme::MUTED));
}

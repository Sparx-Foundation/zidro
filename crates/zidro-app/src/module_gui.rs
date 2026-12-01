//! The default GUI for script modules, drawn in the overlay: a menu with the
//! modules of the running script and their settings, and a list of the
//! modules that are on.

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Frame, Id, Layout, Margin, Pos2, Rect, RichText, Sense, Shadow,
    Stroke, Vec2, pos2, vec2,
};
use rust_i18n::t;
use zidro_script::overlay::{Command, ModuleInfo, Modules, SettingInfo, SettingKind, Value};

use crate::theme::{self, medium, mono, semibold};
use crate::{anim, keys};

/// What the menu remembers between frames.
#[derive(Default)]
pub struct GuiState {
    /// Index of the module whose settings are shown.
    pub selected: usize,
    pub search: String,
    /// Waiting for a key: for a module's toggle key (`setting: None`) or a key setting.
    pub capture: Option<Capture>,
    /// Keys and buttons that went down this frame, for binding.
    pub pressed: Vec<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Capture {
    pub module: usize,
    pub setting: Option<String>,
}

const MENU_SIZE: Vec2 = vec2(780.0, 560.0);
const LIST_WIDTH: f32 = 220.0;

/// The menu. Changes go into `out` and are applied to `modules` right away,
/// so the menu doesn't wait for the script to show them.
pub fn menu(
    ctx: &egui::Context,
    script: &str,
    menu_key: &str,
    modules: &mut Modules,
    state: &mut GuiState,
    out: &mut Vec<Command>,
) {
    let screen = ctx.content_rect();
    let size = MENU_SIZE.min(screen.size() - Vec2::splat(32.0)).max(vec2(320.0, 240.0));
    let t = anim::appear(ctx, Id::unique("module-menu-appear"), 0.16);
    egui::Area::new(Id::unique("module-menu"))
        .order(egui::Order::Foreground)
        .anchor(Align2::CENTER_CENTER, vec2(0.0, 8.0 * (1.0 - t)))
        .show(ctx, |ui| {
            ui.set_opacity(t);
            Frame::new()
                .fill(theme::SURFACE)
                .stroke(Stroke::new(1.0, theme::LINE))
                .corner_radius(14)
                .shadow(Shadow { offset: [0, 18], blur: 48, spread: 0, color: Color32::from_black_alpha(140) })
                .show(ui, |ui| {
                    ui.set_min_size(size);
                    ui.set_max_size(size);
                    ui.spacing_mut().item_spacing = Vec2::ZERO;
                    header(ui, script, menu_key, state);
                    divider(ui);
                    let footer_height = 32.0;
                    let body = ui.available_size() - vec2(0.0, footer_height);
                    ui.allocate_ui_with_layout(body, Layout::left_to_right(Align::Min), |ui| {
                        module_list(ui, modules, state);
                        let line = ui.available_rect_before_wrap();
                        ui.painter().vline(line.left(), line.y_range(), Stroke::new(1.0, theme::LINE));
                        details(ui, modules, state, out);
                    });
                    footer(ui, menu_key, modules);
                });
        });
}

fn divider(ui: &mut egui::Ui) {
    let r = ui.available_rect_before_wrap();
    ui.painter().hline(r.x_range(), r.top(), Stroke::new(1.0, theme::LINE));
}

fn header(ui: &mut egui::Ui, script: &str, menu_key: &str, state: &mut GuiState) {
    Frame::new().inner_margin(Margin::symmetric(18, 12)).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
            crate::app::paint_mark(ui.painter(), rect, theme::ACCENT);
            ui.label(RichText::new(t!("modules.title")).font(semibold(15.0)));
            ui.label(RichText::new(script).size(12.0).color(theme::MUTED));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                key_chip(ui, menu_key, false);
                if crate::overlay::MENU_TAKES_TEXT {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.search)
                            .hint_text(t!("modules.search"))
                            .desired_width(200.0)
                            .margin(Margin::symmetric(10, 6)),
                    );
                }
            });
        });
    });
}

fn footer(ui: &mut egui::Ui, menu_key: &str, modules: &Modules) {
    let r = ui.available_rect_before_wrap();
    ui.painter().rect_filled(r, CornerRadius { nw: 0, ne: 0, sw: 14, se: 14 }, theme::PANEL);
    divider(ui);
    Frame::new().inner_margin(Margin::symmetric(16, 8)).show(ui, |ui| {
        ui.horizontal(|ui| {
            let hint = t!("modules.footer_hint", key = keys::display(menu_key));
            ui.label(RichText::new(hint).font(mono(11.0)).color(theme::FAINT));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let shown: Vec<_> = modules.modules.iter().filter(|m| !m.hidden).collect();
                let on = shown.iter().filter(|m| m.enabled).count();
                let text = t!("modules.active_count", on = on, total = shown.len());
                ui.label(RichText::new(text).font(mono(11.0)).color(theme::FAINT));
            });
        });
    });
}

/// Categories in the order their first module was registered.
fn categories(modules: &Modules) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for m in modules.modules.iter().filter(|m| !m.hidden) {
        if !out.contains(&m.category.as_str()) {
            out.push(&m.category);
        }
    }
    out
}

fn matches(m: &ModuleInfo, search: &str) -> bool {
    let s = search.trim().to_lowercase();
    s.is_empty() || m.name.to_lowercase().contains(&s) || m.category.to_lowercase().contains(&s)
}

fn module_list(ui: &mut egui::Ui, modules: &Modules, state: &mut GuiState) {
    let height = ui.available_height();
    let rect = Rect::from_min_size(ui.cursor().min, vec2(LIST_WIDTH, height));
    ui.painter().rect_filled(rect, CornerRadius::ZERO, theme::PANEL);
    ui.allocate_ui_with_layout(vec2(LIST_WIDTH, height), Layout::top_down(Align::Min), |ui| {
        ui.set_min_size(vec2(LIST_WIDTH, height));
        egui::ScrollArea::vertical().id_salt("module-list").show(ui, |ui| {
            Frame::new().inner_margin(Margin::same(12)).show(ui, |ui| {
                ui.set_width(LIST_WIDTH - 24.0);
                ui.spacing_mut().item_spacing.y = 2.0;
                if modules.modules.iter().all(|m| m.hidden) {
                    ui.label(RichText::new(t!("modules.none")).color(theme::MUTED));
                }
                for (n, cat) in categories(modules).into_iter().enumerate() {
                    let items: Vec<_> = modules
                        .modules
                        .iter()
                        .enumerate()
                        .filter(|(_, m)| !m.hidden && m.category == cat && matches(m, &state.search))
                        .collect();
                    if items.is_empty() {
                        continue;
                    }
                    ui.add_space(if n == 0 { 2.0 } else { 14.0 });
                    ui.label(RichText::new(cat).font(semibold(12.0)).color(theme::MUTED));
                    ui.add_space(6.0);
                    for (i, m) in items {
                        if module_row(ui, m, state.selected == i).clicked() {
                            state.selected = i;
                        }
                    }
                }
            });
        });
    });
}

fn module_row(ui: &mut egui::Ui, m: &ModuleInfo, selected: bool) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 32.0), Sense::click());
    let p = ui.painter();
    p.rect_filled(rect, 8.0, theme::row_fill(ui, &response, selected));
    let t = anim::toggle(ui.ctx(), response.id.with("on"), m.enabled, anim::FAST);
    p.circle_filled(pos2(rect.left() + 14.0, rect.center().y), 3.5, anim::mix(theme::FAINT, theme::OK, t));
    p.text(
        pos2(rect.left() + 27.0, rect.center().y),
        Align2::LEFT_CENTER,
        &m.name,
        FontId::proportional(13.0),
        theme::TEXT,
    );
    if let Some(k) = &m.key {
        p.text(
            pos2(rect.right() - 10.0, rect.center().y),
            Align2::RIGHT_CENTER,
            keys::display(k),
            mono(11.0),
            theme::FAINT,
        );
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn details(ui: &mut egui::Ui, modules: &mut Modules, state: &mut GuiState, out: &mut Vec<Command>) {
    let visible: Vec<usize> = (0..modules.modules.len()).filter(|&i| !modules.modules[i].hidden).collect();
    if !visible.contains(&state.selected) {
        state.selected = visible.first().copied().unwrap_or(0);
    }
    let index = state.selected;
    let Some(m) = modules.modules.get_mut(index).filter(|m| !m.hidden) else { return };
    let size = ui.available_size();
    ui.allocate_ui_with_layout(size, Layout::top_down(Align::Min), |ui| {
        ui.set_min_size(size);
        egui::ScrollArea::vertical().id_salt(("module-settings", index)).show(ui, |ui| {
            Frame::new().inner_margin(Margin::symmetric(22, 18)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing = vec2(10.0, 16.0);
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(RichText::new(&m.name).font(semibold(15.0)));
                        if !m.description.is_empty() {
                            ui.label(RichText::new(&m.description).size(12.0).color(theme::MUTED));
                        }
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if toggle(ui, &mut m.enabled).changed() {
                            out.push(Command::Enable { module: index, enabled: m.enabled });
                        }
                    });
                });
                divider(ui);
                row(ui, &t!("modules.toggle_key"), "", |ui| {
                    let target = Capture { module: index, setting: None };
                    if let Some(k) = key_button(ui, m.key.as_deref(), &target, &mut state.capture, &state.pressed) {
                        m.key = k.clone();
                        out.push(Command::Bind { module: index, key: k });
                    }
                });
                for s in m.settings.iter_mut().filter(|s| s.visible) {
                    setting(ui, index, s, state, out);
                }
            });
        });
    });
}

/// A label on the left, the control on the right.
fn row(ui: &mut egui::Ui, label: &str, description: &str, add: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal(|ui| {
        ui.set_min_height(30.0);
        let l = ui.label(label);
        if !description.is_empty() {
            l.on_hover_text(description);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), add);
    });
}

fn setting(ui: &mut egui::Ui, module: usize, s: &mut SettingInfo, state: &mut GuiState, out: &mut Vec<Command>) {
    let key = s.key.clone();
    let set = |out: &mut Vec<Command>, value: Value| out.push(Command::Set { module, key: key.clone(), value });
    match &mut s.kind {
        SettingKind::Toggle { value } => row(ui, &s.label, &s.description, |ui| {
            if toggle(ui, value).changed() {
                set(out, Value::Bool(*value));
            }
        }),
        SettingKind::Slider { value, min, max, step, unit } => {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                value_line(ui, &s.label, &s.description, &format!("{}{}", number(*value, *step), unit_suffix(unit)));
                if slider(ui, value, *min, *max, *step).changed() {
                    set(out, Value::Number(*value));
                }
            });
        }
        SettingKind::Range { value, min, max, step, unit } => {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                let text = format!("{} – {}{}", number(value[0], *step), number(value[1], *step), unit_suffix(unit));
                value_line(ui, &s.label, &s.description, &text);
                if range_slider(ui, value, *min, *max, *step).changed() {
                    set(out, Value::Range(value[0], value[1]));
                }
            });
        }
        SettingKind::Select { value, options } => row(ui, &s.label, &s.description, |ui| {
            let short = options.len() <= 3 && options.iter().map(|o| o.chars().count()).sum::<usize>() <= 18;
            let mut chosen = options.iter().position(|o| o == value).unwrap_or(0);
            let before = chosen;
            if short {
                let opts: Vec<_> = options.iter().cloned().enumerate().collect();
                ui.allocate_ui(vec2(220.0, 30.0), |ui| {
                    ui.set_width(220.0);
                    theme::segmented(ui, &format!("{module}-{key}"), &mut chosen, &opts);
                });
            } else {
                egui::ComboBox::from_id_salt(("module-select", module, &key))
                    .selected_text(value.as_str())
                    .width(220.0)
                    .show_ui(ui, |ui| {
                        for (i, o) in options.iter().enumerate() {
                            ui.selectable_value(&mut chosen, i, o);
                        }
                    });
            }
            if chosen != before {
                *value = options[chosen].clone();
                set(out, Value::Text(value.clone()));
            }
        }),
        SettingKind::Color { value } => row(ui, &s.label, &s.description, |ui| {
            let hex = zidro_script::overlay::format_color(*value);
            ui.add_sized(vec2(78.0, 22.0), egui::Label::new(RichText::new(hex).font(mono(12.0))));
            ui.spacing_mut().interact_size = vec2(24.0, 22.0);
            let mut c = Color32::from_rgba_unmultiplied(value[0], value[1], value[2], value[3]);
            if ui.color_edit_button_srgba(&mut c).changed() {
                *value = c.to_srgba_unmultiplied();
                set(out, Value::Color(*value));
            }
        }),
        SettingKind::Key { value } => row(ui, &s.label, &s.description, |ui| {
            let target = Capture { module, setting: Some(key.clone()) };
            if let Some(k) = key_button(ui, value.as_deref(), &target, &mut state.capture, &state.pressed) {
                *value = k.clone();
                set(out, Value::Key(k));
            }
        }),
        SettingKind::Button => {
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let b = theme::small_button(ui, &s.label);
                    let b = if s.description.is_empty() { b } else { b.on_hover_text(&s.description) };
                    if b.clicked() {
                        out.push(Command::Press { module, key: key.clone() });
                    }
                });
            });
        }
        SettingKind::Text { value } => row(ui, &s.label, &s.description, |ui| {
            let r = ui.add(egui::TextEdit::singleline(value).desired_width(220.0).margin(Margin::symmetric(10, 6)));
            if r.changed() {
                set(out, Value::Text(value.clone()));
            }
        }),
    }
}

fn unit_suffix(unit: &str) -> String {
    if unit.is_empty() { String::new() } else { format!(" {unit}") }
}

/// A number with as many decimals as `step` has.
pub fn number(v: f64, step: f64) -> String {
    let decimals = if step >= 1.0 || step <= 0.0 { 0 } else { (-step.log10()).ceil().clamp(0.0, 4.0) as usize };
    format!("{v:.decimals$}")
}

fn value_line(ui: &mut egui::Ui, label: &str, description: &str, value: &str) {
    let width = ui.available_width();
    ui.allocate_ui_with_layout(vec2(width, 18.0), Layout::left_to_right(Align::Center), |ui| {
        ui.set_height(18.0);
        let l = ui.label(label);
        if !description.is_empty() {
            l.on_hover_text(description);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(value).font(mono(12.0)));
        });
    });
}

/// An on/off switch.
pub fn toggle(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let (rect, mut response) = ui.allocate_exact_size(vec2(30.0, 17.0), Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, ui.is_enabled(), *on, ""));
    let t = anim::toggle(ui.ctx(), response.id.with("on"), *on, anim::FAST);
    let p = ui.painter();
    let hover = theme::hover(ui, &response);
    p.rect_filled(rect, 8.5, anim::mix(anim::mix(theme::LINE, theme::FAINT, hover * 0.5), theme::ACCENT, t));
    let x = egui::lerp(rect.left() + 8.5..=rect.right() - 8.5, t);
    p.circle_filled(pos2(x, rect.center().y), 6.5, anim::mix(theme::MUTED, theme::ON_ACCENT, t));
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn snap(v: f64, min: f64, max: f64, step: f64) -> f64 {
    let v = if step > 0.0 { min + ((v - min) / step).round() * step } else { v };
    // Round away float noise such as 1.5000000000000002.
    let v = (v * 1e9).round() / 1e9;
    v.clamp(min, max)
}

const KNOB: f32 = 6.5;

fn track(ui: &egui::Ui, rect: Rect, from: f32, to: f32) {
    let p = ui.painter();
    let y = rect.center().y;
    let bar = |a: f32, b: f32| Rect::from_min_max(pos2(a, y - 2.0), pos2(b, y + 2.0));
    p.rect_filled(bar(rect.left(), rect.right()), 2.0, theme::LINE);
    p.rect_filled(bar(from, to), 2.0, theme::ACCENT);
}

fn knob(ui: &egui::Ui, at: Pos2, active: bool) {
    let p = ui.painter();
    p.circle_filled(at, KNOB + if active { 1.0 } else { 0.0 }, theme::ACCENT);
    p.circle_stroke(at, KNOB + 1.0, Stroke::new(2.0, theme::SURFACE));
}

fn slider_rect(ui: &mut egui::Ui) -> (Rect, egui::Response) {
    ui.allocate_exact_size(vec2(ui.available_width(), 18.0), Sense::click_and_drag())
}

fn value_at(rect: Rect, x: f32, min: f64, max: f64, step: f64) -> f64 {
    let left = rect.left() + KNOB;
    let width = (rect.width() - 2.0 * KNOB).max(1.0);
    let f = ((x - left) / width).clamp(0.0, 1.0) as f64;
    snap(min + f * (max - min), min, max, step)
}

fn x_of(rect: Rect, v: f64, min: f64, max: f64) -> f32 {
    let f = ((v - min) / (max - min)).clamp(0.0, 1.0) as f32;
    rect.left() + KNOB + f * (rect.width() - 2.0 * KNOB)
}

/// A slider over the full width.
pub fn slider(ui: &mut egui::Ui, value: &mut f64, min: f64, max: f64, step: f64) -> egui::Response {
    let (rect, mut response) = slider_rect(ui);
    if let Some(p) = response.interact_pointer_pos() {
        let v = value_at(rect, p.x, min, max, step);
        if v != *value {
            *value = v;
            response.mark_changed();
        }
    }
    let x = x_of(rect, *value, min, max);
    track(ui, rect, rect.left(), x);
    knob(ui, pos2(x, rect.center().y), response.dragged() || response.hovered());
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A slider with two knobs, for a range.
pub fn range_slider(ui: &mut egui::Ui, value: &mut [f64; 2], min: f64, max: f64, step: f64) -> egui::Response {
    let (rect, mut response) = slider_rect(ui);
    let id = response.id.with("knob");
    if let Some(p) = response.interact_pointer_pos() {
        let v = value_at(rect, p.x, min, max, step);
        // The knob nearest to where the drag started moves.
        let k = if response.drag_started() || response.clicked() || ui.data(|d| d.get_temp::<usize>(id)).is_none() {
            let k = usize::from((v - value[0]).abs() > (v - value[1]).abs());
            ui.data_mut(|d| d.insert_temp(id, k));
            k
        } else {
            ui.data(|d| d.get_temp::<usize>(id)).unwrap_or(0)
        };
        let v = if k == 0 { v.min(value[1]) } else { v.max(value[0]) };
        if v != value[k] {
            value[k] = v;
            response.mark_changed();
        }
    } else {
        ui.data_mut(|d| d.remove::<usize>(id));
    }
    let (a, b) = (x_of(rect, value[0], min, max), x_of(rect, value[1], min, max));
    track(ui, rect, a, b);
    let active = response.dragged() || response.hovered();
    knob(ui, pos2(a, rect.center().y), active);
    knob(ui, pos2(b, rect.center().y), active);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A key name in a small bordered box.
fn key_chip(ui: &mut egui::Ui, key: &str, listening: bool) -> egui::Response {
    let text = if listening { t!("modules.press_key").into_owned() } else { keys::display(key) };
    let color = if listening { theme::ACCENT } else { theme::TEXT };
    let galley = ui.painter().layout_no_wrap(text, mono(12.0), color);
    let size = vec2((galley.size().x + 18.0).max(34.0), 26.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let hover = theme::hover(ui, &response);
    let (fill, stroke) = if listening {
        (theme::ACCENT_BG, theme::ACCENT)
    } else {
        (theme::RAISED, anim::mix(theme::LINE, theme::FAINT, hover))
    };
    let p = ui.painter();
    p.rect(rect, 6.0, fill, Stroke::new(1.0, stroke), egui::StrokeKind::Inside);
    p.galley(rect.center() - galley.size() / 2.0, galley, color);
    response
}

/// A key binding: click, then press a key; Escape removes the binding.
/// Returns the new binding once one is chosen.
fn key_button(
    ui: &mut egui::Ui,
    key: Option<&str>,
    target: &Capture,
    capture: &mut Option<Capture>,
    pressed: &[String],
) -> Option<Option<String>> {
    let listening = capture.as_ref() == Some(target);
    let none = t!("modules.no_key");
    let r = key_chip(ui, key.unwrap_or(&none), listening).on_hover_cursor(egui::CursorIcon::PointingHand);
    if r.clicked() {
        *capture = if listening { None } else { Some(target.clone()) };
        return None;
    }
    if !listening {
        return None;
    }
    match pressed.first().map(String::as_str) {
        Some("Escape") => {
            *capture = None;
            Some(None)
        }
        Some(k) => {
            *capture = None;
            Some(Some(k.to_owned()))
        }
        None => None,
    }
}

/// The modules that are on, in the top right corner.
pub fn active_list(ctx: &egui::Context, modules: &Modules) {
    let painter = ctx.layer_painter(egui::LayerId::new(egui::Order::Middle, Id::unique("module-hud")));
    let screen = ctx.content_rect();
    let mut y = screen.top() + 14.0;
    for m in modules.modules.iter().filter(|m| m.enabled && !m.hidden) {
        let galley = painter.layout_no_wrap(m.name.clone(), medium(13.0), theme::TEXT);
        let right = screen.right() - 14.0;
        let rect = Rect::from_min_max(pos2(right - galley.size().x - 23.0, y), pos2(right, y + 24.0));
        painter.rect_filled(rect, CornerRadius::same(4), Color32::from_rgba_unmultiplied(17, 19, 24, 190));
        painter.rect_filled(
            Rect::from_min_max(pos2(rect.right() - 3.0, rect.top()), rect.max),
            CornerRadius { nw: 0, sw: 0, ne: 4, se: 4 },
            theme::ACCENT,
        );
        painter.galley(pos2(rect.left() + 10.0, rect.center().y - galley.size().y / 2.0), galley, theme::TEXT);
        y += 26.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_follow_the_step() {
        assert_eq!(number(1.5, 0.5), "1.5");
        assert_eq!(number(150.0, 1.0), "150");
        assert_eq!(number(0.123, 0.01), "0.12");
        assert_eq!(snap(1.26, 1.0, 5.0, 0.5), 1.5);
        assert_eq!(snap(9.0, 1.0, 5.0, 0.5), 5.0);
        assert_eq!(snap(0.30000000000000004, 0.0, 1.0, 0.1), 0.3);
    }
}

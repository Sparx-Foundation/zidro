//! Colors, fonts and widget styling from the UI designs.

use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame, Margin, Rect, Role, Sense,
    Stroke, TextStyle, Vec2, WidgetInfo, pos2,
};

use crate::anim;

pub const BG: Color32 = Color32::from_rgb(0x11, 0x13, 0x18);
pub const PANEL: Color32 = Color32::from_rgb(0x15, 0x18, 0x1e);
pub const SURFACE: Color32 = Color32::from_rgb(0x18, 0x1b, 0x22);
pub const RAISED: Color32 = Color32::from_rgb(0x1f, 0x23, 0x2c);
pub const LINE: Color32 = Color32::from_rgb(0x2b, 0x30, 0x3b);
pub const TEXT: Color32 = Color32::from_rgb(0xe7, 0xe9, 0xee);
pub const MUTED: Color32 = Color32::from_rgb(0x9a, 0xa3, 0xb2);
pub const FAINT: Color32 = Color32::from_rgb(0x5c, 0x64, 0x73);
pub const ACCENT: Color32 = Color32::from_rgb(0x7e, 0xa6, 0xff);
pub const ACCENT_BG: Color32 = Color32::from_rgb(0x1e, 0x26, 0x40);
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(0x9a, 0xba, 0xff);
pub const ACCENT_PRESSED: Color32 = Color32::from_rgb(0x6b, 0x93, 0xec);
pub const ON_ACCENT: Color32 = Color32::from_rgb(0x0d, 0x12, 0x20);
/// The chosen option of a segmented control.
pub const SELECTED: Color32 = Color32::from_rgb(0x2a, 0x33, 0x50);
pub const WARM: Color32 = Color32::from_rgb(0xf2, 0xa6, 0x5a);
pub const OK: Color32 = Color32::from_rgb(0x5f, 0xd3, 0x8d);
pub const ERROR: Color32 = Color32::from_rgb(0xff, 0x7b, 0x72);

pub const HEADER_HEIGHT: f32 = 48.0;
pub const STATUS_HEIGHT: f32 = 26.0;

const MEDIUM: &str = "medium";
const SEMIBOLD: &str = "semibold";

/// egui has no font weights, so each weight of IBM Plex Sans is its own family.
pub fn medium(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(MEDIUM.into()))
}

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(SEMIBOLD.into()))
}

pub fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}

pub fn install(ctx: &egui::Context) {
    install_fonts(ctx);
    // Zidro has one dark look; don't follow a light system theme.
    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.set_visuals_of(egui::Theme::Dark, visuals());
    anim::set_reduced(ctx, anim::reduced_from_env());
    ctx.global_style_mut(|s| {
        s.spacing.item_spacing = Vec2::new(8.0, 8.0);
        s.spacing.button_padding = Vec2::new(14.0, 8.0);
        s.spacing.interact_size.y = 34.0;
        // Popups size themselves within this on their first frame; the default (400 high) cuts long lists.
        s.spacing.default_area_size.y = 760.0;
        s.text_styles.insert(TextStyle::Body, FontId::proportional(13.0));
        s.text_styles.insert(TextStyle::Button, medium(13.0));
        s.text_styles.insert(TextStyle::Monospace, mono(13.0));
        s.text_styles.insert(TextStyle::Heading, semibold(15.0));
        s.text_styles.insert(TextStyle::Small, FontId::proportional(12.0));
    });
}

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    for (name, data) in [
        ("plex", &include_bytes!("../assets/fonts/IBMPlexSans-Regular.ttf")[..]),
        ("plex-medium", &include_bytes!("../assets/fonts/IBMPlexSans-Medium.ttf")[..]),
        ("plex-semibold", &include_bytes!("../assets/fonts/IBMPlexSans-SemiBold.ttf")[..]),
        ("jetbrains-mono", &include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf")[..]),
    ] {
        fonts.font_data.insert(name.into(), Arc::new(FontData::from_static(data)));
    }
    // Keep egui's default fonts behind ours as fallback for symbols and emoji.
    let fallback = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let with_fallback = |first: &str| [vec![first.to_owned()], fallback.clone()].concat();
    fonts.families.insert(FontFamily::Proportional, with_fallback("plex"));
    fonts.families.insert(FontFamily::Name(MEDIUM.into()), with_fallback("plex-medium"));
    fonts.families.insert(FontFamily::Name(SEMIBOLD.into()), with_fallback("plex-semibold"));
    fonts
        .families
        .get_mut(&FontFamily::Monospace)
        .expect("egui always defines Monospace")
        .insert(0, "jetbrains-mono".into());
    ctx.set_fonts(fonts);
}

fn visuals() -> egui::Visuals {
    let mut v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = SURFACE;
    v.window_stroke = Stroke::new(1.0, LINE);
    v.window_corner_radius = CornerRadius::same(14);
    v.extreme_bg_color = BG;
    v.faint_bg_color = PANEL;
    v.override_text_color = Some(TEXT);
    v.selection.bg_fill = ACCENT_BG;
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    v.hyperlink_color = ACCENT;
    let radius = CornerRadius::same(8);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
    v.widgets.noninteractive.corner_radius = radius;
    for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
        w.corner_radius = radius;
        w.fg_stroke = Stroke::new(1.0, TEXT);
    }
    v.widgets.inactive.bg_fill = RAISED;
    v.widgets.inactive.weak_bg_fill = RAISED;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, LINE);
    v.widgets.hovered.bg_fill = LINE;
    v.widgets.hovered.weak_bg_fill = LINE;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, FAINT);
    v.widgets.hovered.expansion = 0.0;
    // Pressed: a step darker than resting, so a click is felt.
    v.widgets.active.bg_fill = SURFACE;
    v.widgets.active.weak_bg_fill = SURFACE;
    v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    v.widgets.active.expansion = 0.0;
    v.widgets.open.bg_fill = RAISED;
    v.widgets.open.weak_bg_fill = RAISED;
    v.widgets.open.bg_stroke = Stroke::new(1.0, FAINT);
    v.menu_corner_radius = CornerRadius::same(10);
    v
}

pub fn panel(fill: Color32) -> Frame {
    Frame::new().fill(fill)
}

/// The bordered pill used for the process, adapter and command palette in the
/// header: 30 px high. Contents follow the parent's direction, so in a
/// right-to-left layout add them last to first.
pub fn chip(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) -> egui::Response {
    let dir = ui.layout().main_dir();
    Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(8)
        .inner_margin(Margin::symmetric(12, 0))
        .show(ui, |ui| {
            ui.allocate_ui_with_layout(
                Vec2::new(0.0, 28.0),
                egui::Layout::from_main_dir_and_cross_align(dir, egui::Align::Center),
                |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.set_height(28.0);
                    add(ui);
                },
            );
        })
        .response
}

/// A [`chip`] that can be clicked: its border lights up under the pointer.
pub fn chip_button(ui: &mut egui::Ui, id_salt: &str, add: impl FnOnce(&mut egui::Ui)) -> egui::Response {
    let rect = chip(ui, add).rect;
    let response = ui.interact(rect, ui.scope_id().with(id_salt), Sense::click());
    let t = hover(ui, &response);
    if t > 0.0 {
        let stroke = Stroke::new(1.0, anim::mix(LINE, ACCENT, t * 0.8));
        ui.painter().rect_stroke(rect, 8.0, stroke, egui::StrokeKind::Inside);
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// 0 → 1 while the pointer is over `response`, eased.
pub fn hover(ui: &egui::Ui, response: &egui::Response) -> f32 {
    anim::toggle(ui.ctx(), response.id.with("hover"), response.hovered(), anim::FAST)
}

/// The background of a row in a hand-painted list: eases in under the
/// pointer. Selection is immediate, since rows of a scrolled list trade places.
pub fn row_fill(ui: &egui::Ui, response: &egui::Response, selected: bool) -> Color32 {
    if selected { ACCENT_BG } else { anim::mix(Color32::TRANSPARENT, RAISED, hover(ui, response)) }
}

/// The fill of a square icon button.
fn icon_button_fill(ui: &egui::Ui, response: &egui::Response) -> Color32 {
    if response.is_pointer_button_down_on() { SURFACE } else { anim::mix(RAISED, LINE, hover(ui, response)) }
}

/// A "settings" icon (three sliders), painted because the bundled fonts have no gear glyph.
pub fn settings_icon(ui: &mut egui::Ui) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(28.0), egui::Sense::click());
    let t = hover(ui, &response);
    let color = anim::mix(MUTED, TEXT, t);
    let p = ui.painter();
    if t > 0.0 {
        p.rect_filled(rect, 7.0, anim::mix(Color32::TRANSPARENT, RAISED, t));
    }
    for (k, knob) in [(0, 0.65), (1, 0.3), (2, 0.55)] {
        let y = rect.top() + 9.0 + k as f32 * 5.0;
        let (x0, x1) = (rect.left() + 7.0, rect.right() - 7.0);
        p.hline(x0..=x1, y, Stroke::new(1.4, color));
        p.circle_filled(egui::pos2(x0 + (x1 - x0) * knob, y), 2.2, color);
    }
    response
}

/// A square "close" button with a painted cross.
pub fn close_button(ui: &mut egui::Ui) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(30.0), egui::Sense::click());
    let p = ui.painter();
    p.rect(rect, 8.0, icon_button_fill(ui, &response), Stroke::new(1.0, LINE), egui::StrokeKind::Inside);
    let stroke = Stroke::new(1.6, TEXT);
    let c = rect.center();
    p.line_segment([c + Vec2::new(-4.0, -4.0), c + Vec2::new(4.0, 4.0)], stroke);
    p.line_segment([c + Vec2::new(4.0, -4.0), c + Vec2::new(-4.0, 4.0)], stroke);
    response
}

/// A small square button with a circular "reload" arrow.
pub fn reload_button(ui: &mut egui::Ui) -> egui::Response {
    use std::f32::consts::{FRAC_PI_2, TAU};
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(26.0), egui::Sense::click());
    let p = ui.painter();
    p.rect(rect, 7.0, icon_button_fill(ui, &response), Stroke::new(1.0, LINE), egui::StrokeKind::Inside);
    let c = rect.center();
    let r = 5.5;
    let at = |a: f32| c + Vec2::new(a.cos(), a.sin()) * r;
    // An arc clockwise from the top right round to the top, ending in an arrowhead.
    let (start, end) = (-FRAC_PI_2 + 0.9, -FRAC_PI_2 + TAU - 0.35);
    let points: Vec<egui::Pos2> = (0..=24).map(|i| at(start + (end - start) * i as f32 / 24.0)).collect();
    p.add(egui::Shape::line(points, Stroke::new(1.5, TEXT)));
    let tip = at(end);
    let dir = Vec2::new(-end.sin(), end.cos());
    let side = Vec2::new(-dir.y, dir.x);
    p.add(egui::Shape::convex_polygon(
        vec![tip + dir * 3.0, tip - dir * 1.5 + side * 3.0, tip - dir * 1.5 - side * 3.0],
        TEXT,
        Stroke::NONE,
    ));
    response
}

/// The one filled button of a form or dialog. Lightens under the pointer.
pub struct PrimaryButton {
    text: String,
    min_size: Vec2,
}

pub fn primary_button(text: impl Into<String>) -> PrimaryButton {
    PrimaryButton { text: text.into(), min_size: Vec2::new(0.0, 36.0) }
}

impl PrimaryButton {
    pub fn min_size(mut self, min_size: Vec2) -> Self {
        self.min_size = min_size;
        self
    }
}

impl egui::Widget for PrimaryButton {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        let galley = ui.painter().layout_no_wrap(self.text.clone(), semibold(13.0), ON_ACCENT);
        let size = (galley.size() + 2.0 * ui.spacing().button_padding).max(self.min_size);
        let (rect, response) = ui.allocate_at_least(size, Sense::click());
        response.widget_info(|| WidgetInfo::labeled(Role::Button, ui.is_enabled(), &self.text));
        if ui.is_rect_visible(rect) {
            let fill = if response.is_pointer_button_down_on() {
                ACCENT_PRESSED
            } else {
                anim::mix(ACCENT, ACCENT_HOVER, hover(ui, &response))
            };
            let p = ui.painter();
            p.rect_filled(rect, 8.0, fill);
            if response.has_focus() {
                p.rect_stroke(rect.expand(2.0), 10.0, Stroke::new(1.0, ACCENT), egui::StrokeKind::Outside);
            }
            p.galley(rect.center() - galley.size() / 2.0, galley, ON_ACCENT);
        }
        response
    }
}

/// A compact secondary button for panel headers ("New", "Clear" …).
pub fn small_button(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.scope(|ui| {
        ui.spacing_mut().button_padding = Vec2::new(10.0, 4.0);
        ui.add(egui::Button::new(egui::RichText::new(text).size(12.0)).corner_radius(6).min_size(Vec2::new(0.0, 26.0)))
    })
    .inner
}

/// A segmented control: one of a few options, with a thumb that slides to
/// the chosen one. Returns each option's response; a click marks it changed.
pub fn segmented<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    id_salt: &str,
    value: &mut T,
    options: &[(T, String)],
) -> Vec<egui::Response> {
    const INSET: f32 = 3.0;
    const HEIGHT: f32 = 26.0;
    const PADDING: f32 = 12.0;
    let id = ui.make_persistent_id(id_salt);
    let font = medium(12.0);
    let galleys: Vec<_> =
        options.iter().map(|(_, label)| ui.painter().layout_no_wrap(label.clone(), font.clone(), TEXT)).collect();
    let width: f32 = galleys.iter().map(|g| g.size().x + 2.0 * PADDING).sum();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width + 2.0 * INSET, HEIGHT + 2.0 * INSET), Sense::hover());
    let enabled = ui.is_enabled();
    let p = ui.painter().clone();
    p.rect(rect, 8.0, BG, Stroke::new(1.0, LINE), egui::StrokeKind::Inside);

    let mut x = rect.left() + INSET;
    let cells: Vec<Rect> = galleys
        .iter()
        .map(|g| {
            let cell = Rect::from_min_size(pos2(x, rect.top() + INSET), Vec2::new(g.size().x + 2.0 * PADDING, HEIGHT));
            x = cell.right();
            cell
        })
        .collect();
    let responses: Vec<egui::Response> = cells
        .iter()
        .enumerate()
        .map(|(i, &cell)| {
            let mut r = ui.interact(cell, id.with(i), Sense::click());
            if r.clicked() && *value != options[i].0 {
                *value = options[i].0;
                r.mark_changed();
            }
            r
        })
        .collect();
    let chosen = options.iter().position(|(v, _)| v == value);
    if let Some(i) = chosen {
        // Relative to the control, so moving the whole control doesn't animate.
        let left = anim::follow(ui.ctx(), id.with("x"), cells[i].left() - rect.left(), anim::NORMAL);
        let width = anim::follow(ui.ctx(), id.with("w"), cells[i].width(), anim::NORMAL);
        let thumb = Rect::from_min_size(pos2(rect.left() + left, cells[i].top()), Vec2::new(width, HEIGHT));
        p.rect_filled(thumb, 6.0, SELECTED);
    }
    for (i, ((cell, galley), r)) in cells.iter().zip(galleys).zip(&responses).enumerate() {
        let on = chosen == Some(i);
        r.widget_info(|| WidgetInfo::selected(Role::RadioButton, enabled, on, &options[i].1));
        let lit = anim::toggle(ui.ctx(), id.with(("lit", i)), on || r.hovered(), anim::FAST);
        let pos = cell.center() - galley.size() / 2.0;
        p.galley_with_override_text_color(pos, galley, anim::mix(MUTED, TEXT, lit));
    }
    responses
}

/// A dialog over a dimmed window that eases in from slightly below `offset`.
pub fn modal(ctx: &egui::Context, name: &str, anchor: egui::Align2, offset: Vec2) -> egui::Modal {
    let id = egui::Id::unique(name);
    let t = anim::appear(ctx, id.with("appear"), anim::NORMAL);
    let rise = Vec2::new(0.0, (1.0 - t) * 12.0);
    egui::Modal::new(id)
        .frame(Frame::window(&ctx.global_style()).inner_margin(Margin::ZERO))
        .backdrop_color(Color32::from_black_alpha(140))
        .area(egui::Modal::default_area(id).anchor(anchor, offset + rise))
}

/// A checkbox that cycles through must, must not and either, like the
/// protection filters in other memory scanners. Either shows as a dash.
pub fn tri_checkbox(ui: &mut egui::Ui, state: &mut zidro_scan::Tri, label: impl Into<String>) -> egui::Response {
    use zidro_scan::Tri;
    let mut checked = *state == Tri::Yes;
    let hint = match state {
        Tri::Yes => rust_i18n::t!("scan.tri_yes"),
        Tri::No => rust_i18n::t!("scan.tri_no"),
        Tri::Any => rust_i18n::t!("scan.tri_any"),
    };
    let mut response =
        ui.add(egui::Checkbox::new(&mut checked, label.into()).indeterminate(*state == Tri::Any)).on_hover_text(hint);
    if response.clicked() {
        *state = state.next();
        response.mark_changed();
    }
    response
}

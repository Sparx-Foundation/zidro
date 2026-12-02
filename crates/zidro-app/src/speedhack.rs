//! The speedhack chip in the header: shows how fast the process's clock runs
//! and opens a small panel to change it.

use eframe::egui::{self, Popup, PopupCloseBehavior, RichText};
use rust_i18n::t;

use crate::session::Session;
use crate::theme::{self, medium};
use crate::toast;

const PRESETS: [f64; 5] = [0.25, 0.5, 1.0, 2.0, 5.0];

pub struct SpeedPanel {
    /// The speed the slider is at, kept while the speedhack is off.
    pub speed: f64,
}

impl Default for SpeedPanel {
    fn default() -> Self {
        SpeedPanel { speed: 2.0 }
    }
}

impl SpeedPanel {
    /// The chip, and the panel under it while it is open.
    pub fn chip(&mut self, ui: &mut egui::Ui, session: &mut Session) {
        let (text, color) = match session.speed {
            Some(v) => (t!("speed.chip_on", speed = format_speed(v)), theme::ACCENT),
            None => (t!("speed.chip_off"), theme::MUTED),
        };
        let chip = theme::chip_button(ui, "speed", |ui| {
            ui.label(RichText::new(text).font(medium(13.0)).color(color));
        });
        let chip = chip.on_hover_text(t!("speed.hint"));
        if chip.clicked() {
            // A script or the AI assistant may have changed it.
            session.refresh_speed();
            if let Some(v) = session.speed {
                self.speed = v;
            }
        }
        Popup::from_toggle_button_response(&chip)
            .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| self.panel(ui, session));
    }

    fn panel(&mut self, ui: &mut egui::Ui, session: &mut Session) {
        ui.set_width(280.0);
        ui.spacing_mut().item_spacing.y = 8.0;
        let mut on = session.speed.is_some();
        if ui.checkbox(&mut on, t!("speed.enabled")).changed() {
            self.apply(ui.ctx(), session, on.then_some(self.speed));
        }
        let slider = ui.add(
            egui::Slider::new(&mut self.speed, 0.0..=10.0)
                .logarithmic(true)
                .smallest_positive(0.1)
                .custom_formatter(|v, _| format_speed(v))
                .custom_parser(parse_speed)
                .text(t!("speed.factor")),
        );
        // Each change hooks and scans the imports, so a drag applies once, at the end.
        if (slider.drag_stopped() || (slider.changed() && !slider.dragged())) && session.speed.is_some() {
            self.apply(ui.ctx(), session, Some(self.speed));
        }
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            for p in PRESETS {
                if theme::small_button(ui, format_speed(p)).clicked() {
                    self.speed = p;
                    self.apply(ui.ctx(), session, Some(p));
                }
            }
        });
        ui.label(RichText::new(t!("speed.explain")).size(12.0).color(theme::MUTED));
        if theme::small_button(ui, t!("speed.remove")).on_hover_text(t!("speed.remove_hint")).clicked() {
            match session.remove_speedhack() {
                Ok(0) => toast::show(ui.ctx(), toast::Kind::Info, t!("speed.nothing_to_remove")),
                Ok(n) => toast::show(ui.ctx(), toast::Kind::Success, t!("speed.removed", n = n)),
                Err(e) => toast::show(ui.ctx(), toast::Kind::Info, t!("speed.failed", error = e)),
            }
        }
    }

    /// Turns the speedhack on at the slider's speed, or off.
    pub fn toggle(&self, ctx: &egui::Context, session: &mut Session) {
        let speed = if session.speed.is_some() { None } else { Some(self.speed) };
        self.apply(ctx, session, speed);
    }

    fn apply(&self, ctx: &egui::Context, session: &mut Session, speed: Option<f64>) {
        match session.set_speed(speed) {
            Ok(()) => {
                let text = match speed {
                    Some(v) => t!("speed.toast_on", speed = format_speed(v)),
                    None => t!("speed.toast_off"),
                };
                toast::show(ctx, toast::Kind::Info, text);
            }
            Err(e) => toast::show(ctx, toast::Kind::Info, t!("speed.failed", error = e)),
        }
    }
}

/// `2×`, `0.5×` (`0,5×` in German).
pub fn format_speed(v: f64) -> String {
    format_speed_in(v, &*rust_i18n::locale() == "de")
}

fn format_speed_in(v: f64, german: bool) -> String {
    let mut s = format!("{v:.2}");
    while s.ends_with('0') {
        s.pop();
    }
    if s.ends_with('.') {
        s.pop();
    }
    if german {
        s = s.replace('.', ",");
    }
    s + "×"
}

fn parse_speed(text: &str) -> Option<f64> {
    text.trim().trim_end_matches(['×', 'x', 'X']).trim().replace(',', ".").parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speeds_read_back() {
        assert_eq!(format_speed_in(2.0, false), "2×");
        assert_eq!(format_speed_in(0.5, false), "0.5×");
        assert_eq!(format_speed_in(0.25, true), "0,25×");
        assert_eq!(parse_speed("1,5×"), Some(1.5));
        assert_eq!(parse_speed(" 3x "), Some(3.0));
        assert_eq!(parse_speed("schnell"), None);
    }
}

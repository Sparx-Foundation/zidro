//! Toasts: one-line confirmations for things that otherwise happen silently
//! (copied, saved, a script's `ui.notify`). They slide in above the status
//! bar and leave by themselves.

use eframe::egui::{self, Align2, Color32, Id, Order, Stroke, Vec2, emath::easing};

use crate::anim;
use crate::theme::{self, medium};

const SLIDE_IN: f64 = 0.18;
const FADE_OUT: f64 = 0.25;
const MAX: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Info,
    Success,
}

#[derive(Clone)]
struct Toast {
    text: String,
    kind: Kind,
    born: f64,
    seconds: f64,
}

fn store() -> Id {
    Id::unique("zidro-toasts")
}

/// Queues a toast; any view can call this.
pub fn show(ctx: &egui::Context, kind: Kind, text: impl Into<String>) {
    let text = text.into();
    let now = ctx.input(|i| i.time);
    // Longer texts stay longer.
    let seconds = (1.8 + text.chars().count() as f64 * 0.04).min(6.0);
    ctx.data_mut(|d| {
        let list = d.get_temp_mut_or_default::<Vec<Toast>>(store());
        // The same message again restarts its time instead of stacking.
        list.retain(|t| t.text != text);
        list.push(Toast { text, kind, born: now, seconds });
        if list.len() > MAX {
            list.remove(0);
        }
    });
    ctx.request_repaint();
}

pub fn success(ctx: &egui::Context, text: impl Into<String>) {
    show(ctx, Kind::Success, text);
}

/// "Copied", or how many lines were.
pub fn copied(ctx: &egui::Context, lines: usize) {
    let text = if lines > 1 { rust_i18n::t!("toast.copied_n", n = lines) } else { rust_i18n::t!("toast.copied") };
    success(ctx, text);
}

/// Paints the toasts, newest at the bottom; call once per frame.
pub fn ui(ctx: &egui::Context) {
    let now = ctx.input(|i| i.time);
    let toasts = ctx.data_mut(|d| {
        let list = d.get_temp_mut_or_default::<Vec<Toast>>(store());
        list.retain(|t| now < t.born + t.seconds);
        list.clone()
    });
    if toasts.is_empty() {
        return;
    }
    let reduced = anim::reduced();
    let mut next_wake = f64::INFINITY;
    let mut moving = false;
    let mut bottom = ctx.content_rect().bottom() - theme::STATUS_HEIGHT - 16.0;
    for (i, t) in toasts.iter().enumerate().rev() {
        let age = now - t.born;
        let left = t.seconds - age;
        let (appear, vanish) = if reduced {
            (1.0, 1.0)
        } else {
            (easing::cubic_out((age / SLIDE_IN).clamp(0.0, 1.0) as f32), (left / FADE_OUT).clamp(0.0, 1.0) as f32)
        };
        if appear < 1.0 || vanish < 1.0 {
            moving = true;
        } else {
            next_wake = next_wake.min(left - FADE_OUT);
        }
        let opacity = appear.min(vanish);
        let pos = egui::pos2(ctx.content_rect().center().x, bottom + (1.0 - appear) * 14.0);
        let response = egui::Area::new(store().with(i))
            .order(Order::Tooltip)
            .interactable(false)
            .fade_in(false)
            .pivot(Align2::CENTER_BOTTOM)
            .fixed_pos(pos)
            .show(ctx, |ui| {
                ui.set_opacity(opacity);
                let color = match t.kind {
                    Kind::Info => theme::ACCENT,
                    Kind::Success => theme::OK,
                };
                egui::Frame::new()
                    .fill(theme::RAISED)
                    .stroke(Stroke::new(1.0, theme::LINE))
                    .corner_radius(10)
                    .shadow(egui::Shadow { offset: [0, 6], blur: 18, spread: 0, color: Color32::from_black_alpha(90) })
                    .inner_margin(egui::Margin::symmetric(14, 9))
                    .show(ui, |ui| {
                        let galley = ui.painter().layout(t.text.clone(), medium(13.0), theme::TEXT, 520.0);
                        let size = Vec2::new(18.0 + galley.size().x, galley.size().y);
                        let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
                        ui.painter().circle_filled(egui::pos2(rect.left() + 4.0, rect.top() + 9.0), 4.0, color);
                        ui.painter().galley(egui::pos2(rect.left() + 18.0, rect.top()), galley, theme::TEXT);
                    });
            })
            .response;
        bottom -= response.rect.height() + 8.0;
    }
    if moving {
        ctx.request_repaint();
    } else if next_wake.is_finite() {
        ctx.request_repaint_after(std::time::Duration::from_secs_f64(next_wake.max(0.0)));
    }
}

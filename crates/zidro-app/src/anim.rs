//! Motion: short transitions that explain a change (what moved, what is new,
//! what just changed). Nothing here runs while the window is idle; every
//! helper only asks for repaints until its transition has ended.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui::{self, Color32, Id, emath::easing};

/// Hover and press feedback.
pub const FAST: f32 = 0.10;
/// Things that move: tab indicator, segmented controls, dialogs.
pub const NORMAL: f32 = 0.18;
/// How long a changed value or a new row stays highlighted.
pub const FLASH: f32 = 0.9;
/// How often views of live memory redraw.
pub const LIVE_REFRESH: std::time::Duration = std::time::Duration::from_millis(250);

static REDUCED: AtomicBool = AtomicBool::new(false);

/// `ZIDRO_REDUCE_MOTION=1` starts with animations off, e.g. for screenshots.
pub fn reduced_from_env() -> bool {
    std::env::var("ZIDRO_REDUCE_MOTION").is_ok_and(|v| v != "0" && !v.is_empty())
}

/// Turns all animations off (or on again), egui's own included.
pub fn set_reduced(ctx: &egui::Context, reduced: bool) {
    REDUCED.store(reduced, Ordering::Relaxed);
    ctx.global_style_mut(|s| s.animation_time = if reduced { 0.0 } else { NORMAL });
}

pub fn reduced() -> bool {
    REDUCED.load(Ordering::Relaxed)
}

fn secs(time: f32) -> f32 {
    if reduced() { 0.0 } else { time }
}

/// Eases between 0 and 1 as `on` flips: hover, selection.
pub fn toggle(ctx: &egui::Context, id: Id, on: bool, time: f32) -> f32 {
    ctx.animate_bool_with_time_and_easing(id, on, secs(time), easing::cubic_out)
}

/// Follows `target`: positions and sizes that slide.
pub fn follow(ctx: &egui::Context, id: Id, target: f32, time: f32) -> f32 {
    ctx.animate_value_with_time(id, target, secs(time))
}

/// A number that counts to `target` instead of jumping. Exact once it arrives.
pub fn count(ctx: &egui::Context, id: Id, target: u64, time: f32) -> u64 {
    let shown = follow(ctx, id, target as f32, time);
    if (shown - target as f32).abs() < 0.5 { target } else { shown.round().max(0.0) as u64 }
}

/// Starts the one-shot animation `id`: a pulse, a fade.
pub fn trigger(ctx: &egui::Context, id: Id) {
    let now = ctx.input(|i| i.time);
    ctx.data_mut(|d| d.insert_temp(id, now));
}

/// Progress 0 → 1 of a one-shot started with [`trigger`], 1 if none is running.
pub fn one_shot(ctx: &egui::Context, id: Id, time: f32) -> f32 {
    if reduced() {
        return 1.0;
    }
    let Some(start) = ctx.data(|d| d.get_temp::<f64>(id)) else { return 1.0 };
    let t = (ctx.input(|i| i.time) - start) as f32 / time;
    if t >= 1.0 {
        ctx.data_mut(|d| d.remove_temp::<f64>(id));
        return 1.0;
    }
    ctx.request_repaint();
    t.max(0.0)
}

/// Progress 0 → 1 since `id` started being shown; call it every frame the
/// thing is visible. Used for dialogs and views that ease in.
pub fn appear(ctx: &egui::Context, id: Id, time: f32) -> f32 {
    let frame = ctx.cumulative_frame_nr();
    let seen = id.with("seen");
    let previous = ctx.data_mut(|d| {
        let previous = d.get_temp::<u64>(seen);
        d.insert_temp(seen, frame);
        previous
    });
    // Shown again after a frame without it: it has just appeared.
    if previous.is_none_or(|p| frame > p + 1) {
        trigger(ctx, id);
    }
    easing::cubic_out(one_shot(ctx, id, time))
}

/// `a` at 0, `b` at 1.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    a.lerp_to_gamma(b, t.clamp(0.0, 1.0))
}

/// Remembers the values of the rows on screen and reports when one changed,
/// so the row can light up briefly. Only visible rows are tracked.
#[derive(Default)]
pub struct Flashes {
    seen: HashMap<u64, Seen>,
    generation: u64,
}

struct Seen {
    value: u64,
    changed_at: f64,
    generation: u64,
}

impl Flashes {
    /// Call once per frame, before the rows.
    pub fn begin(&mut self) {
        // Rows that scrolled out of view are forgotten.
        let current = self.generation;
        self.seen.retain(|_, s| s.generation == current);
        self.generation += 1;
    }

    /// Forgets everything, e.g. when the rows now mean something else.
    pub fn clear(&mut self) {
        self.seen.clear();
    }

    /// Notes the current `bytes` of row `key`; returns how strongly to
    /// highlight it: 1 right after a change, fading to 0.
    pub fn observe(&mut self, ctx: &egui::Context, key: u64, bytes: Option<&[u8]>) -> f32 {
        let value = bytes.map_or(u64::MAX, fingerprint);
        let now = ctx.input(|i| i.time);
        let generation = self.generation;
        let seen = self.seen.entry(key).or_insert(Seen { value, changed_at: f64::NEG_INFINITY, generation });
        seen.generation = generation;
        if seen.value != value {
            seen.value = value;
            seen.changed_at = now;
        }
        fade_stepped(ctx, seen.changed_at)
    }
}

/// 1 at `since`, 0 from [`FLASH`] seconds later on, redrawn smoothly. For
/// one-off events like a new row; see [`Flashes`] for values that keep changing.
pub fn fade(ctx: &egui::Context, since: f64) -> f32 {
    let t = remaining(ctx, since);
    if t > 0.0 {
        ctx.request_repaint_after(std::time::Duration::from_millis(33));
    }
    easing::quadratic_in(t)
}

/// Like [`fade`], but in the few steps the live views redraw in anyway
/// ([`LIVE_REFRESH`]), so values that change all the time cost no extra frames.
fn fade_stepped(ctx: &egui::Context, since: f64) -> f32 {
    let t = remaining(ctx, since);
    if t > 0.0 {
        ctx.request_repaint_after(LIVE_REFRESH);
    }
    t
}

/// The share of [`FLASH`] that is left since `since`, 1 → 0.
fn remaining(ctx: &egui::Context, since: f64) -> f32 {
    if reduced() {
        return 0.0;
    }
    (1.0 - (ctx.input(|i| i.time) - since) as f32 / FLASH).clamp(0.0, 1.0)
}

fn fingerprint(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::hash::DefaultHasher::new();
    bytes.hash(&mut h);
    // `u64::MAX` means "unreadable".
    h.finish().min(u64::MAX - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs one frame at `time` seconds.
    fn run(ctx: &egui::Context, time: f64, mut frame: impl FnMut(&egui::Context)) {
        let input = egui::RawInput { time: Some(time), ..Default::default() };
        let mut output = ctx.run_ui(input, |ui| frame(ui.ctx()));
        // Nothing paints these frames.
        output.textures_delta.clear();
    }

    #[test]
    fn flashes_only_on_change_of_a_known_row() {
        let ctx = egui::Context::default();
        let mut f = Flashes::default();
        let frame = |f: &mut Flashes, time: f64, key: u64, bytes: &[u8]| {
            let mut out = 0.0;
            run(&ctx, time, |ctx| {
                f.begin();
                out = f.observe(ctx, key, Some(bytes));
            });
            out
        };
        // New on screen: no flash.
        assert_eq!(frame(&mut f, 1.0, 7, &[1, 0]), 0.0);
        assert_eq!(frame(&mut f, 1.1, 7, &[1, 0]), 0.0);
        // Changed: full, then fading, then gone.
        assert_eq!(frame(&mut f, 1.2, 7, &[2, 0]), 1.0);
        let later = frame(&mut f, 1.2 + f64::from(FLASH) / 2.0, 7, &[2, 0]);
        assert!(later > 0.0 && later < 1.0);
        assert_eq!(frame(&mut f, 3.0, 7, &[2, 0]), 0.0);
        // A row that left the screen starts over.
        assert_eq!(frame(&mut f, 3.1, 8, &[0]), 0.0);
        assert_eq!(frame(&mut f, 3.2, 7, &[9, 9]), 0.0);
    }

    #[test]
    fn count_arrives_exactly() {
        let ctx = egui::Context::default();
        let id = Id::unique("n");
        let mut shown = 0;
        for (i, target) in [16_777_217u64, 16_777_217, 16_777_217].into_iter().enumerate() {
            run(&ctx, i as f64, |ctx| shown = count(ctx, id, target, 0.3));
        }
        assert_eq!(shown, 16_777_217);
    }
}

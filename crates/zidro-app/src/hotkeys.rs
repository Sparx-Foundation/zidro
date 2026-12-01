//! Hotkeys on address list entries: a key or key combination that freezes,
//! sets, or steps an entry's value. On Windows they work while the game has
//! the focus; elsewhere while a Zidro window has it.

use std::collections::HashSet;

use eframe::egui::{self, Align, Align2, Layout, Margin, RichText, Sense, Stroke, Vec2};
use rust_i18n::t;
use serde::{Deserialize, Serialize};

use crate::keys;
use crate::theme::{self, mono, semibold};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Freezes the entry, or unfreezes it if it is frozen.
    Toggle,
    Freeze,
    Unfreeze,
    /// Writes the value (and keeps it, if frozen).
    Set,
    Increase,
    Decrease,
}

impl Action {
    pub const ALL: [Action; 6] =
        [Action::Toggle, Action::Freeze, Action::Unfreeze, Action::Set, Action::Increase, Action::Decrease];

    /// Whether it needs a value: what to set, or how much to add.
    pub fn takes_value(self) -> bool {
        matches!(self, Action::Set | Action::Increase | Action::Decrease)
    }

    /// Whether it changes the value, which a group has none of.
    pub fn writes(self) -> bool {
        self.takes_value()
    }

    pub fn label(self) -> String {
        match self {
            Action::Toggle => t!("hotkeys.toggle"),
            Action::Freeze => t!("hotkeys.freeze"),
            Action::Unfreeze => t!("hotkeys.unfreeze"),
            Action::Set => t!("hotkeys.set"),
            Action::Increase => t!("hotkeys.increase"),
            Action::Decrease => t!("hotkeys.decrease"),
        }
        .into_owned()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Hotkey {
    /// Key names (see [`keys`]); all held together trigger it.
    pub keys: Vec<String>,
    pub action: Action,
    /// For set, increase and decrease.
    #[serde(default)]
    pub value: String,
}

impl Hotkey {
    /// `Strg + F1`.
    pub fn display(&self) -> String {
        if self.keys.is_empty() {
            return t!("modules.no_key").into_owned();
        }
        self.keys.iter().map(|k| keys::display(k)).collect::<Vec<_>>().join(" + ")
    }
}

/// Which hotkeys went down, by tracking the keys held from frame to frame.
#[derive(Default)]
pub struct Watcher {
    was_down: HashSet<String>,
}

impl Watcher {
    /// The keys held now; call once per frame. `fired` says whether a
    /// combination that wasn't fully held last frame is now.
    pub fn poll(&mut self, ctx: &egui::Context) -> Held {
        let down = keys::down(ctx);
        let before = std::mem::replace(&mut self.was_down, down.clone());
        Held { down, before }
    }
}

pub struct Held {
    down: HashSet<String>,
    before: HashSet<String>,
}

impl Held {
    pub fn fired(&self, h: &Hotkey) -> bool {
        !h.keys.is_empty()
            && h.keys.iter().all(|k| self.down.contains(k))
            && !h.keys.iter().all(|k| self.before.contains(k))
    }

    /// Keys that went down this frame.
    fn pressed(&self) -> Vec<String> {
        self.down.iter().filter(|k| !self.before.contains(*k)).cloned().collect()
    }

    fn any_down(&self) -> bool {
        self.down.iter().any(|k| k != "Mouse1")
    }
}

/// The dialog that edits the hotkeys of one entry.
pub struct Editor {
    /// The entry, by index in the address list.
    pub entry: usize,
    name: String,
    /// Whether the entry holds a number (set, increase and decrease apply).
    number: bool,
    group: bool,
    pub list: Vec<Hotkey>,
    /// The row waiting for its keys, and the keys held so far.
    capture: Option<(usize, Vec<String>)>,
}

impl Editor {
    pub fn new(entry: usize, name: String, number: bool, group: bool, list: Vec<Hotkey>) -> Editor {
        Editor { entry, name, number, group, list, capture: None }
    }

    /// Whether keys go to the dialog now, so hotkeys must not fire.
    pub fn capturing(&self) -> bool {
        self.capture.is_some()
    }

    /// Shows the dialog. Returns `Some(true)` to keep the hotkeys,
    /// `Some(false)` to drop the changes.
    pub fn ui(&mut self, ctx: &egui::Context, held: &Held) -> Option<bool> {
        let was_capturing = self.capture.is_some();
        self.capture_keys(held);
        let mut result = None;
        let modal = theme::modal(ctx, "entry-hotkeys", Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            egui::Frame::new().inner_margin(Margin::same(20)).show(ui, |ui| {
                ui.set_width(500.0);
                ui.spacing_mut().item_spacing.y = 8.0;
                ui.label(RichText::new(t!("hotkeys.title", name = self.name.clone())).font(semibold(15.0)));
                ui.add(egui::Label::new(RichText::new(t!("hotkeys.intro")).size(12.0).color(theme::MUTED)).wrap());
                let mut remove = None;
                for (i, h) in self.list.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        let listening = self.capture.as_ref().is_some_and(|(r, _)| *r == i);
                        let text = match &self.capture {
                            Some((r, held)) if *r == i && !held.is_empty() => {
                                held.iter().map(|k| keys::display(k)).collect::<Vec<_>>().join(" + ")
                            }
                            Some((r, _)) if *r == i => t!("modules.press_key").into_owned(),
                            _ => h.display(),
                        };
                        if chip(ui, &text, listening).clicked() {
                            self.capture = if listening { None } else { Some((i, Vec::new())) };
                        }
                        egui::ComboBox::from_id_salt(("hotkey-action", i))
                            .selected_text(h.action.label())
                            .width(150.0)
                            .height(300.0)
                            .show_ui(ui, |ui| {
                                for a in Action::ALL {
                                    // A group has no value of its own; text has nothing to add to.
                                    let ok = !a.writes() || (!self.group && (self.number || a == Action::Set));
                                    if ok {
                                        ui.selectable_value(&mut h.action, a, a.label());
                                    }
                                }
                            });
                        if h.action.takes_value() {
                            ui.add(
                                egui::TextEdit::singleline(&mut h.value)
                                    .font(mono(12.0))
                                    .hint_text(t!("hotkeys.value_hint"))
                                    .desired_width(110.0),
                            );
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("×").on_hover_text(t!("hotkeys.remove")).clicked() {
                                remove = Some(i);
                            }
                        });
                    });
                }
                if let Some(i) = remove {
                    self.list.remove(i);
                    self.capture = None;
                }
                if self.list.is_empty() {
                    ui.label(RichText::new(t!("hotkeys.none")).size(12.0).color(theme::FAINT));
                }
                if ui.button(t!("hotkeys.add")).clicked() {
                    self.list.push(Hotkey { keys: Vec::new(), action: Action::Toggle, value: String::new() });
                    self.capture = Some((self.list.len() - 1, Vec::new()));
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.add(theme::primary_button(t!("hotkeys.done"))).clicked() {
                        result = Some(true);
                    }
                    if ui.button(t!("hotkeys.cancel")).clicked() {
                        result = Some(false);
                    }
                });
            });
        });
        // Escape while listening clears the keys instead of closing.
        if modal.should_close() && result.is_none() && !was_capturing {
            result = Some(false);
        }
        if result == Some(true) {
            self.list.retain(|h| !h.keys.is_empty());
        }
        result
    }

    /// While a row listens: collects the keys held, and takes them once all
    /// are released. Escape alone clears the row's keys.
    fn capture_keys(&mut self, held: &Held) {
        let Some((row, keys_so_far)) = &mut self.capture else { return };
        for k in held.pressed() {
            if k == "Mouse1" {
                continue;
            }
            if k == "Escape" && keys_so_far.is_empty() {
                if let Some(h) = self.list.get_mut(*row) {
                    h.keys.clear();
                }
                self.capture = None;
                return;
            }
            if !keys_so_far.contains(&k) {
                keys_so_far.push(k);
            }
        }
        if !keys_so_far.is_empty() && !held.any_down() {
            let mut combo = std::mem::take(keys_so_far);
            keys::sort(&mut combo);
            if let Some(h) = self.list.get_mut(*row) {
                h.keys = combo;
            }
            self.capture = None;
        }
    }
}

/// A key combination in a small bordered box.
fn chip(ui: &mut egui::Ui, text: &str, listening: bool) -> egui::Response {
    let color = if listening { theme::ACCENT } else { theme::TEXT };
    let galley = ui.painter().layout_no_wrap(text.to_owned(), mono(12.0), color);
    let size = Vec2::new((galley.size().x + 18.0).max(120.0), 26.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let (fill, stroke) = if listening { (theme::ACCENT_BG, theme::ACCENT) } else { (theme::RAISED, theme::LINE) };
    let p = ui.painter();
    p.rect(rect, 6.0, fill, Stroke::new(1.0, stroke), egui::StrokeKind::Inside);
    p.galley(rect.center() - galley.size() / 2.0, galley, color);
    response.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(t!("hotkeys.chip_hint"))
}

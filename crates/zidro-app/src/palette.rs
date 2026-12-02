//! The command palette (Ctrl+K): type a few letters of a command, or an
//! address to jump to, and press Enter.

use eframe::egui::{self, Align2, Key, KeyboardShortcut, Margin, Modifiers, RichText, Sense, Stroke, Vec2};
use rust_i18n::t;
use zidro_core::address::Expr;

use crate::app::Tab;
use crate::session::Session;
use crate::theme::{self, medium, mono};

const ROW_HEIGHT: f32 = 34.0;
const WIDTH: f32 = 560.0;

pub const OPEN: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::K);
pub const SETTINGS: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::Comma);

/// A shortcut as shown to the user, e.g. `Ctrl+,`.
pub fn shortcut_text(ctx: &egui::Context, shortcut: &KeyboardShortcut) -> String {
    ctx.format_shortcut(shortcut).replace("Comma", ",")
}

/// The shortcut that switches to the `n`th tab (from 0).
pub fn tab_shortcut(n: usize) -> KeyboardShortcut {
    const KEYS: [Key; 4] = [Key::Num1, Key::Num2, Key::Num3, Key::Num4];
    KeyboardShortcut::new(Modifiers::COMMAND, KEYS[n])
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Command {
    Tab(Tab),
    Attach,
    Detach,
    Settings,
    Mono,
    Suspend,
    Speedhack,
    ShowMemory(u64),
    Disassemble(u64),
}

struct Item {
    label: String,
    shortcut: Option<KeyboardShortcut>,
    command: Command,
}

#[derive(Default)]
pub struct Palette {
    open: bool,
    query: String,
    /// Index into the items that match the query.
    selected: usize,
}

impl Palette {
    pub fn open(&mut self) {
        self.open = true;
        self.query.clear();
        self.selected = 0;
    }

    /// Shows the palette if it is open; returns the command that was picked.
    pub fn show(&mut self, ctx: &egui::Context, session: Option<&Session>) -> Option<Command> {
        if !self.open {
            return None;
        }
        let items = matches(&self.query, session);
        self.selected = self.selected.min(items.len().saturating_sub(1));
        // Before the text field sees them, which would move its cursor.
        let step = ctx.input_mut(|i| {
            i32::from(i.consume_key(Modifiers::NONE, Key::ArrowDown))
                - i32::from(i.consume_key(Modifiers::NONE, Key::ArrowUp))
        });
        if !items.is_empty() {
            self.selected = (self.selected as i32 + step).rem_euclid(items.len() as i32) as usize;
        }
        let mut picked = None;
        let modal = theme::modal(ctx, "command-palette", Align2::CENTER_TOP, Vec2::new(0.0, 96.0)).show(ctx, |ui| {
            ui.set_width(WIDTH);
            ui.spacing_mut().item_spacing = Vec2::ZERO;
            let edit = egui::Frame::new()
                .inner_margin(Margin::symmetric(18, 8))
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.query)
                            .hint_text(t!("header.command_palette"))
                            .font(medium(14.0))
                            .frame(egui::Frame::NONE)
                            .align(Align2::LEFT_CENTER)
                            .desired_width(f32::INFINITY),
                    )
                })
                .inner;
            if edit.changed() {
                self.selected = 0;
            }
            edit.request_focus();
            let line = ui.available_rect_before_wrap();
            ui.painter().hline(line.x_range(), line.top(), Stroke::new(1.0, theme::LINE));

            egui::Frame::new().inner_margin(Margin::same(6)).show(ui, |ui| {
                if items.is_empty() {
                    ui.add_space(10.0);
                    ui.vertical_centered(|ui| ui.label(RichText::new(t!("palette.empty")).color(theme::MUTED)));
                    ui.add_space(10.0);
                }
                egui::ScrollArea::vertical().max_height(ROW_HEIGHT * 9.0).show(ui, |ui| {
                    for (i, item) in items.iter().enumerate() {
                        let (rect, r) =
                            ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::click());
                        // The pointer picks a row only when it moves, so it doesn't fight the arrow keys.
                        if r.hovered() && ui.input(|i| i.pointer.delta() != Vec2::ZERO) {
                            self.selected = i;
                        }
                        let on = i == self.selected;
                        let p = ui.painter();
                        p.rect_filled(rect, 7.0, theme::row_fill(ui, &r, on));
                        if on && step != 0 {
                            ui.scroll_to_rect(rect, None);
                        }
                        let color = if on { theme::TEXT } else { theme::MUTED };
                        p.text(
                            rect.left_center() + Vec2::new(12.0, 0.0),
                            Align2::LEFT_CENTER,
                            &item.label,
                            medium(13.0),
                            color,
                        );
                        if let Some(k) = &item.shortcut {
                            p.text(
                                rect.right_center() - Vec2::new(12.0, 0.0),
                                Align2::RIGHT_CENTER,
                                shortcut_text(ctx, k),
                                mono(11.0),
                                theme::FAINT,
                            );
                        }
                        if r.clicked() {
                            picked = Some(item.command);
                        }
                    }
                });
            });
            let line = ui.available_rect_before_wrap();
            ui.painter().hline(line.x_range(), line.top(), Stroke::new(1.0, theme::LINE));
            egui::Frame::new().inner_margin(Margin::symmetric(18, 9)).show(ui, |ui| {
                ui.label(RichText::new(t!("palette.hint")).size(12.0).color(theme::FAINT));
            });
        });
        if picked.is_none() && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter)) {
            picked = items.get(self.selected).map(|i| i.command);
        }
        if picked.is_some() || modal.should_close() {
            self.open = false;
        }
        picked
    }
}

/// The commands that fit `query`, best first.
fn matches(query: &str, session: Option<&Session>) -> Vec<Item> {
    let mut items: Vec<Item> = Tab::ALL
        .into_iter()
        .enumerate()
        .map(|(n, tab)| Item {
            label: t!("palette.go_to", tab = tab.label()).into_owned(),
            shortcut: Some(tab_shortcut(n)),
            command: Command::Tab(tab),
        })
        .collect();
    items.push(Item { label: t!("palette.attach").into_owned(), shortcut: None, command: Command::Attach });
    if let Some(s) = session {
        let label = t!("palette.detach", name = s.process.name).into_owned();
        items.push(Item { label, shortcut: None, command: Command::Detach });
        items.push(Item { label: t!("palette.mono").into_owned(), shortcut: None, command: Command::Mono });
        let label = if s.suspended { t!("palette.resume") } else { t!("palette.suspend") };
        items.push(Item { label: label.into_owned(), shortcut: None, command: Command::Suspend });
        let label = match s.speed {
            Some(_) => t!("palette.speed_off"),
            None => t!("palette.speed_on"),
        };
        items.push(Item { label: label.into_owned(), shortcut: None, command: Command::Speedhack });
    }
    items.push(Item {
        label: t!("header.settings").into_owned(),
        shortcut: Some(SETTINGS),
        command: Command::Settings,
    });

    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    items.retain(|item| {
        let label = item.label.to_lowercase();
        words.iter().all(|w| label.contains(w))
    });
    // Labels that start with the query come before those that only contain it.
    let first = words.first().cloned().unwrap_or_default();
    items.sort_by_key(|item| !item.label.to_lowercase().split_whitespace().any(|w| w.starts_with(&first)));

    // Anything that resolves to a mapped address can be jumped to.
    let address = session.and_then(|s| {
        let addr = Expr::parse(query.trim()).ok().and_then(|x| s.resolve(&x).ok())?;
        s.regions.iter().any(|r| r.contains(addr)).then_some(addr)
    });
    if let Some(addr) = address {
        let hex = format!("{addr:X}");
        items.push(Item {
            label: t!("palette.show_memory", addr = hex).into_owned(),
            shortcut: None,
            command: Command::ShowMemory(addr),
        });
        items.push(Item {
            label: t!("palette.disassemble", addr = hex).into_owned(),
            shortcut: None,
            command: Command::Disassemble(addr),
        });
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_narrows_the_commands() {
        rust_i18n::set_locale("en");
        let all = matches("", None);
        assert_eq!(all.len(), 6);
        assert_eq!(all[0].command, Command::Tab(Tab::Scanner));
        let commands = |q: &str| matches(q, None).into_iter().map(|i| i.command).collect::<Vec<_>>();
        assert_eq!(commands("disas"), [Command::Tab(Tab::Disassembler)]);
        assert_eq!(commands("SETT"), [Command::Settings]);
        // Every word has to match, in any order.
        assert_eq!(commands("memory go"), [Command::Tab(Tab::Memory)]);
        assert!(commands("nothing like this").is_empty());
        // Without a process there is nothing to detach from or jump to.
        assert!(commands("detach").is_empty());
        assert!(commands("7FF600001000").is_empty());
    }
}

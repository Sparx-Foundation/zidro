//! "Find out what writes to / accesses this address": a hardware breakpoint
//! on the address, listing every instruction it catches.

use eframe::egui::{self, Align2, Margin, RichText, Sense, Stroke, Vec2, pos2};
use rust_i18n::t;
use zidro_core::{Watch, WatchKind};
use zidro_disasm::Accesses;

use crate::session::Session;
use crate::theme::{self, medium, mono};

const ROW_HEIGHT: f32 = 26.0;

/// What the address list asked to watch.
pub struct Request {
    pub address: u64,
    /// Size of the value there, in bytes.
    pub size: usize,
    pub kind: WatchKind,
}

pub struct AccessWindow {
    pub open: bool,
    address: u64,
    len: u8,
    kind: WatchKind,
    watch: Option<Box<dyn Watch>>,
    accesses: Accesses,
    selected: Option<usize>,
    error: Option<String>,
    /// Set by a double-click: show this instruction in the disassembler.
    pub disassemble: Option<u64>,
}

/// The largest watchable length (1, 2, 4 or 8) that fits `size` and the alignment of `addr`.
fn watch_len(addr: u64, size: usize) -> u8 {
    [8u8, 4, 2, 1].into_iter().find(|&l| l as usize <= size.max(1) && addr.is_multiple_of(l as u64)).unwrap_or(1)
}

impl AccessWindow {
    pub fn new(request: Request, session: &Session) -> Self {
        let mut w = AccessWindow {
            open: true,
            address: request.address,
            len: watch_len(request.address, request.size),
            kind: request.kind,
            watch: None,
            accesses: Accesses::default(),
            selected: None,
            error: None,
            disassemble: None,
        };
        w.start(session);
        w
    }

    fn start(&mut self, session: &Session) {
        self.watch = None;
        match session.handle.watch(self.address, self.len, self.kind) {
            Ok(w) => {
                self.watch = Some(w);
                self.error = None;
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn poll(&mut self, ctx: &egui::Context, session: &Session) {
        let Some(w) = &mut self.watch else { return };
        let hits = w.take_hits();
        if !hits.is_empty() {
            self.accesses.add(&*session.handle, hits);
        }
        if let Some(e) = w.error() {
            self.error = Some(e);
            self.watch = None;
            return;
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(100));
    }

    pub fn show(&mut self, ctx: &egui::Context, session: &Session) {
        self.poll(ctx, session);
        let title = match self.kind {
            WatchKind::Write => t!("accesses.title_writes"),
            WatchKind::Access | WatchKind::Execute => t!("accesses.title_accesses"),
        };
        let mut open = self.open;
        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .default_size(Vec2::new(720.0, 520.0))
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(egui::Frame::window(&ctx.global_style()).inner_margin(Margin::same(20)))
            .show(ctx, |ui| self.contents(ui, session));
        self.open = open;
        if !open {
            // Dropping the watch removes the breakpoint and detaches.
            self.watch = None;
        }
    }

    fn contents(&mut self, ui: &mut egui::Ui, session: &Session) {
        ui.spacing_mut().item_spacing.y = 10.0;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let what = format!("{} ({} {})", session.label(self.address), self.len, t!("accesses.bytes"));
            ui.label(RichText::new(what).font(mono(13.0)));
            if self.watch.is_some() {
                ui.label(RichText::new(t!("accesses.running")).size(12.0).color(theme::ACCENT));
                if ui.button(t!("accesses.stop")).clicked() {
                    self.watch = None;
                }
            } else if ui.add(theme::primary_button(t!("accesses.start"))).clicked() {
                self.start(session);
            }
            if ui.button(t!("accesses.clear")).clicked() {
                self.accesses.clear();
                self.selected = None;
            }
        });
        ui.label(RichText::new(t!("accesses.hint")).size(12.0).color(theme::FAINT));
        if let Some(e) = &self.error {
            ui.label(RichText::new(e).size(12.0).color(theme::ERROR));
        }

        // Header.
        let cols = [0.0, 80.0, 260.0];
        let (head, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 20.0), Sense::hover());
        let p = ui.painter();
        for (x, key) in cols.iter().zip(["accesses.count", "accesses.address", "accesses.instruction"]) {
            p.text(
                pos2(head.left() + 8.0 + x, head.center().y),
                Align2::LEFT_CENTER,
                t!(key),
                medium(12.0),
                theme::MUTED,
            );
        }
        p.hline(head.x_range(), head.bottom() + 2.0, Stroke::new(1.0, theme::LINE));

        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical()
            .id_salt("access-rows")
            .auto_shrink(false)
            .min_scrolled_height(240.0)
            .max_height(240.0)
            .show_rows(ui, ROW_HEIGHT, self.accesses.list.len(), |ui, range| {
                for i in range {
                    let a = &self.accesses.list[i];
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::click());
                    let p = ui.painter_at(rect);
                    if self.selected == Some(i) {
                        p.rect_filled(rect, 4.0, theme::ACCENT_BG);
                    } else if resp.hovered() {
                        p.rect_filled(rect, 4.0, theme::RAISED);
                    }
                    let y = rect.center().y;
                    let x = rect.left() + 8.0;
                    p.text(pos2(x, y), Align2::LEFT_CENTER, a.count.to_string(), mono(13.0), theme::TEXT);
                    p.text(
                        pos2(x + cols[1], y),
                        Align2::LEFT_CENTER,
                        session.label(a.address),
                        mono(13.0),
                        theme::ACCENT,
                    );
                    p.text(pos2(x + cols[2], y), Align2::LEFT_CENTER, &a.text, mono(13.0), theme::TEXT);
                    let resp = resp.on_hover_text(t!("accesses.row_hint"));
                    if resp.clicked() {
                        self.selected = Some(i);
                    }
                    if resp.double_clicked() {
                        self.disassemble = Some(a.address);
                    }
                }
            });

        if let Some(a) = self.selected.and_then(|i| self.accesses.list.get(i)) {
            ui.add_space(10.0);
            ui.spacing_mut().item_spacing = Vec2::new(16.0, 4.0);
            ui.spacing_mut().interact_size.y = 16.0;
            egui::Grid::new("access-registers").num_columns(6).show(ui, |ui| {
                for (n, (name, value)) in a.registers.list().into_iter().enumerate() {
                    ui.label(RichText::new(name).font(mono(12.0)).color(theme::MUTED));
                    ui.label(RichText::new(format!("{value:016X}")).font(mono(12.0)));
                    if n % 3 == 2 {
                        ui.end_row();
                    }
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_lengths() {
        assert_eq!(watch_len(0x1000, 4), 4);
        assert_eq!(watch_len(0x1000, 8), 8);
        assert_eq!(watch_len(0x1002, 4), 2);
        assert_eq!(watch_len(0x1001, 8), 1);
        assert_eq!(watch_len(0x1000, 32), 8, "strings watch their first 8 bytes");
    }
}

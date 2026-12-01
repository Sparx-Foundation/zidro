//! "Find out what addresses this instruction accesses": a breakpoint on an
//! instruction, listing every address its memory operand pointed to, with
//! how often and the value there now. The other direction of
//! [`accesses`](crate::accesses).

use eframe::egui::{self, Align2, Margin, RichText, Sense, Stroke, Vec2, pos2};
use rust_i18n::t;
use zidro_core::{Watch, WatchKind};
use zidro_disasm::{MemOperand, Reached};
use zidro_scan::ValueType;

use crate::entry_type::EntryType;
use crate::session::Session;
use crate::theme::{self, medium, mono};

const ROW_HEIGHT: f32 = 26.0;

/// The type an operand's value is shown and added as.
pub fn operand_type(op: &MemOperand) -> EntryType {
    match (op.size, op.float) {
        (4, true) => ValueType::F32.into(),
        (8, true) => ValueType::F64.into(),
        (1, _) => ValueType::U8.into(),
        (2, _) => ValueType::I16.into(),
        (8, _) => ValueType::I64.into(),
        (0 | 4, _) => ValueType::I32.into(),
        (n, _) => EntryType::Bytes(n.min(crate::entry_type::MAX_LEN)),
    }
}

pub struct ReachedWindow {
    pub open: bool,
    address: u64,
    /// The instruction's bytes and text, read when the window opened.
    bytes: Vec<u8>,
    text: String,
    watch: Option<Box<dyn Watch>>,
    reached: Reached,
    error: Option<String>,
    /// Set by a double-click: address, type and description for the address list.
    pub add: Option<(String, EntryType, String)>,
}

impl ReachedWindow {
    pub fn new(address: u64, session: &Session) -> Self {
        let mut buf = [0u8; 16];
        let n = session.read_some(address, &mut buf);
        let insn = zidro_disasm::decode(&buf[..n], address, 1).into_iter().next();
        let mut w = ReachedWindow {
            open: true,
            address,
            bytes: insn.as_ref().map_or_else(Vec::new, |i| i.bytes.clone()),
            text: insn.map_or_else(|| "??".into(), |i| i.text()),
            watch: None,
            reached: Reached::default(),
            error: None,
            add: None,
        };
        w.start(session);
        w
    }

    fn start(&mut self, session: &Session) {
        self.watch = None;
        match session.handle.watch(self.address, 1, WatchKind::Execute) {
            Ok(w) => {
                self.watch = Some(w);
                self.error = None;
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some(w) = &mut self.watch else { return };
        let hits = w.take_hits();
        if !hits.is_empty() {
            self.reached.add(&self.bytes, hits.into_iter().map(|h| h.registers));
        }
        if let Some(e) = w.error() {
            self.error = Some(e);
            self.watch = None;
            return;
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(100));
    }

    pub fn show(&mut self, ctx: &egui::Context, session: &Session) {
        self.poll(ctx);
        let mut open = self.open;
        egui::Window::new(t!("reached.title"))
            .open(&mut open)
            .collapsible(false)
            .default_size(Vec2::new(720.0, 480.0))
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
            ui.label(RichText::new(session.label(self.address)).font(mono(13.0)).color(theme::ACCENT));
            ui.label(RichText::new(&self.text).font(mono(13.0)));
        });
        ui.horizontal(|ui| {
            if self.watch.is_some() {
                ui.label(RichText::new(t!("accesses.running")).size(12.0).color(theme::ACCENT));
                if ui.button(t!("accesses.stop")).clicked() {
                    self.watch = None;
                }
            } else if ui.add(theme::primary_button(t!("accesses.start"))).clicked() {
                self.start(session);
            }
            if ui.button(t!("accesses.clear")).clicked() {
                self.reached.clear();
            }
        });
        ui.label(RichText::new(t!("reached.hint")).size(12.0).color(theme::FAINT));
        if let Some(e) = &self.error {
            ui.label(RichText::new(e).size(12.0).color(theme::ERROR));
        }
        let cols = [0.0, 80.0, 330.0];
        let (head, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 20.0), Sense::hover());
        let p = ui.painter();
        for (x, key) in cols.iter().zip(["accesses.count", "accesses.address", "reached.value"]) {
            p.text(
                pos2(head.left() + 8.0 + x, head.center().y),
                Align2::LEFT_CENTER,
                t!(key),
                medium(12.0),
                theme::MUTED,
            );
        }
        p.hline(head.x_range(), head.bottom() + 2.0, Stroke::new(1.0, theme::LINE));
        if self.reached.list.is_empty() {
            ui.label(RichText::new(t!("reached.none")).size(12.0).color(theme::FAINT));
        }
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut add = None;
        egui::ScrollArea::vertical().id_salt("reached-rows").auto_shrink(false).show_rows(
            ui,
            ROW_HEIGHT,
            self.reached.list.len(),
            |ui, range| {
                for r in &self.reached.list[range] {
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::click());
                    let p = ui.painter_at(rect);
                    if resp.hovered() {
                        p.rect_filled(rect, 4.0, theme::RAISED);
                    }
                    let (x, y) = (rect.left() + 8.0, rect.center().y);
                    let a = r.operand.address;
                    let ty = operand_type(&r.operand);
                    p.text(pos2(x, y), Align2::LEFT_CENTER, r.count.to_string(), mono(13.0), theme::TEXT);
                    p.text(pos2(x + cols[1], y), Align2::LEFT_CENTER, session.label(a), mono(13.0), theme::ACCENT);
                    let value = match session.read_vec(a, ty.size()) {
                        Some(b) => format!("{} ({})", ty.format(&b, false), ty.label()),
                        None => "??".into(),
                    };
                    p.text(pos2(x + cols[2], y), Align2::LEFT_CENTER, value, mono(13.0), theme::TEXT);
                    if resp.on_hover_text(t!("reached.row_hint")).double_clicked() {
                        let what = t!("reached.description", insn = session.label(self.address)).into_owned();
                        add = Some((format!("{a:X}"), ty, what));
                    }
                }
            },
        );
        if add.is_some() {
            self.add = add;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operand_types() {
        let op = |size, float| MemOperand { address: 0, size, float };
        assert_eq!(operand_type(&op(4, true)), ValueType::F32.into());
        assert_eq!(operand_type(&op(8, false)), ValueType::I64.into());
        assert_eq!(operand_type(&op(0, false)), ValueType::I32.into());
        assert_eq!(operand_type(&op(16, true)), EntryType::Bytes(16));
    }
}

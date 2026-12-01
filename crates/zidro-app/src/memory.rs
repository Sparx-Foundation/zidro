//! The Memory tab: region list, search for text and bytes, hex view with
//! in-place editing, and a data inspector.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Instant;

use eframe::egui::{self, Align2, Margin, RichText, Sense, Stroke, Vec2, pos2};
use rust_i18n::t;
use zidro_core::address::Expr;
use zidro_core::{HeapBlock, Module, Protection, Region, RegionKind};
use zidro_scan::{Pattern, PatternHits, Progress, RegionFilter, ScanError, Tri, format_float};

use crate::session::Session;
use crate::structure::StructView;
use crate::theme::{self, medium, mono};

const BYTES_PER_ROW: u64 = 16;
const ROW_HEIGHT: f32 = 20.0;
const REGION_ROW_HEIGHT: f32 = 44.0;
const ADDR_WIDTH: f32 = 140.0;
const BYTE_WIDTH: f32 = 24.0;
/// Extra space between the two groups of eight bytes.
const GROUP_GAP: f32 = 10.0;
/// Most search results listed.
const FIND_LIMIT: usize = 10_000;
/// Most heap blocks read.
const HEAP_LIMIT: usize = 500_000;
const HEAP_ROW_HEIGHT: f32 = 24.0;
/// Protections offered for a region.
const PROTECTIONS: [(bool, bool, bool); 4] =
    [(true, false, false), (true, true, false), (true, false, true), (true, true, true)];

/// What the left panel shows.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Side {
    #[default]
    Regions,
    Find,
    Heaps,
}

/// A region's context menu entry, done with the session writable.
enum RegionAction {
    Dump(Region),
    Protect(Region, Protection),
}

/// The heap list: blocks read in the background, and how they're filtered.
#[derive(Default)]
struct Heaps {
    running: Option<Receiver<Result<Vec<HeapBlock>, String>>>,
    blocks: Option<Result<Vec<HeapBlock>, String>>,
    used_only: bool,
    min_size: String,
    /// Shown blocks: indexes, with the filter they're for.
    shown: Option<((bool, u64), Vec<usize>)>,
}

/// What the central panel shows.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum View {
    #[default]
    Hex,
    Structure,
}

/// How the search text is read.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Encoding {
    #[default]
    Utf8,
    Utf16,
    /// Hex bytes with `??` wildcards.
    Bytes,
}

/// A search running in the background: progress, result channel, start time.
type FindJob = (Arc<Progress>, Receiver<Result<PatternHits, ScanError>>, Instant);

#[derive(Default)]
struct Find {
    text: String,
    encoding: Encoding,
    match_case: bool,
    writable: Tri,
    executable: Tri,
    running: Option<FindJob>,
    /// Hits, how long the search took, and the encoding to preview them in.
    hits: Option<(PatternHits, f32, Encoding)>,
    error: Option<String>,
}

#[derive(Default)]
pub struct MemoryView {
    side: Side,
    view: View,
    find: Find,
    /// The structure dissector; its `add` is drained by the app.
    pub structure: StructView,
    /// Index into the session's regions.
    region: Option<usize>,
    /// Address of the selected byte.
    cursor: Option<u64>,
    /// First hex digit typed for the selected byte, waiting for the second.
    nibble: Option<u8>,
    goto: String,
    region_filter: String,
    /// Row to scroll to the top of the hex view on the next frame.
    scroll_to: Option<f32>,
    /// Scroll the region list to the selected region on the next frame.
    reveal_region: bool,
    /// Rows the hex view showed last frame, to keep the cursor in view.
    visible: std::ops::Range<usize>,
    message: Option<String>,
    /// Set when "Disassemble" was clicked; the app switches tabs.
    pub disassemble: Option<u64>,
    /// Set when "Mono …" was clicked; the app opens the Mono dissector.
    pub open_mono: bool,
    heaps: Heaps,
    region_action: Option<RegionAction>,
}

impl MemoryView {
    pub fn ui(&mut self, ui: &mut egui::Ui, session: &mut Session) {
        if self.region.is_none_or(|i| i >= session.regions.len()) {
            self.region = (!session.regions.is_empty()).then_some(0);
        }
        egui::Panel::left("memory-regions")
            .default_size(300.0)
            .size_range(180.0..=660.0)
            .resizable(true)
            .frame(theme::panel(theme::PANEL).inner_margin(Margin::same(12)))
            .show(ui, |ui| {
                let sides = [
                    (Side::Regions, t!("memory.tab_regions").into_owned()),
                    (Side::Find, t!("memory.tab_find").into_owned()),
                    (Side::Heaps, t!("memory.tab_heaps").into_owned()),
                ];
                theme::segmented(ui, "memory-side", &mut self.side, &sides);
                ui.add_space(6.0);
                match self.side {
                    Side::Regions => self.region_list(ui, session),
                    Side::Find => self.find_panel(ui, session),
                    Side::Heaps => self.heap_list(ui, session),
                }
            });
        if let Some(a) = self.region_action.take() {
            match region_action(session, a) {
                Ok(Some(done)) => crate::toast::show(ui.ctx(), crate::toast::Kind::Info, done),
                Ok(None) => {}
                Err(e) => self.message = Some(e),
            }
        }
        egui::Panel::right("memory-inspector")
            .default_size(260.0)
            .size_range(156.0..=572.0)
            .resizable(true)
            .frame(theme::panel(theme::PANEL).inner_margin(Margin::same(16)))
            .show(ui, |ui| self.inspector(ui, session));
        egui::CentralPanel::default().frame(theme::panel(theme::BG).inner_margin(Margin::symmetric(20, 12))).show(
            ui,
            |ui| {
                self.toolbar(ui, session);
                ui.add_space(8.0);
                match self.region.map(|i| session.regions[i].clone()) {
                    Some(_) if self.view == View::Structure => self.structure.ui(ui, session),
                    Some(region) => self.hex(ui, session, &region),
                    None => {
                        ui.label(RichText::new(t!("memory.no_regions")).color(theme::MUTED));
                    }
                }
            },
        );
        // Memory changes under us; keep the view live while it's shown.
        ui.ctx().request_repaint_after(crate::anim::LIVE_REFRESH);
    }

    /// Selects and scrolls to `addr` if a region contains it.
    /// Shows `layout` at `addr` in the structure view.
    pub fn open_structure(&mut self, session: &Session, addr: u64, layout: crate::structure::Structure) {
        self.go_to(session, addr);
        self.view = View::Structure;
        self.structure.show_layout(addr, layout);
    }

    pub fn go_to(&mut self, session: &Session, addr: u64) -> bool {
        let Some(i) = session.regions.iter().position(|r| r.contains(addr)) else { return false };
        self.region = Some(i);
        self.reveal_region = true;
        self.cursor = Some(addr);
        self.nibble = None;
        self.structure.set_base(addr);
        self.scroll_to = Some(row_of(&session.regions[i], addr) as f32 - 4.0);
        true
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, session: &mut Session) {
        ui.horizontal(|ui| {
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.goto)
                    .hint_text(t!("memory.goto_hint"))
                    .font(mono(13.0))
                    .desired_width(320.0)
                    .margin(Margin::symmetric(10, 7)),
            );
            let submit = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button(t!("memory.goto")).clicked() || submit {
                self.message = match Expr::parse(&self.goto).map_err(|e| e.to_string()) {
                    Ok(expr) => match session.resolve(&expr) {
                        Ok(addr) if self.go_to(session, addr) => None,
                        Ok(addr) => Some(t!("memory.not_mapped", addr = format!("{addr:X}")).into_owned()),
                        Err(e) => Some(e.to_string()),
                    },
                    Err(e) => Some(e),
                };
            }
            let before = self.view;
            let views = [
                (View::Hex, t!("memory.view_hex").into_owned()),
                (View::Structure, t!("memory.view_structure").into_owned()),
            ];
            let mut segments = theme::segmented(ui, "memory-view", &mut self.view, &views);
            if let Some(structure) = segments.pop() {
                structure.on_hover_text(t!("memory.view_structure_hint"));
            }
            if before == View::Hex
                && self.view == View::Structure
                && let Some(c) = self.cursor
            {
                self.structure.set_base(c);
            }
            if ui.button(t!("memory.mono")).on_hover_text(t!("memory.mono_hint")).clicked() {
                self.open_mono = true;
            }
            if ui.button(t!("memory.refresh_regions")).on_hover_text(t!("memory.refresh_regions_hint")).clicked() {
                let current = self.region.and_then(|i| session.regions.get(i)).map(|r| r.base);
                session.reload_maps();
                self.region = current.and_then(|b| session.regions.iter().position(|r| r.contains(b)));
            }
            if let Some(m) = &self.message {
                ui.label(RichText::new(m).color(theme::ERROR));
            }
        });
    }

    fn region_list(&mut self, ui: &mut egui::Ui, session: &Session) {
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.label(
            RichText::new(t!("memory.regions", count = session.regions.len())).font(medium(12.0)).color(theme::MUTED),
        );
        ui.add(
            egui::TextEdit::singleline(&mut self.region_filter)
                .hint_text(t!("memory.region_filter"))
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(10, 7)),
        );
        let f = self.region_filter.trim().to_lowercase();
        let rows: Vec<usize> = (0..session.regions.len())
            .filter(|&i| {
                f.is_empty() || region_label(&session.regions[i], &session.modules).to_lowercase().contains(&f)
            })
            .collect();
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut scroll = egui::ScrollArea::vertical().id_salt("regions").auto_shrink(false);
        if std::mem::take(&mut self.reveal_region)
            && let Some(pos) = rows.iter().position(|&i| Some(i) == self.region)
        {
            scroll = scroll.vertical_scroll_offset((pos as f32 - 2.0).max(0.0) * REGION_ROW_HEIGHT);
        }
        scroll.show_rows(ui, REGION_ROW_HEIGHT, rows.len(), |ui, range| {
            for &i in &rows[range] {
                let r = &session.regions[i];
                let (rect, resp) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), REGION_ROW_HEIGHT), Sense::click());
                let p = ui.painter_at(rect);
                let fill = theme::row_fill(ui, &resp, Some(i) == self.region);
                p.rect_filled(rect.shrink2(Vec2::new(0.0, 2.0)), 6.0, fill);
                let left = rect.left() + 10.0;
                p.text(
                    pos2(left, rect.top() + 13.0),
                    Align2::LEFT_CENTER,
                    format!("{:012X}", r.base),
                    mono(12.0),
                    theme::TEXT,
                );
                p.text(
                    pos2(rect.right() - 10.0, rect.top() + 13.0),
                    Align2::RIGHT_CENTER,
                    r.protection.to_string(),
                    mono(12.0),
                    if r.protection.execute { theme::ACCENT } else { theme::MUTED },
                );
                p.text(
                    pos2(left, rect.top() + 31.0),
                    Align2::LEFT_CENTER,
                    format!("{} · {}", region_label(r, &session.modules), format_size(r.size)),
                    egui::FontId::proportional(12.0),
                    theme::MUTED,
                );
                if resp.clicked() {
                    self.region = Some(i);
                    self.cursor = Some(r.base);
                    self.nibble = None;
                    self.scroll_to = Some(0.0);
                }
                resp.context_menu(|ui| {
                    if ui.button(t!("memory.dump")).clicked() {
                        self.region_action = Some(RegionAction::Dump(r.clone()));
                        ui.close();
                    }
                    ui.menu_button(t!("memory.protect"), |ui| {
                        for (read, write, execute) in PROTECTIONS {
                            let p = Protection { read, write, execute };
                            if ui
                                .add_enabled(
                                    p != r.protection,
                                    egui::Button::new(RichText::new(p.to_string()).font(mono(12.0))),
                                )
                                .clicked()
                            {
                                self.region_action = Some(RegionAction::Protect(r.clone(), p));
                                ui.close();
                            }
                        }
                    });
                });
            }
        });
    }

    fn heap_list(&mut self, ui: &mut egui::Ui, session: &Session) {
        let h = &mut self.heaps;
        if let Some(rx) = &h.running {
            match rx.try_recv() {
                Ok(r) => {
                    h.blocks = Some(r);
                    h.running = None;
                    h.shown = None;
                }
                Err(TryRecvError::Disconnected) => h.running = None,
                Err(TryRecvError::Empty) => ui.ctx().request_repaint_after(std::time::Duration::from_millis(100)),
            }
        }
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.horizontal(|ui| {
            if h.running.is_some() {
                ui.spinner();
                ui.label(RichText::new(t!("memory.heaps_reading")).size(12.0).color(theme::MUTED));
            } else if ui
                .add(theme::primary_button(t!("memory.heaps_read")))
                .on_hover_text(t!("memory.heaps_hint"))
                .clicked()
            {
                let (tx, rx) = std::sync::mpsc::channel();
                let handle = session.handle.clone();
                std::thread::spawn(move || {
                    let _ = tx.send(handle.heaps(HEAP_LIMIT).map_err(|e| e.to_string()));
                });
                h.running = Some(rx);
            }
        });
        let blocks = match &h.blocks {
            None => {
                ui.label(RichText::new(t!("memory.heaps_none_yet")).size(12.0).color(theme::FAINT));
                return;
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).size(12.0).color(theme::ERROR));
                return;
            }
            Some(Ok(b)) => b,
        };
        ui.checkbox(&mut h.used_only, t!("memory.heaps_used_only"));
        ui.horizontal(|ui| {
            ui.label(RichText::new(t!("memory.heaps_min_size")).size(12.0).color(theme::MUTED));
            ui.add(egui::TextEdit::singleline(&mut h.min_size).hint_text("0").font(mono(12.0)).desired_width(90.0));
        });
        let min = u64::from_str_radix(h.min_size.trim().trim_start_matches("0x"), 16).unwrap_or(0);
        let key = (h.used_only, min);
        if h.shown.as_ref().is_none_or(|(k, _)| *k != key) {
            let list = (0..blocks.len()).filter(|&i| (!key.0 || blocks[i].used) && blocks[i].size >= key.1).collect();
            h.shown = Some((key, list));
        }
        let shown = &h.shown.as_ref().expect("just built").1;
        let used: u64 = blocks.iter().filter(|b| b.used).map(|b| b.size).sum();
        let heaps = {
            let mut ids: Vec<u64> = blocks.iter().map(|b| b.heap).collect();
            ids.dedup();
            ids.len()
        };
        let more = if blocks.len() >= HEAP_LIMIT { "+" } else { "" };
        ui.label(
            RichText::new(t!(
                "memory.heaps_summary",
                blocks = format!("{}{more}", blocks.len()),
                heaps = heaps,
                used = format_size(used),
                shown = shown.len()
            ))
            .size(12.0)
            .color(theme::MUTED),
        );
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut go = None;
        egui::ScrollArea::vertical().id_salt("heap-blocks").auto_shrink(false).show_rows(
            ui,
            HEAP_ROW_HEIGHT,
            shown.len(),
            |ui, range| {
                for &i in &shown[range] {
                    let b = &blocks[i];
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), HEAP_ROW_HEIGHT), Sense::click());
                    let p = ui.painter_at(rect);
                    p.rect_filled(rect.shrink2(Vec2::new(0.0, 1.0)), 4.0, theme::row_fill(ui, &resp, false));
                    let y = rect.center().y;
                    p.text(
                        pos2(rect.left() + 8.0, y),
                        Align2::LEFT_CENTER,
                        format!("{:012X}", b.addr),
                        mono(12.0),
                        theme::TEXT,
                    );
                    p.text(
                        pos2(rect.right() - 60.0, y),
                        Align2::RIGHT_CENTER,
                        format!("{:X}", b.size),
                        mono(12.0),
                        theme::MUTED,
                    );
                    let state = if b.used { t!("memory.heap_used") } else { t!("memory.heap_free") };
                    let color = if b.used { theme::OK } else { theme::FAINT };
                    p.text(
                        pos2(rect.right() - 8.0, y),
                        Align2::RIGHT_CENTER,
                        state,
                        egui::FontId::proportional(11.0),
                        color,
                    );
                    if resp.on_hover_text(t!("memory.heap_hint")).clicked() {
                        go = Some(b.addr);
                    }
                }
            },
        );
        if let Some(a) = go
            && self.go_to(session, a)
        {
            self.cursor = Some(a);
        }
    }

    fn find_panel(&mut self, ui: &mut egui::Ui, session: &Session) {
        self.poll_find(ui.ctx());
        let f = &mut self.find;
        ui.spacing_mut().item_spacing.y = 8.0;
        let hint = if f.encoding == Encoding::Bytes { t!("disasm.pattern_hint") } else { t!("memory.find_hint") };
        let font = if f.encoding == Encoding::Bytes { mono(13.0) } else { egui::FontId::proportional(13.0) };
        let edit = ui.add(
            egui::TextEdit::singleline(&mut f.text)
                .hint_text(hint)
                .font(font)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(10, 7)),
        );
        let submit = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let encodings = [
            (Encoding::Utf8, t!("memory.utf8").into_owned()),
            (Encoding::Utf16, t!("memory.utf16").into_owned()),
            (Encoding::Bytes, t!("memory.bytes").into_owned()),
        ];
        theme::segmented(ui, "memory-find-encoding", &mut f.encoding, &encodings);
        ui.add_enabled(f.encoding != Encoding::Bytes, egui::Checkbox::new(&mut f.match_case, t!("memory.match_case")));
        ui.horizontal(|ui| {
            theme::tri_checkbox(ui, &mut f.writable, t!("scan.writable"));
            theme::tri_checkbox(ui, &mut f.executable, t!("scan.executable"));
        });
        if let Some((p, _, _)) = &f.running {
            if ui.button(t!("scan.cancel")).clicked() {
                p.cancel();
            }
        } else if ui.add(theme::primary_button(t!("disasm.search"))).clicked() || submit {
            self.start_find(session);
        }
        let f = &mut self.find;
        if let Some(e) = &f.error {
            ui.add(egui::Label::new(RichText::new(e).size(12.0).color(theme::ERROR)).wrap());
        }
        let Some((hits, seconds, encoding)) = &f.hits else { return };
        let count = if hits.truncated {
            t!("disasm.hits_truncated", n = hits.addresses.len())
        } else {
            t!("disasm.hits", n = hits.addresses.len())
        };
        ui.label(RichText::new(format!("{count} · {seconds:.2} s")).size(12.0).color(theme::MUTED));
        let encoding = *encoding;
        let mut go = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical().id_salt("find-hits").auto_shrink(false).show_rows(
            ui,
            REGION_ROW_HEIGHT,
            hits.addresses.len(),
            |ui, range| {
                for &addr in &hits.addresses[range] {
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), REGION_ROW_HEIGHT), Sense::click());
                    let p = ui.painter_at(rect);
                    let fill = theme::row_fill(ui, &resp, self.cursor == Some(addr));
                    p.rect_filled(rect.shrink2(Vec2::new(0.0, 2.0)), 6.0, fill);
                    let left = rect.left() + 10.0;
                    p.text(
                        pos2(left, rect.top() + 13.0),
                        Align2::LEFT_CENTER,
                        format!("{addr:012X}"),
                        mono(12.0),
                        theme::TEXT,
                    );
                    p.text(
                        pos2(left, rect.top() + 31.0),
                        Align2::LEFT_CENTER,
                        preview(session, addr, encoding),
                        mono(11.0),
                        theme::MUTED,
                    );
                    if resp.clicked() {
                        go = Some(addr);
                    }
                }
            },
        );
        if let Some(a) = go {
            self.go_to(session, a);
        }
    }

    fn start_find(&mut self, session: &Session) {
        let f = &mut self.find;
        let pattern = match f.encoding {
            Encoding::Bytes => Pattern::parse(&f.text),
            e => Pattern::text(&f.text, e == Encoding::Utf16, f.match_case),
        };
        let pattern = match pattern {
            Ok(p) => p,
            Err(e) => {
                f.error = Some(e.to_string());
                return;
            }
        };
        let filter = RegionFilter { writable: f.writable, executable: f.executable, ..RegionFilter::all() };
        let (handle, regions) = (Arc::clone(&session.handle), session.regions.clone());
        let progress = Arc::new(Progress::default());
        let (tx, rx) = std::sync::mpsc::channel();
        let p = progress.clone();
        std::thread::spawn(move || {
            let _ = tx.send(zidro_scan::scan_pattern(&*handle, &regions, &pattern, &filter, FIND_LIMIT, &p));
        });
        f.running = Some((progress, rx, Instant::now()));
        f.error = None;
    }

    fn poll_find(&mut self, ctx: &egui::Context) {
        let f = &mut self.find;
        let Some((_, rx, started)) = &f.running else { return };
        match rx.try_recv() {
            Err(TryRecvError::Empty) => ctx.request_repaint_after(std::time::Duration::from_millis(50)),
            Err(TryRecvError::Disconnected) => {
                f.running = None;
                f.error = Some(t!("scan.crashed").into_owned());
            }
            Ok(result) => {
                let seconds = started.elapsed().as_secs_f32();
                f.running = None;
                match result {
                    Ok(h) => f.hits = Some((h, seconds, f.encoding)),
                    Err(ScanError::Cancelled) => {}
                    Err(e) => f.error = Some(e.to_string()),
                }
            }
        }
    }

    fn hex(&mut self, ui: &mut egui::Ui, session: &mut Session, region: &Region) {
        let rows = region.size.div_ceil(BYTES_PER_ROW) as usize;
        let byte_x = |col: u64| ADDR_WIDTH + col as f32 * BYTE_WIDTH + if col >= 8 { GROUP_GAP } else { 0.0 };
        let ascii_x = byte_x(BYTES_PER_ROW) + 16.0;

        // Column header.
        let (head, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::hover());
        let p = ui.painter();
        p.text(
            pos2(head.left(), head.center().y),
            Align2::LEFT_CENTER,
            t!("memory.address"),
            medium(12.0),
            theme::MUTED,
        );
        for col in 0..BYTES_PER_ROW {
            let x = head.left() + byte_x(col) + BYTE_WIDTH / 2.0;
            p.text(pos2(x, head.center().y), Align2::CENTER_CENTER, format!("{col:02X}"), mono(12.0), theme::FAINT);
        }
        p.text(pos2(head.left() + ascii_x, head.center().y), Align2::LEFT_CENTER, "ASCII", medium(12.0), theme::MUTED);
        p.hline(head.x_range(), head.bottom() + 2.0, Stroke::new(1.0, theme::LINE));
        ui.add_space(4.0);

        // show_rows adds the item spacing to the row height.
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut scroll = egui::ScrollArea::vertical().id_salt("hex").auto_shrink(false);
        if let Some(row) = self.scroll_to.take() {
            scroll = scroll.vertical_scroll_offset(row.max(0.0) * ROW_HEIGHT);
        }
        let mut clicked = None;
        scroll.show_rows(ui, ROW_HEIGHT, rows, |ui, range| {
            self.visible = range.clone();
            let start = region.base + range.start as u64 * BYTES_PER_ROW;
            let len = ((range.end - range.start) as u64 * BYTES_PER_ROW).min(region.end() - start) as usize;
            let mut buf = vec![0u8; len];
            let readable = session.handle.read(start, &mut buf).unwrap_or(0);
            for row in range {
                let addr = region.base + row as u64 * BYTES_PER_ROW;
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::click());
                let p = ui.painter_at(rect);
                let y = rect.center().y;
                p.text(pos2(rect.left(), y), Align2::LEFT_CENTER, format!("{addr:012X}"), mono(13.0), theme::MUTED);
                let mut ascii = String::with_capacity(16);
                for col in 0..BYTES_PER_ROW.min(region.end() - addr) {
                    let a = addr + col;
                    let off = (a - start) as usize;
                    let byte = (off < readable).then(|| buf[off]);
                    let x = rect.left() + byte_x(col);
                    let cell = egui::Rect::from_min_size(pos2(x, rect.top()), Vec2::new(BYTE_WIDTH, ROW_HEIGHT));
                    let selected = self.cursor == Some(a);
                    if selected {
                        p.rect_filled(cell.shrink(1.0), 3.0, theme::ACCENT);
                    }
                    let text = match (selected, self.nibble, byte) {
                        (true, Some(n), _) => format!("{n:X}_"),
                        (_, _, Some(b)) => format!("{b:02X}"),
                        (_, _, None) => "??".into(),
                    };
                    let color = match (selected, byte) {
                        (true, _) => theme::ON_ACCENT,
                        (_, Some(0)) => theme::FAINT,
                        (_, Some(_)) => theme::TEXT,
                        (_, None) => theme::FAINT,
                    };
                    p.text(cell.center(), Align2::CENTER_CENTER, text, mono(13.0), color);
                    ascii.push(match byte {
                        Some(b) if b.is_ascii_graphic() || b == b' ' => b as char,
                        _ => '.',
                    });
                }
                p.text(pos2(rect.left() + ascii_x, y), Align2::LEFT_CENTER, ascii, mono(13.0), theme::MUTED);
                if resp.clicked()
                    && let Some(pos) = resp.interact_pointer_pos()
                {
                    let x = pos.x - rect.left();
                    clicked =
                        (0..BYTES_PER_ROW).find(|&c| x >= byte_x(c) && x < byte_x(c) + BYTE_WIDTH).map(|c| addr + c);
                }
            }
        });
        if let Some(a) = clicked
            && a < region.end()
        {
            self.cursor = Some(a);
            self.nibble = None;
        }
        self.keyboard(ui, session, region);
    }

    /// Arrow keys move the cursor; hex digits overwrite the selected byte.
    fn keyboard(&mut self, ui: &mut egui::Ui, session: &mut Session, region: &Region) {
        let Some(cursor) = self.cursor else { return };
        // Leave typing to text fields that have focus.
        if ui.memory(|m| m.focused().is_some()) {
            return;
        }
        let events = ui.input(|i| i.events.clone());
        let mut cursor = cursor;
        for e in events {
            match e {
                egui::Event::Key { key, pressed: true, .. } => {
                    let step: i64 = match key {
                        egui::Key::ArrowLeft => -1,
                        egui::Key::ArrowRight => 1,
                        egui::Key::ArrowUp => -(BYTES_PER_ROW as i64),
                        egui::Key::ArrowDown => BYTES_PER_ROW as i64,
                        egui::Key::Escape => {
                            self.nibble = None;
                            0
                        }
                        _ => 0,
                    };
                    if step != 0 {
                        let next = cursor.wrapping_add_signed(step);
                        if region.contains(next) {
                            cursor = next;
                            self.nibble = None;
                            self.follow(region, next);
                        }
                    }
                }
                egui::Event::Text(text) => {
                    for d in text.chars().filter_map(|c| c.to_digit(16)) {
                        let d = d as u8;
                        match self.nibble.take() {
                            None => self.nibble = Some(d),
                            Some(high) => {
                                match session.handle.write(cursor, &[high << 4 | d]) {
                                    Ok(_) => self.message = None,
                                    Err(e) => self.message = Some(e.to_string()),
                                }
                                if region.contains(cursor + 1) {
                                    cursor += 1;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        self.cursor = Some(cursor);
    }

    /// Scrolls just enough to keep `addr` in view after a cursor move.
    fn follow(&mut self, region: &Region, addr: u64) {
        let row = row_of(region, addr);
        // The first and last rendered rows can be partly hidden.
        let (first, last) = (self.visible.start + 1, self.visible.end.saturating_sub(2));
        if row < first {
            self.scroll_to = Some(row as f32);
        } else if row > last {
            self.scroll_to = Some((row + first - last) as f32 - 1.0);
        }
    }

    fn inspector(&mut self, ui: &mut egui::Ui, session: &Session) {
        ui.spacing_mut().item_spacing.y = 6.0;
        ui.label(RichText::new(t!("memory.inspector")).font(medium(12.0)).color(theme::MUTED));
        let Some(addr) = self.cursor else {
            ui.label(RichText::new(t!("memory.select_byte")).size(12.0).color(theme::FAINT));
            return;
        };
        ui.label(RichText::new(format!("{addr:012X}")).font(mono(13.0)));
        if let Some(m) = session.modules.iter().find(|m| m.contains(addr)) {
            ui.label(RichText::new(format!("{}+{:X}", m.name, addr - m.base)).font(mono(12.0)).color(theme::MUTED));
        }
        ui.add_space(6.0);
        let mut b = [0u8; 8];
        let n = session.handle.read(addr, &mut b).unwrap_or(0);
        let rows: [(&str, usize, String); 10] = [
            ("i8", 1, (b[0] as i8).to_string()),
            ("u8", 1, b[0].to_string()),
            ("i16", 2, i16::from_le_bytes([b[0], b[1]]).to_string()),
            ("u16", 2, u16::from_le_bytes([b[0], b[1]]).to_string()),
            ("i32", 4, i32::from_le_bytes(b[..4].try_into().unwrap()).to_string()),
            ("u32", 4, u32::from_le_bytes(b[..4].try_into().unwrap()).to_string()),
            ("i64", 8, i64::from_le_bytes(b).to_string()),
            ("float", 4, format_float(f32::from_le_bytes(b[..4].try_into().unwrap()).into())),
            ("double", 8, format_float(f64::from_le_bytes(b))),
            ("pointer", 8, format!("{:X}", u64::from_le_bytes(b))),
        ];
        egui::Grid::new("inspector").num_columns(2).spacing(Vec2::new(16.0, 6.0)).show(ui, |ui| {
            for (name, size, value) in rows {
                ui.label(RichText::new(name).font(mono(12.0)).color(theme::MUTED));
                let value = if n >= size { value } else { "??".into() };
                ui.add(egui::Label::new(RichText::new(value).font(mono(12.0))).truncate());
                ui.end_row();
            }
        });
        ui.add_space(12.0);
        if ui.button(t!("memory.disassemble")).clicked() {
            self.disassemble = Some(addr);
        }
        ui.add_space(12.0);
        ui.label(RichText::new(t!("memory.edit_hint")).size(12.0).color(theme::FAINT));
    }
}

/// What is at `addr` now, as text in `encoding` or as bytes.
fn preview(session: &Session, addr: u64, encoding: Encoding) -> String {
    let mut buf = [0u8; 48];
    let n = session.read_some(addr, &mut buf);
    let buf = &buf[..n];
    let text: String = match encoding {
        Encoding::Utf8 => String::from_utf8_lossy(buf).into_owned(),
        Encoding::Utf16 => char::decode_utf16(buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])))
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
        Encoding::Bytes => return buf.iter().take(12).map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "),
    };
    // Up to the terminator, on one line.
    text.split('\0').next().unwrap_or("").chars().map(|c| if c.is_control() { '·' } else { c }).take(40).collect()
}

fn row_of(region: &Region, addr: u64) -> usize {
    (addr.saturating_sub(region.base) / BYTES_PER_ROW) as usize
}

/// The module name for image regions, otherwise the kind.
fn region_label(r: &Region, modules: &[Module]) -> String {
    match r.kind {
        RegionKind::Image => modules
            .iter()
            .find(|m| m.contains(r.base))
            .map(|m| m.name.clone())
            .unwrap_or_else(|| t!("memory.kind_image").into_owned()),
        RegionKind::Mapped => t!("memory.kind_mapped").into_owned(),
        RegionKind::Private => t!("memory.kind_private").into_owned(),
    }
}

/// Dumps or reprotects a region; returns what happened (nothing if the
/// file dialog was cancelled), or why it failed.
fn region_action(session: &mut Session, action: RegionAction) -> Result<Option<String>, String> {
    match action {
        RegionAction::Dump(r) => {
            let name = format!("{:X}-{:X}.bin", r.base, r.end());
            let Some(path) = rfd::FileDialog::new().set_file_name(name).save_file() else { return Ok(None) };
            match dump(session, r.base, r.size, &path) {
                Ok(n) => Ok(Some(t!("memory.dumped", size = format_size(n), path = path.display()).into_owned())),
                Err(e) => Err(t!("memory.dump_failed", error = e).into_owned()),
            }
        }
        RegionAction::Protect(r, p) => match session.handle.protect(r.base, r.size as usize, p) {
            Ok(_) => {
                session.reload_maps();
                Ok(Some(
                    t!("memory.protected", addr = format!("{:X}", r.base), protection = p.to_string()).into_owned(),
                ))
            }
            Err(e) => Err(t!("memory.protect_failed", error = e).into_owned()),
        },
    }
}

/// Writes `size` bytes at `addr` to `path`; unreadable pages become zeros.
/// Returns how many bytes were written.
pub fn dump(session: &Session, addr: u64, size: u64, path: &std::path::Path) -> std::io::Result<u64> {
    use std::io::Write;
    let mut file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut buf = vec![0u8; 1 << 20];
    let mut at = addr;
    while at < addr + size {
        let n = ((addr + size - at) as usize).min(buf.len());
        let chunk = &mut buf[..n];
        chunk.fill(0);
        // Past a gap, go on page by page.
        let mut done = session.read_some(at, chunk);
        while done < n {
            let page = ((at + done as u64) | 0xFFF) + 1 - at;
            let page = (page as usize).min(n);
            done = page.max(done + 1).min(n);
            done += session.read_some(at + done as u64, &mut chunk[done..]);
        }
        file.write_all(chunk)?;
        at += n as u64;
    }
    file.flush()?;
    Ok(size)
}

fn format_size(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} GiB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        n => format!("{} KiB", n.div_ceil(1024)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(format_size(4096), "4 KiB");
        assert_eq!(format_size(3 << 20), "3.0 MiB");
    }
}

//! The Disassembler tab: a listing that follows branches, a symbol list, and
//! patching with restore.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Instant;

use eframe::egui::{self, Align2, Color32, Margin, Rect, RichText, Sense, Stroke, Vec2, pos2};
use rust_i18n::t;
use zidro_core::address::Expr;
use zidro_disasm::{Flow, Insn, SymbolKind, Xref, back, decode};
use zidro_scan::{Pattern, Progress, RegionFilter, ScanError, ValueType};
use zidro_zigil::Capture;

use crate::address_list::menu_item;
use crate::breakpoints::{self, Breakpoints};
use crate::notes::{NoteEdit, Notes};
use crate::session::Session;
use crate::theme::{self, medium, mono};

const ROW_HEIGHT: f32 = 22.0;
const SYMBOL_ROW_HEIGHT: f32 = 40.0;
const BYTES_X: f32 = 120.0;
const MNEMONIC_X: f32 = 290.0;
const OPERANDS_X: f32 = 360.0;
/// Where the target column starts; long operands push it further right.
const COMMENT_X: f32 = 600.0;
/// Bytes shown per instruction before the rest is elided.
const MAX_BYTES: usize = 7;
/// Instructions decoded beyond the visible ones, for scrolling down.
const LOOKAHEAD: usize = 16;
/// Room left of the addresses for breakpoint markers; a click there toggles one.
const GUTTER: f32 = 14.0;

pub enum Action {
    None,
    ShowInMemory(u64),
    /// Add an address expression to the address list.
    AddToList {
        address: String,
        ty: ValueType,
        description: String,
    },
    /// Open "what addresses this instruction accesses" for the instruction here.
    FindReached(u64),
    /// Change the user's label or comment at an address.
    SetNote(u64, NoteEdit),
}

/// Shortcut keys of the listing.
mod keys {
    use eframe::egui::{Key, KeyboardShortcut, Modifiers};

    pub const BREAKPOINT: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::F2);
    pub const RESUME: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::F9);
    pub const STEP_INTO: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::F7);
    pub const STEP_OVER: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::F8);
    pub const STEP_OUT: KeyboardShortcut = KeyboardShortcut::new(Modifiers::SHIFT, Key::F8);
    pub const LABEL: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::N);
    /// Typed as text: on many layouts `;` needs Shift, which a shortcut wouldn't match.
    pub const COMMENT: &str = ";";
}

/// A context menu entry picked on an instruction (by index into the listing).
#[derive(Clone, Copy)]
enum RowAction {
    ToggleBreakpoint(u64),
    AddAddress(usize),
    AddTarget(usize),
    Copy(u64),
    ShowInMemory(u64),
    FindReached(u64),
    EditNote(u64, NoteField),
}

/// Which part of a note the edit dialog changes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NoteField {
    Label,
    Comment,
}

/// The dialog that edits a label or comment.
struct NoteDialog {
    addr: u64,
    field: NoteField,
    text: String,
    focused: bool,
    error: Option<String>,
}

/// A row of the symbol list.
#[derive(Clone, Copy)]
enum Item {
    Module(usize),
    Symbol(usize),
}

/// A row of the listing: a label above a symbol, or an instruction.
enum Row {
    Label(String),
    Insn(usize),
}

/// What the left panel shows.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Side {
    #[default]
    Symbols,
    Search,
}

/// What the pattern search looks for.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum SearchKind {
    /// Bytes with wildcards, in any memory.
    #[default]
    Bytes,
    /// A zigil pattern of decoded instructions, in one module.
    Zigil,
}

/// One search result; byte searches capture nothing.
struct Hit {
    addr: u64,
    /// Variables and what they captured, addresses already made absolute.
    captures: Vec<(String, Capture)>,
}

struct Hits {
    rows: Vec<Hit>,
    truncated: bool,
}

/// `Ok(None)` is a cancelled search.
type SearchResult = Result<Option<Hits>, String>;

/// A pattern search running in the background: progress (byte searches
/// only), result channel, start time.
type SearchJob = (Option<Arc<Progress>>, Receiver<SearchResult>, Instant);

/// The pattern search panel.
#[derive(Default)]
struct Search {
    kind: SearchKind,
    pattern: String,
    zigil: String,
    /// Index into the session's modules; `None` searches all memory.
    module: Option<usize>,
    running: Option<SearchJob>,
    /// The zigil search first has to analyze this module.
    analyzing: Option<String>,
    hits: Option<(Hits, f32)>,
    error: Option<String>,
}

/// A references lookup: the address, and the result once the module is indexed.
struct Refs {
    target: u64,
    running: Option<Receiver<Result<Vec<Xref>, String>>>,
    /// The module had to be indexed first, which takes a moment.
    indexing: bool,
    result: Option<Result<Vec<Xref>, String>>,
}

/// Most pattern search results listed.
const SEARCH_LIMIT: usize = 10_000;

#[derive(Default)]
pub struct DisasmView {
    /// First address of the listing.
    start: Option<u64>,
    selected: Option<u64>,
    /// The other end of a Shift+click selection.
    anchor: Option<u64>,
    side: Side,
    search: Search,
    refs: Option<Refs>,
    /// The signature checked last, and how often it matched in its module.
    sig_count: Option<(String, Result<usize, String>)>,
    /// Where "Back" returns to.
    history: Vec<u64>,
    goto: String,
    filter: String,
    /// The filtered symbol list, with the filter and symbol list it was built for.
    items: Option<(String, u64, Vec<Item>)>,
    patch: String,
    /// The instruction being typed into the assembler box.
    asm: String,
    /// The injected code being typed into the code-cave box.
    cave_asm: String,
    /// Active code-cave injections, by the site they redirect.
    injections: BTreeMap<u64, zidro_inject::Injection>,
    /// Original bytes of every patched range, by address.
    patches: BTreeMap<u64, Vec<u8>>,
    /// The instructions decoded last frame.
    insns: Vec<Insn>,
    /// How many instructions fit last frame.
    visible: usize,
    /// Scroll distance not yet turned into whole rows.
    scroll: f32,
    /// The go-to field took this frame's Enter; the listing must not also use it.
    submitted: bool,
    message: Option<String>,
    pub breakpoints: Breakpoints,
    /// What was added to the address list last, as feedback.
    added: Option<String>,
    note: Option<NoteDialog>,
}

impl DisasmView {
    pub fn ui(&mut self, ui: &mut egui::Ui, session: &mut Session) -> Action {
        if self.start.is_none() {
            self.start = default_start(session);
            self.selected = self.start;
        }
        let mut action = Action::None;
        egui::Panel::left("disasm-symbols")
            .default_size(300.0)
            .size_range(180.0..=660.0)
            .resizable(true)
            .frame(theme::panel(theme::PANEL).inner_margin(Margin::same(12)))
            .show(ui, |ui| {
                let sides = [
                    (Side::Symbols, t!("disasm.tab_symbols").into_owned()),
                    (Side::Search, t!("disasm.tab_search").into_owned()),
                ];
                theme::segmented(ui, "disasm-side", &mut self.side, &sides);
                ui.add_space(6.0);
                match self.side {
                    Side::Symbols => self.symbol_list(ui, session),
                    Side::Search => self.search_panel(ui, session),
                }
            });
        egui::Panel::right("disasm-inspector")
            .default_size(280.0)
            .size_range(168.0..=616.0)
            .resizable(true)
            .frame(theme::panel(theme::PANEL).inner_margin(Margin::same(16)))
            .show(ui, |ui| {
                egui::ScrollArea::vertical().id_salt("disasm-inspector").show(ui, |ui| {
                    self.inspector(ui, session, &mut action);
                });
            });
        if self.breakpoints.active() {
            egui::Panel::bottom("disasm-debugger")
                .default_size(260.0)
                .size_range(200.0..=640.0)
                .resizable(true)
                .frame(theme::panel(theme::PANEL).inner_margin(Margin::same(12)))
                .show(ui, |ui| match self.breakpoints.debug_panel(ui, session) {
                    breakpoints::Request::GoTo(a) => self.go_to(a),
                    breakpoints::Request::Memory(a) => action = Action::ShowInMemory(a),
                    breakpoints::Request::None => {}
                });
        }
        egui::CentralPanel::default().frame(theme::panel(theme::BG).inner_margin(Margin::symmetric(20, 12))).show(
            ui,
            |ui| {
                self.toolbar(ui, session);
                if self.breakpoints.active() {
                    ui.add_space(6.0);
                    self.breakpoints.toolbar(ui, session);
                }
                ui.add_space(8.0);
                self.listing(ui, session, &mut action);
            },
        );
        self.note_dialog(ui.ctx(), session, &mut action);
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
        action
    }

    /// Shows `addr` at the top of the listing, remembering where we were.
    pub fn go_to(&mut self, addr: u64) {
        if let Some(s) = self.start
            && s != addr
        {
            self.history.push(s);
        }
        self.start = Some(addr);
        self.selected = Some(addr);
        self.anchor = None;
        self.message = None;
    }

    /// Runs the breakpoints whichever tab is open; returns where the process just stopped.
    pub fn poll(&mut self, ctx: &egui::Context, session: &Session) -> Option<u64> {
        let at = self.breakpoints.poll(ctx, session);
        if let Some(a) = at {
            // Stepping through what is on screen keeps the listing where it is.
            let shown = self.insns.iter().take(self.visible.saturating_sub(2)).any(|i| i.addr == a);
            if shown {
                self.selected = Some(a);
                self.anchor = None;
            } else {
                self.go_to(a);
            }
        }
        at
    }

    fn go_back(&mut self) {
        if let Some(a) = self.history.pop() {
            self.start = Some(a);
            self.selected = Some(a);
        }
    }

    /// Follows a branch into the listing, or opens data in the memory view.
    fn follow(&mut self, session: &Session, target: u64, action: &mut Action) {
        let code = session.regions.iter().any(|r| r.contains(target) && r.protection.execute);
        if code {
            self.go_to(target);
        } else {
            *action = Action::ShowInMemory(target);
        }
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, session: &Session) {
        ui.horizontal(|ui| {
            let back = ui.add_enabled(!self.history.is_empty(), egui::Button::new("←").min_size(Vec2::new(34.0, 32.0)));
            if back.on_hover_text(t!("disasm.back")).clicked() {
                self.go_back();
            }
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.goto)
                    .hint_text(t!("disasm.goto_hint"))
                    .font(mono(13.0))
                    .desired_width(340.0)
                    .margin(Margin::symmetric(10, 7)),
            );
            let submit = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            self.submitted = submit;
            if ui.button(t!("memory.goto")).clicked() || submit {
                match Expr::parse(&self.goto).map_err(|e| e.to_string()) {
                    Ok(expr) => match session.resolve(&expr) {
                        Ok(addr) => self.go_to(addr),
                        Err(e) => self.message = Some(e.to_string()),
                    },
                    Err(e) => self.message = Some(e),
                }
            }
            if let Some(m) = &self.message {
                ui.label(RichText::new(m).color(theme::ERROR));
            }
        });
    }

    fn listing(&mut self, ui: &mut egui::Ui, session: &Session, action: &mut Action) {
        let Some(start) = self.start else {
            ui.label(RichText::new(t!("disasm.no_code")).color(theme::MUTED));
            return;
        };
        let (head, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::hover());
        let p = ui.painter();
        for (x, key) in [
            (0.0, "disasm.col_address"),
            (BYTES_X, "disasm.col_bytes"),
            (MNEMONIC_X, "disasm.col_instruction"),
            (COMMENT_X, "disasm.col_comment"),
        ] {
            p.text(
                pos2(head.left() + 8.0 + GUTTER + x, head.center().y),
                Align2::LEFT_CENTER,
                t!(key),
                medium(12.0),
                theme::MUTED,
            );
        }
        p.hline(head.x_range(), head.bottom() + 2.0, Stroke::new(1.0, theme::LINE));
        ui.add_space(4.0);

        ui.spacing_mut().item_spacing.y = 0.0;
        let area = ui.available_rect_before_wrap();
        let rows = ((area.height() / ROW_HEIGHT) as usize).max(1);
        let mut buf = vec![0u8; (rows + LOOKAHEAD) * 15];
        let n = session.read_some(start, &mut buf);
        buf.truncate(n);
        let buf = self.breakpoints.unpatched(start, &buf);
        self.insns = decode(&buf, start, rows + LOOKAHEAD);
        if self.insns.is_empty() {
            ui.label(RichText::new(t!("disasm.unreadable", addr = format!("{start:X}"))).color(theme::MUTED));
            return;
        }

        // Labels above exported symbols and entry points take a row each.
        let mut layout = Vec::with_capacity(rows);
        for (i, insn) in self.insns.iter().enumerate() {
            if layout.len() >= rows {
                break;
            }
            if let Some(name) = label_at(session, insn.addr) {
                layout.push(Row::Label(name));
            }
            if layout.len() < rows {
                layout.push(Row::Insn(i));
            }
        }
        self.visible = layout.iter().filter(|r| matches!(r, Row::Insn(_))).count().max(1);

        let mut clicked_target = None;
        let mut menu = None;
        for row in &layout {
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_HEIGHT), Sense::click());
            let i = match *row {
                Row::Label(ref name) => {
                    ui.painter().text(
                        pos2(rect.left(), rect.center().y),
                        Align2::LEFT_CENTER,
                        format!("{name}:"),
                        mono(13.0),
                        theme::ACCENT,
                    );
                    continue;
                }
                Row::Insn(i) => i,
            };
            let insn = &self.insns[i];
            let in_gutter = resp.interact_pointer_pos().is_some_and(|p| p.x < rect.left() + 8.0 + GUTTER);
            if resp.clicked() && in_gutter {
                menu = Some(RowAction::ToggleBreakpoint(insn.addr));
            } else if resp.clicked() || resp.secondary_clicked() {
                if resp.clicked() && ui.input(|i| i.modifiers.shift) {
                    self.anchor = self.anchor.or(self.selected);
                } else {
                    self.anchor = None;
                }
                self.selected = Some(insn.addr);
            }
            if resp.double_clicked()
                && let Some(t) = insn.target
            {
                clicked_target = Some(t);
            }
            let link = self.paint_row(ui, session, rect, insn, resp.hovered());
            if let Some(link) = &link
                && link.clicked()
            {
                clicked_target = insn.target;
            }
            let has_bp = self.breakpoints.has(insn.addr);
            // Long comments are cut off at the edge; the whole text shows on hover.
            let resp = match session.note(insn.addr).map(|n| n.comment.as_str()).filter(|c| !c.is_empty()) {
                Some(c) => resp.on_hover_text(c),
                None => resp,
            };
            for r in std::iter::once(resp).chain(link) {
                r.context_menu(|ui| {
                    if let Some(a) = row_menu(ui, insn, i, has_bp) {
                        menu = Some(a);
                        ui.close();
                    }
                });
            }
        }
        if let Some(t) = clicked_target {
            self.follow(session, t, action);
        }
        if let Some(m) = menu {
            self.row_action(ui, session, m, action);
        }

        if ui.rect_contains_pointer(area) {
            self.scroll += ui.input(|i| i.smooth_scroll_delta.y);
        }
        let lines = (self.scroll / ROW_HEIGHT).trunc();
        self.scroll -= lines * ROW_HEIGHT;
        let lines = lines as i64;
        if lines < 0 {
            self.scroll_down((-lines) as usize);
        } else if lines > 0 {
            self.scroll_up(session, lines as usize);
        }
        self.keyboard(ui, session, action);
    }

    /// Paints one instruction; returns the response of its target link, if it has one.
    fn paint_row(
        &self,
        ui: &egui::Ui,
        session: &Session,
        rect: Rect,
        insn: &Insn,
        hovered: bool,
    ) -> Option<egui::Response> {
        let p = ui.painter_at(rect);
        let y = rect.center().y;
        let selected = self.in_selection(insn.addr);
        let held = self.breakpoints.paused().is_some_and(|h| h.registers.rip == insn.addr);
        if held {
            p.rect_filled(rect, 4.0, theme::WARM.gamma_multiply(0.22));
        } else if selected {
            p.rect_filled(rect, 4.0, theme::ACCENT_BG);
        } else if hovered {
            p.rect_filled(rect, 4.0, theme::RAISED);
        }
        let patched = self.is_patched(insn.addr, insn.len());
        if patched {
            p.rect_filled(Rect::from_min_size(rect.min, Vec2::new(3.0, ROW_HEIGHT)), 1.0, theme::OK);
        }
        let dot = pos2(rect.left() + 4.0 + GUTTER / 2.0, y);
        if held {
            let tip = [pos2(dot.x - 3.5, y - 6.0), pos2(dot.x + 5.0, y), pos2(dot.x - 3.5, y + 6.0)];
            p.add(egui::Shape::convex_polygon(tip.to_vec(), theme::WARM, Stroke::NONE));
        } else if self.breakpoints.has(insn.addr) {
            p.circle_filled(dot, 4.5, theme::ERROR);
        } else if hovered && ui.rect_contains_pointer(Rect::from_center_size(dot, Vec2::new(GUTTER + 8.0, ROW_HEIGHT)))
        {
            p.circle_stroke(dot, 4.0, Stroke::new(1.0, theme::FAINT));
        }
        let x = rect.left() + 8.0 + GUTTER;
        let addr_color = if selected { theme::TEXT } else { theme::MUTED };
        p.text(pos2(x, y), Align2::LEFT_CENTER, format!("{:012X}", insn.addr), mono(13.0), addr_color);
        let mut bytes: Vec<String> = insn.bytes.iter().take(MAX_BYTES).map(|b| format!("{b:02X}")).collect();
        if insn.len() > MAX_BYTES {
            bytes.push("…".into());
        }
        let bytes_color = if patched { theme::OK } else { theme::FAINT };
        p.text(pos2(x + BYTES_X, y), Align2::LEFT_CENTER, bytes.join(" "), mono(12.0), bytes_color);
        p.text(pos2(x + MNEMONIC_X, y), Align2::LEFT_CENTER, &insn.mnemonic, mono(13.0), flow_color(insn.flow));
        let operands = p.text(pos2(x + OPERANDS_X, y), Align2::LEFT_CENTER, &insn.operands, mono(13.0), theme::TEXT);
        let mut left = (x + COMMENT_X).max(operands.right() + 24.0);
        let comment = session.note(insn.addr).map(|n| n.comment.as_str()).filter(|c| !c.is_empty());

        let link = insn.target.map(|target| {
            let text = format!("→ {}", session.label(target));
            let galley = p.layout_no_wrap(text, mono(12.0), theme::MUTED);
            let link = Rect::from_min_size(pos2(left, y - galley.size().y / 2.0), galley.size());
            let resp = ui.interact(link, ui.scope_id().with(("target", insn.addr)), Sense::click());
            let color = if resp.hovered() { theme::ACCENT } else { theme::MUTED };
            p.galley_with_override_text_color(link.min, galley, color);
            if resp.hovered() {
                p.hline(link.x_range(), link.bottom(), Stroke::new(1.0, theme::ACCENT));
            }
            left = link.right() + 16.0;
            resp.on_hover_text(t!("disasm.follow_hint"))
        });
        if let Some(c) = comment {
            p.text(pos2(left, y), Align2::LEFT_CENTER, format!("; {c}"), mono(12.0), theme::WARM);
        }
        link
    }

    fn row_action(&mut self, ui: &egui::Ui, session: &Session, m: RowAction, action: &mut Action) {
        match m {
            RowAction::ToggleBreakpoint(a) => self.breakpoints.toggle(a),
            RowAction::AddAddress(i) => {
                if let Some(insn) = self.insns.get(i).cloned() {
                    *action = self.add_address(session, &insn);
                }
            }
            RowAction::AddTarget(i) => {
                if let Some(a) = self.insns.get(i).cloned().and_then(|insn| self.add_target(session, &insn)) {
                    *action = a;
                }
            }
            RowAction::Copy(a) => ui.ctx().copy_text(module_offset(session, a)),
            RowAction::ShowInMemory(a) => *action = Action::ShowInMemory(a),
            RowAction::FindReached(a) => *action = Action::FindReached(a),
            RowAction::EditNote(a, field) => self.edit_note(session, a, field),
        }
    }

    fn edit_note(&mut self, session: &Session, addr: u64, field: NoteField) {
        let note = session.note(addr);
        let text = match field {
            NoteField::Label => note.map(|n| n.label.clone()),
            NoteField::Comment => note.map(|n| n.comment.clone()),
        };
        self.note = Some(NoteDialog { addr, field, text: text.unwrap_or_default(), focused: false, error: None });
    }

    fn note_dialog(&mut self, ctx: &egui::Context, session: &Session, action: &mut Action) {
        let Some(d) = &mut self.note else { return };
        let mut open = true;
        let (mut done, mut cancel) = (false, false);
        let title = match d.field {
            NoteField::Label => t!("notes.label_title"),
            NoteField::Comment => t!("notes.comment_title"),
        };
        egui::Window::new(title)
            .id(egui::Id::unique("disasm-note"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(egui::Frame::window(&ctx.global_style()).inner_margin(Margin::same(20)))
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 10.0;
                ui.label(RichText::new(session.label(d.addr)).font(mono(13.0)).color(theme::ACCENT));
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut d.text)
                        .hint_text(match d.field {
                            NoteField::Label => t!("notes.label_hint"),
                            NoteField::Comment => t!("notes.comment_hint"),
                        })
                        .font(mono(13.0))
                        .desired_width(380.0)
                        .margin(Margin::symmetric(10, 7)),
                );
                if !d.focused {
                    edit.request_focus();
                    d.focused = true;
                }
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.label(RichText::new(t!("notes.clear_hint")).size(12.0).color(theme::FAINT));
                if let Some(e) = &d.error {
                    ui.label(RichText::new(e).size(12.0).color(theme::ERROR));
                }
                ui.horizontal(|ui| {
                    if ui.add(theme::primary_button(t!("notes.save"))).clicked() || enter {
                        done = true;
                    }
                    if ui.button(t!("notes.cancel")).clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                        cancel = true;
                    }
                });
            });
        if done {
            let edit = match d.field {
                NoteField::Label => NoteEdit { label: Some(d.text.clone()), comment: None },
                NoteField::Comment => NoteEdit { label: None, comment: Some(d.text.clone()) },
            };
            if let Err(e) = Notes::check(&session.modules, d.addr, &edit) {
                d.error = Some(e);
                d.focused = false;
                return;
            }
            *action = Action::SetNote(d.addr, edit);
            self.note = None;
            // The Enter that saved must not also follow the selected instruction.
            self.submitted = true;
        } else if !open || cancel {
            self.submitted = true;
            self.note = None;
        }
    }

    /// The instruction's own address, for the address list.
    fn add_address(&mut self, session: &Session, insn: &Insn) -> Action {
        let address = module_offset(session, insn.addr);
        self.added = Some(address.clone());
        Action::AddToList { address, ty: ValueType::I32, description: insn.text() }
    }

    /// The address the instruction reads or writes (or jumps to), typed by its operand.
    fn add_target(&mut self, session: &Session, insn: &Insn) -> Option<Action> {
        let target = insn.target?;
        let address = module_offset(session, target);
        self.added = Some(address.clone());
        let description = t!("disasm.target_of", mnemonic = insn.mnemonic, at = module_offset(session, insn.addr));
        Some(Action::AddToList { address, ty: guess_type(insn), description: description.into_owned() })
    }

    fn scroll_down(&mut self, n: usize) {
        if let Some(insn) = self.insns.get(n.min(self.insns.len().saturating_sub(1))) {
            self.start = Some(insn.addr);
        }
    }

    fn scroll_up(&mut self, session: &Session, n: usize) {
        if let Some(s) = self.start {
            self.start = Some(back(&|a, b| session.read_some(a, b), s, n));
        }
    }

    fn keyboard(&mut self, ui: &egui::Ui, session: &Session, action: &mut Action) {
        if std::mem::take(&mut self.submitted) || ui.memory(|m| m.focused().is_some()) {
            return;
        }
        let (toggle, resume, out, over, into, label, comment) = ui.input_mut(|i| {
            (
                i.consume_shortcut(&keys::BREAKPOINT),
                i.consume_shortcut(&keys::RESUME),
                i.consume_shortcut(&keys::STEP_OUT),
                i.consume_shortcut(&keys::STEP_OVER),
                i.consume_shortcut(&keys::STEP_INTO),
                i.consume_shortcut(&keys::LABEL),
                i.events.iter().any(|e| matches!(e, egui::Event::Text(t) if t == keys::COMMENT)),
            )
        });
        if let Some(s) = self.selected.filter(|_| self.note.is_none()) {
            if label {
                self.edit_note(session, s, NoteField::Label);
            } else if comment {
                self.edit_note(session, s, NoteField::Comment);
            }
        }
        if toggle && let Some(s) = self.selected {
            self.breakpoints.toggle(s);
        }
        if resume {
            self.breakpoints.resume();
        }
        if out {
            self.breakpoints.step_out(session);
        } else if over {
            self.breakpoints.step_over(session);
        }
        if into {
            self.breakpoints.step_into();
        }
        let (up, down, page_up, page_down, enter, back) = ui.input(|i| {
            (
                i.key_pressed(egui::Key::ArrowUp),
                i.key_pressed(egui::Key::ArrowDown),
                i.key_pressed(egui::Key::PageUp),
                i.key_pressed(egui::Key::PageDown),
                i.key_pressed(egui::Key::Enter),
                i.key_pressed(egui::Key::Backspace) || (i.modifiers.alt && i.key_pressed(egui::Key::ArrowLeft)),
            )
        });
        let pos = self.selected.and_then(|s| self.insns.iter().position(|i| i.addr == s));
        if up || down {
            self.anchor = None;
        }
        if down {
            match pos {
                Some(p) if p + 1 < self.insns.len() => {
                    self.selected = Some(self.insns[p + 1].addr);
                    if p + 1 >= self.visible {
                        self.scroll_down(1);
                    }
                }
                None => self.selected = self.insns.first().map(|i| i.addr),
                _ => {}
            }
        }
        if up {
            match pos {
                Some(0) => {
                    self.scroll_up(session, 1);
                    self.selected = self.start;
                }
                Some(p) => self.selected = Some(self.insns[p - 1].addr),
                None => self.selected = self.insns.first().map(|i| i.addr),
            }
        }
        if page_down {
            self.scroll_down(self.visible);
        }
        if page_up {
            self.scroll_up(session, self.visible);
        }
        if enter && let Some(t) = pos.and_then(|p| self.insns[p].target) {
            self.follow(session, t, action);
        }
        if back {
            self.go_back();
        }
    }

    /// The selected address range, from the anchor to the selected instruction.
    fn selection(&self) -> Option<(u64, u64)> {
        let s = self.selected?;
        let a = self.anchor.unwrap_or(s);
        Some((a.min(s), a.max(s)))
    }

    fn in_selection(&self, addr: u64) -> bool {
        self.selection().is_some_and(|(lo, hi)| addr >= lo && addr <= hi)
    }

    /// The selected instructions, if they are all on screen.
    fn selected_insns(&self) -> Vec<&Insn> {
        self.insns.iter().filter(|i| self.in_selection(i.addr)).collect()
    }

    fn search_panel(&mut self, ui: &mut egui::Ui, session: &Session) {
        self.poll_search(ui.ctx());
        let s = &mut self.search;
        ui.spacing_mut().item_spacing.y = 8.0;
        if zidro_zigil::AVAILABLE {
            let kinds = [
                (SearchKind::Bytes, t!("disasm.search_bytes").into_owned()),
                (SearchKind::Zigil, t!("disasm.search_zigil").into_owned()),
            ];
            theme::segmented(ui, "disasm-search-kind", &mut s.kind, &kinds);
        }
        let zigil = s.kind == SearchKind::Zigil;
        let submit = if zigil {
            // Enter adds a line; Ctrl+Enter searches, taken before the text field sees it.
            let id = ui.make_persistent_id("zigil-pattern");
            let submit = ui.memory(|m| m.has_focus(id))
                && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::Enter));
            ui.add(
                egui::TextEdit::multiline(&mut s.zigil)
                    .id(id)
                    .hint_text(t!("disasm.zigil_hint"))
                    .font(mono(13.0))
                    .desired_rows(4)
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(10, 7)),
            );
            submit
        } else {
            let edit = ui.add(
                egui::TextEdit::singleline(&mut s.pattern)
                    .hint_text(t!("disasm.pattern_hint"))
                    .font(mono(13.0))
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(10, 7)),
            );
            edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
        };
        let all = if zigil { t!("disasm.pick_module") } else { t!("disasm.all_memory") }.into_owned();
        let module_name =
            |m: Option<usize>| m.and_then(|i| session.modules.get(i)).map_or(all.clone(), |m| m.name.clone());
        egui::ComboBox::from_id_salt("search-module")
            .selected_text(module_name(s.module))
            .width(ui.available_width())
            .show_ui(ui, |ui| {
                if !zigil {
                    ui.selectable_value(&mut s.module, None, &all);
                }
                for (i, m) in session.modules.iter().enumerate() {
                    ui.selectable_value(&mut s.module, Some(i), &m.name);
                }
            });
        if s.running.is_some() {
            match &s.running {
                Some((Some(p), _, _)) => {
                    if ui.button(t!("scan.cancel")).clicked() {
                        p.cancel();
                    }
                }
                _ => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        if let Some(m) = &s.analyzing {
                            ui.label(RichText::new(t!("disasm.analyzing", module = m)).size(12.0).color(theme::MUTED));
                        }
                    });
                }
            }
        } else if ui.add(theme::primary_button(t!("disasm.search"))).clicked() || submit {
            self.start_search(session);
        }
        let s = &mut self.search;
        if let Some(e) = &s.error {
            ui.add(egui::Label::new(RichText::new(e).size(12.0).color(theme::ERROR)).wrap());
        }
        let Some((hits, seconds)) = &s.hits else {
            let hint = if zigil { t!("disasm.zigil_search_hint") } else { t!("disasm.search_hint") };
            ui.label(RichText::new(hint).size(12.0).color(theme::FAINT));
            return;
        };
        let count = if hits.truncated {
            t!("disasm.hits_truncated", n = hits.rows.len())
        } else {
            t!("disasm.hits", n = hits.rows.len())
        };
        ui.label(RichText::new(format!("{count} · {seconds:.2} s")).size(12.0).color(theme::MUTED));
        let mut go = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical().id_salt("search-hits").auto_shrink(false).show_rows(
            ui,
            SYMBOL_ROW_HEIGHT,
            hits.rows.len(),
            |ui, range| {
                for hit in &hits.rows[range] {
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), SYMBOL_ROW_HEIGHT), Sense::click());
                    let p = ui.painter_at(rect);
                    p.rect_filled(rect.shrink2(Vec2::new(0.0, 2.0)), 6.0, theme::row_fill(ui, &resp, false));
                    let left = rect.left() + 10.0;
                    p.text(
                        pos2(left, rect.top() + 12.0),
                        Align2::LEFT_CENTER,
                        format!("{:012X}", hit.addr),
                        mono(13.0),
                        theme::TEXT,
                    );
                    let detail = if hit.captures.is_empty() {
                        session.label(hit.addr)
                    } else {
                        captures_text(session, &hit.captures)
                    };
                    p.text(pos2(left, rect.top() + 29.0), Align2::LEFT_CENTER, &detail, mono(11.0), theme::FAINT);
                    let resp = if hit.captures.is_empty() { resp } else { resp.on_hover_text(detail) };
                    if resp.clicked() {
                        go = Some(hit.addr);
                    }
                }
            },
        );
        if let Some(a) = go {
            self.go_to(a);
        }
    }

    fn start_search(&mut self, session: &Session) {
        let s = &mut self.search;
        s.error = None;
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = Arc::clone(&session.handle);
        if s.kind == SearchKind::Zigil {
            // Without a choice, search the module the listing is in.
            if s.module.is_none() {
                let here = self.selected.or(self.start).unwrap_or(0);
                s.module = session.modules.iter().position(|m| m.contains(here));
            }
            let Some(module) = s.module.and_then(|i| session.modules.get(i)).cloned() else {
                s.error = Some(t!("disasm.pick_module").into_owned());
                return;
            };
            let pattern = match zidro_zigil::Pattern::compile(&s.zigil) {
                Ok(p) => p,
                Err(e) => {
                    s.error = Some(e);
                    return;
                }
            };
            let cache = Arc::clone(&session.zigil);
            s.analyzing = (!cache.contains(&module)).then(|| module.name.clone());
            std::thread::spawn(move || {
                let result = cache.get(&*handle, &module).and_then(|image| {
                    let found = image.find(&pattern, SEARCH_LIMIT + 1, &[])?;
                    let truncated = found.len() > SEARCH_LIMIT;
                    let rows = found
                        .into_iter()
                        .take(SEARCH_LIMIT)
                        .map(|m| Hit {
                            addr: module.base + m.rva,
                            captures: m
                                .captures
                                .into_iter()
                                .map(|(n, c)| match c {
                                    Capture::Address(rva) => (n, Capture::Address(module.base + rva)),
                                    c => (n, c),
                                })
                                .collect(),
                        })
                        .collect();
                    Ok(Some(Hits { rows, truncated }))
                });
                let _ = tx.send(result);
            });
            s.running = Some((None, rx, Instant::now()));
            return;
        }
        let pattern = match Pattern::parse(&s.pattern) {
            Ok(p) => p,
            Err(e) => {
                s.error = Some(e.to_string());
                return;
            }
        };
        let range = s.module.and_then(|i| session.modules.get(i)).map(|m| (m.base, m.base + m.size));
        let filter = RegionFilter { range, ..RegionFilter::all() };
        let regions = session.regions.clone();
        let progress = Arc::new(Progress::default());
        let p = progress.clone();
        std::thread::spawn(move || {
            let result = match zidro_scan::scan_pattern(&*handle, &regions, &pattern, &filter, SEARCH_LIMIT, &p) {
                Ok(h) => Ok(Some(Hits {
                    rows: h.addresses.into_iter().map(|addr| Hit { addr, captures: Vec::new() }).collect(),
                    truncated: h.truncated,
                })),
                Err(ScanError::Cancelled) => Ok(None),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(result);
        });
        s.running = Some((Some(progress), rx, Instant::now()));
        s.analyzing = None;
    }

    fn poll_search(&mut self, ctx: &egui::Context) {
        let s = &mut self.search;
        let Some((_, rx, started)) = &s.running else { return };
        match rx.try_recv() {
            Err(TryRecvError::Empty) => ctx.request_repaint_after(std::time::Duration::from_millis(50)),
            Err(TryRecvError::Disconnected) => {
                s.running = None;
                s.error = Some(t!("scan.crashed").into_owned());
            }
            Ok(result) => {
                let seconds = started.elapsed().as_secs_f32();
                s.running = None;
                s.analyzing = None;
                match result {
                    Ok(Some(h)) => s.hits = Some((h, seconds)),
                    Ok(None) => {}
                    Err(e) => s.error = Some(e),
                }
            }
        }
    }

    /// Who calls, jumps to or addresses the selected instruction or its target.
    fn references(&mut self, ui: &mut egui::Ui, session: &Session, insn: &Insn) {
        ui.add_space(10.0);
        ui.label(RichText::new(t!("disasm.references")).font(medium(12.0)).color(theme::MUTED));
        ui.horizontal(|ui| {
            if ui.button(t!("disasm.refs_here")).clicked() {
                self.find_refs(session, insn.addr);
            }
            if let Some(target) = insn.target
                && ui.button(t!("disasm.refs_target")).clicked()
            {
                self.find_refs(session, target);
            }
        });
        let Some(refs) = &mut self.refs else { return };
        if let Some(rx) = &refs.running {
            match rx.try_recv() {
                Ok(r) => {
                    refs.result = Some(r);
                    refs.running = None;
                }
                Err(TryRecvError::Empty) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        if refs.indexing {
                            ui.label(RichText::new(t!("disasm.indexing")).size(12.0).color(theme::MUTED));
                        }
                    });
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(50));
                    return;
                }
                Err(TryRecvError::Disconnected) => {
                    refs.result = Some(Err(t!("scan.crashed").into_owned()));
                    refs.running = None;
                }
            }
        }
        let target = refs.target;
        let mut go = None;
        match &refs.result {
            Some(Err(e)) => {
                ui.add(egui::Label::new(RichText::new(e).size(12.0).color(theme::ERROR)).wrap());
            }
            Some(Ok(xrefs)) => {
                let title = t!("disasm.refs_to", n = xrefs.len(), target = session.label(target));
                ui.add(egui::Label::new(RichText::new(title).size(12.0)).wrap());
                egui::ScrollArea::vertical().id_salt("xrefs").max_height(220.0).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    for x in xrefs.iter().take(500) {
                        let mut bytes = [0u8; 15];
                        let n = session.read_some(x.from, &mut bytes);
                        let text = decode(&bytes[..n], x.from, 1).first().map(Insn::text).unwrap_or_default();
                        let label = format!("{}  {}", session.label(x.from), text);
                        let r = ui.add(
                            egui::Label::new(RichText::new(label).font(mono(11.0)).color(theme::TEXT))
                                .truncate()
                                .sense(Sense::click()),
                        );
                        if r.on_hover_text(x.kind.name()).clicked() {
                            go = Some(x.from);
                        }
                    }
                });
            }
            None => {}
        }
        if let Some(a) = go {
            self.go_to(a);
            self.selected = Some(a);
            self.anchor = None;
        }
    }

    fn find_refs(&mut self, session: &Session, target: u64) {
        let (tx, rx) = std::sync::mpsc::channel();
        let (cache, handle, modules) =
            (Arc::clone(&session.xrefs), Arc::clone(&session.handle), session.modules.clone());
        let indexing = !cache.has(&modules, target);
        std::thread::spawn(move || {
            let _ = tx.send(cache.for_address(&*handle, &modules, target).map(|(_, index)| index.to(target)));
        });
        self.refs = Some(Refs { target, running: Some(rx), indexing, result: None });
    }

    /// The signature of the selected instructions, with a match count on request.
    fn signature(&mut self, ui: &mut egui::Ui, session: &Session) {
        let insns = self.selected_insns();
        if insns.is_empty() {
            return;
        }
        let bytes: Vec<Option<u8>> = insns.iter().flat_map(|i| i.signature()).collect();
        let Ok(pattern) = Pattern::from_bytes(&bytes) else { return };
        let text = pattern.to_string();
        let first = insns[0].addr;
        let n = insns.len();
        ui.add_space(10.0);
        ui.label(RichText::new(t!("disasm.signature", n = n)).font(medium(12.0)).color(theme::MUTED));
        ui.add(egui::Label::new(RichText::new(&text).font(mono(12.0))).wrap());
        ui.horizontal(|ui| {
            if ui.button(t!("disasm.copy")).clicked() {
                ui.ctx().copy_text(text.clone());
                crate::toast::copied(ui.ctx(), 1);
            }
            if ui.button(t!("disasm.count_matches")).clicked() {
                let module = session.modules.iter().find(|m| m.contains(first));
                let filter = RegionFilter { range: module.map(|m| (m.base, m.base + m.size)), ..RegionFilter::all() };
                let result = zidro_scan::scan_pattern(
                    &*session.handle,
                    &session.regions,
                    &pattern,
                    &filter,
                    0,
                    &Progress::default(),
                )
                .map(|h| h.addresses.len())
                .map_err(|e| e.to_string());
                self.sig_count = Some((text.clone(), result));
            }
        });
        if let Some((sig, result)) = &self.sig_count
            && *sig == text
        {
            let where_ = session
                .modules
                .iter()
                .find(|m| m.contains(first))
                .map_or(t!("disasm.all_memory").into_owned(), |m| m.name.clone());
            let (msg, color) = match result {
                Ok(1) => (t!("disasm.unique", module = where_), theme::OK),
                Ok(n) => (t!("disasm.not_unique", n = n, module = where_), theme::WARM),
                Err(e) => (e.clone().into(), theme::ERROR),
            };
            ui.label(RichText::new(msg).size(12.0).color(color));
        }
        ui.label(RichText::new(t!("disasm.signature_hint")).size(12.0).color(theme::FAINT));
        if zidro_zigil::AVAILABLE {
            self.zigil_pattern(ui, session);
        }
    }

    /// The selected instructions as a zigil pattern, to copy or search with.
    fn zigil_pattern(&mut self, ui: &mut egui::Ui, session: &Session) {
        let insns = self.selected_insns();
        let lines: Vec<&str> = insns.iter().map(|i| i.pattern.as_str()).filter(|l| !l.is_empty()).collect();
        if lines.is_empty() {
            return;
        }
        let text = lines.join("\n");
        let first = insns[0].addr;
        ui.add_space(10.0);
        ui.label(RichText::new(t!("disasm.zigil_pattern")).font(medium(12.0)).color(theme::MUTED));
        ui.add(egui::Label::new(RichText::new(&text).font(mono(12.0))).wrap());
        ui.horizontal(|ui| {
            if ui.button(t!("disasm.copy")).clicked() {
                ui.ctx().copy_text(text.clone());
                crate::toast::copied(ui.ctx(), 1);
            }
            if ui.button(t!("disasm.search_with_zigil")).clicked() {
                self.side = Side::Search;
                self.search.kind = SearchKind::Zigil;
                self.search.zigil = text.clone();
                self.search.module = session.modules.iter().position(|m| m.contains(first));
                self.start_search(session);
            }
        });
        ui.label(RichText::new(t!("disasm.zigil_pattern_hint")).size(12.0).color(theme::FAINT));
    }

    fn symbol_list(&mut self, ui: &mut egui::Ui, session: &Session) {
        let symbols = &session.symbols;
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.label(RichText::new(t!("disasm.symbols", count = symbols.len())).font(medium(12.0)).color(theme::MUTED));
        ui.add(
            egui::TextEdit::singleline(&mut self.filter)
                .hint_text(t!("disasm.symbol_filter"))
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(10, 7)),
        );
        let key = (self.filter.trim().to_lowercase(), session.symbols_generation);
        if self.items.as_ref().is_none_or(|(f, n, _)| (f, *n) != (&key.0, key.1)) {
            self.items = Some((key.0.clone(), key.1, filter_symbols(session, &key.0)));
        }
        let items = &self.items.as_ref().expect("just built").2;
        let mut go = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical().id_salt("symbols").auto_shrink(false).show_rows(
            ui,
            SYMBOL_ROW_HEIGHT,
            items.len(),
            |ui, range| {
                for &item in &items[range] {
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), SYMBOL_ROW_HEIGHT), Sense::click());
                    let p = ui.painter_at(rect);
                    p.rect_filled(rect.shrink2(Vec2::new(0.0, 2.0)), 6.0, theme::row_fill(ui, &resp, false));
                    let (addr, title, sub, indent, font, color) = match item {
                        Item::Module(m) => {
                            let module = &session.modules[m];
                            let addr = symbols.entry_points.get(m).copied().flatten().unwrap_or(module.base);
                            (
                                addr,
                                module.name.clone(),
                                format!("{:012X}", module.base),
                                10.0,
                                medium(13.0),
                                theme::TEXT,
                            )
                        }
                        Item::Symbol(i) => {
                            let s = symbols.get(i).expect("index from the same list");
                            let (kind, color) = match s.kind {
                                SymbolKind::Label => (t!("disasm.kind_label"), theme::WARM),
                                SymbolKind::Export => (t!("disasm.kind_export"), theme::TEXT),
                                SymbolKind::File => (t!("disasm.kind_file"), theme::TEXT),
                            };
                            (s.addr, s.name.clone(), format!("{:012X} · {kind}", s.addr), 22.0, mono(12.0), color)
                        }
                    };
                    let left = rect.left() + indent;
                    p.text(pos2(left, rect.top() + 12.0), Align2::LEFT_CENTER, title, font, color);
                    p.text(pos2(left, rect.top() + 29.0), Align2::LEFT_CENTER, sub, mono(11.0), theme::FAINT);
                    if resp.clicked() {
                        go = Some(addr);
                    }
                }
            },
        );
        if let Some(a) = go {
            self.go_to(a);
        }
    }

    fn inspector(&mut self, ui: &mut egui::Ui, session: &Session, action: &mut Action) {
        ui.spacing_mut().item_spacing.y = 6.0;
        ui.label(RichText::new(t!("disasm.instruction")).font(medium(12.0)).color(theme::MUTED));
        let insn = self.selected.and_then(|s| self.insns.iter().find(|i| i.addr == s)).cloned();
        match &insn {
            None => {
                ui.label(RichText::new(t!("disasm.select")).size(12.0).color(theme::FAINT));
                match self.breakpoints.panel(ui, session, None) {
                    breakpoints::Request::GoTo(a) => self.go_to(a),
                    breakpoints::Request::Memory(a) => *action = Action::ShowInMemory(a),
                    breakpoints::Request::None => {}
                }
            }
            Some(insn) => {
                ui.label(RichText::new(format!("{:012X}", insn.addr)).font(mono(13.0)));
                ui.label(RichText::new(session.label(insn.addr)).font(mono(12.0)).color(theme::MUTED));
                if let Some(c) = session.note(insn.addr).map(|n| &n.comment).filter(|c| !c.is_empty()) {
                    ui.add(
                        egui::Label::new(RichText::new(format!("; {c}")).font(mono(12.0)).color(theme::WARM)).wrap(),
                    );
                }
                ui.add(egui::Label::new(RichText::new(insn.text()).font(mono(13.0))).wrap());
                let bytes: Vec<String> = insn.bytes.iter().map(|b| format!("{b:02X}")).collect();
                ui.label(RichText::new(bytes.join(" ")).font(mono(12.0)).color(theme::MUTED));
                if let Some(target) = insn.target {
                    ui.horizontal(|ui| {
                        if ui.button(t!("disasm.follow")).clicked() {
                            self.follow(session, target, action);
                        }
                        if ui.button(t!("disasm.show_target_in_memory")).clicked() {
                            *action = Action::ShowInMemory(target);
                        }
                    });
                }
                if ui.button(t!("disasm.show_in_memory")).clicked() {
                    *action = Action::ShowInMemory(insn.addr);
                }
                self.list_buttons(ui, session, insn, action);
                match self.breakpoints.panel(ui, session, Some(insn.addr)) {
                    breakpoints::Request::GoTo(a) => self.go_to(a),
                    breakpoints::Request::Memory(a) => *action = Action::ShowInMemory(a),
                    breakpoints::Request::None => {}
                }
                self.references(ui, session, insn);
                self.signature(ui, session);
                ui.add_space(10.0);
                self.patch_controls(ui, session, insn);
                self.inject_controls(ui, session, insn);
            }
        }
        self.patch_list(ui, session);
        self.inject_list(ui, session);
    }

    /// "Add to the address list" for the instruction and its target.
    fn list_buttons(&mut self, ui: &mut egui::Ui, session: &Session, insn: &Insn, action: &mut Action) {
        ui.add_space(10.0);
        ui.label(RichText::new(t!("disasm.address_list")).font(medium(12.0)).color(theme::MUTED));
        ui.horizontal(|ui| {
            if ui.button(t!("disasm.add_address")).on_hover_text(module_offset(session, insn.addr)).clicked() {
                *action = self.add_address(session, insn);
            }
            if let Some(target) = insn.target
                && ui.button(t!("disasm.add_target")).on_hover_text(module_offset(session, target)).clicked()
                && let Some(a) = self.add_target(session, insn)
            {
                *action = a;
            }
        });
        if let Some(a) = &self.added {
            ui.add(egui::Label::new(RichText::new(t!("disasm.added", address = a)).size(12.0).color(theme::OK)).wrap());
        }
    }

    fn patch_controls(&mut self, ui: &mut egui::Ui, session: &Session, insn: &Insn) {
        ui.label(RichText::new(t!("disasm.patch")).font(medium(12.0)).color(theme::MUTED));
        ui.add(
            egui::TextEdit::singleline(&mut self.patch)
                .hint_text(t!("disasm.patch_hint"))
                .font(mono(13.0))
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(10, 7)),
        );
        ui.horizontal(|ui| {
            if ui.button(t!("disasm.write")).clicked() {
                match parse_hex(&self.patch) {
                    Some(mut bytes) if !bytes.is_empty() => {
                        // Shorter patches are padded so the next instruction stays intact.
                        if bytes.len() < insn.len() {
                            bytes.resize(insn.len(), 0x90);
                        }
                        self.write_patch(session, insn.addr, &bytes);
                    }
                    _ => self.message = Some(t!("disasm.bad_bytes").into_owned()),
                }
            }
            if ui.button(t!("disasm.nop")).on_hover_text(t!("disasm.nop_hint")).clicked() {
                self.write_patch(session, insn.addr, &vec![0x90; insn.len()]);
            }
        });
        ui.label(RichText::new(t!("disasm.patch_pad_hint")).size(12.0).color(theme::FAINT));
        self.assemble_controls(ui, session, insn);
    }

    /// Type an instruction (e.g. `mov eax, 999`), assemble it at the selected
    /// address and write it, padding with NOPs like a hex patch. The original
    /// bytes are saved for "Restore" the same way.
    fn assemble_controls(&mut self, ui: &mut egui::Ui, session: &Session, insn: &Insn) {
        ui.add_space(10.0);
        ui.label(RichText::new(t!("disasm.assemble")).font(medium(12.0)).color(theme::MUTED));
        let edit = ui.add(
            egui::TextEdit::singleline(&mut self.asm)
                .hint_text(t!("disasm.assemble_hint"))
                .font(mono(13.0))
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(10, 7)),
        );
        let submit = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if (ui.button(t!("disasm.assemble_button")).clicked() || submit) && !self.asm.trim().is_empty() {
            match zidro_disasm::assemble(&self.asm, insn.addr) {
                Ok(mut bytes) => {
                    // Pad up to the instruction length so the next one stays intact.
                    if bytes.len() < insn.len() {
                        bytes.resize(insn.len(), 0x90);
                    }
                    self.write_patch(session, insn.addr, &bytes);
                    if self.message.is_none() {
                        self.asm.clear();
                    }
                }
                Err(e) => self.message = Some(e.to_string()),
            }
        }
        ui.label(RichText::new(t!("disasm.assemble_pad_hint")).size(12.0).color(theme::FAINT));
    }

    /// How many bytes to replace at `addr` to make room for a 5-byte jump:
    /// whole instructions from `addr` on until at least the jump length.
    fn stolen_len(&self, addr: u64) -> usize {
        let mut len = 0usize;
        for insn in self.insns.iter().skip_while(|i| i.addr != addr) {
            len += insn.len();
            if len >= zidro_inject::JUMP_LEN {
                break;
            }
        }
        len.max(zidro_inject::JUMP_LEN)
    }

    /// The code-cave injection controls for the selected instruction.
    fn inject_controls(&mut self, ui: &mut egui::Ui, session: &Session, insn: &Insn) {
        if self.injections.contains_key(&insn.addr) {
            return; // shown in the active list below
        }
        ui.add_space(10.0);
        ui.label(RichText::new(t!("disasm.inject")).font(medium(12.0)).color(theme::MUTED));
        ui.add(
            egui::TextEdit::multiline(&mut self.cave_asm)
                .hint_text(t!("disasm.inject_hint"))
                .font(mono(13.0))
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(10, 7)),
        );
        let stolen = self.stolen_len(insn.addr);
        ui.label(RichText::new(t!("disasm.inject_steals", n = stolen)).size(12.0).color(theme::FAINT));
        if ui.button(t!("disasm.inject_enable")).clicked() {
            match zidro_inject::inject_cave(&*session.handle, insn.addr, stolen, &self.cave_asm) {
                Ok(inj) => {
                    self.injections.insert(insn.addr, inj);
                    self.cave_asm.clear();
                    self.message = None;
                    session.zigil.clear();
                    session.xrefs.clear();
                }
                Err(e) => self.message = Some(e.to_string()),
            }
        }
    }

    /// The list of active code-cave injections, each with a "Disable" button
    /// that reverts it (restores the site and frees the cave).
    fn inject_list(&mut self, ui: &mut egui::Ui, session: &Session) {
        if self.injections.is_empty() {
            return;
        }
        ui.add_space(10.0);
        ui.label(
            RichText::new(t!("disasm.injections", count = self.injections.len()))
                .font(medium(12.0))
                .color(theme::MUTED),
        );
        let mut disable = None;
        for (&site, inj) in &self.injections {
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::small_button(ui, t!("disasm.inject_disable")).clicked() {
                        disable = Some(site);
                    }
                    let label = t!("disasm.inject_active", cave = format!("{:X}", inj.cave()), n = inj.replaced());
                    let text = RichText::new(session.label(site)).font(mono(12.0)).color(theme::ACCENT);
                    let link = ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(egui::Label::new(text).truncate().sense(Sense::click()))
                    });
                    if link.inner.on_hover_text(label).clicked() {
                        self.selected = Some(site);
                        self.start = Some(site);
                    }
                });
            });
        }
        if let Some(site) = disable
            && let Some(inj) = self.injections.remove(&site)
        {
            if let Err(e) = inj.revert(&*session.handle) {
                self.message = Some(e.to_string());
            }
            session.zigil.clear();
            session.xrefs.clear();
        }
    }

    fn patch_list(&mut self, ui: &mut egui::Ui, session: &Session) {
        if self.patches.is_empty() {
            return;
        }
        ui.add_space(10.0);
        ui.label(
            RichText::new(t!("disasm.patches", count = self.patches.len())).font(medium(12.0)).color(theme::MUTED),
        );
        let mut restore = Vec::new();
        for (&addr, original) in &self.patches {
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::small_button(ui, t!("disasm.restore")).clicked() {
                        restore.push(addr);
                    }
                    let text = RichText::new(session.label(addr)).font(mono(12.0)).color(theme::ACCENT);
                    let link = ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(egui::Label::new(text).truncate().sense(Sense::click()))
                    });
                    if link.inner.on_hover_text(t!("disasm.patch_size", n = original.len())).clicked() {
                        self.selected = Some(addr);
                        self.start = Some(addr);
                    }
                });
            });
        }
        if self.patches.len() > 1 && ui.button(t!("disasm.restore_all")).clicked() {
            restore.extend(self.patches.keys());
        }
        for addr in restore {
            if let Some(original) = self.patches.remove(&addr)
                && let Err(e) = session.handle.write(addr, &original)
            {
                self.message = Some(e.to_string());
                self.patches.insert(addr, original);
            }
            session.zigil.clear();
            session.xrefs.clear();
        }
    }

    /// Writes `bytes` at `addr`, first saving the original bytes for "Restore".
    fn write_patch(&mut self, session: &Session, addr: u64, bytes: &[u8]) {
        let saved = self.patches.get(&addr).map_or(0, Vec::len);
        if bytes.len() > saved {
            let mut extra = vec![0u8; bytes.len() - saved];
            if session.handle.read_exact(addr + saved as u64, &mut extra).is_err() {
                self.message = Some(t!("disasm.unreadable", addr = format!("{addr:X}")).into_owned());
                return;
            }
            self.patches.entry(addr).or_default().extend(extra);
        }
        match session.handle.write(addr, bytes) {
            Ok(_) => {
                self.message = None;
                // zigil works on a copy of the code taken when it analyzed the module
                session.zigil.clear();
                session.xrefs.clear();
            }
            Err(e) => {
                self.message = Some(e.to_string());
                if saved == 0 {
                    self.patches.remove(&addr);
                }
            }
        }
    }

    /// True if any byte of `addr..addr+len` is patched.
    fn is_patched(&self, addr: u64, len: usize) -> bool {
        let end = addr + len as u64;
        self.patches.range(..end).next_back().is_some_and(|(&a, o)| a + o.len() as u64 > addr)
            || self.patches.range(addr..end).next().is_some()
    }
}

/// The main module's entry point, or the first executable region.
fn default_start(session: &Session) -> Option<u64> {
    session
        .symbols
        .entry_points
        .first()
        .copied()
        .flatten()
        .or_else(|| session.regions.iter().find(|r| r.protection.execute).map(|r| r.base))
}

/// The label to show above `addr`: an export or a module's entry point.
fn label_at(session: &Session, addr: u64) -> Option<String> {
    let s = &session.symbols;
    if let Some(sym) = s.at(addr) {
        return Some(s.full_name(sym));
    }
    let m = s.entry_points.iter().position(|e| *e == Some(addr))?;
    Some(format!("{}!{}", s.modules[m], t!("disasm.entry_point")))
}

fn filter_symbols(session: &Session, filter: &str) -> Vec<Item> {
    let symbols = &session.symbols;
    let mut per_module: Vec<Vec<usize>> = vec![Vec::new(); session.modules.len()];
    for (i, s) in symbols.iter().enumerate() {
        if (filter.is_empty() || s.name.to_lowercase().contains(filter))
            && let Some(list) = per_module.get_mut(s.module)
        {
            list.push(i);
        }
    }
    let mut out = Vec::new();
    for (m, list) in per_module.into_iter().enumerate() {
        let name_matches = filter.is_empty() || session.modules[m].name.to_lowercase().contains(filter);
        if name_matches || !list.is_empty() {
            out.push(Item::Module(m));
            out.extend(list.into_iter().map(Item::Symbol));
        }
    }
    out
}

/// `name=value` for each capture, with addresses as labels.
fn captures_text(session: &Session, captures: &[(String, Capture)]) -> String {
    captures
        .iter()
        .map(|(n, c)| match c {
            Capture::Address(a) => format!("{n}={}", session.label(*a)),
            c => format!("{n}={c}"),
        })
        .collect::<Vec<_>>()
        .join("  ")
}

/// The entries of an instruction's context menu.
fn row_menu(ui: &mut egui::Ui, insn: &Insn, i: usize, has_bp: bool) -> Option<RowAction> {
    let mut picked = None;
    let bp = if has_bp { t!("breakpoints.remove") } else { t!("breakpoints.set") };
    if menu_item(ui, bp, Some(keys::BREAKPOINT)) {
        picked = Some(RowAction::ToggleBreakpoint(insn.addr));
    }
    if insn.operands.contains('[') && menu_item(ui, t!("disasm.find_reached"), None) {
        picked = Some(RowAction::FindReached(insn.addr));
    }
    ui.separator();
    if menu_item(ui, t!("notes.set_label"), Some(keys::LABEL)) {
        picked = Some(RowAction::EditNote(insn.addr, NoteField::Label));
    }
    if ui.add(egui::Button::new(t!("notes.set_comment")).shortcut_text(keys::COMMENT)).clicked() {
        picked = Some(RowAction::EditNote(insn.addr, NoteField::Comment));
    }
    ui.separator();
    if menu_item(ui, t!("disasm.add_address"), None) {
        picked = Some(RowAction::AddAddress(i));
    }
    if let Some(t) = insn.target {
        if menu_item(ui, t!("disasm.add_target"), None) {
            picked = Some(RowAction::AddTarget(i));
        }
        ui.separator();
        if menu_item(ui, t!("disasm.copy_address"), None) {
            picked = Some(RowAction::Copy(insn.addr));
        }
        if menu_item(ui, t!("disasm.copy_target"), None) {
            picked = Some(RowAction::Copy(t));
        }
        if menu_item(ui, t!("disasm.show_target_in_memory"), None) {
            picked = Some(RowAction::ShowInMemory(t));
        }
    } else {
        ui.separator();
        if menu_item(ui, t!("disasm.copy_address"), None) {
            picked = Some(RowAction::Copy(insn.addr));
        }
    }
    if menu_item(ui, t!("disasm.show_in_memory"), None) {
        picked = Some(RowAction::ShowInMemory(insn.addr));
    }
    picked
}

/// `module+offset` for addresses in a module, which stays valid when the
/// module loads elsewhere next time; the plain address otherwise.
fn module_offset(session: &Session, addr: u64) -> String {
    match session.modules.iter().find(|m| m.contains(addr)) {
        Some(m) => format!("{}+{:X}", m.name, addr - m.base),
        None => format!("{addr:X}"),
    }
}

/// The value type an instruction uses its memory operand as: from a size
/// keyword (`dword ptr`), the SSE suffix (`ss`, `sd`) or the register on the
/// other side. 4-byte integers when nothing says otherwise.
fn guess_type(insn: &Insn) -> ValueType {
    let ops = insn.operands.to_lowercase();
    let m = insn.mnemonic.to_lowercase();
    let sse = ops.contains("xmm");
    if sse || ops.contains("xmmword ptr") {
        if m.ends_with("sd") || m.ends_with("pd") {
            return ValueType::F64;
        }
        if m.ends_with("ss") || m.ends_with("ps") {
            return ValueType::F32;
        }
    }
    for (key, ty) in [
        ("qword ptr", ValueType::I64),
        ("dword ptr", ValueType::I32),
        ("xmmword ptr", ValueType::I32),
        ("word ptr", ValueType::I16),
        ("byte ptr", ValueType::U8),
    ] {
        if ops.contains(key) {
            return ty;
        }
    }
    // `mov rax, [rip+…]`: the register says how much is read.
    let reg = ops.split(',').map(str::trim).find(|o| !o.contains('[')).unwrap_or("");
    const R64: [&str; 16] =
        ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    const R16: [&str; 8] = ["ax", "bx", "cx", "dx", "si", "di", "bp", "sp"];
    const R8: [&str; 12] = ["al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl"];
    if R64.contains(&reg) {
        ValueType::I64
    } else if R16.contains(&reg) || (reg.starts_with('r') && reg.ends_with('w')) {
        ValueType::I16
    } else if R8.contains(&reg) || (reg.starts_with('r') && reg.ends_with('b')) {
        ValueType::U8
    } else {
        ValueType::I32
    }
}

fn flow_color(flow: Flow) -> Color32 {
    match flow {
        Flow::Call => theme::ACCENT,
        Flow::Jump | Flow::ConditionalJump => theme::WARM,
        Flow::Return => theme::ERROR,
        Flow::Invalid => theme::FAINT,
        Flow::Normal => theme::TEXT,
    }
}

/// `90 90`, `9090` or `0x90 0x90`; `None` for anything else.
fn parse_hex(text: &str) -> Option<Vec<u8>> {
    let digits: String = text.split_whitespace().map(|w| w.trim_start_matches("0x")).collect();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    (0..digits.len()).step_by(2).map(|i| u8::from_str_radix(digits.get(i..i + 2)?, 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insn(mnemonic: &str, operands: &str) -> Insn {
        Insn {
            addr: 0,
            bytes: vec![0x90],
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            flow: Flow::Normal,
            target: Some(0x1000),
            relocatable: Vec::new(),
            pattern: String::new(),
        }
    }

    #[test]
    fn guessed_types() {
        let ty = |m, o| guess_type(&insn(m, o));
        assert_eq!(ty("ucomiss", "xmm2, [0x7FF67D16F020]"), ValueType::F32);
        assert_eq!(ty("movsd", "xmm0, [rbp+0x150]"), ValueType::F64);
        assert_eq!(ty("mov", "dword ptr [rbx+0x298], 0"), ValueType::I32);
        assert_eq!(ty("cmp", "byte ptr [rbx+0x2A0], 0"), ValueType::U8);
        assert_eq!(ty("mov", "word ptr [rbx+0x2A0], 1"), ValueType::I16);
        assert_eq!(ty("mov", "qword ptr [rbx+0x170], 0"), ValueType::I64);
        assert_eq!(ty("mov", "rax, [0x7FF67D16F020]"), ValueType::I64);
        assert_eq!(ty("mov", "[0x7FF67D16F020], ecx"), ValueType::I32);
        assert_eq!(ty("mov", "r9w, [0x7FF67D16F020]"), ValueType::I16);
        assert_eq!(ty("mov", "al, [0x7FF67D16F020]"), ValueType::U8);
        assert_eq!(ty("lea", "rcx, [0x7FF67D16F020]"), ValueType::I64);
        assert_eq!(ty("jbe", "0x7FF6735CAF01"), ValueType::I32);
    }

    #[test]
    fn hex_input() {
        assert_eq!(parse_hex("90 90"), Some(vec![0x90, 0x90]));
        assert_eq!(parse_hex("4883EC28"), Some(vec![0x48, 0x83, 0xEC, 0x28]));
        assert_eq!(parse_hex("0x90 0xC3"), Some(vec![0x90, 0xC3]));
        assert_eq!(parse_hex("909"), None);
        assert_eq!(parse_hex("zz"), None);
        assert_eq!(parse_hex(""), Some(vec![]));
    }
}

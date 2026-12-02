//! The application frame: header, tabs, status bar and the dialogs around them.
//! Views that need a process show an empty state until one is attached.

use eframe::egui::{self, Align, Align2, Id, Layout, Margin, Rect, RichText, Role, Sense, Stroke, Vec2, WidgetInfo};
use rust_i18n::t;

use crate::accesses::AccessWindow;
use crate::adapters::Adapters;
use crate::address_list::AddressList;
use crate::anim;
use crate::attach::{self, AttachDialog};
use crate::disasm::{self, DisasmView};
use crate::i18n::{self, Language};
use crate::mcp::Mcp;
use crate::memory::MemoryView;
use crate::mono_view::MonoWindow;
use crate::palette::{self, Command, Palette};
use crate::pointers::PointerWindow;
use crate::reached::ReachedWindow;
use crate::scanner::ScannerView;
use crate::scripts::ScriptsView;
use crate::session::Session;
use crate::theme::{self, medium, mono, semibold};
use crate::toast;

mod mcp_host;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    Scanner,
    Memory,
    Disassembler,
    Scripts,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Scanner, Tab::Memory, Tab::Disassembler, Tab::Scripts];

    pub fn label(self) -> String {
        match self {
            Tab::Scanner => t!("tab.scanner"),
            Tab::Memory => t!("tab.memory"),
            Tab::Disassembler => t!("tab.disassembler"),
            Tab::Scripts => t!("tab.scripts"),
        }
        .into_owned()
    }

    fn description(self) -> String {
        match self {
            Tab::Scanner => t!("empty.scanner"),
            Tab::Memory => t!("empty.memory"),
            Tab::Disassembler => t!("empty.disassembler"),
            Tab::Scripts => t!("empty.scripts"),
        }
        .into_owned()
    }
}

pub struct App {
    tab: Tab,
    /// The tab that was shown last frame; a change fades the new view in.
    shown_tab: Tab,
    palette: Palette,
    speed: crate::speedhack::SpeedPanel,
    language: Language,
    settings_open: bool,
    attach_open: bool,
    attach: AttachDialog,
    adapters: Adapters,
    session: Option<Session>,
    memory: MemoryView,
    disasm: DisasmView,
    scanner: ScannerView,
    scripts: ScriptsView,
    overlay: crate::overlay::Overlay,
    list: AddressList,
    pointers: Option<PointerWindow>,
    mono: Option<MonoWindow>,
    accesses: Option<AccessWindow>,
    reached: Option<ReachedWindow>,
    /// The MCP server for AI assistants, and the work it hands to the window.
    mcp: Mcp,
    /// The port being typed in the settings.
    mcp_port: String,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, language: Language) -> Self {
        theme::install(&cc.egui_ctx);
        let mcp = Mcp::new(&cc.egui_ctx);
        App {
            tab: Tab::Scanner,
            shown_tab: Tab::Scanner,
            palette: Palette::default(),
            speed: Default::default(),
            language,
            settings_open: false,
            attach_open: false,
            attach: AttachDialog::default(),
            adapters: Adapters::load(),
            session: None,
            memory: MemoryView::default(),
            disasm: DisasmView::default(),
            scanner: ScannerView::default(),
            scripts: ScriptsView::default(),
            overlay: Default::default(),
            list: AddressList::default(),
            pointers: None,
            mono: None,
            accesses: None,
            reached: None,
            mcp_port: mcp.settings.port.to_string(),
            mcp,
        }
    }

    fn open_attach(&mut self) {
        self.attach.reset();
        self.attach_open = true;
    }

    fn toggle_suspended(&mut self, ctx: &egui::Context) {
        let Some(s) = &mut self.session else { return };
        let on = !s.suspended;
        match s.set_suspended(on) {
            Ok(()) => toast::show(ctx, toast::Kind::Info, if on { t!("toast.suspended") } else { t!("toast.resumed") }),
            Err(e) => toast::show(ctx, toast::Kind::Info, t!("toast.suspend_failed", error = e)),
        }
    }

    /// Shows the Mono dissector, as it was if it was open before for this process.
    fn open_mono(&mut self) {
        if let Some(w) = &mut self.mono {
            w.open = true;
        } else if let Some(s) = &mut self.session {
            self.mono = Some(MonoWindow::new(s));
        }
    }

    fn detach(&mut self) {
        self.accesses = None;
        self.reached = None;
        self.pointers = None;
        self.mono = None;
        // Removes the breakpoints and lets a held process go.
        self.disasm = DisasmView::default();
        self.session = None;
        self.attach_open = false;
    }

    fn attach_to(&mut self, ctx: &egui::Context, process: zidro_core::ProcessInfo) {
        if let Err(e) = self.open_session(ctx, process) {
            self.attach.set_error(e);
        }
    }

    /// Attaches with the selected adapter, replacing the session.
    fn open_session(&mut self, ctx: &egui::Context, process: zidro_core::ProcessInfo) -> Result<(), String> {
        let Some(entry) = self.adapters.current() else { return Err(t!("attach.no_adapter").into_owned()) };
        match entry.adapter.open(process.pid) {
            Ok(handle) => {
                self.session = Some(Session::new(process, entry.info.name.clone(), handle));
                self.memory = MemoryView::default();
                self.disasm = DisasmView::default();
                self.scanner = ScannerView::default();
                self.pointers = None;
                self.mono = None;
                self.accesses = None;
                self.reached = None;
                // Saved addresses stay (they're often module-relative), frozen values don't.
                for e in &mut self.list.entries {
                    e.frozen = None;
                }
                self.attach_open = false;
                anim::trigger(ctx, Id::unique("attach-pulse"));
                Ok(())
            }
            Err(e) => Err(t!("attach.failed", name = process.name, error = e).into_owned()),
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            logo(ui);

            let attached = self.session.as_ref().map(|s| (s.process.name.clone(), s.process.pid));
            let suspended = self.session.as_ref().is_some_and(|s| s.suspended);
            let process = theme::chip_button(ui, "process", |ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                let dot = match (&attached, suspended) {
                    (Some(_), true) => theme::WARM,
                    (Some(_), false) => theme::OK,
                    (None, _) => theme::FAINT,
                };
                // A ring leaves the dot once, right after attaching.
                let pulse = anim::one_shot(ui.ctx(), Id::unique("attach-pulse"), 0.7);
                if pulse < 1.0 {
                    let ring = Stroke::new(1.5, theme::OK.gamma_multiply(1.0 - pulse));
                    ui.painter().circle_stroke(rect.center(), 4.0 + 9.0 * egui::emath::easing::cubic_out(pulse), ring);
                }
                ui.painter().circle_filled(rect.center(), 4.0, dot);
                match &attached {
                    Some((name, pid)) => {
                        ui.label(RichText::new(name).font(medium(13.0)));
                        ui.label(RichText::new(pid.to_string()).font(mono(12.0)).color(theme::MUTED));
                    }
                    None => {
                        ui.label(RichText::new(t!("header.no_process")).font(medium(13.0)));
                    }
                }
            });
            if process.on_hover_text(t!("header.attach")).clicked() {
                self.open_attach();
            }
            if attached.is_some() {
                let (text, hint) = if suspended {
                    (t!("header.resume"), t!("header.resume_hint"))
                } else {
                    (t!("header.suspend"), t!("header.suspend_hint"))
                };
                let color = if suspended { theme::WARM } else { theme::MUTED };
                let chip = theme::chip_button(ui, "suspend", |ui| {
                    ui.label(RichText::new(text).font(medium(13.0)).color(color));
                });
                if chip.on_hover_text(hint).clicked() {
                    self.toggle_suspended(ui.ctx());
                }
            }
            if let Some(s) = &mut self.session {
                self.speed.chip(ui, s);
            }

            let adapter = match &self.session {
                Some(s) => s.adapter.clone(),
                None => self.adapters.current().map_or("–".to_owned(), |e| e.info.name.clone()),
            };
            theme::chip(ui, |ui| {
                ui.label(RichText::new(t!("header.adapter")).color(theme::MUTED));
                ui.label(RichText::new(adapter).font(medium(13.0)));
            });

            ui.spacing_mut().item_spacing.x = 28.0;
            self.tabs(ui);

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let settings = palette::shortcut_text(ui.ctx(), &palette::SETTINGS);
                if theme::settings_icon(ui).on_hover_text(format!("{} ({settings})", t!("header.settings"))).clicked() {
                    self.settings_open = true;
                }
                let shortcut = palette::shortcut_text(ui.ctx(), &palette::OPEN);
                let chip = theme::chip_button(ui, "palette", |ui| {
                    ui.label(RichText::new(shortcut).font(mono(11.0)).color(theme::MUTED));
                    ui.add_space(32.0);
                    ui.label(RichText::new(t!("header.command_palette")).color(theme::MUTED));
                });
                if chip.clicked() {
                    self.palette.open();
                }
            });
        });
    }

    /// The tab strip; the underline slides to the chosen tab.
    fn tabs(&mut self, ui: &mut egui::Ui) {
        let mut rects = [Rect::NOTHING; Tab::ALL.len()];
        for (n, tab) in Tab::ALL.into_iter().enumerate() {
            let on = self.tab == tab;
            let label = tab.label();
            let galley = ui.painter().layout_no_wrap(label.clone(), medium(13.0), theme::TEXT);
            let (rect, r) = ui.allocate_exact_size(Vec2::new(galley.size().x, theme::HEADER_HEIGHT), Sense::click());
            r.widget_info(|| WidgetInfo::selected(Role::Tab, true, on, &label));
            let lit = anim::toggle(ui.ctx(), r.id.with("lit"), on || r.hovered(), anim::FAST);
            let color = anim::mix(theme::MUTED, theme::TEXT, lit);
            ui.painter().galley_with_override_text_color(rect.center() - galley.size() / 2.0, galley, color);
            let shortcut = palette::shortcut_text(ui.ctx(), &palette::tab_shortcut(n));
            if r.on_hover_text(shortcut).clicked() {
                self.tab = tab;
            }
            rects[n] = rect;
        }
        let current = rects[Tab::ALL.iter().position(|&t| t == self.tab).unwrap_or(0)];
        // Relative to the first tab, so the line doesn't trail when the header reflows.
        let origin = rects[0].left();
        let x = anim::follow(ui.ctx(), Id::unique("tab-line-x"), current.left() - origin, anim::NORMAL);
        let w = anim::follow(ui.ctx(), Id::unique("tab-line-w"), current.width(), anim::NORMAL);
        let line = Rect::from_min_size(egui::pos2(origin + x, current.bottom() - 2.0), Vec2::new(w, 2.0));
        ui.painter().rect_filled(line, 1.0, theme::ACCENT);
    }

    fn status_bar(&self, ui: &mut egui::Ui) {
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            let status = match &self.session {
                Some(s) => t!(
                    "status.attached",
                    name = s.process.name,
                    pid = s.process.pid,
                    regions = s.regions.len(),
                    modules = s.modules.len()
                ),
                None => t!("status.not_attached"),
            };
            ui.label(RichText::new(status).size(12.0).color(theme::MUTED));
            if let Some(scan) = self.scanner.status() {
                if self.scanner.is_running() {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.add(egui::Spinner::new().size(11.0).color(theme::ACCENT));
                }
                ui.label(RichText::new(scan).size(12.0).color(theme::MUTED));
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let version = t!("status.version", version = env!("CARGO_PKG_VERSION"));
                ui.label(RichText::new(version).size(12.0).color(theme::MUTED));
                if self.mcp.is_running() {
                    let label = RichText::new(t!("status.mcp")).size(12.0).color(theme::ACCENT);
                    ui.label(label).on_hover_text(t!("status.mcp_hint", url = self.mcp.settings.url()));
                }
                let frozen = self.list.frozen_count();
                if frozen > 0 {
                    ui.label(RichText::new(t!("status.frozen", n = frozen)).size(12.0).color(theme::MUTED));
                }
            });
        });
    }

    fn empty_state(&mut self, ui: &mut egui::Ui) {
        let tab = self.tab;
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() / 2.0 - 130.0).max(24.0));
            let (mark, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
            ui.painter().rect(mark, 16.0, theme::SURFACE, Stroke::new(1.0, theme::LINE), egui::StrokeKind::Inside);
            paint_mark(ui.painter(), Rect::from_center_size(mark.center(), Vec2::splat(26.0)), theme::ACCENT);
            ui.add_space(14.0);
            ui.label(RichText::new(tab.label()).font(semibold(20.0)));
            ui.add_space(4.0);
            ui.label(RichText::new(tab.description()).color(theme::MUTED));
            ui.add_space(18.0);
            if self.session.is_none() {
                ui.label(t!("empty.attach_hint"));
                ui.add_space(10.0);
                if ui.add(theme::primary_button(t!("empty.attach_button"))).clicked() {
                    self.open_attach();
                }
                ui.add_space(10.0);
                let shortcut = palette::shortcut_text(ui.ctx(), &palette::OPEN);
                ui.label(RichText::new(t!("empty.palette_hint", shortcut = shortcut)).size(12.0).color(theme::FAINT));
                ui.add_space(16.0);
            }
        });
    }

    fn settings_window(&mut self, ctx: &egui::Context) {
        let mut close = false;
        let modal = theme::modal(ctx, "settings", Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.spacing_mut().item_spacing = Vec2::ZERO;
            egui::Frame::new().inner_margin(Margin::symmetric(20, 16)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t!("settings.title")).font(semibold(16.0)));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        close |= theme::close_button(ui).on_hover_text(t!("settings.close")).clicked();
                    });
                });
            });
            let line = ui.available_rect_before_wrap();
            ui.painter().hline(line.x_range(), line.top(), Stroke::new(1.0, theme::LINE));
            egui::Frame::new().inner_margin(Margin::same(20)).show(ui, |ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                let heading = |ui: &mut egui::Ui, text: String| {
                    ui.label(RichText::new(text).font(medium(12.0)).color(theme::MUTED));
                };
                heading(ui, t!("settings.language").into_owned());
                let mut choice = self.language;
                egui::ComboBox::from_id_salt("language")
                    .selected_text(choice.label())
                    .width(ui.available_width())
                    .show_ui(ui, |ui| {
                        for lang in Language::ALL {
                            ui.selectable_value(&mut choice, lang, lang.label());
                        }
                    });
                if choice != self.language {
                    self.language = choice;
                    i18n::apply(choice);
                }

                ui.add_space(10.0);
                heading(ui, t!("settings.motion").into_owned());
                let mut reduced = anim::reduced();
                if ui.checkbox(&mut reduced, t!("settings.reduce_motion")).changed() {
                    anim::set_reduced(ui.ctx(), reduced);
                }
                ui.add(
                    egui::Label::new(RichText::new(t!("settings.reduce_motion_hint")).size(12.0).color(theme::FAINT))
                        .wrap(),
                );

                ui.add_space(10.0);
                heading(ui, t!("settings.mcp").into_owned());
                self.mcp_settings(ui);

                ui.add_space(10.0);
                heading(ui, t!("settings.shortcuts").into_owned());
                let first = palette::shortcut_text(ui.ctx(), &palette::tab_shortcut(0));
                let last = palette::shortcut_text(ui.ctx(), &palette::tab_shortcut(Tab::ALL.len() - 1));
                let rows = [
                    (t!("settings.shortcut_palette"), palette::shortcut_text(ui.ctx(), &palette::OPEN)),
                    (t!("settings.shortcut_tabs"), format!("{first} … {last}")),
                    (t!("header.settings"), palette::shortcut_text(ui.ctx(), &palette::SETTINGS)),
                ];
                for (what, keys) in rows {
                    ui.horizontal(|ui| {
                        ui.label(what);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(keys).font(mono(12.0)).color(theme::MUTED));
                        });
                    });
                }
            });
        });
        if close || modal.should_close() {
            self.settings_open = false;
        }
    }

    /// The MCP section of the settings: on/off, port, and how to connect.
    fn mcp_settings(&mut self, ui: &mut egui::Ui) {
        let mut settings = self.mcp.settings.clone();
        ui.checkbox(&mut settings.enabled, t!("settings.mcp_enable"));
        ui.add(egui::Label::new(RichText::new(t!("settings.mcp_hint")).size(12.0).color(theme::FAINT)).wrap());
        ui.horizontal(|ui| {
            ui.label(t!("settings.mcp_port"));
            let field = ui.add(egui::TextEdit::singleline(&mut self.mcp_port).desired_width(64.0).font(mono(12.0)));
            if field.lost_focus() || ui.input(|i| i.key_pressed(egui::Key::Enter)) && field.has_focus() {
                match self.mcp_port.trim().parse::<u16>() {
                    Ok(port) if port > 0 => settings.port = port,
                    _ => self.mcp_port = settings.port.to_string(),
                }
            }
        });
        let ctx = ui.ctx().clone();
        self.mcp.set(&ctx, settings);
        if let Some(e) = &self.mcp.error {
            ui.add(
                egui::Label::new(RichText::new(t!("settings.mcp_error", error = e)).size(12.0).color(theme::ERROR))
                    .wrap(),
            );
        } else if self.mcp.is_running() {
            let url = self.mcp.settings.url();
            ui.label(RichText::new(t!("settings.mcp_running", url = url)).size(12.0).color(theme::OK));
            ui.horizontal(|ui| {
                if ui.button(t!("settings.mcp_copy_claude")).on_hover_text(self.mcp.settings.claude_command()).clicked()
                {
                    ui.ctx().copy_text(self.mcp.settings.claude_command());
                    toast::show(ui.ctx(), toast::Kind::Info, t!("settings.mcp_copied"));
                }
                if ui.button(t!("settings.mcp_copy_url")).clicked() {
                    ui.ctx().copy_text(url);
                    toast::show(ui.ctx(), toast::Kind::Info, t!("settings.mcp_copied"));
                }
            });
        }
    }

    fn run_command(&mut self, ctx: &egui::Context, command: Command) {
        match command {
            Command::Tab(tab) => self.tab = tab,
            Command::Attach => self.open_attach(),
            Command::Detach => self.detach(),
            Command::Settings => self.settings_open = true,
            Command::Mono => self.open_mono(),
            Command::Suspend => self.toggle_suspended(ctx),
            Command::Speedhack => {
                if let Some(s) = &mut self.session {
                    self.speed.toggle(ctx, s);
                }
            }
            Command::ShowMemory(addr) => {
                if let Some(session) = &self.session {
                    self.memory.go_to(session, addr);
                    self.tab = Tab::Memory;
                }
            }
            Command::Disassemble(addr) => {
                self.disasm.go_to(addr);
                self.tab = Tab::Disassembler;
            }
        }
        // A command that changes nothing visible would feel like a missed key.
        if matches!(command, Command::Detach) {
            toast::show(ctx, toast::Kind::Info, t!("toast.detached"));
        }
    }

    fn attach_dialog(&mut self, ctx: &egui::Context) {
        let attached = self.session.as_ref().map(|s| s.process.pid);
        match self.attach.show(ctx, &mut self.adapters, attached) {
            attach::Action::None => {}
            attach::Action::Close => self.attach_open = false,
            attach::Action::Attach(p) => self.attach_to(ctx, p),
            attach::Action::ReloadPlugins => {
                self.adapters.reload_plugins();
                self.attach.reset();
            }
            attach::Action::OpenPluginFolder => {
                if let Err(e) = self.adapters.open_folder() {
                    self.attach.set_error(e.to_string());
                }
            }
            attach::Action::Detach => self.detach(),
        }
    }
}

fn logo(ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
        paint_mark(ui.painter(), rect, theme::ACCENT);
        ui.label(RichText::new("zidro").font(semibold(15.0)));
    });
}

/// The Zidro mark: a Z in a rounded square, drawn into `rect`.
pub fn paint_mark(p: &egui::Painter, rect: Rect, color: egui::Color32) {
    let k = rect.width() / 20.0;
    let stroke = Stroke::new(1.6 * k, color);
    p.rect_stroke(rect.shrink(2.0 * k), 4.0 * k, stroke, egui::StrokeKind::Middle);
    let at = |x: f32, y: f32| rect.min + Vec2::new(x, y) * k;
    p.line(vec![at(6.0, 7.0), at(14.0, 7.0), at(6.0, 13.0), at(14.0, 13.0)], stroke);
}

impl eframe::App for App {
    /// Transparent, for the overlay window; the main window covers it with its panels.
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0; 4]
    }

    /// Runs before every frame and, while the window is minimized or
    /// hidden, whenever something asks for a repaint: work that mustn't wait
    /// for the window to be seen.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        for job in self.mcp.take_jobs() {
            job(self, ctx);
        }
        self.scripts.poll(ctx, &mut self.list);
        if let Some(session) = &mut self.session
            && session.poll_symbols()
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
        if let Some(session) = &self.session {
            self.list.hotkeys(ctx, session);
            self.list.sync_freezer(session);
            // Breakpoints count hits on every tab; a stop shows where the process is held.
            if self.disasm.poll(ctx, session).is_some() {
                self.tab = Tab::Disassembler;
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if ctx.input_mut(|i| i.consume_shortcut(&palette::SETTINGS)) {
            self.settings_open = true;
        }
        if ctx.input_mut(|i| i.consume_shortcut(&palette::OPEN)) {
            self.palette.open();
        }
        for (n, tab) in Tab::ALL.into_iter().enumerate() {
            if ctx.input_mut(|i| i.consume_shortcut(&palette::tab_shortcut(n))) {
                self.tab = tab;
            }
        }

        egui::Panel::top("header")
            .exact_size(theme::HEADER_HEIGHT)
            .frame(theme::panel(theme::PANEL).inner_margin(Margin::symmetric(16, 0)))
            .show(ui, |ui| self.header(ui));
        egui::Panel::bottom("status")
            .exact_size(theme::STATUS_HEIGHT)
            .frame(theme::panel(theme::PANEL).inner_margin(Margin::symmetric(16, 0)))
            .show(ui, |ui| self.status_bar(ui));
        let pid = self.session.as_ref().map(|s| s.process.pid);
        let (link, name) = self.scripts.overlay();
        self.overlay.show(&ctx, link, name, pid);
        // A new view fades in instead of popping; the frame around it stays put.
        if self.tab != self.shown_tab {
            self.shown_tab = self.tab;
            anim::trigger(&ctx, Id::unique("tab-fade"));
        }
        let fade = anim::one_shot(&ctx, Id::unique("tab-fade"), 0.16);
        if fade < 1.0 {
            // The window is transparent to the compositor, so a faded panel would show the desktop through it.
            ui.painter().rect_filled(ui.available_rect_before_wrap(), 0.0, theme::BG);
            ui.set_opacity(0.2 + 0.8 * egui::emath::easing::cubic_out(fade));
        }
        match (&mut self.session, self.tab) {
            (Some(session), Tab::Memory) => {
                self.memory.ui(ui, session);
                if let Some((expr, ty, name)) = self.memory.structure.add.take() {
                    if name.is_empty() {
                        self.list.add(expr, ty);
                    } else {
                        self.list.add_described(name, expr, ty);
                    }
                }
                if let Some(addr) = self.memory.disassemble.take() {
                    self.disasm.go_to(addr);
                    self.tab = Tab::Disassembler;
                }
            }
            (Some(session), Tab::Disassembler) => match self.disasm.ui(ui, session) {
                disasm::Action::None => {}
                disasm::Action::ShowInMemory(addr) => {
                    self.memory.go_to(session, addr);
                    self.tab = Tab::Memory;
                }
                disasm::Action::AddToList { address, ty, description } => {
                    self.list.add_described(description, address, ty);
                }
                disasm::Action::FindReached(addr) => self.reached = Some(ReachedWindow::new(addr, session)),
                disasm::Action::SetNote(addr, edit) => {
                    if let Err(e) = session.set_note(addr, edit) {
                        toast::show(&ctx, toast::Kind::Info, t!("notes.save_failed", error = e));
                    }
                }
            },
            (Some(session), Tab::Scanner) => self.scanner.ui(ui, session, &mut self.list),
            (session, Tab::Scripts) => self.scripts.ui(ui, session.as_ref(), &self.adapters),
            _ => {
                egui::CentralPanel::default().frame(theme::panel(theme::BG)).show(ui, |ui| self.empty_state(ui));
            }
        }

        if let Some(to) = self.list.goto.take()
            && let Some(session) = &self.session
        {
            match to {
                crate::address_list::Goto::Memory(addr) => {
                    self.memory.go_to(session, addr);
                    self.tab = Tab::Memory;
                }
                crate::address_list::Goto::Disassembler(addr) => {
                    self.disasm.go_to(addr);
                    self.tab = Tab::Disassembler;
                }
            }
        }
        if let Some(request) = self.list.pointer_request.take()
            && self.session.is_some()
        {
            self.pointers = Some(PointerWindow::new(request));
        }
        if let (Some(w), Some(session)) = (&mut self.pointers, &self.session) {
            w.show(&ctx, session, &mut self.list);
            if !w.open {
                self.pointers = None;
            }
        }
        if let Some(request) = self.list.watch_request.take()
            && let Some(session) = &self.session
        {
            self.accesses = Some(AccessWindow::new(request, session));
        }
        if let (Some(w), Some(session)) = (&mut self.accesses, &mut self.session) {
            w.show(&ctx, session);
            if let Some(addr) = w.disassemble.take() {
                self.disasm.go_to(addr);
                self.tab = Tab::Disassembler;
            }
            if !w.open {
                self.accesses = None;
            }
        }
        if std::mem::take(&mut self.memory.open_mono) {
            self.open_mono();
        }
        if let (Some(w), Some(session)) = (&mut self.mono, &self.session)
            && w.open
        {
            w.show(&ctx, session);
            if let Some((address, ty, description)) = w.add.take() {
                self.list.add_described(description, address, ty);
            }
            if let Some((addr, layout)) = w.structure.take() {
                self.memory.open_structure(session, addr, layout);
                self.tab = Tab::Memory;
            }
            if let Some(addr) = w.show_memory.take() {
                self.memory.go_to(session, addr);
                self.tab = Tab::Memory;
            }
        }
        if let (Some(w), Some(session)) = (&mut self.reached, &self.session) {
            w.show(&ctx, session);
            if let Some((address, ty, description)) = w.add.take() {
                self.list.add_described(description, address, ty);
            }
            if !w.open {
                self.reached = None;
            }
        }
        if self.settings_open {
            self.settings_window(&ctx);
        }
        if self.attach_open {
            self.attach_dialog(&ctx);
        }
        if let Some(command) = self.palette.show(&ctx, self.session.as_ref()) {
            self.run_command(&ctx, command);
        }
        toast::ui(&ctx);
    }
}

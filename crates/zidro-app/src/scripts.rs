//! The Scripts tab: the scripts folder, an editor with JavaScript
//! highlighting, and a console for the running script.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use eframe::egui::text::{LayoutJob, TextFormat};
use eframe::egui::{self, Align, Color32, Layout, Margin, RichText, Sense, Vec2};
use rust_i18n::t;
use zidro_script::overlay::Link;
use zidro_script::{Current, Env, Event, Level, Outcome, Script};

use crate::adapters::Adapters;
use crate::address_list::AddressList;
use crate::session::Session;
use crate::theme::{self, medium, mono};

const EXAMPLE: &str = include_str!("../assets/example.js");
const MODULES_EXAMPLE: &str = include_str!("../assets/modules.js");
/// Console lines kept; older ones are dropped.
const MAX_LINES: usize = 5000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Info,
    Warn,
    Error,
    Notify,
    /// Zidro's own lines: started, finished …
    System,
}

pub struct ScriptsView {
    dir: PathBuf,
    files: Vec<PathBuf>,
    /// The open script and its text as last saved.
    current: Option<PathBuf>,
    source: String,
    saved: String,
    console: Vec<(Kind, String)>,
    script: Option<Script>,
    /// File name of the script that runs or ran last.
    running: String,
    /// Whether the console already told how to open the module menu.
    overlay_hint: bool,
    started: Instant,
    /// Shown in the toolbar after a run.
    last: Option<(Outcome, f32)>,
    message: Option<String>,
    initialized: bool,
}

impl Default for ScriptsView {
    fn default() -> Self {
        ScriptsView {
            dir: script_dir(),
            files: Vec::new(),
            current: None,
            source: String::new(),
            saved: String::new(),
            console: Vec::new(),
            script: None,
            running: String::new(),
            overlay_hint: false,
            started: Instant::now(),
            last: None,
            message: None,
            initialized: false,
        }
    }
}

impl ScriptsView {
    pub fn is_running(&self) -> bool {
        self.script.as_ref().is_some_and(Script::is_running)
    }

    /// The link to the running script and its name, for the overlay.
    pub fn overlay(&self) -> (Option<&Arc<Link>>, &str) {
        let link = self.script.as_ref().filter(|s| s.is_running()).map(Script::link);
        (link, &self.running)
    }

    /// Handles events of the running script; call every frame, whichever tab is shown.
    pub fn poll(&mut self, ctx: &egui::Context, list: &mut AddressList) {
        let Some(script) = &self.script else { return };
        for e in script.poll() {
            match e {
                Event::Log(level, text) => {
                    let kind = match level {
                        Level::Info => Kind::Info,
                        Level::Warn => Kind::Warn,
                        Level::Error => Kind::Error,
                    };
                    self.print(kind, text);
                }
                Event::Notify(text) => {
                    // Also where it's seen from another tab.
                    crate::toast::show(ctx, crate::toast::Kind::Info, text.clone());
                    self.print(Kind::Notify, text);
                }
                Event::AddAddress { address, ty, description, freeze } => {
                    list.add(address, ty);
                    let entry = list.entries.last_mut().expect("just added");
                    if !description.is_empty() {
                        entry.description = description;
                    }
                    entry.frozen = freeze.and_then(|v| ty.encode(&v));
                }
                Event::Done(outcome) => {
                    let seconds = self.started.elapsed().as_secs_f32();
                    match &outcome {
                        Outcome::Finished => {}
                        Outcome::Failed(e) => self.print(Kind::Error, e.clone()),
                        Outcome::Stopped => self.print(Kind::System, t!("scripts.stopped").into_owned()),
                    }
                    self.last = Some((outcome, seconds));
                }
            }
        }
        if !self.overlay_hint && self.script.as_ref().is_some_and(|s| s.link().is_active()) {
            self.overlay_hint = true;
            let key = crate::keys::display(crate::overlay::MENU_KEY);
            self.print(Kind::System, t!("scripts.overlay_hint", key = key).into_owned());
        }
        if self.is_running() {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }

    fn print(&mut self, kind: Kind, text: String) {
        self.console.extend(text.lines().map(|l| (kind, l.to_owned())));
        if self.console.len() > MAX_LINES {
            self.console.drain(..self.console.len() - MAX_LINES);
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, session: Option<&Session>, adapters: &Adapters) {
        if !self.initialized {
            self.initialized = true;
            self.prepare_folder();
        }
        let run = ui.input_mut(|i| {
            i.consume_shortcut(&egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::Enter))
        });
        let save =
            ui.input_mut(|i| i.consume_shortcut(&egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::S)));
        if save {
            self.save();
        }
        if run && !self.is_running() {
            self.run(session, adapters);
        }

        egui::Panel::left("script-files")
            .default_size(240.0)
            .size_range(144.0..=528.0)
            .resizable(true)
            .frame(theme::panel(theme::PANEL).inner_margin(Margin::same(12)))
            .show(ui, |ui| self.file_list(ui));
        egui::Panel::bottom("script-console")
            .default_size(230.0)
            .size_range(138.0..=506.0)
            .resizable(true)
            .frame(theme::panel(theme::PANEL).inner_margin(Margin::symmetric(16, 10)))
            .show(ui, |ui| self.console(ui));
        egui::CentralPanel::default().frame(theme::panel(theme::BG).inner_margin(Margin::symmetric(20, 12))).show(
            ui,
            |ui| {
                self.toolbar(ui, session, adapters);
                ui.add_space(8.0);
                self.editor(ui);
            },
        );
    }

    /// Creates the folder, writes the type definitions, the editor config and,
    /// into an empty folder, an example.
    fn prepare_folder(&mut self) {
        let result = (|| -> std::io::Result<()> {
            std::fs::create_dir_all(&self.dir)?;
            std::fs::write(self.dir.join("zidro.d.ts"), zidro_script::TYPE_DEFINITIONS)?;
            // Without it, VS Code doesn't read zidro.d.ts for scripts. Kept if
            // the user has changed it.
            let config = self.dir.join("jsconfig.json");
            if !config.exists() {
                std::fs::write(config, zidro_script::EDITOR_CONFIG)?;
            }
            if list_scripts(&self.dir)?.is_empty() {
                std::fs::write(self.dir.join("example.js"), EXAMPLE)?;
                std::fs::write(self.dir.join("modules.js"), MODULES_EXAMPLE)?;
            }
            Ok(())
        })();
        if let Err(e) = result {
            self.message = Some(e.to_string());
        }
        self.refresh();
        if self.current.is_none()
            && let Some(first) = self.files.first().cloned()
        {
            self.open(first);
        }
    }

    fn refresh(&mut self) {
        self.files = list_scripts(&self.dir).unwrap_or_default();
    }

    fn open(&mut self, path: PathBuf) {
        self.save();
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                self.source = text.clone();
                self.saved = text;
                self.current = Some(path);
                self.message = None;
            }
            Err(e) => self.message = Some(e.to_string()),
        }
    }

    /// Saves the open script if it changed.
    fn save(&mut self) {
        let Some(path) = &self.current else { return };
        if self.source == self.saved {
            return;
        }
        match std::fs::write(path, &self.source) {
            Ok(()) => {
                self.saved = self.source.clone();
                self.message = None;
            }
            Err(e) => self.message = Some(e.to_string()),
        }
    }

    fn new_script(&mut self) {
        let path =
            (1..).map(|i| self.dir.join(format!("script-{i}.js"))).find(|p| !p.exists()).expect("some name is free");
        match std::fs::write(&path, "const p = zidro.current;\n") {
            Ok(()) => {
                self.refresh();
                self.open(path);
            }
            Err(e) => self.message = Some(e.to_string()),
        }
    }

    fn run(&mut self, session: Option<&Session>, adapters: &Adapters) {
        let Some(path) = self.current.clone() else { return };
        self.save();
        // The selected adapter first, so `zidro.attach` prefers it.
        let mut list: Vec<_> = adapters.list.iter().map(|e| e.adapter.clone()).collect();
        if adapters.selected < list.len() {
            let selected = list.remove(adapters.selected);
            list.insert(0, selected);
        }
        // The session's caches: a module analyzed once (by a script or the
        // disassembler) stays analyzed for every later run.
        let current =
            session.map(|s| Current { info: s.process.clone(), handle: Arc::clone(&s.handle), caches: s.caches() });
        let env = Env { adapters: list, current, dir: path.parent().map(|d| d.to_path_buf()) };
        let name = file_name(&path);
        self.print(Kind::System, t!("scripts.started", name = name).into_owned());
        self.started = Instant::now();
        self.last = None;
        self.overlay_hint = false;
        self.script = Some(Script::start(&name, self.source.clone(), env));
        self.running = name;
    }

    fn stop(&mut self) {
        if let Some(s) = &self.script {
            s.stop();
        }
    }

    fn file_list(&mut self, ui: &mut egui::Ui) {
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.horizontal(|ui| {
            ui.label(RichText::new(t!("scripts.title")).font(medium(12.0)).color(theme::MUTED));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::small_button(ui, t!("scripts.new")).clicked() {
                    self.new_script();
                }
            });
        });
        let mut open = None;
        egui::ScrollArea::vertical().id_salt("script-files").max_height(ui.available_height() - 44.0).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            for path in &self.files {
                let on = self.current.as_ref() == Some(path);
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::click());
                ui.painter().rect_filled(rect, 6.0, theme::row_fill(ui, &resp, on));
                ui.painter().text(
                    rect.left_center() + Vec2::new(10.0, 0.0),
                    egui::Align2::LEFT_CENTER,
                    file_name(path),
                    mono(13.0),
                    if on { theme::TEXT } else { theme::MUTED },
                );
                if resp.clicked() && !on {
                    open = Some(path.clone());
                }
            }
            if self.files.is_empty() {
                ui.label(RichText::new(t!("scripts.no_scripts")).size(12.0).color(theme::FAINT));
            }
        });
        if let Some(p) = open {
            self.open(p);
        }
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.horizontal(|ui| {
                if ui.button(t!("scripts.open_folder")).clicked() {
                    let _ = std::fs::create_dir_all(&self.dir);
                    if let Err(e) = crate::adapters::open_in_file_manager(&self.dir) {
                        self.message = Some(e.to_string());
                    }
                }
                if ui.button("↻").on_hover_text(t!("scripts.refresh")).clicked() {
                    self.refresh();
                }
            });
        });
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, session: Option<&Session>, adapters: &Adapters) {
        ui.horizontal(|ui| {
            let Some(path) = self.current.clone() else {
                ui.label(RichText::new(t!("scripts.no_file")).color(theme::MUTED));
                return;
            };
            ui.label(RichText::new(file_name(&path)).font(mono(14.0)));
            if self.source != self.saved {
                ui.label(RichText::new("●").size(10.0).color(theme::WARM)).on_hover_text(t!("scripts.modified"));
            }
            ui.add_space(12.0);
            if self.is_running() {
                if ui.add(egui::Button::new(t!("scripts.stop")).min_size(Vec2::new(90.0, 32.0))).clicked() {
                    self.stop();
                }
                ui.add(egui::Spinner::new().size(14.0).color(theme::ACCENT));
                let seconds = format!("{:.1}", self.started.elapsed().as_secs_f32());
                ui.label(RichText::new(t!("scripts.running", seconds = seconds)).color(theme::ACCENT));
            } else {
                let run = ui.add(theme::primary_button(t!("scripts.run")).min_size(Vec2::new(90.0, 32.0)));
                if run.on_hover_text(t!("scripts.run_hint")).clicked() {
                    self.run(session, adapters);
                }
                if let Some((outcome, seconds)) = &self.last {
                    let seconds = format!("{seconds:.2}");
                    let (text, color) = match outcome {
                        Outcome::Finished => (t!("scripts.finished", seconds = seconds), theme::OK),
                        Outcome::Failed(_) => (t!("scripts.failed"), theme::ERROR),
                        Outcome::Stopped => (t!("scripts.stopped"), theme::MUTED),
                    };
                    ui.label(RichText::new(text).color(color));
                }
            }
            if let Some(m) = &self.message {
                ui.label(RichText::new(m).color(theme::ERROR));
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button(t!("scripts.save")).on_hover_text(t!("scripts.save_hint")).clicked() {
                    self.save();
                }
                let hint = match session {
                    Some(s) => t!("scripts.current", name = s.process.name),
                    None => t!("scripts.no_current"),
                };
                ui.label(RichText::new(hint).size(12.0).color(theme::FAINT));
            });
        });
    }

    fn editor(&mut self, ui: &mut egui::Ui) {
        if self.current.is_none() {
            return;
        }
        let mut layouter = |ui: &egui::Ui, text: &dyn egui::TextBuffer, wrap: f32| {
            let mut job = highlight(text.as_str());
            job.wrap.max_width = wrap;
            ui.fonts_mut(|f| f.layout_job(job))
        };
        egui::Frame::new().fill(theme::SURFACE).corner_radius(8).inner_margin(Margin::same(10)).show(ui, |ui| {
            egui::ScrollArea::vertical().id_salt("script-editor").auto_shrink(false).show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.source)
                        .code_editor()
                        .frame(egui::Frame::NONE)
                        .lock_focus(true)
                        .desired_width(f32::INFINITY)
                        .min_size(ui.available_size())
                        .layouter(&mut layouter),
                );
            });
        });
    }

    fn console(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(t!("scripts.console")).font(medium(12.0)).color(theme::MUTED));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::small_button(ui, t!("scripts.clear")).clicked() {
                    self.console.clear();
                }
            });
        });
        ui.add_space(4.0);
        egui::ScrollArea::vertical().id_salt("script-console").auto_shrink(false).stick_to_bottom(true).show_rows(
            ui,
            18.0,
            self.console.len(),
            |ui, range| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for (kind, line) in &self.console[range] {
                    let color = match kind {
                        Kind::Info => theme::TEXT,
                        Kind::Warn => theme::WARM,
                        Kind::Error => theme::ERROR,
                        Kind::Notify => theme::ACCENT,
                        Kind::System => theme::FAINT,
                    };
                    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 18.0), Sense::hover());
                    ui.painter().text(rect.left_center(), egui::Align2::LEFT_CENTER, line, mono(12.0), color);
                }
            },
        );
    }
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

fn list_scripts(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "js"))
        .collect();
    files.sort();
    Ok(files)
}

/// `ZIDRO_SCRIPT_DIR`, or the `scripts` folder next to the executable.
fn script_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("ZIDRO_SCRIPT_DIR") {
        return dir.into();
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("scripts")))
        .unwrap_or_else(|| PathBuf::from("scripts"))
}

const KEYWORDS: &[&str] = &[
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "default",
    "delete",
    "do",
    "else",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "let",
    "new",
    "null",
    "of",
    "return",
    "static",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typeof",
    "undefined",
    "var",
    "void",
    "while",
    "yield",
];

/// A small JavaScript highlighter: comments, strings, numbers and keywords.
fn highlight(text: &str) -> LayoutJob {
    let mut job = LayoutJob::default();
    let font = mono(13.0);
    let mut push = |s: &str, color: Color32| job.append(s, 0.0, TextFormat::simple(font.clone(), color));
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let start = i;
        let c = b[i];
        let color = if text[i..].starts_with("//") {
            i = text[i..].find('\n').map_or(b.len(), |n| i + n);
            theme::FAINT
        } else if text[i..].starts_with("/*") {
            i = text[i + 2..].find("*/").map_or(b.len(), |n| i + 2 + n + 2);
            theme::FAINT
        } else if matches!(c, b'"' | b'\'' | b'`') {
            i += 1;
            while i < b.len() && b[i] != c && (c == b'`' || b[i] != b'\n') {
                i += if b[i] == b'\\' { 2 } else { 1 };
            }
            i = (i + 1).min(b.len());
            theme::OK
        } else if c.is_ascii_digit() {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'.' || b[i] == b'_') {
                i += 1;
            }
            theme::WARM
        } else if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') {
                i += 1;
            }
            if KEYWORDS.contains(&&text[start..i]) { theme::ACCENT } else { theme::TEXT }
        } else {
            // Advance by a whole character, so multi-byte text stays intact.
            i += text[i..].chars().next().map_or(1, char::len_utf8);
            theme::MUTED
        };
        push(&text[start..i], color);
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    fn colors(text: &str) -> Vec<(String, Color32)> {
        let job = highlight(text);
        job.sections
            .iter()
            .map(|s| (job.text[s.byte_range.start.0..s.byte_range.end.0].to_owned(), s.format.color))
            .collect()
    }

    #[test]
    fn highlights() {
        let c = colors("const x = 0x10; // hi\n\"a\\\"b\" ü");
        assert_eq!(c[0], ("const".into(), theme::ACCENT));
        assert!(c.contains(&("0x10".into(), theme::WARM)));
        assert!(c.contains(&("// hi".into(), theme::FAINT)));
        assert!(c.contains(&("\"a\\\"b\"".into(), theme::OK)));
        // Multi-byte characters stay whole (neighbors of one color may merge).
        assert_eq!(c.last().map(|(t, col)| (t.ends_with('ü'), *col)), Some((true, theme::MUTED)));
        // Unterminated things end at the end of the text.
        assert_eq!(colors("/* open").len(), 1);
        assert_eq!(colors("'open").len(), 1);
    }
}

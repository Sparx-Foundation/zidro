//! The overlay: a transparent, click-through window over the target process
//! in which scripts draw and the default GUI shows their modules.
//!
//! It appears while a running script uses `zidro.module` or
//! `overlay.onRender`. It covers the window of the process the script
//! attached to (Windows), or else the whole screen. The menu key (Insert)
//! opens the module menu; while it is open, the overlay takes the mouse.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, Color32, FontFamily, FontId, Pos2, Stroke, Vec2, ViewportBuilder, ViewportId, pos2};
use zidro_script::overlay::{Align, Command, Input, Link, Modules, SettingKind, Shape, Value};

use crate::keys;
use crate::module_gui::{self, GuiState};

const TITLE: &str = "Zidro Overlay";

/// Whether the menu gets typed text. Not on Windows, where the game keeps the
/// focus; keys still work there, read system-wide.
pub const MENU_TAKES_TEXT: bool = !platform::KEEPS_GAME_FOCUSED;

/// The key that opens and closes the module menu.
pub const MENU_KEY: &str = "Insert";
/// How long a change made in the menu wins over what the script reports,
/// until the script has seen it.
const PENDING: Duration = Duration::from_millis(500);

#[derive(Default)]
pub struct Overlay {
    /// The link of the script the overlay belongs to; another one starts afresh.
    link: Option<Arc<Link>>,
    menu_open: bool,
    /// Keys down last frame, to see presses.
    was_down: HashSet<String>,
    /// Keys down in the overlay window, where they aren't read system-wide.
    overlay_down: HashSet<String>,
    version: u64,
    /// The script's modules with the menu's changes applied.
    modules: Modules,
    pending: Vec<(Instant, Command)>,
    gui: GuiState,
    mouse: Option<[f32; 2]>,
}

/// Where the overlay goes, in physical pixels.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Placement {
    pos: [i32; 2],
    size: [i32; 2],
}

impl Overlay {
    /// Shows the overlay for `link`, if its script uses it; call every frame.
    /// `fallback_pid` is the process the UI is attached to.
    pub fn show(&mut self, ctx: &egui::Context, link: Option<&Arc<Link>>, script: &str, fallback_pid: Option<u32>) {
        let Some(link) = link.filter(|l| l.is_active()) else {
            if self.link.take().is_some() {
                *self = Overlay::default();
            }
            return;
        };
        if !self.link.as_ref().is_some_and(|l| Arc::ptr_eq(l, link)) {
            *self = Overlay { link: Some(link.clone()), ..Default::default() };
        }
        self.sync(link);

        let native_ppp = ctx.input(|i| i.viewport().native_pixels_per_point).unwrap_or(1.0);
        let target = link.target().or(fallback_pid);
        let placement = target.and_then(platform::window_of).unwrap_or_else(|| {
            let monitor = ctx.input(|i| i.viewport().monitor_size).unwrap_or(Vec2::new(1920.0, 1080.0));
            let size = monitor * native_ppp;
            Placement { pos: [0, 0], size: [size.x as i32, size.y as i32] }
        });

        let mut down = keys::down(ctx);
        down.extend(self.overlay_down.iter().cloned());
        let pressed = |k: &str| down.contains(k) && !self.was_down.contains(k);
        // For binding keys; the click on the key box itself doesn't count.
        self.gui.pressed = down.iter().filter(|k| !self.was_down.contains(*k) && *k != "Mouse1").cloned().collect();
        keys::sort(&mut self.gui.pressed);
        if self.gui.capture.is_none() && (pressed(MENU_KEY) || (self.menu_open && pressed("Escape"))) {
            self.menu_open = !self.menu_open;
            if !self.menu_open
                && let Some(pid) = target
            {
                platform::focus(pid);
            }
        }
        self.was_down = down.clone();
        // The window always stays shown and only its content goes: a window
        // that starts hidden doesn't come back reliably on Windows.
        let visible = self.menu_open || target.is_none_or(platform::is_foreground);

        let builder = ViewportBuilder::default()
            .with_title(TITLE)
            .with_decorations(false)
            .with_transparent(true)
            .with_resizable(false)
            .with_taskbar(false)
            .with_active(false)
            .with_window_level(egui::WindowLevel::AlwaysOnTop)
            .with_mouse_passthrough(!self.menu_open)
            .with_position(pos2(placement.pos[0] as f32, placement.pos[1] as f32) / native_ppp)
            .with_inner_size(Vec2::new(placement.size[0] as f32, placement.size[1] as f32) / native_ppp);

        let frame = link.frame();
        let mut commands = Vec::new();
        let was_open = self.menu_open;
        ctx.show_viewport_immediate(ViewportId::from_hash_of("zidro-overlay"), builder, |ui, _| {
            let octx = ui.ctx().clone();
            // The game keeps the focus: a fullscreen game that loses it
            // minimizes or stops drawing, which leaves the overlay over black.
            platform::never_activate();
            if was_open && !platform::KEEPS_GAME_FOCUSED && octx.input(|i| !i.focused) {
                octx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            let ppp = octx.pixels_per_point();
            if let Some(frame) = frame.as_ref().filter(|_| visible) {
                paint(&octx, &frame.shapes, ppp);
            }
            if self.modules.default_gui && visible {
                module_gui::active_list(&octx, &self.modules);
                if self.menu_open {
                    module_gui::menu(&octx, script, MENU_KEY, &mut self.modules, &mut self.gui, &mut commands);
                }
            }
            self.overlay_down = keys::down(&octx);
            self.mouse = platform::cursor(placement)
                .or_else(|| octx.input(|i| i.pointer.latest_pos()).map(|p| [p.x * ppp, p.y * ppp]));
        });
        if !self.menu_open {
            self.gui.capture = None;
        }
        let now = Instant::now();
        for c in commands {
            link.send(c.clone());
            self.pending.push((now, c));
        }
        link.set_input(Input {
            down,
            mouse: self.mouse,
            size: [placement.size[0] as f32, placement.size[1] as f32],
            menu_open: self.menu_open,
            capturing: self.gui.capture.is_some(),
        });
        ctx.request_repaint();
    }

    /// Takes the script's modules when they changed, keeping the menu's
    /// recent changes the script hasn't caught up with.
    fn sync(&mut self, link: &Link) {
        let (version, modules) = link.modules();
        if version == self.version {
            return;
        }
        self.version = version;
        self.modules = (*modules).clone();
        let now = Instant::now();
        self.pending.retain(|(at, _)| now.duration_since(*at) < PENDING);
        let mut pending = std::mem::take(&mut self.pending);
        pending.retain(|(_, c)| !apply(&mut self.modules, c));
        self.pending = pending;
    }
}

/// Applies `c` to `modules`; true if they already were that way.
fn apply(modules: &mut Modules, c: &Command) -> bool {
    let module = match c {
        Command::Enable { module, .. }
        | Command::Set { module, .. }
        | Command::Bind { module, .. }
        | Command::Press { module, .. } => *module,
    };
    let Some(m) = modules.modules.get_mut(module) else { return true };
    match c {
        Command::Enable { enabled, .. } => std::mem::replace(&mut m.enabled, *enabled) == *enabled,
        Command::Bind { key, .. } => std::mem::replace(&mut m.key, key.clone()) == *key,
        Command::Press { .. } => true,
        Command::Set { key, value, .. } => {
            let Some(s) = m.settings.iter_mut().find(|s| &s.key == key) else { return true };
            match (&mut s.kind, value) {
                (SettingKind::Toggle { value: v }, Value::Bool(b)) => std::mem::replace(v, *b) == *b,
                (SettingKind::Slider { value: v, .. }, Value::Number(x)) => std::mem::replace(v, *x) == *x,
                (SettingKind::Range { value: v, .. }, Value::Range(a, b)) => std::mem::replace(v, [*a, *b]) == [*a, *b],
                (SettingKind::Select { value: v, .. } | SettingKind::Text { value: v }, Value::Text(t)) => {
                    std::mem::replace(v, t.clone()) == *t
                }
                (SettingKind::Color { value: v }, Value::Color(c)) => std::mem::replace(v, *c) == *c,
                (SettingKind::Key { value: v }, Value::Key(k)) => std::mem::replace(v, k.clone()) == *k,
                _ => true,
            }
        }
    }
}

fn color(c: [u8; 4]) -> Color32 {
    Color32::from_rgba_unmultiplied(c[0], c[1], c[2], c[3])
}

/// Paints what the script drew; its coordinates are physical pixels.
fn paint(ctx: &egui::Context, shapes: &[Shape], ppp: f32) {
    let p = ctx.layer_painter(egui::LayerId::background());
    let at = |v: [f32; 2]| Pos2::new(v[0] / ppp, v[1] / ppp);
    let stroke = |t: f32, c: [u8; 4]| Stroke::new(t / ppp, color(c));
    for s in shapes {
        match s {
            Shape::Line { from, to, color: c, thickness } => {
                p.line_segment([at(*from), at(*to)], stroke(*thickness, *c));
            }
            Shape::Rect { min, max, color: c, thickness, rounding, filled } => {
                let r = egui::Rect::from_two_pos(at(*min), at(*max));
                if *filled {
                    p.rect_filled(r, rounding / ppp, color(*c));
                } else {
                    p.rect_stroke(r, rounding / ppp, stroke(*thickness, *c), egui::StrokeKind::Middle);
                }
            }
            Shape::Circle { center, radius, color: c, thickness, filled } => {
                if *filled {
                    p.circle_filled(at(*center), radius / ppp, color(*c));
                } else {
                    p.circle_stroke(at(*center), radius / ppp, stroke(*thickness, *c));
                }
            }
            Shape::Text { pos, text, color: c, size, align, outline, mono } => {
                let family = if *mono { FontFamily::Monospace } else { FontFamily::Proportional };
                let font = FontId::new((size / ppp).max(1.0), family);
                let anchor = match align {
                    Align::Left => Align2::LEFT_TOP,
                    Align::Center => Align2::CENTER_TOP,
                    Align::Right => Align2::RIGHT_TOP,
                };
                let pos = at(*pos);
                if *outline {
                    let shadow = Color32::from_black_alpha(c[3]);
                    for d in [[-1.0, 0.0], [1.0, 0.0], [0.0, -1.0], [0.0, 1.0]] {
                        p.text(pos + Vec2::new(d[0], d[1]), anchor, text, font.clone(), shadow);
                    }
                }
                p.text(pos, anchor, text, font, color(*c));
            }
            Shape::Poly { points, color: c, thickness, closed, filled } => {
                let pts: Vec<Pos2> = points.iter().map(|v| at(*v)).collect();
                if pts.len() < 2 {
                    continue;
                }
                p.add(if *filled {
                    egui::Shape::convex_polygon(pts, color(*c), Stroke::NONE)
                } else if *closed {
                    egui::Shape::closed_line(pts, stroke(*thickness, *c))
                } else {
                    egui::Shape::line(pts, stroke(*thickness, *c))
                });
            }
        }
    }
}

#[cfg(windows)]
mod platform {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, POINT, RECT};
    use windows_sys::Win32::Graphics::Gdi::ClientToScreen;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GW_OWNER, GWL_EXSTYLE, GetClientRect, GetCursorPos, GetForegroundWindow, GetWindow,
        GetWindowLongPtrW, GetWindowThreadProcessId, IsIconic, IsWindowVisible, SetForegroundWindow, SetWindowLongPtrW,
        WS_EX_NOACTIVATE,
    };

    use super::Placement;

    fn pid_of(hwnd: HWND) -> u32 {
        let mut pid = 0;
        // SAFETY: a valid out pointer; an invalid window yields 0.
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        pid
    }

    /// The main window of `pid`: visible, top level and not owned by another.
    fn main_window(pid: u32) -> Option<HWND> {
        struct Search {
            pid: u32,
            found: HWND,
        }
        unsafe extern "system" fn each(hwnd: HWND, data: LPARAM) -> windows_sys::core::BOOL {
            // SAFETY: `data` is the `Search` passed to EnumWindows below.
            let s = unsafe { &mut *(data as *mut Search) };
            // SAFETY: plain queries on a window handle EnumWindows gave us.
            let main = unsafe { IsWindowVisible(hwnd) != 0 && GetWindow(hwnd, GW_OWNER).is_null() };
            if main && pid_of(hwnd) == s.pid {
                s.found = hwnd;
                return 0;
            }
            1
        }
        let mut s = Search { pid, found: std::ptr::null_mut() };
        // SAFETY: the callback only lives for this call and `s` outlives it.
        unsafe { EnumWindows(Some(each), &mut s as *mut Search as LPARAM) };
        (!s.found.is_null()).then_some(s.found)
    }

    /// The client area of the main window of `pid`, on screen.
    pub fn window_of(pid: u32) -> Option<Placement> {
        let hwnd = main_window(pid)?;
        let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        let mut origin = POINT { x: 0, y: 0 };
        // SAFETY: valid out pointers for a window handle that may have gone; failures return 0.
        let ok = unsafe {
            IsIconic(hwnd) == 0 && GetClientRect(hwnd, &mut r) != 0 && ClientToScreen(hwnd, &mut origin) != 0
        };
        let size = [r.right - r.left, r.bottom - r.top];
        (ok && size[0] > 0 && size[1] > 0).then_some(Placement { pos: [origin.x, origin.y], size })
    }

    /// The overlay never takes the focus from the game; keys are read
    /// system-wide, clicks still reach the menu.
    pub const KEEPS_GAME_FOCUSED: bool = true;

    fn overlay_window() -> Option<HWND> {
        struct Search {
            pid: u32,
            found: HWND,
        }
        unsafe extern "system" fn each(hwnd: HWND, data: LPARAM) -> windows_sys::core::BOOL {
            // SAFETY: `data` is the `Search` passed to EnumWindows below.
            let s = unsafe { &mut *(data as *mut Search) };
            if pid_of(hwnd) != s.pid {
                return 1;
            }
            let mut title = [0u16; 32];
            // SAFETY: the buffer and its length match.
            let n = unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextW(
                    hwnd,
                    title.as_mut_ptr(),
                    title.len() as i32,
                )
            };
            if String::from_utf16_lossy(&title[..n.max(0) as usize]) == super::TITLE {
                s.found = hwnd;
                return 0;
            }
            1
        }
        let mut s = Search { pid: std::process::id(), found: std::ptr::null_mut() };
        // SAFETY: the callback only lives for this call and `s` outlives it.
        unsafe { EnumWindows(Some(each), &mut s as *mut Search as LPARAM) };
        (!s.found.is_null()).then_some(s.found)
    }

    /// Marks the overlay as a window that clicks don't activate. Done every
    /// frame, since turning click-through on and off resets the style.
    pub fn never_activate() {
        let Some(hwnd) = overlay_window() else { return };
        // Not WS_EX_TOOLWINDOW: Windows then draws a small title bar with a close button.
        let wanted = WS_EX_NOACTIVATE as isize;
        // SAFETY: our own window; reading and setting its extended style.
        unsafe {
            let style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            if style & wanted != wanted {
                SetWindowLongPtrW(hwnd, GWL_EXSTYLE, style | wanted);
            }
        }
    }

    /// Whether `pid` or Zidro itself has the focus.
    pub fn is_foreground(pid: u32) -> bool {
        // SAFETY: no arguments; may return null.
        let hwnd = unsafe { GetForegroundWindow() };
        !hwnd.is_null() && pid_of(hwnd) == pid
    }

    pub fn focus(pid: u32) {
        if let Some(hwnd) = main_window(pid) {
            // SAFETY: a window handle; Windows may refuse, which is fine.
            unsafe { SetForegroundWindow(hwnd) };
        }
    }

    /// The mouse in pixels from the top left of `p`.
    pub fn cursor(p: Placement) -> Option<[f32; 2]> {
        let mut at = POINT { x: 0, y: 0 };
        // SAFETY: a valid out pointer.
        (unsafe { GetCursorPos(&mut at) } != 0).then(|| [(at.x - p.pos[0]) as f32, (at.y - p.pos[1]) as f32])
    }
}

#[cfg(not(windows))]
mod platform {
    use super::Placement;

    /// Finding another process's window isn't supported here: the overlay
    /// covers the screen.
    pub fn window_of(_: u32) -> Option<Placement> {
        None
    }

    pub fn is_foreground(_: u32) -> bool {
        true
    }

    pub fn focus(_: u32) {}

    /// Here keys are only seen while the overlay has the focus, so it takes it.
    pub const KEEPS_GAME_FOCUSED: bool = false;

    pub fn never_activate() {}

    pub fn cursor(_: Placement) -> Option<[f32; 2]> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zidro_script::overlay::{ModuleInfo, SettingInfo};

    fn modules() -> Modules {
        Modules {
            default_gui: true,
            modules: vec![ModuleInfo {
                name: "ESP".into(),
                category: "Visuals".into(),
                description: String::new(),
                enabled: false,
                key: None,
                hidden: false,
                settings: vec![SettingInfo {
                    key: "size".into(),
                    label: "Size".into(),
                    description: String::new(),
                    visible: true,
                    kind: SettingKind::Slider { value: 1.0, min: 0.0, max: 5.0, step: 0.5, unit: String::new() },
                }],
            }],
        }
    }

    #[test]
    fn menu_changes_apply_until_the_script_has_them() {
        let mut m = modules();
        let set = Command::Set { module: 0, key: "size".into(), value: Value::Number(2.5) };
        assert!(!apply(&mut m, &set));
        assert!(matches!(m.modules[0].settings[0].kind, SettingKind::Slider { value: 2.5, .. }));
        assert!(apply(&mut m, &set), "already applied");
        assert!(!apply(&mut m, &Command::Enable { module: 0, enabled: true }));
        assert!(m.modules[0].enabled);
        assert!(!apply(&mut m, &Command::Bind { module: 0, key: Some("F6".into()) }));
        assert!(apply(&mut m, &Command::Press { module: 0, key: "x".into() }));
        assert!(apply(&mut m, &Command::Enable { module: 9, enabled: true }), "unknown modules are dropped");
    }
}

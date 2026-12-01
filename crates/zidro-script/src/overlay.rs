//! Modules and overlay drawing: what a script shares with the window that
//! shows its modules and draws over the target process.
//!
//! A script that registers a module (`zidro.module`) or a draw handler
//! (`overlay.onRender`) keeps running after its top level: it then runs a frame
//! loop, which applies the UI's [`Command`]s, calls `onTick` and `onRender`, and
//! publishes the shapes drawn as a [`Frame`]. The UI reads frames and module
//! snapshots through [`Link`] and writes commands and [`Input`] to it.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use serde::Deserialize;

/// A color as red, green, blue and alpha.
pub type Rgba = [u8; 4];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Align {
    #[default]
    Left,
    Center,
    Right,
}

/// One drawing call of a script, in overlay pixels from its top left corner.
#[derive(Clone, Debug, PartialEq)]
pub enum Shape {
    Line { from: [f32; 2], to: [f32; 2], color: Rgba, thickness: f32 },
    Rect { min: [f32; 2], max: [f32; 2], color: Rgba, thickness: f32, rounding: f32, filled: bool },
    Circle { center: [f32; 2], radius: f32, color: Rgba, thickness: f32, filled: bool },
    Text { pos: [f32; 2], text: String, color: Rgba, size: f32, align: Align, outline: bool, mono: bool },
    Poly { points: Vec<[f32; 2]>, color: Rgba, thickness: f32, closed: bool, filled: bool },
}

/// Everything a script drew in one frame.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Frame {
    pub shapes: Vec<Shape>,
}

/// The modules of a script as the UI shows them.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct Modules {
    pub modules: Vec<ModuleInfo>,
    /// `overlay.defaultGui = false`: the script draws its own menu.
    #[serde(default = "yes", rename = "defaultGui")]
    pub default_gui: bool,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct ModuleInfo {
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    /// Key that toggles the module, by name (`"F6"`).
    #[serde(default)]
    pub key: Option<String>,
    /// Left out of the default GUI.
    #[serde(default)]
    pub hidden: bool,
    pub settings: Vec<SettingInfo>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct SettingInfo {
    /// The property name in `module.settings`.
    pub key: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    /// False while the setting's `visible` condition doesn't hold.
    #[serde(default = "yes")]
    pub visible: bool,
    #[serde(flatten)]
    pub kind: SettingKind,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum SettingKind {
    Toggle {
        value: bool,
    },
    Slider {
        value: f64,
        min: f64,
        max: f64,
        step: f64,
        #[serde(default)]
        unit: String,
    },
    Range {
        value: [f64; 2],
        min: f64,
        max: f64,
        step: f64,
        #[serde(default)]
        unit: String,
    },
    Select {
        value: String,
        options: Vec<String>,
    },
    Color {
        value: Rgba,
    },
    Key {
        value: Option<String>,
    },
    Button,
    Text {
        value: String,
    },
}

/// A new value for a setting, from the UI.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Bool(bool),
    Number(f64),
    Range(f64, f64),
    Text(String),
    Color(Rgba),
    Key(Option<String>),
}

/// What the UI asks of a running script.
#[derive(Clone, Debug, PartialEq)]
pub enum Command {
    Enable {
        module: usize,
        enabled: bool,
    },
    Set {
        module: usize,
        key: String,
        value: Value,
    },
    /// A click on a button setting.
    Press {
        module: usize,
        key: String,
    },
    /// A new toggle key for a module; `None` unbinds it.
    Bind {
        module: usize,
        key: Option<String>,
    },
}

/// Keyboard and mouse as the script sees them through `input`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Input {
    /// Names of the keys and mouse buttons held down (`"F6"`, `"Mouse1"`).
    pub down: HashSet<String>,
    /// The mouse in overlay pixels, if known.
    pub mouse: Option<[f32; 2]>,
    /// Size of the overlay in pixels.
    pub size: [f32; 2],
    /// Whether the menu of the default GUI is open.
    pub menu_open: bool,
    /// The UI is waiting for a key to bind; toggle keys don't fire meanwhile.
    pub capturing: bool,
}

/// The link between a running script and the UI.
#[derive(Default)]
pub struct Link {
    frame: Mutex<Option<Arc<Frame>>>,
    modules: Mutex<Arc<Modules>>,
    modules_version: AtomicU64,
    /// Bumped whenever the script registers a module or draw handler.
    active: AtomicU64,
    commands: Mutex<Vec<Command>>,
    input: Mutex<Input>,
    /// PID of the process the script attached to last; 0 for none.
    target: AtomicU32,
}

impl Link {
    /// The last frame the script drew, if it draws.
    pub fn frame(&self) -> Option<Arc<Frame>> {
        self.frame.lock().unwrap().clone()
    }

    /// The script's modules and a version that changes with them.
    pub fn modules(&self) -> (u64, Arc<Modules>) {
        let m = self.modules.lock().unwrap().clone();
        (self.modules_version.load(Ordering::Acquire), m)
    }

    /// True once the script uses modules or the overlay.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed) > 0
    }

    /// The process the script attached to last, whose window the overlay covers.
    pub fn target(&self) -> Option<u32> {
        Some(self.target.load(Ordering::Relaxed)).filter(|&p| p != 0)
    }

    pub(crate) fn set_target(&self, pid: u32) {
        self.target.store(pid, Ordering::Relaxed);
    }

    pub fn send(&self, command: Command) {
        self.commands.lock().unwrap().push(command);
    }

    pub fn set_input(&self, input: Input) {
        *self.input.lock().unwrap() = input;
    }

    pub(crate) fn input(&self) -> Input {
        self.input.lock().unwrap().clone()
    }

    pub(crate) fn take_commands(&self) -> Vec<Command> {
        std::mem::take(&mut *self.commands.lock().unwrap())
    }

    pub(crate) fn publish_frame(&self, frame: Frame) {
        *self.frame.lock().unwrap() = Some(Arc::new(frame));
    }

    pub(crate) fn publish_modules(&self, modules: Modules) {
        *self.modules.lock().unwrap() = Arc::new(modules);
        self.modules_version.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn activate(&self) {
        self.active.fetch_add(1, Ordering::Relaxed);
    }
}

/// Parses `"#rgb"`, `"#rgba"`, `"#rrggbb"` and `"#rrggbbaa"`.
pub fn parse_color(text: &str) -> Option<Rgba> {
    let hex = text.strip_prefix('#')?;
    let digit = |i: usize| u8::from_str_radix(hex.get(i..i + 1)?, 16).ok();
    let byte = |i: usize| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok();
    match hex.len() {
        3 => Some([digit(0)? * 17, digit(1)? * 17, digit(2)? * 17, 255]),
        4 => Some([digit(0)? * 17, digit(1)? * 17, digit(2)? * 17, digit(3)? * 17]),
        6 => Some([byte(0)?, byte(2)?, byte(4)?, 255]),
        8 => Some([byte(0)?, byte(2)?, byte(4)?, byte(6)?]),
        _ => None,
    }
}

/// `"#RRGGBB"`, or `"#RRGGBBAA"` when not opaque.
pub fn format_color(c: Rgba) -> String {
    if c[3] == 255 {
        format!("#{:02X}{:02X}{:02X}", c[0], c[1], c[2])
    } else {
        format!("#{:02X}{:02X}{:02X}{:02X}", c[0], c[1], c[2], c[3])
    }
}

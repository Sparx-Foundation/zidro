//! Keys and mouse buttons by name, for module toggle keys and `input` in
//! scripts. On Windows they are read system-wide, so a toggle key works while
//! the game has the focus; elsewhere only while a Zidro window has it.

use std::collections::HashSet;

use eframe::egui::{self, Key, PointerButton};

/// A key or mouse button: its name in scripts, its Windows virtual-key code
/// and how egui calls it.
struct Entry {
    name: &'static str,
    #[cfg_attr(not(windows), allow(dead_code))]
    vk: u16,
    egui: Input,
}

enum Input {
    Key(Key),
    Mouse(PointerButton),
    /// Only seen system-wide (Windows), e.g. left and right Shift apart.
    None,
}

macro_rules! keys {
    ($($name:literal $vk:literal $input:expr),* $(,)?) => {
        &[$(Entry { name: $name, vk: $vk, egui: $input }),*]
    };
}

use Input::{Key as K, Mouse as M};

#[rustfmt::skip]
const KEYS: &[Entry] = keys![
    "Mouse1" 0x01 M(PointerButton::Primary), "Mouse2" 0x02 M(PointerButton::Secondary),
    "Mouse3" 0x04 M(PointerButton::Middle), "Mouse4" 0x05 M(PointerButton::Extra1), "Mouse5" 0x06 M(PointerButton::Extra2),
    "Backspace" 0x08 K(Key::Backspace), "Tab" 0x09 K(Key::Tab), "Enter" 0x0D K(Key::Enter),
    "Shift" 0x10 Input::None, "Ctrl" 0x11 Input::None, "Alt" 0x12 Input::None, "Pause" 0x13 Input::None,
    "CapsLock" 0x14 Input::None, "Escape" 0x1B K(Key::Escape), "Space" 0x20 K(Key::Space),
    "PageUp" 0x21 K(Key::PageUp), "PageDown" 0x22 K(Key::PageDown), "End" 0x23 K(Key::End), "Home" 0x24 K(Key::Home),
    "Left" 0x25 K(Key::ArrowLeft), "Up" 0x26 K(Key::ArrowUp), "Right" 0x27 K(Key::ArrowRight), "Down" 0x28 K(Key::ArrowDown),
    "Insert" 0x2D K(Key::Insert), "Delete" 0x2E K(Key::Delete),
    "0" 0x30 K(Key::Num0), "1" 0x31 K(Key::Num1), "2" 0x32 K(Key::Num2), "3" 0x33 K(Key::Num3), "4" 0x34 K(Key::Num4),
    "5" 0x35 K(Key::Num5), "6" 0x36 K(Key::Num6), "7" 0x37 K(Key::Num7), "8" 0x38 K(Key::Num8), "9" 0x39 K(Key::Num9),
    "A" 0x41 K(Key::A), "B" 0x42 K(Key::B), "C" 0x43 K(Key::C), "D" 0x44 K(Key::D), "E" 0x45 K(Key::E),
    "F" 0x46 K(Key::F), "G" 0x47 K(Key::G), "H" 0x48 K(Key::H), "I" 0x49 K(Key::I), "J" 0x4A K(Key::J),
    "K" 0x4B K(Key::K), "L" 0x4C K(Key::L), "M" 0x4D K(Key::M), "N" 0x4E K(Key::N), "O" 0x4F K(Key::O),
    "P" 0x50 K(Key::P), "Q" 0x51 K(Key::Q), "R" 0x52 K(Key::R), "S" 0x53 K(Key::S), "T" 0x54 K(Key::T),
    "U" 0x55 K(Key::U), "V" 0x56 K(Key::V), "W" 0x57 K(Key::W), "X" 0x58 K(Key::X), "Y" 0x59 K(Key::Y), "Z" 0x5A K(Key::Z),
    "Numpad0" 0x60 Input::None, "Numpad1" 0x61 Input::None, "Numpad2" 0x62 Input::None, "Numpad3" 0x63 Input::None,
    "Numpad4" 0x64 Input::None, "Numpad5" 0x65 Input::None, "Numpad6" 0x66 Input::None, "Numpad7" 0x67 Input::None,
    "Numpad8" 0x68 Input::None, "Numpad9" 0x69 Input::None,
    "F1" 0x70 K(Key::F1), "F2" 0x71 K(Key::F2), "F3" 0x72 K(Key::F3), "F4" 0x73 K(Key::F4), "F5" 0x74 K(Key::F5),
    "F6" 0x75 K(Key::F6), "F7" 0x76 K(Key::F7), "F8" 0x77 K(Key::F8), "F9" 0x78 K(Key::F9), "F10" 0x79 K(Key::F10),
    "F11" 0x7A K(Key::F11), "F12" 0x7B K(Key::F12),
    "LShift" 0xA0 Input::None, "RShift" 0xA1 Input::None, "LCtrl" 0xA2 Input::None, "RCtrl" 0xA3 Input::None,
    "LAlt" 0xA4 Input::None, "RAlt" 0xA5 Input::None,
];

/// The canonical spelling of a key name, if Zidro knows the key.
pub fn canonical(name: &str) -> Option<&'static str> {
    KEYS.iter().find(|k| k.name.eq_ignore_ascii_case(name)).map(|k| k.name)
}

/// How a key is shown: German names for the keys whose label differs.
pub fn display(name: &str) -> String {
    let german = match canonical(name).unwrap_or(name) {
        "Insert" => "Einfg",
        "Delete" => "Entf",
        "Home" => "Pos1",
        "End" => "Ende",
        "PageUp" => "Bild ↑",
        "PageDown" => "Bild ↓",
        "Escape" => "Esc",
        "Space" => "Leertaste",
        "Shift" => "Umschalt",
        "Ctrl" => "Strg",
        "LCtrl" => "Strg links",
        "RCtrl" => "Strg rechts",
        "Enter" => "Eingabe",
        "Up" => "↑",
        "Down" => "↓",
        "Left" => "←",
        "Right" => "→",
        "Mouse1" => "Maus 1",
        "Mouse2" => "Maus 2",
        "Mouse3" => "Maus 3",
        "Mouse4" => "Maus 4",
        "Mouse5" => "Maus 5",
        other => return other.to_owned(),
    };
    if &*rust_i18n::locale() == "de" { german.to_owned() } else { canonical(name).unwrap_or(name).to_owned() }
}

/// Keys and mouse buttons held down now. `ctx` is any Zidro viewport, used
/// where keys can't be read system-wide.
pub fn down(ctx: &egui::Context) -> HashSet<String> {
    let mut out = HashSet::new();
    if system_wide(&mut out) {
        return out;
    }
    ctx.input(|i| {
        for k in KEYS {
            let held = match &k.egui {
                Input::Key(key) => i.key_down(*key),
                Input::Mouse(b) => i.pointer.button_down(*b),
                Input::None => match k.name {
                    "Shift" => i.modifiers.shift,
                    "Ctrl" => i.modifiers.ctrl,
                    "Alt" => i.modifiers.alt,
                    _ => false,
                },
            };
            if held {
                out.insert(k.name.to_owned());
            }
        }
    });
    out
}

/// Sorts key names the way the key table lists them, so that of keys going
/// down together the general one ("Shift") comes before the side ("LShift").
pub fn sort(names: &mut [String]) {
    names.sort_by_key(|n| KEYS.iter().position(|k| k.name == n).unwrap_or(usize::MAX));
}

#[cfg(windows)]
fn system_wide(out: &mut HashSet<String>) -> bool {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
    for k in KEYS {
        // SAFETY: GetAsyncKeyState takes any virtual-key code.
        if unsafe { GetAsyncKeyState(i32::from(k.vk)) } as u16 & 0x8000 != 0 {
            out.insert(k.name.to_owned());
        }
    }
    true
}

#[cfg(not(windows))]
fn system_wide(_: &mut HashSet<String>) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(canonical("f6"), Some("F6"));
        assert_eq!(canonical("insert"), Some("Insert"));
        assert_eq!(canonical("Nope"), None);
        let mut seen = HashSet::new();
        assert!(KEYS.iter().all(|k| seen.insert(k.name)));
        let mut v = vec!["LShift".to_owned(), "F6".to_owned(), "Shift".to_owned()];
        sort(&mut v);
        assert_eq!(v, ["Shift", "F6", "LShift"]);
    }
}

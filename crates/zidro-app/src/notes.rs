//! The user's own labels and comments on addresses, kept as module and
//! offset so they still fit when the module loads elsewhere next time.
//! Labels become symbols, so they show everywhere an address is named and
//! work in `module!label` expressions.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use zidro_core::Module;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub module: String,
    pub offset: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

/// What to change of a note: `None` keeps it, an empty text removes it.
#[derive(Clone, Debug, Default)]
pub struct NoteEdit {
    pub label: Option<String>,
    pub comment: Option<String>,
}

#[derive(Default)]
pub struct Notes {
    /// By lowercased module name and offset.
    map: BTreeMap<(String, u64), Note>,
    /// Where they are saved; `None` keeps them in memory only.
    path: Option<PathBuf>,
}

fn notes_path() -> Option<PathBuf> {
    Some(crate::mcp::config_dir()?.join("labels.json"))
}

/// The module and offset of `addr`, if it is in a module.
fn locate(modules: &[Module], addr: u64) -> Option<(&Module, u64)> {
    modules.iter().find(|m| m.contains(addr)).map(|m| (m, addr - m.base))
}

impl Notes {
    pub fn load() -> Notes {
        let path = notes_path();
        let list: Vec<Note> = path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut n = Notes { map: BTreeMap::new(), path };
        for note in list {
            n.map.insert((note.module.to_lowercase(), note.offset), note);
        }
        n
    }

    fn save(&self) -> Result<(), String> {
        let Some(path) = &self.path else { return Ok(()) };
        let list: Vec<&Note> = self.map.values().collect();
        let json = serde_json::to_vec_pretty(&list).map_err(|e| e.to_string())?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        std::fs::write(path, json).map_err(|e| e.to_string())
    }

    pub fn get(&self, modules: &[Module], addr: u64) -> Option<&Note> {
        let (m, off) = locate(modules, addr)?;
        self.map.get(&(m.name.to_lowercase(), off))
    }

    /// Why `edit` can't be made at `addr`, if it can't.
    pub fn check(modules: &[Module], addr: u64, edit: &NoteEdit) -> Result<(), String> {
        locate(modules, addr).ok_or_else(|| rust_i18n::t!("notes.outside_module").into_owned())?;
        edit.label.as_deref().map_or(Ok(()), check_label)
    }

    /// Changes the note at `addr`, which must be in a module, and saves.
    pub fn set(&mut self, modules: &[Module], addr: u64, edit: NoteEdit) -> Result<(), String> {
        Self::check(modules, addr, &edit)?;
        let (m, offset) = locate(modules, addr).expect("checked");
        let key = (m.name.to_lowercase(), offset);
        let note =
            self.map.entry(key.clone()).or_insert_with(|| Note { module: m.name.clone(), offset, ..Note::default() });
        if let Some(l) = edit.label {
            note.label = l.trim().to_owned();
        }
        if let Some(c) = edit.comment {
            note.comment = c.trim().to_owned();
        }
        if note.label.is_empty() && note.comment.is_empty() {
            self.map.remove(&key);
        }
        self.save()
    }

    /// The comments in the loaded modules, by address.
    pub fn comments(&self, modules: &[Module]) -> BTreeMap<u64, String> {
        self.notes(modules).filter(|(_, n)| !n.comment.is_empty()).map(|(a, n)| (a, n.comment.clone())).collect()
    }

    /// The notes of the loaded modules, with their addresses.
    fn notes<'a>(&'a self, modules: &'a [Module]) -> impl Iterator<Item = (u64, &'a Note)> + 'a {
        modules.iter().flat_map(move |m| {
            let name = m.name.to_lowercase();
            self.map
                .range((name.clone(), 0)..=(name, u64::MAX))
                .filter(move |(_, n)| n.offset < m.size)
                .map(move |(_, n)| (m.base + n.offset, n))
        })
    }

    /// The labels of the loaded modules, as addresses.
    pub fn labels(&self, modules: &[Module]) -> Vec<(u64, String)> {
        self.notes(modules).filter(|(_, n)| !n.label.is_empty()).map(|(a, n)| (a, n.label.clone())).collect()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }
}

/// A label must work in `module!label` expressions; empty removes it.
fn check_label(label: &str) -> Result<(), String> {
    let l = label.trim();
    let ok = l.chars().all(|c| !c.is_ascii() || c.is_ascii_alphanumeric() || "._$~?@".contains(c))
        && !l.starts_with(|c: char| c.is_ascii_digit());
    if ok { Ok(()) } else { Err(rust_i18n::t!("notes.bad_label").into_owned()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modules() -> Vec<Module> {
        vec![
            Module { name: "Game.exe".into(), base: 0x140000000, size: 0x10000, path: None },
            Module { name: "other.dll".into(), base: 0x7ff000000, size: 0x1000, path: None },
        ]
    }

    #[test]
    fn notes_follow_the_module() {
        let mut n = Notes::default();
        let m = modules();
        let edit = |l: &str, c: Option<&str>| NoteEdit { label: Some(l.into()), comment: c.map(Into::into) };
        n.set(&m, 0x140001230, edit("update_health", Some("writes hp"))).unwrap();
        assert!(n.set(&m, 0x10, edit("x", None)).is_err());
        assert!(n.set(&m, 0x140001000, edit("not a label", None)).is_err());
        assert_eq!(n.labels(&m), vec![(0x140001230, "update_health".to_string())]);
        // Loaded elsewhere, with the name in another case.
        let moved = vec![Module { name: "game.exe".into(), base: 0x7000000, size: 0x10000, path: None }];
        assert_eq!(n.get(&moved, 0x7001230).map(|n| n.comment.as_str()), Some("writes hp"));
        // Clearing both removes the note.
        n.set(&m, 0x140001230, NoteEdit { label: Some(String::new()), comment: Some(" ".into()) }).unwrap();
        assert_eq!(n.len(), 0);
    }
}

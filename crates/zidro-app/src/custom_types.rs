//! Custom scan types: numbers a game stores transformed (big endian, scaled,
//! xor-ed). They are saved in `custom_types.json` in the settings folder and
//! made in a small dialog from the scanner's type list.

use eframe::egui::{self, Align2, Margin, RichText, Vec2};
use rust_i18n::t;
use serde::{Deserialize, Serialize};
use zidro_scan::{CustomType, ValueType};

use crate::theme::{self, mono, semibold};

/// A custom type as stored in JSON, here and in `.zidro` files.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Saved {
    name: String,
    base: String,
    #[serde(default)]
    big_endian: bool,
    #[serde(default)]
    xor: u64,
    #[serde(default = "one")]
    scale: f64,
    #[serde(default)]
    add: f64,
}

fn one() -> f64 {
    1.0
}

fn path() -> Option<std::path::PathBuf> {
    Some(crate::mcp::config_dir()?.join("custom_types.json"))
}

pub fn load() -> Vec<CustomType> {
    let Some(text) = path().and_then(|p| std::fs::read_to_string(p).ok()) else { return Vec::new() };
    from_json(&text)
}

impl Saved {
    pub fn into_type(self) -> Option<CustomType> {
        Some(CustomType {
            base: ValueType::from_name(&self.base)?,
            name: self.name,
            big_endian: self.big_endian,
            xor: self.xor,
            scale: self.scale,
            add: self.add,
        })
    }
}

impl From<&CustomType> for Saved {
    fn from(c: &CustomType) -> Saved {
        Saved {
            name: c.name.clone(),
            base: c.base.name().to_owned(),
            big_endian: c.big_endian,
            xor: c.xor,
            scale: c.scale,
            add: c.add,
        }
    }
}

fn from_json(text: &str) -> Vec<CustomType> {
    let saved: Vec<Saved> = serde_json::from_str(text).unwrap_or_default();
    saved.into_iter().filter_map(Saved::into_type).collect()
}

fn to_json(types: &[CustomType]) -> String {
    let saved: Vec<Saved> = types.iter().map(Saved::from).collect();
    serde_json::to_string_pretty(&saved).unwrap_or_default()
}

pub fn save(types: &[CustomType]) -> std::io::Result<()> {
    let path = path().ok_or_else(|| std::io::Error::other("no settings folder"))?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, to_json(types))
}

/// The dialog that makes or changes a custom type.
pub struct Editor {
    /// Index of the type being changed, or `None` for a new one.
    editing: Option<usize>,
    name: String,
    base: ValueType,
    big_endian: bool,
    xor: String,
    scale: String,
    add: String,
    error: Option<String>,
}

impl Editor {
    pub fn new() -> Editor {
        Editor {
            editing: None,
            name: String::new(),
            base: ValueType::I32,
            big_endian: false,
            xor: String::new(),
            scale: "1".into(),
            add: "0".into(),
            error: None,
        }
    }

    pub fn edit(index: usize, c: &CustomType) -> Editor {
        Editor {
            editing: Some(index),
            name: c.name.clone(),
            base: c.base,
            big_endian: c.big_endian,
            xor: if c.xor == 0 { String::new() } else { format!("{:X}", c.xor) },
            scale: c.scale.to_string(),
            add: c.add.to_string(),
            error: None,
        }
    }

    fn build(&self) -> Result<CustomType, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(t!("custom.no_name").into_owned());
        }
        let xor = match self.xor.trim().trim_start_matches("0x") {
            "" => 0,
            x => u64::from_str_radix(x, 16).map_err(|_| t!("custom.bad_xor").into_owned())?,
        };
        let num = |s: &str| s.trim().replace(',', ".").parse::<f64>().ok().filter(|v| v.is_finite());
        let scale = num(&self.scale).filter(|v| *v != 0.0).ok_or_else(|| t!("custom.bad_scale").into_owned())?;
        let add = num(&self.add).ok_or_else(|| t!("custom.bad_add").into_owned())?;
        Ok(CustomType { name: name.to_owned(), base: self.base, big_endian: self.big_endian, xor, scale, add })
    }

    /// Shows the dialog. Returns `Some` when it closes: the type to select,
    /// if one was saved.
    pub fn ui(&mut self, ctx: &egui::Context, types: &mut Vec<CustomType>) -> Option<Option<CustomType>> {
        let mut result = None;
        let modal = theme::modal(ctx, "custom-type", Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            egui::Frame::new().inner_margin(Margin::same(20)).show(ui, |ui| {
                ui.set_width(420.0);
                ui.spacing_mut().item_spacing.y = 8.0;
                let title = if self.editing.is_some() { t!("custom.edit_title") } else { t!("custom.title") };
                ui.label(RichText::new(title).font(semibold(15.0)));
                ui.add(egui::Label::new(RichText::new(t!("custom.intro")).size(12.0).color(theme::MUTED)).wrap());
                egui::Grid::new("custom-type-grid").num_columns(2).spacing(Vec2::new(12.0, 8.0)).show(ui, |ui| {
                    ui.label(t!("custom.name"));
                    ui.add(egui::TextEdit::singleline(&mut self.name).desired_width(260.0));
                    ui.end_row();
                    ui.label(t!("custom.base"));
                    egui::ComboBox::from_id_salt("custom-base")
                        .selected_text(crate::scanner::type_label(self.base))
                        .width(260.0)
                        .show_ui(ui, |ui| {
                            for ty in ValueType::ALL {
                                ui.selectable_value(&mut self.base, ty, crate::scanner::type_label(ty));
                            }
                        });
                    ui.end_row();
                    ui.label("");
                    ui.checkbox(&mut self.big_endian, t!("custom.big_endian"));
                    ui.end_row();
                    ui.label(t!("custom.xor"));
                    ui.add_enabled(
                        !self.base.is_float(),
                        egui::TextEdit::singleline(&mut self.xor).font(mono(12.0)).hint_text("0").desired_width(260.0),
                    );
                    ui.end_row();
                    ui.label(t!("custom.scale"));
                    ui.add(egui::TextEdit::singleline(&mut self.scale).font(mono(12.0)).desired_width(260.0));
                    ui.end_row();
                    ui.label(t!("custom.add"));
                    ui.add(egui::TextEdit::singleline(&mut self.add).font(mono(12.0)).desired_width(260.0));
                    ui.end_row();
                });
                ui.label(RichText::new(t!("custom.formula")).font(mono(11.0)).color(theme::FAINT));
                if let Some(e) = &self.error {
                    ui.label(RichText::new(e).size(12.0).color(theme::ERROR));
                }
                ui.horizontal(|ui| {
                    if ui.add(theme::primary_button(t!("custom.save"))).clicked() {
                        match self.build() {
                            Ok(c) => {
                                let clash =
                                    types.iter().enumerate().any(|(i, t)| t.name == c.name && Some(i) != self.editing);
                                if clash {
                                    self.error = Some(t!("custom.name_taken").into_owned());
                                } else {
                                    match self.editing {
                                        Some(i) if i < types.len() => types[i] = c.clone(),
                                        _ => types.push(c.clone()),
                                    }
                                    if let Err(e) = save(types) {
                                        self.error = Some(t!("custom.save_failed", error = e.to_string()).into_owned());
                                    } else {
                                        result = Some(Some(c));
                                    }
                                }
                            }
                            Err(e) => self.error = Some(e),
                        }
                    }
                    if ui.button(t!("custom.cancel")).clicked() {
                        result = Some(None);
                    }
                    if let Some(i) = self.editing
                        && ui.button(t!("custom.delete")).clicked()
                        && i < types.len()
                    {
                        types.remove(i);
                        let _ = save(types);
                        result = Some(None);
                    }
                });
            });
        });
        if modal.should_close() && result.is_none() {
            result = Some(None);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_json() {
        let types = vec![
            CustomType {
                big_endian: true,
                xor: 0x55,
                scale: 0.125,
                add: 2.0,
                ..CustomType::new("pos", ValueType::I32)
            },
            CustomType::new("plain", ValueType::F32),
        ];
        assert_eq!(from_json(&to_json(&types)), types);
        assert!(from_json("not json").is_empty());
        assert_eq!(from_json(r#"[{"name":"x","base":"u16"}]"#), vec![CustomType::new("x", ValueType::U16)]);
    }
}

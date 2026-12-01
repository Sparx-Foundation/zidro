//! UI language. English is the default; German is the first translation.
//! Strings live in `locales/*.toml` and are embedded at compile time.

/// A language the user can pick in the settings.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Language {
    System,
    English,
    German,
}

impl Language {
    pub const ALL: [Language; 3] = [Language::System, Language::English, Language::German];

    /// Shown in the language picker, always in the language itself.
    pub fn label(self) -> String {
        match self {
            Language::System => rust_i18n::t!("settings.language_system").into_owned(),
            Language::English => "English".into(),
            Language::German => "Deutsch".into(),
        }
    }

    /// `ZIDRO_LANG=de` (or `en`) overrides the system language, e.g. for testing.
    pub fn from_env() -> Language {
        match std::env::var("ZIDRO_LANG").as_deref() {
            Ok("de") => Language::German,
            Ok("en") => Language::English,
            _ => Language::System,
        }
    }
}

/// Makes `language` the active locale for all `t!` lookups.
pub fn apply(language: Language) {
    rust_i18n::set_locale(locale_for(language, sys_locale::get_locale().as_deref()));
}

/// The locale to use, falling back to English for unsupported system languages.
fn locale_for(language: Language, system: Option<&str>) -> &'static str {
    match language {
        Language::English => "en",
        Language::German => "de",
        Language::System => match system {
            Some(s) if s.split(['-', '_']).next().is_some_and(|l| l.eq_ignore_ascii_case("de")) => "de",
            _ => "en",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_locale_maps_to_supported_language() {
        assert_eq!(locale_for(Language::System, Some("de-AT")), "de");
        assert_eq!(locale_for(Language::System, Some("de_DE")), "de");
        assert_eq!(locale_for(Language::System, Some("fr-FR")), "en");
        assert_eq!(locale_for(Language::System, None), "en");
        assert_eq!(locale_for(Language::German, Some("en-US")), "de");
    }

    #[test]
    fn every_key_exists_in_every_locale() {
        let parse = |s: &str| -> Vec<String> {
            let mut keys = Vec::new();
            let mut section = String::new();
            for line in s.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                    section = name.to_owned();
                } else if let Some((key, _)) = line.split_once('=') {
                    keys.push(format!("{section}.{}", key.trim()));
                }
            }
            keys.sort();
            keys
        };
        let en = parse(include_str!("../locales/en.toml"));
        let de = parse(include_str!("../locales/de.toml"));
        assert_eq!(en, de, "en.toml and de.toml must define the same keys");
    }
}

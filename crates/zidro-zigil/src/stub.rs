//! Stand-ins where zigil does not build: every constructor fails, so the
//! methods on these types can never be reached.

use crate::Match;

const UNAVAILABLE: &str = "zigil is only available on Windows";

pub struct Image(std::convert::Infallible);

impl Image {
    pub fn analyze(_bytes: &[u8], _loaded: bool) -> Result<Image, String> {
        Err(UNAVAILABLE.into())
    }

    pub fn base(&self) -> u64 {
        match self.0 {}
    }

    pub fn instruction_count(&self) -> usize {
        match self.0 {}
    }

    pub fn find(&self, _pattern: &Pattern, _limit: usize, _bindings: &[(&str, u64)]) -> Result<Vec<Match>, String> {
        match self.0 {}
    }
}

pub struct Pattern(std::convert::Infallible);

impl Pattern {
    pub fn compile(_text: &str) -> Result<Pattern, String> {
        Err(UNAVAILABLE.into())
    }

    pub fn variables(&self) -> &[String] {
        match self.0 {}
    }
}

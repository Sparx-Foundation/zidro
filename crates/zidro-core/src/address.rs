//! Address expressions, as typed into "Go to" or stored in an address list:
//!
//! - `7FF6A1B20000` or `0x7ff6a1b20000`: a plain hex address
//! - `game.exe` / `game.exe+1A20`: a module base plus an offset (all numbers are hex)
//! - `[game.exe+1F3A20]+38`: brackets read a pointer, here the classic pointer path
//! - `kernel32.dll!CreateFileW`: an exported symbol of a module
//!
//! `+` and `-` combine terms. Module names are matched case-insensitively.

use std::fmt;

use crate::Module;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    Number(u64),
    Module(String),
    /// An exported symbol: `module!name`.
    Symbol(String, String),
    /// The 64-bit pointer stored at the inner address.
    Deref(Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("empty address")]
    Empty,
    #[error("unexpected '{0}'")]
    Unexpected(char),
    #[error("missing ']'")]
    Unclosed,
    #[error("expected a number, module or '[' at the end")]
    Incomplete,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EvalError {
    #[error("module {0} is not loaded")]
    UnknownModule(String),
    #[error("symbol {0}!{1} not found")]
    UnknownSymbol(String, String),
    #[error("cannot read the pointer at {0:#X}")]
    BadPointer(u64),
    #[error("address out of range")]
    Overflow,
}

impl Expr {
    /// Parses an expression. Bare words that aren't hex numbers are module names.
    pub fn parse(text: &str) -> Result<Expr, ParseError> {
        let mut p = Parser { s: text.as_bytes(), i: 0 };
        p.skip_ws();
        if p.i == p.s.len() {
            return Err(ParseError::Empty);
        }
        let e = p.sum()?;
        p.skip_ws();
        match p.peek() {
            None => Ok(e),
            Some(b']') => Err(ParseError::Unexpected(']')),
            Some(c) => Err(ParseError::Unexpected(c as char)),
        }
    }

    /// Evaluates the expression; `read_pointer` resolves `[...]`. Symbols are
    /// not known here, so `module!name` fails; see [`Expr::eval_with`].
    pub fn eval(&self, modules: &[Module], read_pointer: &dyn Fn(u64) -> Option<u64>) -> Result<u64, EvalError> {
        self.eval_with(modules, &|_, _| None, read_pointer)
    }

    /// Like [`Expr::eval`], with `symbol(module, name)` resolving `module!name`.
    pub fn eval_with(
        &self,
        modules: &[Module],
        symbol: &dyn Fn(&str, &str) -> Option<u64>,
        read_pointer: &dyn Fn(u64) -> Option<u64>,
    ) -> Result<u64, EvalError> {
        let eval = |e: &Expr| e.eval_with(modules, symbol, read_pointer);
        Ok(match self {
            Expr::Number(n) => *n,
            Expr::Module(name) => {
                modules
                    .iter()
                    .find(|m| m.name.eq_ignore_ascii_case(name))
                    .ok_or_else(|| EvalError::UnknownModule(name.clone()))?
                    .base
            }
            Expr::Symbol(module, name) => {
                symbol(module, name).ok_or_else(|| EvalError::UnknownSymbol(module.clone(), name.clone()))?
            }
            Expr::Deref(inner) => {
                let at = eval(inner)?;
                read_pointer(at).ok_or(EvalError::BadPointer(at))?
            }
            Expr::Add(a, b) => eval(a)?.checked_add(eval(b)?).ok_or(EvalError::Overflow)?,
            Expr::Sub(a, b) => eval(a)?.checked_sub(eval(b)?).ok_or(EvalError::Overflow)?,
        })
    }

    /// True if the expression is a plain number, so it never needs to be re-evaluated.
    pub fn is_number(&self) -> bool {
        matches!(self, Expr::Number(_))
    }
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Expr::Number(n) => write!(f, "{n:X}"),
            Expr::Module(m) => f.write_str(m),
            Expr::Symbol(m, n) => write!(f, "{m}!{n}"),
            Expr::Deref(e) => write!(f, "[{e}]"),
            Expr::Add(a, b) => write!(f, "{a}+{b}"),
            Expr::Sub(a, b) => write!(f, "{a}-{b}"),
        }
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn skip_ws(&mut self) {
        while self.peek().is_some_and(|c| c.is_ascii_whitespace()) {
            self.i += 1;
        }
    }

    fn sum(&mut self) -> Result<Expr, ParseError> {
        let mut e = self.term()?;
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'+') => {
                    self.i += 1;
                    e = Expr::Add(Box::new(e), Box::new(self.term()?));
                }
                Some(b'-') => {
                    self.i += 1;
                    e = Expr::Sub(Box::new(e), Box::new(self.term()?));
                }
                _ => return Ok(e),
            }
        }
    }

    fn term(&mut self) -> Result<Expr, ParseError> {
        self.skip_ws();
        match self.peek() {
            None => Err(ParseError::Incomplete),
            Some(b'[') => {
                self.i += 1;
                let inner = self.sum()?;
                self.skip_ws();
                if self.peek() != Some(b']') {
                    return Err(ParseError::Unclosed);
                }
                self.i += 1;
                Ok(Expr::Deref(Box::new(inner)))
            }
            Some(c) if is_word(c) => {
                let start = self.i;
                while self.peek().is_some_and(is_word) {
                    self.i += 1;
                }
                if !is_number(&self.s[start..self.i]) {
                    self.hyphenated_name();
                }
                let word = std::str::from_utf8(&self.s[start..self.i]).expect("ASCII bytes only");
                if self.peek() == Some(b'!') {
                    self.i += 1;
                    let name_start = self.i;
                    while self.peek().is_some_and(is_symbol_char) {
                        self.i += 1;
                    }
                    if self.i == name_start {
                        return Err(ParseError::Incomplete);
                    }
                    let name = std::str::from_utf8(&self.s[name_start..self.i]).expect("ASCII bytes only");
                    return Ok(Expr::Symbol(word.to_owned(), name.to_owned()));
                }
                let digits = word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")).unwrap_or(word);
                Ok(match u64::from_str_radix(digits, 16) {
                    Ok(n) => Expr::Number(n),
                    Err(_) => Expr::Module(word.to_owned()),
                })
            }
            Some(c) => Err(ParseError::Unexpected(c as char)),
        }
    }
}

impl Parser<'_> {
    /// Module names can contain hyphens (`demo-game.exe`,
    /// `api-ms-win-core-file-l1-1-0.dll`), which also mean subtraction. A
    /// hyphen after a name continues it unless all that follows, up to the
    /// next operator, is hex numbers: `game.exe-20` subtracts, `demo-game.exe` doesn't.
    fn hyphenated_name(&mut self) {
        if self.peek() != Some(b'-') {
            return;
        }
        let mut j = self.i + 1;
        while self.s.get(j).is_some_and(|&c| is_word(c) || c == b'-') {
            j += 1;
        }
        let rest = &self.s[self.i + 1..j];
        if rest.split(|&c| c == b'-').any(|part| !part.is_empty() && !is_number(part)) {
            self.i = j;
        }
    }
}

fn is_number(word: &[u8]) -> bool {
    let digits = word.strip_prefix(b"0x").or_else(|| word.strip_prefix(b"0X")).unwrap_or(word);
    !digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit)
}

/// Characters of numbers and module names. Non-ASCII bytes count too, so
/// module names with umlauts and the like work.
fn is_word(c: u8) -> bool {
    !c.is_ascii() || c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'$' | b'~')
}

/// Characters of symbol names, which include those of C++ mangled names.
fn is_symbol_char(c: u8) -> bool {
    is_word(c) || matches!(c, b'?' | b'@')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modules() -> Vec<Module> {
        vec![Module { name: "game.exe".into(), base: 0x1_4000_0000, size: 0x10_0000, path: None }]
    }

    fn eval(s: &str) -> Result<u64, String> {
        // Memory holds one pointer: [1_4000_1000] = 0x2000.
        let read = |a: u64| (a == 0x1_4000_1000).then_some(0x2000);
        Expr::parse(s).map_err(|e| e.to_string())?.eval(&modules(), &read).map_err(|e| e.to_string())
    }

    #[test]
    fn numbers_and_modules() {
        assert_eq!(eval("7FF6A1B20000"), Ok(0x7FF6_A1B2_0000));
        assert_eq!(eval(" 0x10 "), Ok(0x10));
        assert_eq!(eval("game.exe"), Ok(0x1_4000_0000));
        assert_eq!(eval("GAME.EXE + 0x20"), Ok(0x1_4000_0020));
        assert_eq!(eval("game.exe+1A20-20"), Ok(0x1_4000_1A00));
        assert_eq!(eval("other.dll+10"), Err("module other.dll is not loaded".into()));
    }

    #[test]
    fn pointers() {
        assert_eq!(eval("[game.exe+1000]+38"), Ok(0x2038));
        assert_eq!(eval("[[game.exe+1000]]").unwrap_err(), "cannot read the pointer at 0x2000");
    }

    #[test]
    fn hyphenated_module_names() {
        let module = |name: &str| Module { name: name.into(), base: 0x1000_0000, size: 0x1000, path: None };
        let modules = [module("demo-game.exe"), module("api-ms-win-core-file-l1-1-0.dll"), module("game.exe")];
        let eval = |s: &str| Expr::parse(s).unwrap().eval(&modules, &|_| None).map_err(|e| e.to_string());
        assert_eq!(eval("demo-game.exe+10"), Ok(0x1000_0010));
        assert_eq!(eval("api-ms-win-core-file-l1-1-0.dll"), Ok(0x1000_0000));
        assert_eq!(eval("game.exe-10"), Ok(0x0FFF_FFF0));
        assert_eq!(eval("game.exe-dead-1"), Ok(0x1000_0000 - 0xDEAD - 1));
        assert_eq!(eval("game.exe - 10"), Ok(0x0FFF_FFF0));
        assert_eq!(Expr::parse("demo-game.exe!tick").unwrap(), Expr::Symbol("demo-game.exe".into(), "tick".into()));
    }

    #[test]
    fn symbols() {
        let e = Expr::parse("game.exe!Tick+4").unwrap();
        assert_eq!(e.to_string(), "game.exe!Tick+4");
        let symbol = |m: &str, n: &str| (m == "game.exe" && n == "Tick").then_some(0x1_4000_1010);
        assert_eq!(e.eval_with(&modules(), &symbol, &|_| None), Ok(0x1_4000_1014));
        assert_eq!(
            Expr::parse("game.exe!Nope").unwrap().eval_with(&modules(), &symbol, &|_| None).unwrap_err().to_string(),
            "symbol game.exe!Nope not found"
        );
        assert_eq!(Expr::parse("x!?f@@YAXXZ"), Ok(Expr::Symbol("x".into(), "?f@@YAXXZ".into())));
        assert_eq!(Expr::parse("game.exe!"), Err(ParseError::Incomplete));
    }

    #[test]
    fn errors() {
        assert_eq!(Expr::parse(""), Err(ParseError::Empty));
        assert_eq!(Expr::parse("[10"), Err(ParseError::Unclosed));
        assert_eq!(Expr::parse("10]"), Err(ParseError::Unexpected(']')));
        assert_eq!(Expr::parse("10+"), Err(ParseError::Incomplete));
        assert_eq!(Expr::parse("10 20"), Err(ParseError::Unexpected('2')));
    }

    #[test]
    fn display_round_trips() {
        let e = Expr::parse("[game.exe + 1f3a20] + 38").unwrap();
        assert_eq!(e.to_string(), "[game.exe+1F3A20]+38");
        assert_eq!(Expr::parse(&e.to_string()).unwrap(), e);
    }
}

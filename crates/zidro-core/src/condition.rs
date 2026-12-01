//! Breakpoint conditions: small expressions over the registers and memory of
//! the thread that hit, like `rcx == 1F && [rbx+10] > 0`.
//!
//! - Registers: `rax` … `r15`, `rip`, `rflags`, and the 32-bit halves `eax` …
//!   `r15d`.
//! - Numbers are hex like everywhere in Zidro; `#100` is decimal.
//! - `[expr]` reads 8 bytes; `byte[…]`, `word[…]`, `dword[…]` and
//!   `qword[…]` read 1, 2, 4 or 8.
//! - Operators, loosest first: `||`, `&&`, `== != < <= > >=`, `+ - & |`,
//!   then `!` and parentheses. Comparisons are unsigned; anything non-zero is true.

use std::fmt;

use crate::Registers;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    text: String,
    expr: Node,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    Num(u64),
    Reg(Reg),
    /// Reads `size` bytes at the address.
    Mem(u8, Box<Node>),
    Not(Box<Node>),
    Bin(Op, Box<Node>, Box<Node>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reg {
    index: usize,
    /// Only the low 32 bits.
    low: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    BitAnd,
    BitOr,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConditionError {
    #[error("empty condition")]
    Empty,
    #[error("unknown name '{0}'")]
    UnknownName(String),
    #[error("unexpected '{0}'")]
    Unexpected(char),
    #[error("missing '{0}'")]
    Missing(char),
    #[error("the condition ends too early")]
    Incomplete,
}

const NAMES: [&str; 18] = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "rip", "rflags",
];
const LOW_NAMES: [&str; 16] = [
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d",
    "r15d",
];

impl Condition {
    pub fn parse(text: &str) -> Result<Condition, ConditionError> {
        let mut p = Parser { s: text.as_bytes(), i: 0 };
        p.ws();
        if p.i == p.s.len() {
            return Err(ConditionError::Empty);
        }
        let expr = p.or()?;
        p.ws();
        if let Some(c) = p.peek() {
            return Err(ConditionError::Unexpected(c as char));
        }
        Ok(Condition { text: text.trim().to_owned(), expr })
    }

    /// The text it was parsed from.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Whether the condition holds. `read` reads target memory; an
    /// unreadable address makes the whole condition false.
    pub fn holds(&self, regs: &Registers, read: &dyn Fn(u64, &mut [u8]) -> bool) -> bool {
        eval(&self.expr, regs, read).is_some_and(|v| v != 0)
    }
}

impl fmt::Display for Condition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

fn eval(n: &Node, regs: &Registers, read: &dyn Fn(u64, &mut [u8]) -> bool) -> Option<u64> {
    let e = |n: &Node| eval(n, regs, read);
    Some(match n {
        Node::Num(v) => *v,
        Node::Reg(r) => {
            let v = regs.list()[r.index].1;
            if r.low { v & 0xFFFF_FFFF } else { v }
        }
        Node::Mem(size, at) => {
            let mut b = [0u8; 8];
            if !read(e(at)?, &mut b[..*size as usize]) {
                return None;
            }
            u64::from_le_bytes(b)
        }
        Node::Not(x) => (e(x)? == 0) as u64,
        Node::Bin(op, a, b) => {
            // `&&` and `||` short-circuit, so `rcx != 0 && [rcx] == 5` is safe.
            match op {
                Op::And => return Some((e(a)? != 0 && e(b)? != 0) as u64),
                Op::Or => return Some((e(a)? != 0 || e(b)? != 0) as u64),
                _ => {}
            }
            let (a, b) = (e(a)?, e(b)?);
            match op {
                Op::Eq => (a == b) as u64,
                Op::Ne => (a != b) as u64,
                Op::Lt => (a < b) as u64,
                Op::Le => (a <= b) as u64,
                Op::Gt => (a > b) as u64,
                Op::Ge => (a >= b) as u64,
                Op::Add => a.wrapping_add(b),
                Op::Sub => a.wrapping_sub(b),
                Op::BitAnd => a & b,
                Op::BitOr => a | b,
                Op::And | Op::Or => unreachable!(),
            }
        }
    })
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn ws(&mut self) {
        while self.peek().is_some_and(|c| c.is_ascii_whitespace()) {
            self.i += 1;
        }
    }

    /// Consumes `tok` if it comes next.
    fn eat(&mut self, tok: &str) -> bool {
        self.ws();
        if self.s[self.i..].starts_with(tok.as_bytes()) {
            self.i += tok.len();
            true
        } else {
            false
        }
    }

    fn or(&mut self) -> Result<Node, ConditionError> {
        let mut n = self.and()?;
        while self.eat("||") {
            n = Node::Bin(Op::Or, Box::new(n), Box::new(self.and()?));
        }
        Ok(n)
    }

    fn and(&mut self) -> Result<Node, ConditionError> {
        let mut n = self.cmp()?;
        while self.eat("&&") {
            n = Node::Bin(Op::And, Box::new(n), Box::new(self.cmp()?));
        }
        Ok(n)
    }

    fn cmp(&mut self) -> Result<Node, ConditionError> {
        let a = self.sum()?;
        for (tok, op) in [("==", Op::Eq), ("!=", Op::Ne), ("<=", Op::Le), (">=", Op::Ge), ("<", Op::Lt), (">", Op::Gt)]
        {
            if self.eat(tok) {
                return Ok(Node::Bin(op, Box::new(a), Box::new(self.sum()?)));
            }
        }
        // A single `=` is a typo for `==`.
        if self.eat("=") {
            return Ok(Node::Bin(Op::Eq, Box::new(a), Box::new(self.sum()?)));
        }
        Ok(a)
    }

    fn sum(&mut self) -> Result<Node, ConditionError> {
        let mut n = self.unary()?;
        loop {
            self.ws();
            let rest = &self.s[self.i..];
            let op = match self.peek() {
                Some(b'+') => Op::Add,
                Some(b'-') => Op::Sub,
                Some(b'&') if !rest.starts_with(b"&&") => Op::BitAnd,
                Some(b'|') if !rest.starts_with(b"||") => Op::BitOr,
                _ => return Ok(n),
            };
            self.i += 1;
            n = Node::Bin(op, Box::new(n), Box::new(self.unary()?));
        }
    }

    fn unary(&mut self) -> Result<Node, ConditionError> {
        self.ws();
        if self.peek() == Some(b'!') && self.s.get(self.i + 1) != Some(&b'=') {
            self.i += 1;
            return Ok(Node::Not(Box::new(self.unary()?)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Node, ConditionError> {
        self.ws();
        match self.peek() {
            None => Err(ConditionError::Incomplete),
            Some(b'(') => {
                self.i += 1;
                let n = self.or()?;
                if !self.eat(")") {
                    return Err(ConditionError::Missing(')'));
                }
                Ok(n)
            }
            Some(b'[') => self.deref(8),
            Some(b'#') => {
                self.i += 1;
                let start = self.i;
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.i += 1;
                }
                let digits = std::str::from_utf8(&self.s[start..self.i]).expect("ASCII digits");
                digits.parse().map(Node::Num).map_err(|_| ConditionError::Incomplete)
            }
            Some(c) if c.is_ascii_alphanumeric() => {
                let start = self.i;
                while self.peek().is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_') {
                    self.i += 1;
                }
                let word = std::str::from_utf8(&self.s[start..self.i]).expect("ASCII word").to_ascii_lowercase();
                if let Some(index) = NAMES.iter().position(|&n| n == word) {
                    return Ok(Node::Reg(Reg { index, low: false }));
                }
                if let Some(index) = LOW_NAMES.iter().position(|&n| n == word) {
                    return Ok(Node::Reg(Reg { index, low: true }));
                }
                let size = match word.as_str() {
                    "byte" => Some(1),
                    "word" => Some(2),
                    "dword" => Some(4),
                    "qword" => Some(8),
                    _ => None,
                };
                if let Some(size) = size {
                    self.ws();
                    if self.peek() == Some(b'[') {
                        return self.deref(size);
                    }
                }
                let digits = word.strip_prefix("0x").unwrap_or(&word);
                u64::from_str_radix(digits, 16).map(Node::Num).map_err(|_| ConditionError::UnknownName(word.clone()))
            }
            Some(c) => Err(ConditionError::Unexpected(c as char)),
        }
    }

    /// `[expr]`, with the `[` next.
    fn deref(&mut self, size: u8) -> Result<Node, ConditionError> {
        self.i += 1;
        let at = self.or()?;
        if !self.eat("]") {
            return Err(ConditionError::Missing(']'));
        }
        Ok(Node::Mem(size, Box::new(at)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holds(text: &str) -> bool {
        let regs = Registers { rax: 0x1_0000_0005, rcx: 0x1F, rbx: 0x1000, rsp: 0x2000, ..Default::default() };
        // Memory: 0x1010 holds 2A 00 00 00 FF FF FF FF.
        let read = |a: u64, b: &mut [u8]| {
            let mem = [0x2Au8, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF];
            let off = a.wrapping_sub(0x1010) as usize;
            if off + b.len() > mem.len() {
                return false;
            }
            b.copy_from_slice(&mem[off..off + b.len()]);
            true
        };
        Condition::parse(text).unwrap().holds(&regs, &read)
    }

    #[test]
    fn registers_and_numbers() {
        assert!(holds("rcx == 1F"));
        assert!(holds("rcx == #31"));
        assert!(holds("RCX = 0x1f"));
        assert!(!holds("rcx != 1F"));
        assert!(holds("eax == 5"));
        assert!(holds("rax > ffffffff"));
        assert!(holds("rcx + 1 == 20 && rcx - 1 == 1E"));
        assert!(holds("rcx & 1 == 1"));
        assert!(holds("rcx > 10 || rax == 0"));
        assert!(holds("!(rcx < 10)"));
        assert!(!holds("rdx"));
        assert!(holds("!rdx"));
    }

    #[test]
    fn memory() {
        assert!(holds("dword[rbx+10] == 2A"));
        assert!(holds("byte [rbx + 10] == #42"));
        assert!(holds("[rbx+10] == FFFFFFFF0000002A"));
        assert!(holds("word[rbx+14] == FFFF"));
        // Unreadable memory makes it false, but `||` still short-circuits.
        assert!(!holds("[rcx] == 0"));
        assert!(!holds("![rcx]"));
        assert!(holds("rcx == 1F || [rcx] == 0"));
        assert!(!holds("rcx == 0 && [rcx] == 0"));
    }

    #[test]
    fn errors() {
        assert_eq!(Condition::parse(" "), Err(ConditionError::Empty));
        assert_eq!(Condition::parse("rcx =="), Err(ConditionError::Incomplete));
        assert_eq!(Condition::parse("foo == 1"), Err(ConditionError::UnknownName("foo".into())));
        assert_eq!(Condition::parse("(rcx == 1"), Err(ConditionError::Missing(')')));
        assert_eq!(Condition::parse("[rcx == 1"), Err(ConditionError::Missing(']')));
        assert_eq!(Condition::parse("rcx == 1 )"), Err(ConditionError::Unexpected(')')));
        assert_eq!(Condition::parse("  rcx==1 ").unwrap().text(), "rcx==1");
    }
}

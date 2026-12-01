use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, OpKind, Register};

use crate::Read;

/// The longest x86 instruction.
const MAX_LEN: usize = 15;

/// What an instruction does to control flow, for coloring and following.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Normal,
    Call,
    Jump,
    ConditionalJump,
    Return,
    /// Bytes that don't decode, shown as `db`.
    Invalid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Insn {
    pub addr: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub flow: Flow,
    /// The direct branch target, or the address a rip-relative operand refers to.
    pub target: Option<u64>,
    /// Byte ranges (offset, length) that hold addresses or relative offsets,
    /// which change whenever the code moves. Signatures leave them out.
    pub relocatable: Vec<(u8, u8)>,
    /// The instruction as one line of a zigil pattern, with branch targets
    /// and rip-relative addresses as wildcards. Empty for `db`.
    pub pattern: String,
}

impl Insn {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// One past the last byte.
    pub fn end(&self) -> u64 {
        self.addr + self.bytes.len() as u64
    }

    /// The bytes with relocatable parts as wildcards, for a signature.
    pub fn signature(&self) -> Vec<Option<u8>> {
        let mut out: Vec<Option<u8>> = self.bytes.iter().copied().map(Some).collect();
        for &(off, len) in &self.relocatable {
            for b in out.iter_mut().skip(off as usize).take(len as usize) {
                *b = None;
            }
        }
        out
    }

    /// The instruction as one line of text.
    pub fn text(&self) -> String {
        if self.operands.is_empty() { self.mnemonic.clone() } else { format!("{} {}", self.mnemonic, self.operands) }
    }
}

fn formatter() -> IntelFormatter {
    let mut f = IntelFormatter::new();
    let o = f.options_mut();
    o.set_uppercase_hex(true);
    o.set_hex_prefix("0x");
    o.set_hex_suffix("");
    o.set_space_after_operand_separator(true);
    o.set_show_branch_size(false);
    o.set_branch_leading_zeros(false);
    f
}

/// Decodes up to `max` instructions from `bytes`, which start at `addr`.
/// Bytes that don't form an instruction become one-byte `db` lines, so
/// decoding never stops early except at the end of `bytes`.
pub fn decode(bytes: &[u8], addr: u64, max: usize) -> Vec<Insn> {
    let mut formatter = formatter();
    let mut out = Vec::with_capacity(max.min(bytes.len()));
    let mut off = 0;
    let mut text = String::new();
    while off < bytes.len() && out.len() < max {
        let ip = addr + off as u64;
        let mut decoder = Decoder::with_ip(64, &bytes[off..], ip, DecoderOptions::NONE);
        let insn = decoder.decode();
        if insn.is_invalid() {
            out.push(Insn {
                addr: ip,
                bytes: vec![bytes[off]],
                mnemonic: "db".into(),
                operands: format!("0x{:02X}", bytes[off]),
                flow: Flow::Invalid,
                target: None,
                relocatable: Vec::new(),
                pattern: String::new(),
            });
            off += 1;
            continue;
        }
        let len = insn.len();
        let mut mnemonic = String::new();
        formatter.format_mnemonic(&insn, &mut mnemonic);
        text.clear();
        formatter.format_all_operands(&insn, &mut text);
        let flow = match insn.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => Flow::Call,
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => Flow::Jump,
            FlowControl::ConditionalBranch => Flow::ConditionalJump,
            FlowControl::Return => Flow::Return,
            _ => Flow::Normal,
        };
        let branch = matches!(insn.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
            .then(|| insn.near_branch_target());
        let rip_relative = insn.is_ip_rel_memory_operand().then(|| insn.ip_rel_memory_address());
        let offsets = decoder.get_constant_offsets(&insn);
        let mut relocatable = Vec::new();
        if rip_relative.is_some() && offsets.has_displacement() {
            relocatable.push((offsets.displacement_offset() as u8, offsets.displacement_size() as u8));
        }
        // Relative branch offsets, and 64-bit immediates, which are almost always addresses.
        if offsets.has_immediate() && (branch.is_some() || offsets.immediate_size() == 8) {
            relocatable.push((offsets.immediate_offset() as u8, offsets.immediate_size() as u8));
        }
        out.push(Insn {
            addr: ip,
            bytes: bytes[off..off + len].to_vec(),
            mnemonic,
            operands: text.clone(),
            flow,
            target: branch.or(rip_relative),
            relocatable,
            pattern: zigil_line(&insn),
        });
        off += len;
    }
    out
}

/// One instruction in zigil's pattern language: Zydis mnemonics, operands
/// without size keywords, and wildcards for whatever moves when the code is
/// rebuilt (branch targets, rip-relative and absolute addresses, 64-bit
/// immediates). Implicit string operands are left out, as zigil wants.
fn zigil_line(insn: &Instruction) -> String {
    let mut ops = Vec::new();
    for i in 0..insn.op_count() {
        let op = match insn.op_kind(i) {
            OpKind::Register => reg_name(insn.op_register(i)),
            OpKind::NearBranch16
            | OpKind::NearBranch32
            | OpKind::NearBranch64
            | OpKind::FarBranch16
            | OpKind::FarBranch32 => "?".into(),
            OpKind::Immediate64 => "?:imm".into(),
            OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => number(insn.immediate(i) as i64),
            OpKind::Memory => memory(insn),
            // movs, stos and friends: zigil only wants explicit operands
            _ => continue,
        };
        ops.push(op);
    }
    let mnemonic = zydis_mnemonic(&format!("{:?}", insn.mnemonic()).to_lowercase());
    if ops.is_empty() { mnemonic } else { format!("{mnemonic} {}", ops.join(", ")) }
}

fn memory(insn: &Instruction) -> String {
    let base = insn.memory_base();
    let index = insn.memory_index();
    let segment = match insn.segment_prefix() {
        Register::FS => "fs:",
        Register::GS => "gs:",
        _ => "",
    };
    if base == Register::RIP || base == Register::EIP {
        return format!("{segment}[rip+?]");
    }
    if base == Register::None && index == Register::None {
        // an absolute address
        return format!("{segment}[?]");
    }
    let mut terms = Vec::new();
    if base != Register::None {
        terms.push(reg_name(base));
    }
    if index != Register::None {
        terms.push(format!("{}*{}", reg_name(index), insn.memory_index_scale()));
    }
    let mut out = terms.join("+");
    let disp = insn.memory_displacement64() as i64;
    if disp < 0 {
        out += &format!("-0x{:x}", disp.unsigned_abs());
    } else if disp > 0 {
        out += &format!("+0x{disp:x}");
    }
    format!("{segment}[{out}]")
}

fn number(v: i64) -> String {
    if v < 0 { format!("-0x{:x}", v.unsigned_abs()) } else { format!("0x{v:x}") }
}

fn reg_name(r: Register) -> String {
    format!("{r:?}").to_lowercase()
}

/// Zydis names condition codes by flags (`jz`, `jnbe`), iced by meaning (`je`, `ja`).
fn zydis_mnemonic(m: &str) -> String {
    for prefix in ["cmov", "set", "j"] {
        if let Some(cc) = m.strip_prefix(prefix) {
            let zydis = match cc {
                "e" => "z",
                "ne" => "nz",
                "a" => "nbe",
                "ae" => "nb",
                "g" => "nle",
                "ge" => "nl",
                _ => continue,
            };
            return format!("{prefix}{zydis}");
        }
    }
    m.to_owned()
}

/// The address to start decoding at so that the listing shows `n`
/// instructions before `addr`. x86 can't be decoded backwards, so this tries
/// starting points before `addr` and takes the farthest one whose
/// instructions line up exactly with `addr`.
pub fn back(read: Read, addr: u64, n: usize) -> u64 {
    if n == 0 {
        return addr;
    }
    let window = (n * 6 + 2 * MAX_LEN).min(1024) as u64;
    let window = window.min(addr);
    let mut buf = vec![0u8; window as usize];
    let from = addr - window;
    let got = read(from, &mut buf);
    // An unreadable start: use what is readable in the same page as `addr`.
    let (from, buf) = if got < buf.len() {
        let page = (addr & !0xFFF).max(from);
        let mut buf = vec![0u8; (addr - page) as usize];
        if read(page, &mut buf) < buf.len() {
            return addr.saturating_sub(n as u64).max(page);
        }
        (page, buf)
    } else {
        (from, buf)
    };
    // Prefer starting points that decode cleanly; data in between may not.
    for clean in [true, false] {
        for k in (1..=buf.len()).rev() {
            let start = buf.len() - k;
            let insns = starts(&buf[start..], from + start as u64);
            if insns.last().is_some_and(|&(a, len, _)| a + len as u64 == addr)
                && (!clean || insns.iter().all(|&(_, _, valid)| valid))
            {
                return insns[insns.len().saturating_sub(n)].0;
            }
        }
    }
    addr.saturating_sub(n as u64).max(from)
}

/// Address, length and validity of each instruction, without formatting.
fn starts(bytes: &[u8], addr: u64) -> Vec<(u64, usize, bool)> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < bytes.len() {
        let ip = addr + off as u64;
        let insn = Decoder::with_ip(64, &bytes[off..], ip, DecoderOptions::NONE).decode();
        let (len, valid) = if insn.is_invalid() { (1, false) } else { (insn.len(), true) };
        out.push((ip, len, valid));
        off += len;
    }
    out
}

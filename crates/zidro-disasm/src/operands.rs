//! Where an instruction's memory operands point when it runs with given
//! registers: the other direction of "what accesses this address".

use iced_x86::{Decoder, DecoderOptions, MemorySize, OpKind, Register};
use zidro_core::Registers;

/// One memory operand of an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemOperand {
    pub address: u64,
    /// Bytes it covers, 0 if the instruction doesn't say (`lea`, `nop`).
    pub size: usize,
    /// Whether it holds floats (`movss`, `addsd`, `fld`).
    pub float: bool,
}

/// The memory operands of the instruction in `bytes` at `regs.rip`.
/// Operands relative to `fs` or `gs` are left out: their base isn't in
/// the registers. So is the stack a `push` or `call` uses by itself.
pub fn memory_operands(bytes: &[u8], regs: &Registers) -> Vec<MemOperand> {
    let mut decoder = Decoder::with_ip(64, bytes, regs.rip, DecoderOptions::NONE);
    let insn = decoder.decode();
    if insn.is_invalid() {
        return Vec::new();
    }
    let value = |r: Register| -> Option<u64> {
        let full = match r.full_register() {
            Register::RAX => regs.rax,
            Register::RBX => regs.rbx,
            Register::RCX => regs.rcx,
            Register::RDX => regs.rdx,
            Register::RSI => regs.rsi,
            Register::RDI => regs.rdi,
            Register::RBP => regs.rbp,
            Register::RSP => regs.rsp,
            Register::R8 => regs.r8,
            Register::R9 => regs.r9,
            Register::R10 => regs.r10,
            Register::R11 => regs.r11,
            Register::R12 => regs.r12,
            Register::R13 => regs.r13,
            Register::R14 => regs.r14,
            Register::R15 => regs.r15,
            Register::RIP => insn.next_ip(),
            Register::ES | Register::CS | Register::SS | Register::DS => 0,
            _ => return None,
        };
        Some(match r.size() {
            1 => full & 0xFF,
            2 => full & 0xFFFF,
            4 => full & 0xFFFF_FFFF,
            _ => full,
        })
    };
    let ms = insn.memory_size();
    let float = matches!(
        ms.element_type(),
        MemorySize::Float16 | MemorySize::Float32 | MemorySize::Float64 | MemorySize::Float80
    );
    (0..insn.op_count())
        .filter(|&i| {
            matches!(
                insn.op_kind(i),
                OpKind::Memory | OpKind::MemorySegRSI | OpKind::MemorySegRDI | OpKind::MemoryESRDI
            )
        })
        .filter(|_| !matches!(insn.memory_segment(), Register::FS | Register::GS))
        .filter_map(|i| {
            let address = insn.virtual_address(i, 0, |r, _, _| value(r))?;
            Some(MemOperand { address, size: ms.size(), float })
        })
        .collect()
}

/// One address an instruction reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reach {
    pub operand: MemOperand,
    pub count: u64,
}

/// The addresses an instruction reached over its hits, in the order first seen.
#[derive(Default)]
pub struct Reached {
    pub list: Vec<Reach>,
    index: std::collections::HashMap<u64, usize>,
}

impl Reached {
    /// Adds the operands of `bytes` (the instruction) for each set of registers it ran with.
    pub fn add(&mut self, bytes: &[u8], hits: impl IntoIterator<Item = Registers>) {
        for regs in hits {
            for op in memory_operands(bytes, &regs) {
                match self.index.get(&op.address) {
                    Some(&i) => self.list[i].count += 1,
                    None => {
                        self.index.insert(op.address, self.list.len());
                        self.list.push(Reach { operand: op, count: 1 });
                    }
                }
            }
        }
    }

    pub fn clear(&mut self) {
        self.list.clear();
        self.index.clear();
    }
}

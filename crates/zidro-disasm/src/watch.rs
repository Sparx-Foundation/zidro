//! Turns the hits of a hardware breakpoint into "what accesses this address":
//! one row per instruction, with how often it ran and the registers it saw.

use std::collections::HashMap;

use zidro_core::{ProcessHandle, Registers, WatchHit};

use crate::{Flow, Insn, Read, back, decode};

/// One instruction that touched the watched address.
#[derive(Clone, Debug)]
pub struct Access {
    /// The instruction's address.
    pub address: u64,
    pub count: u64,
    /// The instruction, or `??` if it couldn't be read.
    pub text: String,
    /// The registers of the latest hit, right after the instruction ran.
    pub registers: Registers,
}

/// Accesses in the order they were first seen.
#[derive(Default)]
pub struct Accesses {
    pub list: Vec<Access>,
    /// Index into `list` by the address after the instruction.
    by_next: HashMap<u64, usize>,
}

impl Accesses {
    pub fn add(&mut self, handle: &dyn ProcessHandle, hits: impl IntoIterator<Item = WatchHit>) {
        for hit in hits {
            let next = hit.registers.rip;
            if let Some(&i) = self.by_next.get(&next) {
                self.list[i].count += 1;
                self.list[i].registers = hit.registers;
                continue;
            }
            let read = |a: u64, buf: &mut [u8]| handle.read(a, buf).unwrap_or(0);
            let insn = instruction_before(&read, next);
            self.by_next.insert(next, self.list.len());
            self.list.push(Access {
                address: insn.as_ref().map_or(next, |i| i.addr),
                count: 1,
                text: insn.map_or_else(|| "??".to_owned(), |i| i.text()),
                registers: hit.registers,
            });
        }
    }

    pub fn clear(&mut self) {
        self.list.clear();
        self.by_next.clear();
    }
}

/// The instruction that ends right at `next`. Data breakpoints report the
/// address after the instruction that triggered them, and x86 can't be
/// decoded backwards, so this decodes from a few instructions earlier.
pub fn instruction_before(read: Read, next: u64) -> Option<Insn> {
    let start = back(read, next, 8);
    let mut buf = vec![0u8; (next - start) as usize];
    if read(start, &mut buf) < buf.len() {
        return None;
    }
    decode(&buf, start, buf.len()).pop().filter(|i| i.end() == next && i.flow != Flow::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_instruction_before() {
        // push rbp; mov rbp, rsp; mov [rax+8], ecx; add rsp, 8
        let code = [0x55, 0x48, 0x89, 0xE5, 0x89, 0x48, 0x08, 0x48, 0x83, 0xC4, 0x08];
        let base = 0x1000u64;
        let read = |a: u64, buf: &mut [u8]| {
            let Some(off) = a.checked_sub(base).map(|o| o as usize).filter(|&o| o <= code.len()) else { return 0 };
            let n = buf.len().min(code.len() - off);
            buf[..n].copy_from_slice(&code[off..off + n]);
            n
        };
        let i = instruction_before(&read, base + 7).unwrap();
        assert_eq!((i.addr, i.text()), (base + 4, "mov [rax+8], ecx".to_owned()));
    }
}

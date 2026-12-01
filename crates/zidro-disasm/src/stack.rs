//! The call stack of a stopped thread, found the way debuggers do without
//! unwind data: every stack slot from `rsp` up that holds an address right
//! after a `call` instruction is taken as a return address.

use iced_x86::{Decoder, DecoderOptions, FlowControl};

use crate::Read;

/// One return address on the stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Where on the stack it is.
    pub slot: u64,
    /// The return address.
    pub ret: u64,
    /// The call instruction before it.
    pub call: u64,
}

/// The `call` that ends right before `ret`, if there is one.
pub fn call_before(read: Read, ret: u64) -> Option<u64> {
    // Calls are 2 (call rax) to 7 (call [rsp+disp32]) bytes long; the common ones first.
    [5, 6, 2, 3, 7, 4].into_iter().find_map(|len: usize| {
        let at = ret.checked_sub(len as u64)?;
        let mut buf = [0u8; 7];
        if read(at, &mut buf[..len]) < len {
            return None;
        }
        let insn = Decoder::with_ip(64, &buf[..len], at, DecoderOptions::NONE).decode();
        let call = matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall);
        (call && insn.len() == len).then_some(at)
    })
}

/// Return addresses on the stack from `rsp` up, at most `max_frames`,
/// looking at no more than `max_bytes` of stack. `is_code` says whether an
/// address is in executable memory.
pub fn call_stack(
    read: Read,
    is_code: &dyn Fn(u64) -> bool,
    rsp: u64,
    max_bytes: usize,
    max_frames: usize,
) -> Vec<Frame> {
    let mut stack = vec![0u8; max_bytes & !7];
    let n = read(rsp, &mut stack) & !7;
    stack
        .chunks_exact(8)
        .take(n / 8)
        .enumerate()
        .filter_map(|(i, b)| {
            let ret = u64::from_le_bytes(b.try_into().expect("8 bytes"));
            if !is_code(ret) {
                return None;
            }
            let call = call_before(read, ret)?;
            Some(Frame { slot: rsp + i as u64 * 8, ret, call })
        })
        .take(max_frames)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_return_addresses() {
        // 0x1000: call 0x2000 (E8 rel32); 0x1005: nop; 0x1006: call rax (FF D0); 0x1008: nop
        let mut code = vec![0xE8, 0xF6, 0x0F, 0, 0, 0x90, 0xFF, 0xD0, 0x90];
        code.resize(0x10, 0x90);
        let stack: Vec<u8> =
            [0x1008u64, 0x42, 0x1005, 0x1001, 0x7777_0000].iter().flat_map(|v| v.to_le_bytes()).collect();
        let read = |a: u64, buf: &mut [u8]| {
            let (mem, base) = if a >= 0x8000 { (&stack, 0x8000u64) } else { (&code, 0x1000u64) };
            let Some(off) = a.checked_sub(base).map(|o| o as usize).filter(|&o| o <= mem.len()) else { return 0 };
            let n = buf.len().min(mem.len() - off);
            buf[..n].copy_from_slice(&mem[off..off + n]);
            n
        };
        let is_code = |a: u64| (0x1000..0x1010).contains(&a);
        let frames = call_stack(&read, &is_code, 0x8000, 0x100, 8);
        assert_eq!(
            frames,
            vec![Frame { slot: 0x8000, ret: 0x1008, call: 0x1006 }, Frame { slot: 0x8010, ret: 0x1005, call: 0x1000 },]
        );
        assert_eq!(call_before(&read, 0x1001), None, "inside an instruction");
        assert_eq!(call_stack(&read, &is_code, 0x8000, 0x100, 1).len(), 1);
    }
}

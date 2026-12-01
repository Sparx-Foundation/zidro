//! Calling a function inside the target.
//!
//! [`call_function`] allocates a small region in the target, writes a stub and
//! an argument block there, and starts a thread on the stub (through
//! [`ProcessHandle::run_thread`]). The stub loads up to [`MAX_ARGS`] arguments
//! the Windows x64 way, calls the function, and stores `rax` and `xmm0` back
//! into the block, where they are read once the thread has ended.
//!
//! Each argument goes into its integer register (`rcx`, `rdx`, `r8`, `r9`)
//! and its float register (`xmm0`–`xmm3`) at the same time, or onto the
//! stack from the fifth on. So a float argument is passed as its bit pattern
//! ([`f32::to_bits`] or [`f64::to_bits`]), and the callee finds it where it
//! looks for it.
//!
//! # Limits
//!
//! - The function runs on a new thread, not the game's own. Code that expects
//!   its thread (thread-local state, locks taken around a frame) may crash or
//!   misbehave.
//! - Windows x64 only (the calling convention is baked into the stub).
//! - If the function does not return within the timeout, the region is left
//!   allocated (the thread may still use it) and [`CallError::Timeout`] is
//!   returned.

use std::time::Duration;

use zidro_core::{Error, ProcessHandle, Protection};

/// Most arguments [`call_function`] passes.
pub const MAX_ARGS: usize = 8;

/// Offset of the argument block in the allocated region.
const BLOCK: usize = 0x100;
/// The block: function, the arguments, then rax and xmm0 after the call.
const RET_RAX: usize = 8 + MAX_ARGS * 8;
const RET_XMM0: usize = RET_RAX + 8;
const REGION: usize = 0x1000;

/// The x64 stub. Entered as a thread start routine with `rcx` pointing at the
/// argument block.
#[rustfmt::skip]
const STUB: &[u8] = &[
    0x53,                               // push rbx
    0x48, 0x83, 0xEC, 0x60,             // sub rsp, 0x60   (shadow space + 4 stack args, 16-aligned)
    0x48, 0x89, 0xCB,                   // mov rbx, rcx
    0x48, 0x8B, 0x4B, 0x08,             // mov rcx, [rbx+0x08]
    0x48, 0x8B, 0x53, 0x10,             // mov rdx, [rbx+0x10]
    0x4C, 0x8B, 0x43, 0x18,             // mov r8,  [rbx+0x18]
    0x4C, 0x8B, 0x4B, 0x20,             // mov r9,  [rbx+0x20]
    0xF3, 0x0F, 0x7E, 0x43, 0x08,       // movq xmm0, [rbx+0x08]
    0xF3, 0x0F, 0x7E, 0x4B, 0x10,       // movq xmm1, [rbx+0x10]
    0xF3, 0x0F, 0x7E, 0x53, 0x18,       // movq xmm2, [rbx+0x18]
    0xF3, 0x0F, 0x7E, 0x5B, 0x20,       // movq xmm3, [rbx+0x20]
    0x48, 0x8B, 0x43, 0x28,             // mov rax, [rbx+0x28]
    0x48, 0x89, 0x44, 0x24, 0x20,       // mov [rsp+0x20], rax
    0x48, 0x8B, 0x43, 0x30,             // mov rax, [rbx+0x30]
    0x48, 0x89, 0x44, 0x24, 0x28,       // mov [rsp+0x28], rax
    0x48, 0x8B, 0x43, 0x38,             // mov rax, [rbx+0x38]
    0x48, 0x89, 0x44, 0x24, 0x30,       // mov [rsp+0x30], rax
    0x48, 0x8B, 0x43, 0x40,             // mov rax, [rbx+0x40]
    0x48, 0x89, 0x44, 0x24, 0x38,       // mov [rsp+0x38], rax
    0xFF, 0x13,                         // call [rbx]
    0x48, 0x89, 0x43, 0x48,             // mov [rbx+0x48], rax
    0x66, 0x0F, 0xD6, 0x43, 0x50,       // movq [rbx+0x50], xmm0
    0x48, 0x83, 0xC4, 0x60,             // add rsp, 0x60
    0x5B,                               // pop rbx
    0x31, 0xC0,                         // xor eax, eax
    0xC3,                               // ret
];

#[derive(Debug, thiserror::Error)]
pub enum CallError {
    #[error("at most {MAX_ARGS} arguments can be passed, not {0}")]
    TooManyArgs(usize),
    #[error("the function did not return within {0:?}; its memory at {1:#x} was left allocated")]
    Timeout(Duration, u64),
    #[error(transparent)]
    Memory(#[from] Error),
}

/// What a called function returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallResult {
    /// The integer or pointer result (`rax`).
    pub rax: u64,
    /// The float result's bits (`xmm0`, low 64 bits).
    pub xmm0: u64,
}

impl CallResult {
    pub fn as_f32(&self) -> f32 {
        f32::from_bits(self.xmm0 as u32)
    }

    pub fn as_f64(&self) -> f64 {
        f64::from_bits(self.xmm0)
    }
}

/// The bytes of the allocated region: the stub, then the argument block.
fn region(function: u64, args: &[u64]) -> Vec<u8> {
    let mut bytes = vec![0xCC; BLOCK];
    bytes[..STUB.len()].copy_from_slice(STUB);
    bytes.extend_from_slice(&function.to_le_bytes());
    for i in 0..MAX_ARGS {
        bytes.extend_from_slice(&args.get(i).copied().unwrap_or(0).to_le_bytes());
    }
    bytes.resize(BLOCK + RET_XMM0 + 8, 0); // rax, xmm0
    bytes
}

/// Calls `function` in the target with `args` (integers, pointers or float
/// bits) on a new thread and waits up to `timeout` for it to return.
pub fn call_function(
    handle: &dyn ProcessHandle,
    function: u64,
    args: &[u64],
    timeout: Duration,
) -> Result<CallResult, CallError> {
    if args.len() > MAX_ARGS {
        return Err(CallError::TooManyArgs(args.len()));
    }
    let base = handle.alloc(REGION, Protection { read: true, write: true, execute: true })?;
    let result = (|| {
        let bytes = region(function, args);
        if handle.write(base, &bytes)? != bytes.len() {
            return Err(Error::InvalidAddress { addr: base, len: bytes.len() }.into());
        }
        let block = base + BLOCK as u64;
        if handle.run_thread(base, block, timeout)?.is_none() {
            return Err(CallError::Timeout(timeout, base));
        }
        let mut out = [0u8; 16];
        handle.read_exact(block + RET_RAX as u64, &mut out)?;
        Ok(CallResult {
            rax: u64::from_le_bytes(out[..8].try_into().unwrap()),
            xmm0: u64::from_le_bytes(out[8..].try_into().unwrap()),
        })
    })();
    // A thread that is still running may still use the region.
    if !matches!(result, Err(CallError::Timeout(..))) {
        let _ = handle.free(base, REGION);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_fits_before_the_block() {
        assert!(STUB.len() <= BLOCK);
        assert_eq!(RET_RAX, 0x48);
        assert_eq!(RET_XMM0, 0x50);
    }

    #[test]
    fn region_layout() {
        let r = region(0x1122, &[1, 2, 3]);
        assert_eq!(&r[..STUB.len()], STUB);
        let word = |o: usize| u64::from_le_bytes(r[BLOCK + o..BLOCK + o + 8].try_into().unwrap());
        assert_eq!(word(0), 0x1122);
        assert_eq!((word(8), word(16), word(24), word(32)), (1, 2, 3, 0));
        assert_eq!(r.len(), BLOCK + RET_XMM0 + 8);
    }

    #[test]
    fn stub_disassembles_to_the_documented_instructions() {
        let insns = zidro_disasm::decode(STUB, 0x1000, 100);
        let text: Vec<String> = insns.iter().map(|i| i.text()).collect();
        assert_eq!(text.first().map(String::as_str), Some("push rbx"));
        assert!(text.iter().any(|t| t == "call qword ptr [rbx]"), "{text:?}");
        assert_eq!(text.last().map(String::as_str), Some("ret"));
        assert_eq!(insns.iter().map(|i| i.len()).sum::<usize>(), STUB.len());
    }
}

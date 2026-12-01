//! The Zidro disassembler, independent of the UI:
//!
//! - [`decode`] turns bytes into formatted x86-64 instructions with their
//!   branch targets and rip-relative addresses,
//! - [`back`] finds where to start decoding to show instructions before an address,
//! - [`pe`] reads a module's exports and entry point from process memory,
//! - [`Symbols`] maps addresses to `module!name` and back,
//! - [`XrefIndex`] finds the instructions that call, jump to or address a location,
//! - [`call_stack`] finds the return addresses on a thread's stack,
//! - [`Accesses`] collects the instructions a hardware breakpoint caught,
//! - [`memory_operands`] works out the addresses an instruction touches.

pub mod asm;
mod decode;
mod files;
mod operands;
pub mod pe;
mod stack;
mod symbols;
mod watch;
mod xrefs;

pub use asm::{AsmError, assemble, assemble_one};
pub use decode::{Flow, Insn, back, decode};
pub use files::{FileSymbols, file_symbols, symbol_path_dirs};
pub use operands::{MemOperand, Reach, Reached, memory_operands};
pub use stack::{Frame, call_before, call_stack};
pub use symbols::{FileSymbolCache, Symbol, SymbolKind, Symbols};
pub use watch::{Access, Accesses, instruction_before};
pub use xrefs::{Xref, XrefCache, XrefIndex, XrefKind, module_code};

/// Reads process memory: fills as much of `buf` as is readable from `addr`
/// on and returns how many bytes that was.
pub type Read<'a> = &'a dyn Fn(u64, &mut [u8]) -> usize;

#[cfg(test)]
mod tests;

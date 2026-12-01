//! Core types and traits of Zidro.
//!
//! Everything that touches the memory of another process goes through
//! [`MemoryAdapter`] and [`ProcessHandle`]. Scanner, disassembler and scripts
//! only ever see these traits, never the adapter behind them, so an adapter can
//! be the built-in Windows backend, a later Linux or macOS backend, or a plugin.
//!
//! This crate contains no OS-specific code. Only 64-bit target processes are
//! supported, so pointers are always 8 bytes.

pub mod address;
pub mod condition;
pub mod debug;

use std::fmt;
use std::path::PathBuf;

/// Errors an adapter or process handle can report.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("process {pid} not found")]
    ProcessNotFound { pid: u32 },
    #[error("access denied: {0}")]
    AccessDenied(String),
    #[error("cannot access memory at {addr:#x} ({len} bytes)")]
    InvalidAddress { addr: u64, len: usize },
    #[error("the adapter does not support {0}")]
    Unsupported(&'static str),
    #[error("{0}")]
    Other(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Optional abilities an adapter may or may not have.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub write: bool,
    pub modules: bool,
    pub change_protection: bool,
    /// The adapter can reserve memory in the target ([`ProcessHandle::alloc`])
    /// and change page protection ([`ProcessHandle::protect`]), which code
    /// injection needs.
    pub allocate: bool,
}

/// One block of a heap: an allocation, or free space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapBlock {
    /// Which heap: its handle or base address.
    pub heap: u64,
    /// Where the block's usable memory starts.
    pub addr: u64,
    pub size: u64,
    /// In use by the program (not free).
    pub used: bool,
}

/// What an adapter says about itself, shown in the Attach dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterInfo {
    pub name: String,
    pub version: String,
    pub description: String,
    pub capabilities: Capabilities,
}

/// One entry in an adapter's process list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: Option<PathBuf>,
}

/// Page protection of a region, independent of the OS's own flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Protection {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl fmt::Display for Protection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let flag = |on: bool, c: char| if on { c } else { '-' };
        write!(f, "{}{}{}", flag(self.read, 'r'), flag(self.write, 'w'), flag(self.execute, 'x'))
    }
}

/// What backs a region.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RegionKind {
    /// Part of a loaded module (exe, dll, so, dylib).
    Image,
    /// A mapped file or shared memory.
    Mapped,
    /// Heap, stacks and other private allocations.
    Private,
}

/// A contiguous range of committed memory with uniform protection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    pub base: u64,
    pub size: u64,
    pub protection: Protection,
    pub kind: RegionKind,
}

impl Region {
    /// One past the last address of the region.
    pub fn end(&self) -> u64 {
        self.base.saturating_add(self.size)
    }

    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.base && addr < self.end()
    }
}

/// A thread of the target process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadInfo {
    pub id: u32,
    /// What the program called it, where the OS keeps that.
    pub name: Option<String>,
}

/// A module loaded into the target process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    pub name: String,
    pub base: u64,
    pub size: u64,
    pub path: Option<PathBuf>,
}

impl Module {
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.base && addr < self.base.saturating_add(self.size)
    }
}

/// A way to reach process memory: WinAPI, a minidump, a plugin …
pub trait MemoryAdapter: Send + Sync {
    fn info(&self) -> AdapterInfo;
    fn processes(&self) -> Result<Vec<ProcessInfo>>;
    fn open(&self, pid: u32) -> Result<Box<dyn ProcessHandle>>;
}

/// What a hardware breakpoint on data reacts to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WatchKind {
    /// Instructions that write the watched bytes.
    Write,
    /// Instructions that read or write them.
    Access,
    /// The instruction at the address, before it runs: a breakpoint on code.
    /// The hit's `registers.rip` is that address.
    Execute,
}

/// How many hardware breakpoints x86 has: debug registers 0 to 3.
pub const MAX_BREAKPOINTS: usize = 4;

/// The general-purpose registers of a thread.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Registers {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

impl Registers {
    /// Names and values, in the order debuggers usually list them.
    pub fn list(&self) -> [(&'static str, u64); 18] {
        [
            ("rax", self.rax),
            ("rbx", self.rbx),
            ("rcx", self.rcx),
            ("rdx", self.rdx),
            ("rsi", self.rsi),
            ("rdi", self.rdi),
            ("rbp", self.rbp),
            ("rsp", self.rsp),
            ("r8", self.r8),
            ("r9", self.r9),
            ("r10", self.r10),
            ("r11", self.r11),
            ("r12", self.r12),
            ("r13", self.r13),
            ("r14", self.r14),
            ("r15", self.r15),
            ("rip", self.rip),
            ("rflags", self.rflags),
        ]
    }
}

/// One time a watched address was touched. Data breakpoints trigger after
/// the instruction ran, so `registers.rip` is the address of the *next*
/// instruction; code breakpoints trigger before, so it is the breakpoint's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchHit {
    pub thread: u32,
    pub registers: Registers,
}

/// A running hardware breakpoint. Dropping it removes the breakpoint and lets
/// the process run on undisturbed.
pub trait Watch: Send {
    /// Hits since the last call.
    fn take_hits(&mut self) -> Vec<WatchHit>;
    /// Set when the watch stopped by itself, e.g. because the process exited.
    fn error(&self) -> Option<String>;
    /// The hit the process is held at, for breakpoints started with `pause`.
    fn paused(&self) -> Option<WatchHit> {
        None
    }
    /// Lets a held process run on.
    fn resume(&mut self) {}
}

/// Checks a watch request: x86 debug registers cover 1, 2, 4 or 8 bytes at an
/// address aligned to that size.
pub fn check_watch(addr: u64, len: u8) -> Result<()> {
    check_watch_kind(addr, len, WatchKind::Write)
}

/// Like [`check_watch`]; breakpoints on code always cover one byte, at any address.
pub fn check_watch_kind(addr: u64, len: u8, kind: WatchKind) -> Result<()> {
    if kind == WatchKind::Execute {
        return if len == 1 { Ok(()) } else { Err(Error::Other("a breakpoint on code covers 1 byte".into())) };
    }
    if !matches!(len, 1 | 2 | 4 | 8) {
        return Err(Error::Other(format!("a watch covers 1, 2, 4 or 8 bytes, not {len}")));
    }
    if !addr.is_multiple_of(len as u64) {
        return Err(Error::Other(format!("{addr:X} is not aligned to {len} bytes, which a hardware breakpoint needs")));
    }
    Ok(())
}

/// The DR7 bits that enable debug register 0 for `len` bytes and `kind`.
pub fn dr7_slot0(len: u8, kind: WatchKind) -> u64 {
    dr7_slot(0, len, kind)
}

/// The DR7 bits that enable debug register `slot` (0 to 3) for `len` bytes and `kind`.
pub fn dr7_slot(slot: usize, len: u8, kind: WatchKind) -> u64 {
    let rw = match kind {
        WatchKind::Execute => 0b00,
        WatchKind::Write => 0b01,
        WatchKind::Access => 0b11,
    };
    let size = match (kind, len) {
        (WatchKind::Execute, _) | (_, 1) => 0b00,
        (_, 2) => 0b01,
        (_, 8) => 0b10,
        _ => 0b11,
    };
    (1 << (slot * 2)) | (((size << 2) | rw) << (16 + slot * 4))
}

/// The DR7 bits that belong to debug register `slot`: its enable bits and its kind and length.
pub fn dr7_slot_mask(slot: usize) -> u64 {
    (0b11 << (slot * 2)) | (0xF << (16 + slot * 4))
}

/// One debug register's worth of a watch: address, length and kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchSlot {
    pub addr: u64,
    pub len: u8,
    pub kind: WatchKind,
}

/// Checks up to [`MAX_BREAKPOINTS`] slots for one debugger.
pub fn check_slots(slots: &[WatchSlot]) -> Result<()> {
    if slots.is_empty() || slots.len() > MAX_BREAKPOINTS {
        return Err(Error::Other(format!(
            "1 to {MAX_BREAKPOINTS} hardware breakpoints at a time, not {}",
            slots.len()
        )));
    }
    slots.iter().try_for_each(|s| check_watch_kind(s.addr, s.len, s.kind))
}

/// An open process. Dropping it releases the underlying OS handle.
pub trait ProcessHandle: Send + Sync {
    fn pid(&self) -> u32;

    /// Reads up to `buf.len()` bytes at `addr`. Returns how many bytes were
    /// read; a short read means the rest was not accessible.
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize>;

    /// Writes `data` at `addr`. Returns how many bytes were written.
    fn write(&self, addr: u64, data: &[u8]) -> Result<usize>;

    /// All committed regions, sorted by base address.
    fn regions(&self) -> Result<Vec<Region>>;

    /// All loaded modules, the main executable first.
    fn modules(&self) -> Result<Vec<Module>>;

    /// Starts a hardware breakpoint that reports every instruction that
    /// writes (or reads or writes) the `len` bytes at `addr`. Attaches as a
    /// debugger for as long as the watch lives.
    fn watch(&self, addr: u64, len: u8, kind: WatchKind) -> Result<Box<dyn Watch>> {
        let _ = (addr, len, kind);
        Err(Error::Unsupported("hardware breakpoints"))
    }

    /// Starts hardware breakpoints on up to [`MAX_BREAKPOINTS`] code
    /// addresses, reporting every time one of them is about to run. With
    /// `pause`, the process is held at each hit until [`Watch::resume`].
    fn breakpoints(&self, addrs: &[u64], pause: bool) -> Result<Box<dyn Watch>> {
        let _ = (addrs, pause);
        Err(Error::Unsupported("hardware breakpoints"))
    }

    /// Starts the interactive debugger with these breakpoints on code: any
    /// number in software, up to [`MAX_BREAKPOINTS`] in hardware, with
    /// conditions, holding, single steps and changing registers.
    fn debug(&self, breakpoints: Vec<debug::Breakpoint>) -> Result<Box<dyn debug::Debugger>> {
        let _ = breakpoints;
        Err(Error::Unsupported("the debugger"))
    }

    /// The threads of the process.
    fn threads(&self) -> Result<Vec<ThreadInfo>> {
        Err(Error::Unsupported("thread lists"))
    }

    /// Reserves and commits `size` bytes in the target with `protection` and
    /// returns the base address. The OS chooses where. The memory stays until
    /// [`free`](Self::free) or the process exits. Code injection allocates an
    /// executable region for a code cave here.
    fn alloc(&self, size: usize, protection: Protection) -> Result<u64> {
        let _ = (size, protection);
        Err(Error::Unsupported("allocating memory"))
    }

    /// Releases memory from a previous [`alloc`](Self::alloc). `addr` and
    /// `size` must match that call.
    fn free(&self, addr: u64, size: usize) -> Result<()> {
        let _ = (addr, size);
        Err(Error::Unsupported("freeing memory"))
    }

    /// Changes the protection of the `size` bytes at `addr` and returns the
    /// protection they had before, so a caller can restore it. The range may
    /// span pages; the returned value is the first page's.
    fn protect(&self, addr: u64, size: usize, protection: Protection) -> Result<Protection> {
        let _ = (addr, size, protection);
        Err(Error::Unsupported("changing protection"))
    }

    /// Starts a new thread in the target at `entry` with `param` as its one
    /// argument (`rcx` on x64 Windows) and waits up to `timeout` for it to
    /// end. Returns the thread's exit code, or `None` if it was still running
    /// when the wait ran out (the thread keeps running then). Calling a
    /// function in the target builds on this.
    fn run_thread(&self, entry: u64, param: u64, timeout: std::time::Duration) -> Result<Option<u32>> {
        let _ = (entry, param, timeout);
        Err(Error::Unsupported("starting threads"))
    }

    /// Stops all threads of the process until [`resume`](Self::resume).
    fn suspend(&self) -> Result<()> {
        Err(Error::Unsupported("suspending the process"))
    }

    /// Lets a process stopped by [`suspend`](Self::suspend) run again.
    fn resume(&self) -> Result<()> {
        Err(Error::Unsupported("resuming the process"))
    }

    /// The blocks of the process's heaps, up to `limit` of them.
    fn heaps(&self, limit: usize) -> Result<Vec<HeapBlock>> {
        let _ = limit;
        Err(Error::Unsupported("heap lists"))
    }

    /// Reads exactly `buf.len()` bytes or fails.
    fn read_exact(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        if self.read(addr, buf)? == buf.len() { Ok(()) } else { Err(Error::InvalidAddress { addr, len: buf.len() }) }
    }

    /// Reads a 64-bit pointer.
    fn read_pointer(&self, addr: u64) -> Result<u64> {
        let mut b = [0u8; 8];
        self.read_exact(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A process whose memory is one buffer at a fixed base address.
    struct Fake {
        base: u64,
        mem: Vec<u8>,
    }

    impl ProcessHandle for Fake {
        fn pid(&self) -> u32 {
            1
        }
        fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
            let Some(off) = addr.checked_sub(self.base).map(|o| o as usize).filter(|&o| o < self.mem.len()) else {
                return Err(Error::InvalidAddress { addr, len: buf.len() });
            };
            let n = buf.len().min(self.mem.len() - off);
            buf[..n].copy_from_slice(&self.mem[off..off + n]);
            Ok(n)
        }
        fn write(&self, _: u64, _: &[u8]) -> Result<usize> {
            Err(Error::Unsupported("write"))
        }
        fn regions(&self) -> Result<Vec<Region>> {
            Ok(vec![])
        }
        fn modules(&self) -> Result<Vec<Module>> {
            Ok(vec![])
        }
    }

    #[test]
    fn watch_checks_and_dr7() {
        assert!(check_watch(0x1000, 4).is_ok());
        assert!(check_watch(0x1002, 4).is_err());
        assert!(check_watch(0x1000, 3).is_err());
        assert_eq!(dr7_slot0(4, WatchKind::Write), 0x000D_0001);
        assert_eq!(dr7_slot0(8, WatchKind::Access), 0x000B_0001);
        assert_eq!(dr7_slot0(1, WatchKind::Access), 0x0003_0001);
        assert_eq!(dr7_slot(0, 1, WatchKind::Execute), 0x0000_0001);
        assert_eq!(dr7_slot(2, 1, WatchKind::Execute), 0x0000_0010);
        assert_eq!(dr7_slot(1, 4, WatchKind::Write), 0x00D0_0004);
        assert_eq!(dr7_slot(3, 8, WatchKind::Access), 0xB000_0040);
        assert_eq!(dr7_slot_mask(3), 0xF000_00C0);
        assert!(check_watch_kind(0x1003, 1, WatchKind::Execute).is_ok());
        assert!(check_watch_kind(0x1000, 4, WatchKind::Execute).is_err());
        let s = |addr| WatchSlot { addr, len: 1, kind: WatchKind::Execute };
        assert!(check_slots(&[s(1), s(2), s(3), s(4)]).is_ok());
        assert!(check_slots(&[s(1), s(2), s(3), s(4), s(5)]).is_err());
        assert!(check_slots(&[]).is_err());
    }

    #[test]
    fn read_pointer_is_little_endian_u64() {
        let p = Fake { base: 0x1000, mem: 0x1122_3344_5566_7788u64.to_le_bytes().to_vec() };
        assert_eq!(p.read_pointer(0x1000).unwrap(), 0x1122_3344_5566_7788);
    }

    #[test]
    fn read_exact_fails_on_short_read() {
        let p = Fake { base: 0x1000, mem: vec![0; 4] };
        assert!(matches!(p.read_pointer(0x1000), Err(Error::InvalidAddress { addr: 0x1000, len: 8 })));
    }

    #[test]
    fn region_bounds() {
        let r = Region {
            base: 0x1000,
            size: 0x1000,
            protection: Protection { read: true, write: true, execute: false },
            kind: RegionKind::Private,
        };
        assert!(r.contains(0x1000) && r.contains(0x1FFF) && !r.contains(0x2000));
        assert_eq!(r.protection.to_string(), "rw-");
    }
}

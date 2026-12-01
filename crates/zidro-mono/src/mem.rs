//! Typed reads from the target, and what counts as a pointer there.

use std::sync::Arc;

use zidro_core::ProcessHandle;

pub struct Mem {
    pub handle: Arc<dyn ProcessHandle>,
    /// Readable ranges, sorted: `(start, end)`.
    readable: Vec<(u64, u64)>,
}

impl Mem {
    pub fn new(handle: Arc<dyn ProcessHandle>) -> Mem {
        let readable = Self::readable_ranges(&*handle);
        Mem { handle, readable }
    }

    /// Re-reads the regions, which grow as the game allocates.
    pub fn refresh(&mut self) {
        self.readable = Self::readable_ranges(&*self.handle);
    }

    fn readable_ranges(handle: &dyn ProcessHandle) -> Vec<(u64, u64)> {
        let mut readable: Vec<(u64, u64)> = handle
            .regions()
            .unwrap_or_default()
            .iter()
            .filter(|r| r.protection.read)
            .map(|r| (r.base, r.end()))
            .collect();
        readable.sort_unstable();
        readable
    }

    /// Whether `v` is in readable memory.
    pub fn readable(&self, v: u64) -> bool {
        let i = self.readable.partition_point(|r| r.0 <= v);
        v >= 0x10000 && i > 0 && v < self.readable[i - 1].1
    }

    /// Whether `v` points to a structure: aligned, in readable memory.
    pub fn is_ptr(&self, v: u64) -> bool {
        v.is_multiple_of(8) && self.readable(v)
    }

    pub fn bytes<const N: usize>(&self, addr: u64) -> Option<[u8; N]> {
        let mut b = [0u8; N];
        self.handle.read_exact(addr, &mut b).ok().map(|_| b)
    }

    pub fn u64(&self, addr: u64) -> Option<u64> {
        self.bytes(addr).map(u64::from_le_bytes)
    }

    pub fn u32(&self, addr: u64) -> Option<u32> {
        self.bytes(addr).map(u32::from_le_bytes)
    }

    pub fn i32(&self, addr: u64) -> Option<i32> {
        self.bytes(addr).map(i32::from_le_bytes)
    }

    pub fn u16(&self, addr: u64) -> Option<u16> {
        self.bytes(addr).map(u16::from_le_bytes)
    }

    pub fn u8(&self, addr: u64) -> Option<u8> {
        self.bytes::<1>(addr).map(|b| b[0])
    }

    /// The pointer at `addr`, if it is one.
    pub fn ptr(&self, addr: u64) -> Option<u64> {
        self.u64(addr).filter(|&v| self.is_ptr(v))
    }

    /// A non-empty NUL-terminated string of printable characters at `addr`.
    pub fn cstr(&self, addr: u64) -> Option<String> {
        self.text(addr).filter(|s| !s.is_empty())
    }

    /// Like [`cstr`](Self::cstr), but may be empty (the global namespace).
    pub fn text(&self, addr: u64) -> Option<String> {
        if !self.readable(addr) {
            return None;
        }
        let mut buf = [0u8; 256];
        // The string may end close to the end of its region.
        let n = self.handle.read(addr, &mut buf).ok()?;
        let end = buf[..n].iter().position(|&b| b == 0)?;
        let s = std::str::from_utf8(&buf[..end]).ok()?;
        (!s.chars().any(char::is_control)).then(|| s.to_owned())
    }

    /// The string a pointer at `addr` points to.
    pub fn cstr_at(&self, addr: u64) -> Option<String> {
        self.u64(addr).and_then(|p| self.cstr(p))
    }
}

/// Looks like a type or member name: no spaces or path separators.
pub fn is_name(s: &str) -> bool {
    !s.is_empty() && s.len() < 200 && !s.contains(['/', '\\', ' '])
}

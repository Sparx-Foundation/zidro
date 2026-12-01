//! The built-in Windows memory adapter.
//!
//! Processes and modules come from Toolhelp snapshots, memory goes through
//! `ReadProcessMemory` / `WriteProcessMemory`, and regions come from
//! `VirtualQueryEx`. On other platforms this crate is empty apart from the
//! flag translation, which is plain arithmetic and tested everywhere.

// Only the Windows build calls the translation outside of tests.
#![cfg_attr(not(windows), allow(dead_code))]

use zidro_core::{Protection, RegionKind};

#[cfg(windows)]
mod debug;
#[cfg(windows)]
mod engine;
#[cfg(windows)]
mod imp;
#[cfg(windows)]
pub use imp::WinApi;

// Values from the Windows SDK, repeated here so the translation compiles and is
// tested on every platform.
const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_WRITECOPY: u32 = 0x08;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
const PAGE_GUARD: u32 = 0x100;
const MEM_IMAGE: u32 = 0x100_0000;
const MEM_MAPPED: u32 = 0x4_0000;

/// Translates a `PAGE_*` value. Returns `None` for pages that cannot be read
/// (no access, guard pages, or execute-only).
fn protection(flags: u32) -> Option<Protection> {
    if flags & (PAGE_GUARD | PAGE_NOACCESS) != 0 {
        return None;
    }
    let (read, write, execute) = match flags & 0xff {
        PAGE_READONLY => (true, false, false),
        PAGE_READWRITE | PAGE_WRITECOPY => (true, true, false),
        PAGE_EXECUTE_READ => (true, false, true),
        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY => (true, true, true),
        // Execute-only pages and anything unknown can't be read.
        _ => return None,
    };
    Some(Protection { read, write, execute })
}

/// The `PAGE_*` flag for a protection, for `VirtualAllocEx` / `VirtualProtectEx`.
/// Unreadable protections can't be requested, so read is always on.
fn page_flags(p: Protection) -> u32 {
    match (p.write, p.execute) {
        (false, false) => PAGE_READONLY,
        (true, false) => PAGE_READWRITE,
        (false, true) => PAGE_EXECUTE_READ,
        (true, true) => PAGE_EXECUTE_READWRITE,
    }
}

/// Translates a `MEM_*` type value.
fn region_kind(ty: u32) -> RegionKind {
    match ty {
        MEM_IMAGE => RegionKind::Image,
        MEM_MAPPED => RegionKind::Mapped,
        _ => RegionKind::Private,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_flags() {
        let p = |f| protection(f).map(|p| p.to_string());
        assert_eq!(p(PAGE_READONLY).as_deref(), Some("r--"));
        assert_eq!(p(PAGE_READWRITE).as_deref(), Some("rw-"));
        assert_eq!(p(PAGE_EXECUTE_READ).as_deref(), Some("r-x"));
        assert_eq!(p(PAGE_EXECUTE_WRITECOPY).as_deref(), Some("rwx"));
        // Cache modifiers don't change readability.
        assert_eq!(p(PAGE_READWRITE | 0x200).as_deref(), Some("rw-"));
        assert_eq!(p(PAGE_READWRITE | PAGE_GUARD), None);
        assert_eq!(p(PAGE_NOACCESS), None);
        assert_eq!(p(0x10), None, "execute-only");
    }

    #[test]
    fn page_flags_round_trip() {
        for (w, x) in [(false, false), (true, false), (false, true), (true, true)] {
            let prot = Protection { read: true, write: w, execute: x };
            assert_eq!(protection(page_flags(prot)), Some(prot));
        }
    }

    #[test]
    fn region_kinds() {
        assert_eq!(region_kind(MEM_IMAGE), RegionKind::Image);
        assert_eq!(region_kind(MEM_MAPPED), RegionKind::Mapped);
        assert_eq!(region_kind(0x2_0000), RegionKind::Private);
    }
}

//! The built-in macOS memory adapter.
//!
//! The target's task port comes from `task_for_pid`, memory goes through
//! `mach_vm_read_overwrite` / `mach_vm_write`, regions come from
//! `mach_vm_region`, and modules from dyld's image list in the target.
//!
//! `task_for_pid` needs root, or a Zidro binary signed with the
//! `com.apple.security.cs.debugger` entitlement, and the target must not be
//! protected by System Integrity Protection or the hardened runtime.
//!
//! Reading dyld's structures and Mach-O headers is byte work on memory the
//! adapter has read, so it lives here and is tested on every platform.

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use zidro_core::Protection;

#[cfg(target_os = "macos")]
mod imp;
#[cfg(target_os = "macos")]
pub use imp::MacOs;

const VM_PROT_READ: i32 = 1;
const VM_PROT_WRITE: i32 = 2;
const VM_PROT_EXECUTE: i32 = 4;

/// Translates a `vm_prot_t`; `None` for memory that can't be read.
fn protection(prot: i32) -> Option<Protection> {
    (prot & VM_PROT_READ != 0).then_some(Protection {
        read: true,
        write: prot & VM_PROT_WRITE != 0,
        execute: prot & VM_PROT_EXECUTE != 0,
    })
}

/// Translates a [`Protection`] to a `vm_prot_t`. Unreadable protections can't
/// be requested, so read is always on.
fn vm_prot(p: Protection) -> i32 {
    VM_PROT_READ | if p.write { VM_PROT_WRITE } else { 0 } | if p.execute { VM_PROT_EXECUTE } else { 0 }
}

const MH_MAGIC_64: u32 = 0xfeed_facf;
const LC_SEGMENT_64: u32 = 0x19;
/// Size of `mach_header_64`.
const HEADER_SIZE: usize = 32;

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// How many bytes of a Mach-O image to read to see all of its load commands.
fn header_len(header: &[u8]) -> Option<usize> {
    if u32_at(header, 0)? != MH_MAGIC_64 {
        return None;
    }
    Some(HEADER_SIZE + u32_at(header, 20)? as usize)
}

/// The size an image takes up in memory, from the segments in its header
/// (`header` holds the header and its load commands). Sliding moves an image
/// as a whole, so the size doesn't depend on where it was loaded.
///
/// `__PAGEZERO` reserves address space below the image and `__LINKEDIT` is
/// shared by every library in the dyld shared cache, so both are left out.
fn image_size(header: &[u8]) -> Option<u64> {
    let ncmds = u32_at(header, 16)?;
    let mut at = HEADER_SIZE;
    let (mut lo, mut hi) = (u64::MAX, 0u64);
    for _ in 0..ncmds {
        let (cmd, size) = (u32_at(header, at)?, u32_at(header, at + 4)? as usize);
        if size < 8 {
            return None;
        }
        if cmd == LC_SEGMENT_64 {
            let name = header.get(at + 8..at + 24)?;
            let name = &name[..name.iter().position(|&c| c == 0).unwrap_or(16)];
            let (vmaddr, vmsize) = (u64_at(header, at + 24)?, u64_at(header, at + 32)?);
            if name != b"__PAGEZERO" && name != b"__LINKEDIT" && vmsize > 0 {
                lo = lo.min(vmaddr);
                hi = hi.max(vmaddr + vmsize);
            }
        }
        at += size;
    }
    (hi > lo).then(|| hi - lo)
}

/// `(load address, path address)` of each entry of dyld's `infoArray`
/// (`dyld_image_info`: load address, path pointer, modification date).
fn image_infos(array: &[u8], count: usize) -> Vec<(u64, u64)> {
    (0..count).filter_map(|i| Some((u64_at(array, i * 24)?, u64_at(array, i * 24 + 8)?))).collect()
}

/// A NUL-terminated string from the start of `buf`.
fn c_string(buf: &[u8]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(name: &str, vmaddr: u64, vmsize: u64) -> Vec<u8> {
        let mut c = Vec::new();
        c.extend(LC_SEGMENT_64.to_le_bytes());
        c.extend(72u32.to_le_bytes());
        let mut n = [0u8; 16];
        n[..name.len()].copy_from_slice(name.as_bytes());
        c.extend(n);
        c.extend(vmaddr.to_le_bytes());
        c.extend(vmsize.to_le_bytes());
        c.resize(72, 0);
        c
    }

    fn image(segments: &[(&str, u64, u64)]) -> Vec<u8> {
        let cmds: Vec<u8> = segments.iter().flat_map(|&(n, a, s)| segment(n, a, s)).collect();
        let mut h = Vec::new();
        for v in [MH_MAGIC_64, 0x0100_000c, 0, 2, segments.len() as u32, cmds.len() as u32, 0, 0] {
            h.extend(v.to_le_bytes());
        }
        h.extend(cmds);
        h
    }

    #[test]
    fn sizes_images_from_their_segments() {
        let h = image(&[
            ("__PAGEZERO", 0, 0x1_0000_0000),
            ("__TEXT", 0x1_0000_0000, 0x4000),
            ("__DATA", 0x1_0000_4000, 0x2000),
            ("__LINKEDIT", 0x1_0000_8000, 0x10_0000),
        ]);
        assert_eq!(header_len(&h), Some(h.len()));
        assert_eq!(image_size(&h), Some(0x6000));
        assert_eq!(header_len(b"\x7fELF\0\0\0\0"), None);
    }

    #[test]
    fn reads_dyld_image_infos() {
        let mut a = Vec::new();
        for (load, path) in [(0x1000u64, 0x9000u64), (0x2000, 0x9100)] {
            a.extend(load.to_le_bytes());
            a.extend(path.to_le_bytes());
            a.extend(0u64.to_le_bytes());
        }
        assert_eq!(image_infos(&a, 2), [(0x1000, 0x9000), (0x2000, 0x9100)]);
        assert_eq!(image_infos(&a, 3).len(), 2, "a short read ends the list");
        assert_eq!(c_string(b"/usr/lib/libSystem.B.dylib\0junk"), "/usr/lib/libSystem.B.dylib");
    }

    #[test]
    fn protections() {
        assert_eq!(protection(VM_PROT_READ | VM_PROT_EXECUTE).map(|p| p.to_string()).as_deref(), Some("r-x"));
        assert_eq!(protection(VM_PROT_READ | VM_PROT_WRITE).map(|p| p.to_string()).as_deref(), Some("rw-"));
        assert_eq!(protection(VM_PROT_EXECUTE), None);
    }

    #[test]
    fn vm_prot_round_trip() {
        for (w, x) in [(false, false), (true, false), (false, true), (true, true)] {
            let prot = Protection { read: true, write: w, execute: x };
            assert_eq!(protection(vm_prot(prot)), Some(prot));
        }
    }
}

use std::sync::Mutex;

use zidro_core::{Error, Module, ProcessHandle, Protection, Region, RegionKind, Result};

use super::*;

struct Seg {
    base: u64,
    data: Vec<u8>,
    prot: Protection,
    kind: RegionKind,
}

/// A process whose memory is a handful of segments, with working alloc/free.
struct Fake {
    segs: Mutex<Vec<Seg>>,
    next_alloc: Mutex<u64>,
    module: (u64, u64),
    can_alloc: bool,
}

impl Fake {
    /// A target with a code module of `code` bytes at `base`.
    fn with_code(base: u64, code: Vec<u8>) -> Fake {
        let size = code.len() as u64;
        Fake {
            segs: Mutex::new(vec![Seg {
                base,
                data: code,
                prot: Protection { read: true, write: false, execute: true },
                kind: RegionKind::Image,
            }]),
            // Hand out caves just after the module, well within 32-bit jump range.
            next_alloc: Mutex::new(base + 0x10000),
            module: (base, size),
            can_alloc: true,
        }
    }
}

impl ProcessHandle for Fake {
    fn pid(&self) -> u32 {
        1
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
        let segs = self.segs.lock().unwrap();
        for s in segs.iter() {
            if addr >= s.base && addr < s.base + s.data.len() as u64 {
                let off = (addr - s.base) as usize;
                let n = buf.len().min(s.data.len() - off);
                buf[..n].copy_from_slice(&s.data[off..off + n]);
                return Ok(n);
            }
        }
        Err(Error::InvalidAddress { addr, len: buf.len() })
    }

    fn write(&self, addr: u64, data: &[u8]) -> Result<usize> {
        let mut segs = self.segs.lock().unwrap();
        for s in segs.iter_mut() {
            if addr >= s.base && addr + data.len() as u64 <= s.base + s.data.len() as u64 {
                let off = (addr - s.base) as usize;
                s.data[off..off + data.len()].copy_from_slice(data);
                return Ok(data.len());
            }
        }
        Err(Error::InvalidAddress { addr, len: data.len() })
    }

    fn regions(&self) -> Result<Vec<Region>> {
        Ok(self
            .segs
            .lock()
            .unwrap()
            .iter()
            .map(|s| Region { base: s.base, size: s.data.len() as u64, protection: s.prot, kind: s.kind })
            .collect())
    }

    fn modules(&self) -> Result<Vec<Module>> {
        Ok(vec![Module { name: "game.bin".into(), base: self.module.0, size: self.module.1, path: None }])
    }

    fn alloc(&self, size: usize, protection: Protection) -> Result<u64> {
        if !self.can_alloc {
            return Err(Error::Unsupported("allocating memory"));
        }
        if size == 0 {
            return Err(Error::Other("cannot allocate 0 bytes".into()));
        }
        let mut next = self.next_alloc.lock().unwrap();
        let base = *next;
        *next += (size as u64 + 0xFFF) & !0xFFF;
        self.segs.lock().unwrap().push(Seg {
            base,
            data: vec![0u8; size],
            prot: protection,
            kind: RegionKind::Private,
        });
        Ok(base)
    }

    fn free(&self, addr: u64, _size: usize) -> Result<()> {
        let mut segs = self.segs.lock().unwrap();
        let before = segs.len();
        segs.retain(|s| s.base != addr);
        if segs.len() == before { Err(Error::Other(format!("no allocation at {addr:#x}"))) } else { Ok(()) }
    }
}

/// An adapter that cannot allocate.
struct NoAlloc;
impl ProcessHandle for NoAlloc {
    fn pid(&self) -> u32 {
        1
    }
    fn read(&self, _: u64, _: &mut [u8]) -> Result<usize> {
        Ok(0)
    }
    fn write(&self, _: u64, d: &[u8]) -> Result<usize> {
        Ok(d.len())
    }
    fn regions(&self) -> Result<Vec<Region>> {
        Ok(vec![])
    }
    fn modules(&self) -> Result<Vec<Module>> {
        Ok(vec![])
    }
}

/// Reads a 5-byte `E9` relative jump at `addr` and returns its target.
fn jump_target(handle: &Fake, addr: u64) -> u64 {
    let mut b = [0u8; 5];
    handle.read_exact(addr, &mut b).unwrap();
    assert_eq!(b[0], 0xE9, "expected a rel32 jump at {addr:#x}");
    let rel = i32::from_le_bytes(b[1..5].try_into().unwrap());
    (addr + 5).wrapping_add(rel as i64 as u64)
}

const BASE: u64 = 0x0040_0000;

#[test]
fn injects_a_cave_and_reverts_it() {
    // The site holds a 7-byte `add dword ptr [rax], 1`, then a `ret`.
    let site_code = zidro_disasm::assemble("mov dword ptr [rax], 0x12345678\nret", BASE).unwrap();
    let stolen_len = site_code.len() - 1; // everything but the ret
    assert!(stolen_len >= JUMP_LEN);
    let original = site_code.clone();

    let fake = Fake::with_code(BASE, site_code);
    let inj = inject_cave(&fake, BASE, stolen_len, "mov dword ptr [rax], 0").unwrap();

    // The site now jumps to the cave, and the bytes after the stolen range are
    // untouched (the trailing `ret`).
    assert_eq!(jump_target(&fake, BASE), inj.cave());
    let mut tail = [0u8; 1];
    fake.read_exact(BASE + stolen_len as u64, &mut tail).unwrap();
    assert_eq!(tail, [original[stolen_len]], "the instruction after the site is intact");

    // The cave ends by jumping back to just after the stolen range.
    let mut cave = vec![0u8; CAVE_SIZE];
    fake.read_exact(inj.cave(), &mut cave).unwrap();
    // Find the back-jump: the last E9 in the written prefix. Simplest: the
    // injected code is `mov [rax],0` (6 bytes), then stolen bytes, then jmp.
    let injected = zidro_disasm::assemble("mov dword ptr [rax], 0", inj.cave()).unwrap();
    let back_at = inj.cave() + injected.len() as u64 + stolen_len as u64;
    assert_eq!(jump_target(&fake, back_at), BASE + stolen_len as u64, "jumps back after the site");
    // The stolen bytes sit between the injected code and the back-jump.
    assert_eq!(&cave[injected.len()..injected.len() + stolen_len], &original[..stolen_len]);

    // Reverting restores the original site and frees the cave.
    let cave_base = inj.cave();
    inj.revert(&fake).unwrap();
    let mut restored = vec![0u8; original.len()];
    fake.read_exact(BASE, &mut restored).unwrap();
    assert_eq!(restored, original, "site restored byte for byte");
    assert!(fake.regions().unwrap().iter().all(|r| r.base != cave_base), "cave freed");
}

#[test]
fn refuses_a_site_too_short_for_a_jump() {
    let fake = Fake::with_code(BASE, vec![0x90; 16]);
    assert!(matches!(inject_cave(&fake, BASE, 4, "nop"), Err(InjectError::TooShort(4))));
}

#[test]
fn refuses_when_the_adapter_cannot_allocate() {
    assert!(matches!(inject_cave(&NoAlloc, BASE, 8, "nop"), Err(InjectError::NoAllocate)));
}

#[test]
fn empty_injected_code_just_relocates() {
    let site_code = zidro_disasm::assemble("mov dword ptr [rax], 0x12345678\nret", BASE).unwrap();
    let stolen_len = site_code.len() - 1;
    let fake = Fake::with_code(BASE, site_code.clone());
    let inj = inject_cave(&fake, BASE, stolen_len, "").unwrap();
    // The cave begins with the stolen bytes, then the back-jump.
    let mut head = vec![0u8; stolen_len];
    fake.read_exact(inj.cave(), &mut head).unwrap();
    assert_eq!(&head, &site_code[..stolen_len]);
    assert_eq!(jump_target(&fake, inj.cave() + stolen_len as u64), BASE + stolen_len as u64);
}

#[test]
fn aob_scan_finds_a_pattern_in_the_module() {
    let mut code = vec![0x90u8; 64];
    code[0x20..0x24].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let fake = Fake::with_code(BASE, code);
    let found = aob_scan_module(&fake, "game.bin", "DE AD BE EF").unwrap();
    assert_eq!(found, Some(BASE + 0x20));
    // A case-insensitive module name still matches.
    assert_eq!(aob_scan_module(&fake, "GAME.BIN", "DE AD ?? EF").unwrap(), Some(BASE + 0x20));
    // A pattern that isn't there.
    assert_eq!(aob_scan_module(&fake, "game.bin", "11 22 33 44").unwrap(), None);
    // An unknown module is an error.
    assert!(aob_scan_module(&fake, "nope.dll", "90").is_err());
}

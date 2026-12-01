//! Example plugin: one simulated process, `demo-game.exe`, whose memory lives
//! in this library. A background thread changes it like a game would: health
//! counts down and the player moves.
//!
//! Memory layout:
//! - `demo-game.exe` at `0x1_4000_0000`: header page (r--) with a PE header
//!   that exports the two functions, code page (r-x) with `damage` and `tick`,
//!   data page (rw-) holding a pointer to the player
//! - a heap region (rw-) with the player: health `i32`, gold `u32`, x and y as
//!   `f32`, then the name
//!
//! Build it with `cargo build -p zidro-plugin-demo --release` and copy the
//! library into Zidro's `plugins` folder.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use zidro_plugin_sdk::zidro_core::{
    AdapterInfo, Capabilities, Error, MemoryAdapter, Module, ProcessHandle, ProcessInfo, Protection, Region,
    RegionKind, Result,
};

pub const PID: u32 = 1000;
pub const MODULE_BASE: u64 = 0x1_4000_0000;
pub const HEAP_BASE: u64 = 0x2_0000_0000;
/// Offset of the player pointer in the module (in its data page).
pub const PLAYER_POINTER: u64 = 0x2010;
/// Offset of the player in the heap.
pub const PLAYER_OFFSET: u64 = 0x4A0;

const PAGE: usize = 0x1000;
const HEAP_SIZE: usize = 0x10_0000;

/// The two functions in the code page (see the module docs for what they do).
const CODE: &[u8] = &[
    // 0x1000 damage(player: rcx, amount: edx)
    0x29, 0x11, // sub dword ptr [rcx], edx
    0x8B, 0x01, // mov eax, dword ptr [rcx]
    0x85, 0xC0, // test eax, eax
    0x7F, 0x06, // jg +6
    0xC7, 0x01, 0x64, 0x00, 0x00, 0x00, // mov dword ptr [rcx], 100
    0xC3, // ret
    0xCC, // padding
    // 0x1010 tick()
    0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28
    0x48, 0x8B, 0x0D, 0xF5, 0x0F, 0x00, 0x00, // mov rcx, [rip+0xFF5] -> 0x2010, the player pointer
    0xBA, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
    0xE8, 0xDB, 0xFF, 0xFF, 0xFF, // call 0x1000
    0x48, 0x83, 0xC4, 0x28, // add rsp, 0x28
    0xC3, // ret
];

/// A minimal PE32+ header: entry point `tick`, and an export directory
/// naming `damage` (0x1000) and `tick` (0x1010).
fn pe_header() -> Vec<u8> {
    let mut b = vec![0u8; 0x300];
    let mut put = |off: usize, data: &[u8]| b[off..off + data.len()].copy_from_slice(data);
    put(0, b"MZ");
    put(0x3C, &0x80u32.to_le_bytes());
    put(0x80, b"PE\0\0");
    put(0x84, &0x8664u16.to_le_bytes()); // machine: x86-64
    put(0x84 + 16, &0xF0u16.to_le_bytes()); // size of the optional header
    let opt = 0x98;
    put(opt, &0x20Bu16.to_le_bytes()); // PE32+
    put(opt + 16, &0x1010u32.to_le_bytes()); // entry point
    put(opt + 24, &MODULE_BASE.to_le_bytes()); // image base
    put(opt + 56, &0x3000u32.to_le_bytes()); // size of image
    put(opt + 108, &16u32.to_le_bytes()); // number of data directories
    put(opt + 112, &0x200u32.to_le_bytes()); // export directory
    put(opt + 116, &0x100u32.to_le_bytes());
    put(0x200 + 12, &0x280u32.to_le_bytes()); // module name
    put(0x200 + 16, &1u32.to_le_bytes()); // ordinal base
    put(0x200 + 20, &2u32.to_le_bytes()); // functions
    put(0x200 + 24, &2u32.to_le_bytes()); // names
    put(0x200 + 28, &0x240u32.to_le_bytes());
    put(0x200 + 32, &0x250u32.to_le_bytes());
    put(0x200 + 36, &0x260u32.to_le_bytes());
    put(0x240, &[0x00, 0x10, 0, 0, 0x10, 0x10, 0, 0]); // function RVAs
    put(0x250, &[0xA0, 0x02, 0, 0, 0xB0, 0x02, 0, 0]); // name RVAs, sorted by name
    put(0x260, &[0, 0, 1, 0]); // name ordinals
    put(0x280, b"demo-game.exe\0");
    put(0x2A0, b"damage\0");
    put(0x2B0, b"tick\0");
    b
}

struct Area {
    region: Region,
    bytes: Mutex<Vec<u8>>,
}

struct Memory {
    areas: Vec<Area>,
}

impl Memory {
    fn new() -> Memory {
        let area = |base: u64, size: usize, write: bool, execute: bool, kind| Area {
            region: Region { base, size: size as u64, protection: Protection { read: true, write, execute }, kind },
            bytes: Mutex::new(vec![0; size]),
        };
        let mem = Memory {
            areas: vec![
                area(MODULE_BASE, PAGE, false, false, RegionKind::Image),
                area(MODULE_BASE + 0x1000, PAGE, false, true, RegionKind::Image),
                area(MODULE_BASE + 0x2000, PAGE, true, false, RegionKind::Image),
                area(HEAP_BASE, HEAP_SIZE, true, false, RegionKind::Private),
            ],
        };
        mem.poke(MODULE_BASE, &pe_header());
        let mut code = vec![0xCC; PAGE];
        code[..CODE.len()].copy_from_slice(CODE);
        mem.poke(MODULE_BASE + 0x1000, &code);
        let player = HEAP_BASE + PLAYER_OFFSET;
        mem.poke(MODULE_BASE + PLAYER_POINTER, &player.to_le_bytes());
        mem.poke(player, &100i32.to_le_bytes());
        mem.poke(player + 4, &1337u32.to_le_bytes());
        mem.poke(player + 8, &12.5f32.to_le_bytes());
        mem.poke(player + 12, &(-3.0f32).to_le_bytes());
        mem.poke(player + 16, b"Hero\0");
        mem
    }

    fn area(&self, addr: u64) -> Option<&Area> {
        self.areas.iter().find(|a| a.region.contains(addr))
    }

    /// Writes ignoring protection, like the game itself would.
    fn poke(&self, addr: u64, data: &[u8]) {
        let a = self.area(addr).expect("address inside the demo memory");
        let off = (addr - a.region.base) as usize;
        a.bytes.lock().unwrap()[off..off + data.len()].copy_from_slice(data);
    }

    fn peek<const N: usize>(&self, addr: u64) -> [u8; N] {
        let a = self.area(addr).expect("address inside the demo memory");
        let off = (addr - a.region.base) as usize;
        a.bytes.lock().unwrap()[off..off + N].try_into().unwrap()
    }

    /// One game tick: lose a hit point (back to 100 at 0), walk a bit.
    fn tick(&self) {
        let p = HEAP_BASE + PLAYER_OFFSET;
        let hp = i32::from_le_bytes(self.peek(p)) - 1;
        self.poke(p, &(if hp <= 0 { 100 } else { hp }).to_le_bytes());
        let x = f32::from_le_bytes(self.peek(p + 8)) + 0.5;
        self.poke(p + 8, &x.to_le_bytes());
    }
}

pub struct DemoAdapter {
    memory: Arc<Memory>,
}

impl DemoAdapter {
    pub fn new() -> DemoAdapter {
        let memory = Arc::new(Memory::new());
        let m = memory.clone();
        std::thread::Builder::new()
            .name("demo-game".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_millis(500));
                    m.tick();
                }
            })
            .expect("spawn demo thread");
        DemoAdapter { memory }
    }
}

impl Default for DemoAdapter {
    fn default() -> Self {
        DemoAdapter::new()
    }
}

impl MemoryAdapter for DemoAdapter {
    fn info(&self) -> AdapterInfo {
        AdapterInfo {
            name: "Demo".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            description: "Example plugin with a simulated game process".into(),
            capabilities: Capabilities { write: true, modules: true, change_protection: false, allocate: false },
        }
    }

    fn processes(&self) -> Result<Vec<ProcessInfo>> {
        Ok(vec![ProcessInfo { pid: PID, name: "demo-game.exe".into(), path: None }])
    }

    fn open(&self, pid: u32) -> Result<Box<dyn ProcessHandle>> {
        if pid != PID {
            return Err(Error::ProcessNotFound { pid });
        }
        Ok(Box::new(DemoProcess { memory: self.memory.clone() }))
    }
}

struct DemoProcess {
    memory: Arc<Memory>,
}

impl ProcessHandle for DemoProcess {
    fn pid(&self) -> u32 {
        PID
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
        let a = self.memory.area(addr).ok_or(Error::InvalidAddress { addr, len: buf.len() })?;
        let bytes = a.bytes.lock().unwrap();
        let off = (addr - a.region.base) as usize;
        let n = buf.len().min(bytes.len() - off);
        buf[..n].copy_from_slice(&bytes[off..off + n]);
        Ok(n)
    }

    fn write(&self, addr: u64, data: &[u8]) -> Result<usize> {
        let a = self.memory.area(addr).ok_or(Error::InvalidAddress { addr, len: data.len() })?;
        let mut bytes = a.bytes.lock().unwrap();
        let off = (addr - a.region.base) as usize;
        let n = data.len().min(bytes.len() - off);
        bytes[off..off + n].copy_from_slice(&data[..n]);
        Ok(n)
    }

    fn regions(&self) -> Result<Vec<Region>> {
        Ok(self.memory.areas.iter().map(|a| a.region.clone()).collect())
    }

    fn modules(&self) -> Result<Vec<Module>> {
        Ok(vec![Module { name: "demo-game.exe".into(), base: MODULE_BASE, size: 0x3000, path: None }])
    }
}

zidro_plugin_sdk::export_adapter!(DemoAdapter::new());

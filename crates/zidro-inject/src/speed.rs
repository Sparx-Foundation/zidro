//! The speedhack: makes the target's clock run faster or slower.
//!
//! Games measure time with a handful of Windows functions:
//! `QueryPerformanceCounter`, `GetTickCount`, `GetTickCount64` and
//! `timeGetTime`. The speedhack points every import of these (in every
//! loaded module's import address table) at small hooks in a code cave. Each
//! hook calls the real function and hands back a scaled time:
//!
//! ```text
//! fake = base_fake + (real - base_real) * speed
//! ```
//!
//! When the speed changes, the next hook call starts a new line at the
//! current point (`base_real = real`, `base_fake = fake`), so the time the
//! game sees never jumps, it only runs at another rate from there on. Speed
//! `0` stops the clock.
//!
//! The cave carries a marker, so the speedhack is found again by looking at
//! the import tables: [`set`], [`status`] and [`remove`] need no state of
//! their own, and the window, scripts and the MCP server share one speedhack
//! per process, even after Zidro was restarted.
//!
//! # Limits
//!
//! - Windows x64 targets only (the hooks follow the Windows x64 calling
//!   convention, and only PE32+ images are read).
//! - Only calls through an import table are slowed down or sped up. A
//!   function address taken with `GetProcAddress` before the speedhack was
//!   set bypasses it; modules loaded later are covered the next time the
//!   speed is set.
//! - [`remove`] puts the import tables back, so the game sees the real time
//!   again, which jumps by however far the fake time ran ahead or behind.
//!   Setting the speed to 1 avoids that. The cave stays allocated (a thread
//!   may still be inside a hook).

use std::collections::HashMap;

use iced_x86::IcedError;
use iced_x86::code_asm::*;
use zidro_core::{Error, Module, ProcessHandle, Protection};

#[derive(Debug, thiserror::Error)]
pub enum SpeedError {
    #[error("the speed must be between 0 and {MAX_SPEED}, not {0}")]
    BadSpeed(f64),
    #[error(
        "no time functions (QueryPerformanceCounter, GetTickCount, timeGetTime) are imported; \
         the speedhack works on 64-bit Windows processes"
    )]
    NoTimeFunctions,
    #[error("the speedhack has no room for more hooks")]
    Full,
    #[error("building the hooks: {0}")]
    Asm(String),
    #[error(transparent)]
    Memory(#[from] Error),
}

impl From<IcedError> for SpeedError {
    fn from(e: IcedError) -> Self {
        SpeedError::Asm(e.to_string())
    }
}

/// The fastest the clock can run.
pub const MAX_SPEED: f64 = 100.0;

/// What [`status`] and [`set`] report.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpeedStatus {
    pub speed: f64,
    /// Where the hooks and their data live.
    pub cave: u64,
    /// How many import slots currently go through a hook.
    pub hooked: usize,
}

/// The kinds of clock, each scaled on its own line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Clock {
    /// `BOOL QueryPerformanceCounter(LARGE_INTEGER*)`.
    Qpc,
    /// `ULONGLONG GetTickCount64()`.
    Tick64,
    /// `DWORD GetTickCount()`.
    Tick32,
    /// `DWORD timeGetTime()`.
    TimeGetTime,
}

impl Clock {
    fn index(self) -> u64 {
        self as u64
    }
}

/// The functions the speedhack takes over, by module.
const FUNCTIONS: &[(&str, &str, Clock)] = &[
    ("ntdll.dll", "RtlQueryPerformanceCounter", Clock::Qpc),
    ("kernel32.dll", "QueryPerformanceCounter", Clock::Qpc),
    ("kernelbase.dll", "QueryPerformanceCounter", Clock::Qpc),
    ("kernel32.dll", "GetTickCount64", Clock::Tick64),
    ("kernelbase.dll", "GetTickCount64", Clock::Tick64),
    ("kernel32.dll", "GetTickCount", Clock::Tick32),
    ("kernelbase.dll", "GetTickCount", Clock::Tick32),
    ("winmm.dll", "timeGetTime", Clock::TimeGetTime),
    ("winmmbase.dll", "timeGetTime", Clock::TimeGetTime),
];

// The cave: code from the start, data from `DATA`.
const CAVE_SIZE: usize = 0x1000;
const DATA: u64 = 0x800;
const MAGIC: u64 = u64::from_le_bytes(*b"ZIDROSPD");
const VERSION: u64 = 1;
// Offsets in the data.
const D_MAGIC: u64 = 0x00;
const D_VERSION: u64 = 0x08;
/// The wanted speed as 32.32 fixed point.
const D_SPEED: u64 = 0x10;
/// Offset of the first free byte of code.
const D_CODE_END: u64 = 0x18;
const D_COUNT: u64 = 0x20;
/// Hooks: (hook address, the import value it replaced) pairs.
const D_TABLE: u64 = 0x40;
const MAX_HOOKS: usize = 24;
/// One state per [`Clock`], 0x40 bytes each: the index of the active slot
/// (0 or 1), a lock, then two slots of (base real, base fake, speed).
const D_STATES: u64 = 0x200;
const STATE_SIZE: u64 = 0x40;
const SLOT_SIZE: i32 = 24;
const ONE: u64 = 1 << 32;
/// The speed of a slot no line was started on yet.
const FRESH: u64 = u64::MAX;

/// Room for a hook's code; they are about 50 bytes.
const HOOK_ROOM: u64 = 0x40;

/// The fixed-point form of `speed`.
fn fixed(speed: f64) -> u64 {
    (speed * ONE as f64).round() as u64
}

fn check(speed: f64) -> Result<(), SpeedError> {
    if speed.is_finite() && (0.0..=MAX_SPEED).contains(&speed) { Ok(()) } else { Err(SpeedError::BadSpeed(speed)) }
}

/// Sets the target's clock to run at `speed` (1 is normal, 2 twice as fast,
/// 0.5 half as fast, 0 stopped). Installs the speedhack the first time and
/// hooks the imports of modules loaded since.
pub fn set(handle: &dyn ProcessHandle, speed: f64) -> Result<SpeedStatus, SpeedError> {
    check(speed)?;
    let scan = Scan::new(handle)?;
    let targets = targets(handle, &scan.modules);
    let cave = match scan.cave {
        Some(c) => c,
        None => {
            // Don't leave a cave behind in a process with nothing to hook.
            let hookable = scan.slots.iter().any(|(_, v)| targets.contains_key(v));
            if !hookable {
                return Err(SpeedError::NoTimeFunctions);
            }
            install(handle)?
        }
    };
    let mut table = Table::read(handle, cave)?;
    // Set the speed before hooking, so new hooks start at it.
    write_u64(handle, cave + DATA + D_SPEED, fixed(speed))?;
    for &(slot, value) in &scan.slots {
        if table.is_hook(value) {
            continue;
        }
        let Some(&clock) = targets.get(&value) else { continue };
        let hook = match table.hook_of_value(value) {
            Some(h) => h,
            None => {
                let real = follow(handle, &table, value);
                table.add(handle, value, clock, real)?
            }
        };
        write_u64(handle, slot, hook)?;
    }
    status(handle)?.ok_or(SpeedError::NoTimeFunctions)
}

/// The speedhack in the target, if it was set.
pub fn status(handle: &dyn ProcessHandle) -> Result<Option<SpeedStatus>, SpeedError> {
    let scan = Scan::new(handle)?;
    let Some(cave) = scan.cave else { return Ok(None) };
    let table = Table::read(handle, cave)?;
    let speed = handle.read_pointer(cave + DATA + D_SPEED)? as f64 / ONE as f64;
    let hooked = scan.slots.iter().filter(|(_, v)| table.is_hook(*v)).count();
    Ok(Some(SpeedStatus { speed, cave, hooked }))
}

/// Puts every hooked import back to the real function. Returns how many
/// were restored (0 if the speedhack wasn't set).
pub fn remove(handle: &dyn ProcessHandle) -> Result<usize, SpeedError> {
    let scan = Scan::new(handle)?;
    let Some(cave) = scan.cave else { return Ok(0) };
    let table = Table::read(handle, cave)?;
    let mut restored = 0;
    for &(slot, value) in &scan.slots {
        if let Some(original) = table.original_of_hook(value) {
            write_u64(handle, slot, original)?;
            restored += 1;
        }
    }
    // A hook a thread is still in, or one reached some other way, runs at 1×.
    write_u64(handle, cave + DATA + D_SPEED, ONE)?;
    Ok(restored)
}

fn write_u64(handle: &dyn ProcessHandle, addr: u64, value: u64) -> Result<(), Error> {
    if handle.write(addr, &value.to_le_bytes())? != 8 {
        return Err(Error::InvalidAddress { addr, len: 8 });
    }
    Ok(())
}

/// The import slots of every module, and the speedhack's cave if a slot leads
/// to one.
struct Scan {
    modules: Vec<Module>,
    /// (slot address, the pointer in it).
    slots: Vec<(u64, u64)>,
    cave: Option<u64>,
}

impl Scan {
    fn new(handle: &dyn ProcessHandle) -> Result<Scan, SpeedError> {
        let modules = handle.modules()?;
        let read = |a: u64, b: &mut [u8]| handle.read(a, b).unwrap_or(0);
        let mut slots = Vec::new();
        for m in &modules {
            for slot in zidro_disasm::pe::import_slots(&read, m.base) {
                if let Ok(v) = handle.read_pointer(slot)
                    && v != 0
                {
                    slots.push((slot, v));
                }
            }
        }
        // Our hooks are the only import targets outside every module.
        let mut checked = std::collections::HashSet::new();
        let mut cave = None;
        for &(_, v) in &slots {
            let page = v & !(CAVE_SIZE as u64 - 1);
            if modules.iter().any(|m| m.contains(v)) || !checked.insert(page) {
                continue;
            }
            if handle.read_pointer(page + DATA + D_MAGIC).ok() == Some(MAGIC)
                && handle.read_pointer(page + DATA + D_VERSION).ok() == Some(VERSION)
            {
                cave = Some(page);
                break;
            }
        }
        Ok(Scan { modules, slots, cave })
    }
}

/// The addresses imports of the time functions hold, with their clock. A function that is only a jump stub (as
/// `kernel32!QueryPerformanceCounter` often is) counts under both its own
/// address and the one it jumps to.
fn targets(handle: &dyn ProcessHandle, modules: &[Module]) -> HashMap<u64, Clock> {
    let read = |a: u64, b: &mut [u8]| handle.read(a, b).unwrap_or(0);
    let mut exports: HashMap<&str, Vec<zidro_disasm::pe::Export>> = HashMap::new();
    let mut out = HashMap::new();
    for &(module, name, clock) in FUNCTIONS {
        let Some(m) = modules.iter().find(|m| m.name.eq_ignore_ascii_case(module)) else { continue };
        let list = exports.entry(module).or_insert_with(|| zidro_disasm::pe::exports(&read, m.base));
        let Some(e) = list.iter().find(|e| e.name == name) else { continue };
        let addr = m.base + e.rva as u64;
        let real = follow_stubs(handle, addr, &|_| None);
        out.insert(addr, clock);
        out.insert(real, clock);
    }
    out
}

/// Where a call to `addr` really ends up: through any of our hooks (to what
/// they replaced) and any jump stubs.
fn follow(handle: &dyn ProcessHandle, table: &Table, addr: u64) -> u64 {
    follow_stubs(handle, addr, &|a| table.original_of_hook(a))
}

fn follow_stubs(handle: &dyn ProcessHandle, mut addr: u64, hook: &dyn Fn(u64) -> Option<u64>) -> u64 {
    for _ in 0..8 {
        if let Some(original) = hook(addr) {
            addr = original;
            continue;
        }
        let mut b = [0u8; 7];
        if handle.read(addr, &mut b).unwrap_or(0) < 6 {
            break;
        }
        // `jmp qword ptr [rip+disp]`, with or without a REX.W prefix.
        let (at, len) = match b {
            [0xFF, 0x25, ..] => (2, 6),
            [0x48, 0xFF, 0x25, ..] => (3, 7),
            [0xE9, ..] => {
                let rel = i32::from_le_bytes(b[1..5].try_into().unwrap());
                addr = addr.wrapping_add(5).wrapping_add(rel as i64 as u64);
                continue;
            }
            _ => break,
        };
        let disp = i32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        let slot = addr.wrapping_add(len).wrapping_add(disp as i64 as u64);
        match handle.read_pointer(slot) {
            Ok(target) if target != 0 => addr = target,
            _ => break,
        }
    }
    addr
}

/// The hooks in a cave.
struct Table {
    cave: u64,
    /// (hook, the import value it replaced).
    hooks: Vec<(u64, u64)>,
}

impl Table {
    fn read(handle: &dyn ProcessHandle, cave: u64) -> Result<Table, SpeedError> {
        let count = (handle.read_pointer(cave + DATA + D_COUNT)? as usize).min(MAX_HOOKS);
        let mut raw = vec![0u8; count * 16];
        handle.read_exact(cave + DATA + D_TABLE, &mut raw)?;
        let hooks = raw
            .chunks_exact(16)
            .map(|c| (u64::from_le_bytes(c[..8].try_into().unwrap()), u64::from_le_bytes(c[8..].try_into().unwrap())))
            .collect();
        Ok(Table { cave, hooks })
    }

    fn is_hook(&self, addr: u64) -> bool {
        self.hooks.iter().any(|&(h, _)| h == addr)
    }

    fn original_of_hook(&self, addr: u64) -> Option<u64> {
        self.hooks.iter().find(|&&(h, _)| h == addr).map(|&(_, o)| o)
    }

    fn hook_of_value(&self, value: u64) -> Option<u64> {
        self.hooks.iter().find(|&&(_, o)| o == value).map(|&(h, _)| h)
    }

    /// Writes a hook for imports holding `value`, which calls `real`.
    fn add(&mut self, handle: &dyn ProcessHandle, value: u64, clock: Clock, real: u64) -> Result<u64, SpeedError> {
        let end = handle.read_pointer(self.cave + DATA + D_CODE_END)?;
        if self.hooks.len() >= MAX_HOOKS || end + HOOK_ROOM > DATA {
            return Err(SpeedError::Full);
        }
        let at = self.cave + end;
        let code = hook_code(self.cave, at, clock, real)?;
        if code.len() as u64 > HOOK_ROOM {
            return Err(SpeedError::Asm("a hook is too long".into()));
        }
        handle.write(at, &code)?;
        let entry = self.cave + DATA + D_TABLE + self.hooks.len() as u64 * 16;
        let mut pair = at.to_le_bytes().to_vec();
        pair.extend_from_slice(&value.to_le_bytes());
        handle.write(entry, &pair)?;
        self.hooks.push((at, value));
        write_u64(handle, self.cave + DATA + D_COUNT, self.hooks.len() as u64)?;
        write_u64(handle, self.cave + DATA + D_CODE_END, end + HOOK_ROOM)?;
        Ok(at)
    }
}

/// Allocates and fills a new cave: the scaling routines and the data.
fn install(handle: &dyn ProcessHandle) -> Result<u64, SpeedError> {
    let cave = handle.alloc(CAVE_SIZE, Protection { read: true, write: true, execute: true })?;
    let result = (|| {
        let mut image = base_code(cave)?;
        let code_end = HOOKS;
        image.resize(CAVE_SIZE, 0xCC);
        let mut put = |off: u64, v: u64| {
            let o = (DATA + off) as usize;
            image[o..o + 8].copy_from_slice(&v.to_le_bytes());
        };
        for o in (0..0x800).step_by(8) {
            put(o, 0);
        }
        put(D_MAGIC, MAGIC);
        put(D_VERSION, VERSION);
        put(D_SPEED, ONE);
        put(D_CODE_END, code_end);
        put(D_COUNT, 0);
        // Each clock starts on a slot marked fresh, which passes the real
        // time through; the first call then starts the line at the real time.
        for c in 0..4 {
            put(D_STATES + c * STATE_SIZE + 0x10 + 16, FRESH);
        }
        if handle.write(cave, &image)? != image.len() {
            return Err(SpeedError::Memory(Error::InvalidAddress { addr: cave, len: image.len() }));
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(cave),
        Err(e) => {
            let _ = handle.free(cave, CAVE_SIZE);
            Err(e)
        }
    }
}

/// Where the two scaling routines start in the cave, and where hooks begin.
const SCALE64: u64 = 0x000;
const SCALE32: u64 = 0x100;
const HOOKS: u64 = 0x200;

/// The start of the cave: the two routines that turn a real time into the
/// scaled one.
///
/// Both take the real time in `rcx` and the clock's state in `rdx`, return
/// the scaled time in `rax`, and only use volatile registers (`rax`, `rcx`,
/// `rdx`, `r8`–`r11`).
fn base_code(cave: u64) -> Result<Vec<u8>, SpeedError> {
    let speed = cave + DATA + D_SPEED;
    let mut out = vec![0xCC; HOOKS as usize];
    for (at, wrap32) in [(SCALE64, false), (SCALE32, true)] {
        let code = assemble_at(cave + at, |a| scale(a, speed, wrap32))?;
        if code.len() > 0x100 {
            return Err(SpeedError::Asm("the scaling routine is too long".into()));
        }
        out[at as usize..at as usize + code.len()].copy_from_slice(&code);
    }
    Ok(out)
}

fn assemble_at(ip: u64, emit: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Result<Vec<u8>, SpeedError> {
    let mut a = CodeAssembler::new(64)?;
    emit(&mut a)?;
    Ok(a.assemble(ip)?)
}

/// The scaling routine. With `wrap32` the clock is a 32-bit one that wraps
/// around (`GetTickCount`, `timeGetTime`), so the distance from the base is
/// taken modulo 2^32.
///
/// ```text
/// state: idx, lock, slot[2] { base_real, base_fake, speed }
/// if speed_wanted != slot[idx].speed and the lock is free:
///     fake = calc(slot[idx], real)
///     slot[!idx] = { real, fake, speed_wanted }; idx = !idx
/// return calc(slot[idx], real)
/// ```
///
/// A fresh state (speed [`FRESH`]) returns the real time, so the first line
/// starts where the real clock is, whatever the speed.
///
/// A thread that finds the lock taken keeps the old speed for this one call.
/// A time a little before the base (another thread just moved it) counts as
/// the base, so the clock never runs backwards.
fn scale(a: &mut CodeAssembler, speed: u64, wrap32: bool) -> Result<(), IcedError> {
    let mut calc = a.create_label();
    let mut unlock = a.create_label();
    let mut ok = a.create_label();
    let mut done = a.create_label();

    a.mov(r8, rdx)?;
    a.mov(r11, speed)?;
    a.mov(r11, qword_ptr(r11))?;
    // r9 = the active slot.
    a.mov(rax, qword_ptr(r8))?;
    a.imul_3(rax, rax, SLOT_SIZE)?;
    a.lea(r9, qword_ptr(r8 + rax + 0x10))?;
    a.cmp(r11, qword_ptr(r9 + 16))?;
    a.je(calc)?;
    // The speed changed: start a new line, if no other thread is at it.
    a.mov(eax, 1u32)?;
    a.xchg(qword_ptr(r8 + 8), rax)?;
    a.test(rax, rax)?;
    a.jnz(calc)?;
    a.mov(rax, qword_ptr(r8))?;
    a.imul_3(rax, rax, SLOT_SIZE)?;
    a.lea(r9, qword_ptr(r8 + rax + 0x10))?;
    a.cmp(r11, qword_ptr(r9 + 16))?;
    a.je(unlock)?;
    a.call(calc)?;
    a.mov(rdx, qword_ptr(r8))?;
    a.xor(rdx, 1)?;
    a.imul_3(r10, rdx, SLOT_SIZE)?;
    a.lea(r10, qword_ptr(r8 + r10 + 0x10))?;
    a.mov(qword_ptr(r10), rcx)?;
    a.mov(qword_ptr(r10 + 8), rax)?;
    a.mov(qword_ptr(r10 + 16), r11)?;
    a.mov(qword_ptr(r8), rdx)?;
    a.mov(r9, r10)?;
    a.set_label(&mut unlock)?;
    a.mov(qword_ptr(r8 + 8), 0)?;
    // calc: rax = slot.base_fake + (real - slot.base_real) * slot.speed,
    // or just the real time on the slot a fresh state starts with.
    a.set_label(&mut calc)?;
    a.mov(rax, rcx)?;
    a.cmp(qword_ptr(r9 + 16), -1)?;
    a.je(done)?;
    if wrap32 {
        a.mov(eax, ecx)?;
        a.sub(eax, dword_ptr(r9))?;
        a.cmp(eax, 0xC000_0000u32)?;
        a.jb(ok)?;
    } else {
        a.mov(rax, rcx)?;
        a.sub(rax, qword_ptr(r9))?;
        a.jae(ok)?;
    }
    a.xor(eax, eax)?;
    a.set_label(&mut ok)?;
    a.mul(qword_ptr(r9 + 16))?;
    a.shrd(rax, rdx, 32)?;
    a.add(rax, qword_ptr(r9 + 8))?;
    a.set_label(&mut done)?;
    a.ret()?;
    Ok(())
}

/// A hook that calls `real` and scales what it returns. It looks like the
/// function it replaces to its callers (Windows x64 calling convention).
fn hook_code(cave: u64, at: u64, clock: Clock, real: u64) -> Result<Vec<u8>, SpeedError> {
    let state = cave + DATA + D_STATES + clock.index() * STATE_SIZE;
    assemble_at(at, |a| {
        match clock {
            Clock::Qpc => {
                // BOOL QueryPerformanceCounter(LARGE_INTEGER* out)
                let mut done = a.create_label();
                a.push(rbx)?;
                a.sub(rsp, 0x20)?;
                a.mov(rbx, rcx)?;
                a.mov(rax, real)?;
                a.call(rax)?;
                a.test(al, al)?;
                a.jz(done)?;
                a.mov(rcx, qword_ptr(rbx))?;
                a.mov(rdx, state)?;
                a.call(cave + SCALE64)?;
                a.mov(qword_ptr(rbx), rax)?;
                a.mov(eax, 1u32)?;
                a.set_label(&mut done)?;
                a.add(rsp, 0x20)?;
                a.pop(rbx)?;
                a.ret()?;
            }
            Clock::Tick64 | Clock::Tick32 | Clock::TimeGetTime => {
                // ULONGLONG GetTickCount64() / DWORD GetTickCount() / DWORD timeGetTime()
                let wrap32 = clock != Clock::Tick64;
                a.sub(rsp, 0x28)?;
                a.mov(rax, real)?;
                a.call(rax)?;
                if wrap32 {
                    a.mov(ecx, eax)?;
                } else {
                    a.mov(rcx, rax)?;
                }
                a.mov(rdx, state)?;
                a.call(cave + if wrap32 { SCALE32 } else { SCALE64 })?;
                if wrap32 {
                    a.mov(eax, eax)?;
                }
                a.add(rsp, 0x28)?;
                a.ret()?;
            }
        }
        Ok(())
    })
}

#[cfg(all(test, unix, target_arch = "x86_64"))]
#[path = "speed_tests.rs"]
mod tests;

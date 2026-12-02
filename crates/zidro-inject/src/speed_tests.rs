//! Runs the real hooks in this process: fake system modules whose time
//! functions are Rust functions with a clock the test sets, and a fake game
//! module that imports them.

use std::sync::atomic::{AtomicU64, Ordering};

use zidro_core::{Module, ProcessHandle, Protection, Region, Result};

use super::*;

static QPC: AtomicU64 = AtomicU64::new(0);
static TICK: AtomicU64 = AtomicU64::new(0);
static TGT: AtomicU64 = AtomicU64::new(0);

extern "win64" fn fake_qpc(out: *mut u64) -> u32 {
    // SAFETY: the hook passes the caller's pointer through.
    unsafe { *out = QPC.load(Ordering::SeqCst) };
    1
}
extern "win64" fn fake_tick64() -> u64 {
    TICK.load(Ordering::SeqCst)
}
extern "win64" fn fake_tick32() -> u32 {
    TICK.load(Ordering::SeqCst) as u32
}
extern "win64" fn fake_time_get_time() -> u32 {
    TGT.load(Ordering::SeqCst) as u32
}

/// This process, with memory read and written through the kernel so a bad
/// address fails instead of crashing.
struct Own {
    modules: Vec<Module>,
}

impl ProcessHandle for Own {
    fn pid(&self) -> u32 {
        std::process::id()
    }
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
        let local = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let remote = libc::iovec { iov_base: addr as *mut _, iov_len: buf.len() };
        // SAFETY: plain syscall on our own process; the kernel checks `remote`.
        let n = unsafe { libc::process_vm_readv(libc::getpid(), &local, 1, &remote, 1, 0) };
        Ok(n.max(0) as usize)
    }
    fn write(&self, addr: u64, data: &[u8]) -> Result<usize> {
        let local = libc::iovec { iov_base: data.as_ptr() as *mut _, iov_len: data.len() };
        let remote = libc::iovec { iov_base: addr as *mut _, iov_len: data.len() };
        // SAFETY: as above.
        let n = unsafe { libc::process_vm_writev(libc::getpid(), &local, 1, &remote, 1, 0) };
        Ok(n.max(0) as usize)
    }
    fn regions(&self) -> Result<Vec<Region>> {
        Ok(Vec::new())
    }
    fn modules(&self) -> Result<Vec<Module>> {
        Ok(self.modules.clone())
    }
    fn alloc(&self, size: usize, _: Protection) -> Result<u64> {
        Ok(rwx(size))
    }
    fn free(&self, addr: u64, size: usize) -> Result<()> {
        // SAFETY: `addr` came from `rwx`.
        unsafe { libc::munmap(addr as *mut _, size) };
        Ok(())
    }
}

fn rwx(size: usize) -> u64 {
    // SAFETY: a fresh anonymous mapping.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(p, libc::MAP_FAILED);
    p as u64
}

fn put(addr: u64, data: &[u8]) {
    // SAFETY: only used on our own mappings.
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), addr as *mut u8, data.len()) };
}

fn get(addr: u64) -> u64 {
    // SAFETY: only used on our own mappings.
    unsafe { (addr as *const u64).read_unaligned() }
}

/// `jmp qword ptr [rip+0]` with the target right after it.
fn jmp_abs(target: u64) -> Vec<u8> {
    let mut b = vec![0xFF, 0x25, 0, 0, 0, 0];
    b.extend_from_slice(&target.to_le_bytes());
    b
}

/// A PE32+ image at a fresh mapping. Export `i` is the code at
/// `base + 0x1000 + i * 0x20`, made by `code(base, i)`; the import address
/// table at `base + 0x500` holds `imports`.
struct Image {
    base: u64,
    names: Vec<&'static str>,
}

const CODE: u64 = 0x1000;
const IAT: u64 = 0x500;

impl Image {
    fn new(names: &[&'static str]) -> Image {
        let base = rwx(0x2000);
        put(base, b"MZ");
        put(base + 0x3C, &0x80u32.to_le_bytes());
        put(base + 0x80, b"PE\0\0");
        let opt = base + 0x80 + 24;
        put(opt, &0x20Bu16.to_le_bytes());
        put(opt + 56, &0x2000u32.to_le_bytes());
        put(opt + 108, &16u32.to_le_bytes());
        put(opt + 112, &0x200u32.to_le_bytes());
        put(opt + 116, &0x180u32.to_le_bytes());
        put(opt + 120, &0x400u32.to_le_bytes());
        // Exports: tables at 0x240 (functions), 0x280 (names), 0x2C0 (ordinals), strings from 0x300.
        let n = names.len() as u32;
        put(base + 0x200 + 20, &n.to_le_bytes());
        put(base + 0x200 + 24, &n.to_le_bytes());
        put(base + 0x200 + 28, &0x240u32.to_le_bytes());
        put(base + 0x200 + 32, &0x280u32.to_le_bytes());
        put(base + 0x200 + 36, &0x2C0u32.to_le_bytes());
        for (i, name) in names.iter().enumerate() {
            put(base + 0x240 + i as u64 * 4, &(CODE as u32 + i as u32 * 0x20).to_le_bytes());
            let s = 0x300 + i as u32 * 0x20;
            put(base + 0x280 + i as u64 * 4, &s.to_le_bytes());
            put(base + 0x2C0 + i as u64 * 2, &(i as u16).to_le_bytes());
            put(base + s as u64, name.as_bytes());
        }
        // One import descriptor whose address table is at IAT.
        put(base + 0x400 + 16, &(IAT as u32).to_le_bytes());
        Image { base, names: names.to_vec() }
    }

    fn export(&self, name: &str) -> u64 {
        let i = self.names.iter().position(|n| *n == name).unwrap();
        self.base + CODE + i as u64 * 0x20
    }

    fn set_code(&self, name: &str, code: &[u8]) {
        put(self.export(name), code);
    }

    fn set_imports(&self, values: &[u64]) {
        for (i, v) in values.iter().enumerate() {
            put(self.slot(i), &v.to_le_bytes());
        }
    }

    fn slot(&self, i: usize) -> u64 {
        self.base + IAT + i as u64 * 8
    }

    fn module(&self, name: &str) -> Module {
        Module { name: name.into(), base: self.base, size: 0x2000, path: None }
    }
}

#[test]
fn speedhack_scales_every_clock_and_comes_off_again() {
    let ntdll = Image::new(&["RtlQueryPerformanceCounter"]);
    ntdll.set_code("RtlQueryPerformanceCounter", &jmp_abs(fake_qpc as *const () as u64));

    // kernel32's QueryPerformanceCounter is a stub through its own import of ntdll's.
    let kernel32 = Image::new(&["QueryPerformanceCounter", "GetTickCount64", "GetTickCount"]);
    kernel32.set_imports(&[ntdll.export("RtlQueryPerformanceCounter")]);
    let stub = kernel32.export("QueryPerformanceCounter");
    let disp = (kernel32.slot(0) as i64 - (stub as i64 + 6)) as i32;
    let mut code = vec![0xFF, 0x25];
    code.extend_from_slice(&disp.to_le_bytes());
    kernel32.set_code("QueryPerformanceCounter", &code);
    kernel32.set_code("GetTickCount64", &jmp_abs(fake_tick64 as *const () as u64));
    kernel32.set_code("GetTickCount", &jmp_abs(fake_tick32 as *const () as u64));

    let winmm = Image::new(&["timeGetTime"]);
    winmm.set_code("timeGetTime", &jmp_abs(fake_time_get_time as *const () as u64));

    let game = Image::new(&["main"]);
    let originals = [
        kernel32.export("QueryPerformanceCounter"),
        kernel32.export("GetTickCount64"),
        kernel32.export("GetTickCount"),
        winmm.export("timeGetTime"),
        game.base + 0x10, // something else, left alone
    ];
    game.set_imports(&originals);

    let h = Own {
        modules: vec![
            game.module("game.exe"),
            ntdll.module("ntdll.dll"),
            kernel32.module("KERNEL32.DLL"),
            winmm.module("winmm.dll"),
        ],
    };

    // The game's calls, through its import slots like real code.
    let qpc = || {
        // SAFETY: the slot holds the fake or a hook with its signature.
        let f: extern "win64" fn(*mut u64) -> u32 = unsafe { std::mem::transmute(get(game.slot(0)) as usize) };
        let mut v = 0;
        assert_eq!(f(&mut v), 1);
        v
    };
    // The same function called by its address, as after GetProcAddress.
    let qpc_direct = || {
        // SAFETY: as above.
        let f: extern "win64" fn(*mut u64) -> u32 = unsafe { std::mem::transmute(stub as usize) };
        let mut v = 0;
        f(&mut v);
        v
    };
    // SAFETY (all three): as above.
    let tick64 = || unsafe { std::mem::transmute::<usize, extern "win64" fn() -> u64>(get(game.slot(1)) as usize)() };
    let tick32 = || unsafe { std::mem::transmute::<usize, extern "win64" fn() -> u32>(get(game.slot(2)) as usize)() };
    let tgt = || unsafe { std::mem::transmute::<usize, extern "win64" fn() -> u32>(get(game.slot(3)) as usize)() };

    assert!(status(&h).unwrap().is_none());
    assert!(matches!(set(&h, -1.0), Err(SpeedError::BadSpeed(_))));
    assert!(matches!(set(&h, f64::NAN), Err(SpeedError::BadSpeed(_))));

    // At 1× nothing changes, but everything is hooked: the four game imports
    // and kernel32's own import that its stub jumps through.
    QPC.store(1_000_000, Ordering::SeqCst);
    let s = set(&h, 1.0).unwrap();
    assert_eq!((s.speed, s.hooked), (1.0, 5));
    assert_eq!(qpc(), 1_000_000);
    assert_ne!(get(game.slot(0)), originals[0]);
    assert_eq!(get(game.slot(4)), originals[4]);

    // 2×: the time goes on from where it was, twice as fast, and calling
    // the stub directly goes through the same line, scaled once.
    let s = set(&h, 2.0).unwrap();
    assert_eq!(s.speed, 2.0);
    QPC.store(1_000_100, Ordering::SeqCst);
    assert_eq!(qpc(), 1_000_100);
    QPC.store(1_000_600, Ordering::SeqCst);
    assert_eq!(qpc(), 1_001_100);
    assert_eq!(qpc_direct(), 1_001_100);

    TICK.store(5_000, Ordering::SeqCst);
    assert_eq!(tick64(), 5_000);
    TICK.store(5_100, Ordering::SeqCst);
    assert_eq!(tick64(), 5_200);

    // The 32-bit clocks wrap around.
    TICK.store(0xFFFF_FF00, Ordering::SeqCst);
    assert_eq!(tick32(), 0xFFFF_FF00);
    TICK.store(0x1_0000_0100, Ordering::SeqCst);
    assert_eq!(tick32(), 0x300);

    TGT.store(70_000, Ordering::SeqCst);
    assert_eq!(tgt(), 70_000);
    TGT.store(70_010, Ordering::SeqCst);
    assert_eq!(tgt(), 70_020);

    // Slower, then stopped, without jumps.
    set(&h, 0.5).unwrap();
    QPC.store(1_001_000, Ordering::SeqCst);
    assert_eq!(qpc(), 1_001_900);
    QPC.store(1_002_000, Ordering::SeqCst);
    assert_eq!(qpc(), 1_002_400);
    set(&h, 0.0).unwrap();
    assert_eq!(qpc(), 1_002_400);
    QPC.store(9_000_000, Ordering::SeqCst);
    assert_eq!(qpc(), 1_002_400);

    // A time just before the line's start (another thread moved it) doesn't
    // run backwards.
    set(&h, 1.0).unwrap();
    QPC.store(9_000_100, Ordering::SeqCst);
    assert_eq!(qpc(), 1_002_400);
    QPC.store(9_000_050, Ordering::SeqCst);
    assert_eq!(qpc(), 1_002_400);

    // Setting it again finds the same cave and hooks nothing twice.
    let again = set(&h, 1.0).unwrap();
    assert_eq!((again.cave, again.hooked), (s.cave, 5));
    assert_eq!(status(&h).unwrap().unwrap().speed, 1.0);

    // Removing puts back exactly what was there.
    assert_eq!(remove(&h).unwrap(), 5);
    for (i, &v) in originals.iter().enumerate() {
        assert_eq!(get(game.slot(i)), v);
    }
    assert_eq!(get(kernel32.slot(0)), ntdll.export("RtlQueryPerformanceCounter"));
    assert!(status(&h).unwrap().is_none());
    QPC.store(42, Ordering::SeqCst);
    assert_eq!(qpc(), 42);
}

#[test]
fn a_process_without_time_imports_is_left_alone() {
    let game = Image::new(&["main"]);
    game.set_imports(&[game.base + 0x10]);
    let h = Own { modules: vec![game.module("game.exe")] };
    assert!(matches!(set(&h, 2.0), Err(SpeedError::NoTimeFunctions)));
    assert!(status(&h).unwrap().is_none());
    assert_eq!(remove(&h).unwrap(), 0);
}

#[test]
fn fixed_point_speed() {
    assert_eq!(fixed(1.0), ONE);
    assert_eq!(fixed(0.5), ONE / 2);
    assert_eq!(fixed(0.0), 0);
    assert!(fixed(MAX_SPEED) < FRESH);
}

static COUNTER: AtomicU64 = AtomicU64::new(1_000_000);

/// A real clock that moves on with every call.
extern "win64" fn counting_qpc(out: *mut u64) -> u32 {
    // SAFETY: as in `fake_qpc`.
    unsafe { *out = COUNTER.fetch_add(1, Ordering::SeqCst) };
    1
}

#[test]
fn threads_calling_while_the_speed_changes_get_sane_times() {
    let kernel32 = Image::new(&["QueryPerformanceCounter"]);
    kernel32.set_code("QueryPerformanceCounter", &jmp_abs(counting_qpc as *const () as u64));
    let game = Image::new(&["main"]);
    game.set_imports(&[kernel32.export("QueryPerformanceCounter")]);
    let h = Own { modules: vec![game.module("game.exe"), kernel32.module("kernel32.dll")] };
    set(&h, 1.0).unwrap();
    // SAFETY: the slot holds a hook with QueryPerformanceCounter's signature.
    let f: extern "win64" fn(*mut u64) -> u32 = unsafe { std::mem::transmute(get(game.slot(0)) as usize) };

    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        let workers: Vec<_> = (0..4)
            .map(|_| {
                s.spawn(|| {
                    let (mut calls, mut last) = (0u64, 0u64);
                    while !stop.load(Ordering::Relaxed) || calls < 10_000 {
                        let mut v = 0;
                        assert_eq!(f(&mut v), 1);
                        // Never far from the real clock at these speeds, and a step
                        // back is at most the few ticks a racing thread can cost.
                        let real = COUNTER.load(Ordering::SeqCst);
                        assert!(v <= real * 4, "{v} vs real {real}");
                        assert!(v + 64 >= last, "went back from {last} to {v}");
                        last = last.max(v);
                        calls += 1;
                    }
                })
            })
            .collect();
        for speed in [2.0, 0.5, 3.0, 0.0, 1.0].iter().cycle().take(200) {
            set(&h, *speed).unwrap();
            std::thread::yield_now();
        }
        stop.store(true, Ordering::Relaxed);
        for w in workers {
            w.join().unwrap();
        }
    });
    // After the last change (to 1×), time runs at the real rate again.
    let mut a = 0;
    let mut b = 0;
    f(&mut a);
    f(&mut b);
    assert_eq!(b - a, 1);
}

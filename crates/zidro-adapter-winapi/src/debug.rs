//! Hardware breakpoints through the Win32 debugging API.
//!
//! A thread of our own attaches with `DebugActiveProcess` (the debugger is
//! tied to the attaching thread), sets debug registers 0 to 3 and DR7 in every
//! thread as it learns about them through `CREATE_PROCESS` and
//! `CREATE_THREAD` events, and records each single-step exception that DR6
//! says came from one of the breakpoints. `DebugSetProcessKillOnExit(FALSE)`
//! keeps the target alive when we detach.
//!
//! Breakpoints on code fire before the instruction runs; the resume flag in
//! EFLAGS lets it run once we continue. To hold the process at a hit, the
//! debugger thread just doesn't answer the event: Windows keeps every thread
//! of a process suspended while one of its debug events is pending.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, EXCEPTION_BREAKPOINT, EXCEPTION_SINGLE_STEP, GetLastError,
    HANDLE, NTSTATUS,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_DEBUG_REGISTERS_AMD64, CONTEXT_INTEGER_AMD64, CREATE_PROCESS_DEBUG_EVENT,
    CREATE_THREAD_DEBUG_EVENT, ContinueDebugEvent, DEBUG_EVENT, DebugActiveProcess, DebugActiveProcessStop,
    DebugSetProcessKillOnExit, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT,
    GetThreadContext, LOAD_DLL_DEBUG_EVENT, SetThreadContext, WaitForDebugEvent,
};
use windows_sys::Win32::System::Threading::{ResumeThread, SuspendThread};
use zidro_core::{Error, Registers, Result, Watch, WatchHit, WatchKind, WatchSlot, dr7_slot, dr7_slot_mask};

/// EFLAGS.RF: the next instruction ignores breakpoints on code.
const RESUME_FLAG: u32 = 0x1_0000;

/// `GetThreadContext` needs a 16-byte aligned CONTEXT.
#[repr(C, align(16))]
pub(crate) struct Context(pub(crate) CONTEXT);

impl Context {
    pub(crate) fn new(flags: u32) -> Context {
        // SAFETY: CONTEXT is plain data; all zeroes is a valid value.
        let mut c = Context(unsafe { std::mem::zeroed() });
        c.0.ContextFlags = flags;
        c
    }
}

pub struct DebugWatch {
    stop: Arc<AtomicBool>,
    hits: Receiver<WatchHit>,
    error: Arc<Mutex<Option<String>>>,
    /// The hit the process is held at.
    paused: Arc<Mutex<Option<WatchHit>>>,
    thread: Option<JoinHandle<()>>,
}

impl DebugWatch {
    pub fn start(pid: u32, slots: Vec<WatchSlot>, pause: bool) -> Result<DebugWatch> {
        let stop = Arc::new(AtomicBool::new(false));
        let error = Arc::new(Mutex::new(None));
        let paused = Arc::new(Mutex::new(None));
        let (tx, hits) = channel();
        let (ready_tx, ready) = channel();
        let (s, e, held) = (stop.clone(), error.clone(), paused.clone());
        let thread = std::thread::Builder::new()
            .name("zidro-watch".into())
            .spawn(move || {
                // SAFETY: plain calls; failure is reported below.
                if unsafe { DebugActiveProcess(pid) } == 0 {
                    let code = unsafe { GetLastError() };
                    let _ = ready_tx.send(Err(Error::AccessDenied(format!(
                        "cannot debug process {pid} ({code}); is another debugger attached?"
                    ))));
                    return;
                }
                unsafe { DebugSetProcessKillOnExit(0) };
                let _ = ready_tx.send(Ok(()));
                let mut d = Debugger { pid, slots, pause, paused: held, stop: s.clone(), threads: HashMap::new() };
                if let Err(msg) = d.run(&s, &tx) {
                    *e.lock().unwrap() = Some(msg);
                }
            })
            .map_err(|e| Error::Other(e.to_string()))?;
        match ready.recv() {
            Ok(Ok(())) => Ok(DebugWatch { stop, hits, error, paused, thread: Some(thread) }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => Err(Error::Other("the debugger thread ended unexpectedly".into())),
        }
    }
}

impl Watch for DebugWatch {
    fn take_hits(&mut self) -> Vec<WatchHit> {
        self.hits.try_iter().collect()
    }

    fn error(&self) -> Option<String> {
        self.error.lock().unwrap().clone()
    }

    fn paused(&self) -> Option<WatchHit> {
        *self.paused.lock().unwrap()
    }

    fn resume(&mut self) {
        *self.paused.lock().unwrap() = None;
    }
}

impl Drop for DebugWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct Debugger {
    pid: u32,
    slots: Vec<WatchSlot>,
    /// Hold the process at each hit until `paused` is cleared.
    pause: bool,
    paused: Arc<Mutex<Option<WatchHit>>>,
    stop: Arc<AtomicBool>,
    /// Thread handles from the debug events, by thread id. The system closes them.
    threads: HashMap<u32, HANDLE>,
}

impl Debugger {
    /// Sets or clears the breakpoints in a thread that is stopped.
    fn arm(&self, thread: HANDLE, on: bool) {
        let mut c = Context::new(CONTEXT_DEBUG_REGISTERS_AMD64);
        // SAFETY: `c` is an aligned CONTEXT; the handle came from a debug event.
        unsafe {
            if GetThreadContext(thread, &mut c.0) == 0 {
                return;
            }
            let c = &mut c.0;
            for (i, s) in self.slots.iter().enumerate() {
                let addr = if on { s.addr } else { 0 };
                match i {
                    0 => c.Dr0 = addr,
                    1 => c.Dr1 = addr,
                    2 => c.Dr2 = addr,
                    _ => c.Dr3 = addr,
                }
                // Keep any other debug registers a program set for itself.
                c.Dr7 = (c.Dr7 & !dr7_slot_mask(i)) | if on { dr7_slot(i, s.len, s.kind) } else { 0 };
            }
            c.Dr6 = 0;
            SetThreadContext(thread, c);
        }
    }

    /// DR6 bits of our slots.
    fn dr6_mask(&self) -> u64 {
        (1 << self.slots.len()) - 1
    }

    fn run(&mut self, stop: &AtomicBool, hits: &Sender<WatchHit>) -> std::result::Result<(), String> {
        let mut ev = DEBUG_EVENT::default();
        loop {
            if stop.load(Ordering::Relaxed) {
                self.detach();
                return Ok(());
            }
            // SAFETY: `ev` is a valid out buffer.
            if unsafe { WaitForDebugEvent(&mut ev, 20) } == 0 {
                continue;
            }
            let status = self.handle(&ev, hits);
            // SAFETY: continuing the event we just received.
            unsafe { ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status) };
            if ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT {
                return Err("the process exited".into());
            }
        }
    }

    fn handle(&mut self, ev: &DEBUG_EVENT, hits: &Sender<WatchHit>) -> NTSTATUS {
        // SAFETY: each arm reads the union member that matches the event code.
        unsafe {
            match ev.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let info = ev.u.CreateProcessInfo;
                    if !info.hFile.is_null() {
                        CloseHandle(info.hFile);
                    }
                    self.threads.insert(ev.dwThreadId, info.hThread);
                    self.arm(info.hThread, true);
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    let h = ev.u.CreateThread.hThread;
                    self.threads.insert(ev.dwThreadId, h);
                    self.arm(h, true);
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    self.threads.remove(&ev.dwThreadId);
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let f = ev.u.LoadDll.hFile;
                    if !f.is_null() {
                        CloseHandle(f);
                    }
                }
                EXCEPTION_DEBUG_EVENT => {
                    let code = ev.u.Exception.ExceptionRecord.ExceptionCode;
                    if code == EXCEPTION_BREAKPOINT && ev.dwProcessId == self.pid {
                        // The break that DebugActiveProcess injects (or a program's own int3,
                        // which then behaves as if a debugger handled it).
                        return DBG_CONTINUE;
                    }
                    if code == EXCEPTION_SINGLE_STEP
                        && let Some(&h) = self.threads.get(&ev.dwThreadId)
                        && let Some(hit) = self.hit(h, ev.dwThreadId)
                    {
                        let _ = hits.send(hit);
                        if self.pause {
                            *self.paused.lock().unwrap() = Some(hit);
                            // Not answering the event keeps the whole process stopped.
                            while self.paused.lock().unwrap().is_some() && !self.stop.load(Ordering::Relaxed) {
                                std::thread::sleep(std::time::Duration::from_millis(10));
                            }
                            *self.paused.lock().unwrap() = None;
                        }
                        return DBG_CONTINUE;
                    }
                    return DBG_EXCEPTION_NOT_HANDLED;
                }
                _ => {}
            }
        }
        DBG_CONTINUE
    }

    /// The registers of a thread that stopped on one of our breakpoints,
    /// clearing DR6. A thread stopped on code gets the resume flag, so the
    /// instruction runs when it continues instead of hitting again.
    fn hit(&self, thread: HANDLE, tid: u32) -> Option<WatchHit> {
        let mut c = Context::new(CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64 | CONTEXT_DEBUG_REGISTERS_AMD64);
        // SAFETY: as in `arm`.
        unsafe {
            if GetThreadContext(thread, &mut c.0) == 0 || c.0.Dr6 & self.dr6_mask() == 0 {
                return None;
            }
            let on_code =
                self.slots.iter().enumerate().any(|(i, s)| s.kind == WatchKind::Execute && c.0.Dr6 & (1 << i) != 0);
            let rip = c.0.Rip;
            c.0.Dr6 = 0;
            c.0.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
            if on_code {
                c.0.ContextFlags |= CONTEXT_CONTROL_AMD64;
                c.0.EFlags |= RESUME_FLAG;
            }
            SetThreadContext(thread, &c.0);
            c.0.Rip = rip;
        }
        let c = &c.0;
        Some(WatchHit {
            thread: tid,
            registers: Registers {
                rax: c.Rax,
                rbx: c.Rbx,
                rcx: c.Rcx,
                rdx: c.Rdx,
                rsi: c.Rsi,
                rdi: c.Rdi,
                rbp: c.Rbp,
                rsp: c.Rsp,
                r8: c.R8,
                r9: c.R9,
                r10: c.R10,
                r11: c.R11,
                r12: c.R12,
                r13: c.R13,
                r14: c.R14,
                r15: c.R15,
                rip: c.Rip,
                rflags: (c.EFlags & !RESUME_FLAG) as u64,
            },
        })
    }

    /// Clears the breakpoint everywhere, answers the events still queued and detaches.
    fn detach(&mut self) {
        for &h in self.threads.values() {
            // SAFETY: suspending around the context change, as the handle allows.
            unsafe { SuspendThread(h) };
            self.arm(h, false);
            unsafe { ResumeThread(h) };
        }
        // A hit that was already raised must not reach the program after we're gone.
        let mut ev = DEBUG_EVENT::default();
        let (dummy, _) = channel();
        // SAFETY: as in `run`.
        while unsafe { WaitForDebugEvent(&mut ev, 0) } != 0 {
            let status = self.handle(&ev, &dummy);
            let status = if ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT
                && unsafe { ev.u.Exception.ExceptionRecord.ExceptionCode } == EXCEPTION_SINGLE_STEP
            {
                DBG_CONTINUE
            } else {
                status
            };
            unsafe { ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status) };
            if let CREATE_THREAD_DEBUG_EVENT = ev.dwDebugEventCode {
                // `handle` armed it; a thread born now must start clean.
                if let Some(&h) = self.threads.get(&ev.dwThreadId) {
                    unsafe { SuspendThread(h) };
                    self.arm(h, false);
                    unsafe { ResumeThread(h) };
                }
            }
        }
        // SAFETY: we are the debugger of `pid`.
        unsafe { DebugActiveProcessStop(self.pid) };
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    use zidro_core::{MemoryAdapter, WatchKind};

    static mut COUNTER: u64 = 0;

    #[inline(never)]
    fn bump() {
        // SAFETY: only this thread touches COUNTER in the helper.
        unsafe { std::ptr::write_volatile(&raw mut COUNTER, std::ptr::read_volatile(&raw const COUNTER) + 1) };
    }

    /// Run by the tests below in a child process: writes COUNTER in a loop.
    #[test]
    #[ignore]
    fn helper() {
        if std::env::var_os("ZIDRO_WATCH_HELPER").is_none() {
            return;
        }
        println!("addr {:X} code {:X}", &raw const COUNTER as u64, bump as *const () as u64);
        loop {
            bump();
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Starts the helper; returns it, COUNTER's address and `bump`'s.
    // The callers kill and wait for it.
    #[allow(clippy::zombie_processes)]
    fn spawn_helper() -> (std::process::Child, u64, u64) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "debug::tests::helper", "--nocapture", "--test-threads=1"])
            .env("ZIDRO_WATCH_HELPER", "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        loop {
            let mut line = String::new();
            assert!(out.read_line(&mut line).unwrap() > 0, "helper ended");
            // libtest prints "test … ... " without a newline before the output.
            if let Some(rest) = line.trim().split("addr ").nth(1) {
                let mut words = rest.split(" code ");
                let mut hex = || u64::from_str_radix(words.next().unwrap().trim(), 16).unwrap();
                let (addr, code) = (hex(), hex());
                return (child, addr, code);
            }
        }
    }

    fn counter(p: &dyn zidro_core::ProcessHandle, addr: u64) -> u64 {
        let mut b = [0u8; 8];
        p.read_exact(addr, &mut b).unwrap();
        u64::from_le_bytes(b)
    }

    #[test]
    fn breaks_on_code() {
        let (mut child, addr, code) = spawn_helper();
        let p = crate::WinApi::new().open(child.id()).unwrap();
        let mut w = p.breakpoints(&[code], false).expect("breakpoint");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let hits = w.take_hits();
        drop(w);
        assert!(hits.len() >= 5, "only {} hits", hits.len());
        assert!(hits.iter().all(|h| h.registers.rip == code), "stops before the instruction");

        // Holding: the process stops until resumed.
        let mut w = p.breakpoints(&[code], true).expect("breakpoint");
        let start = std::time::Instant::now();
        while w.paused().is_none() {
            assert!(start.elapsed().as_secs() < 5, "never paused");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(w.paused().unwrap().registers.rip, code);
        let held = counter(&*p, addr);
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(counter(&*p, addr), held, "held at the breakpoint");
        w.resume();
        std::thread::sleep(std::time::Duration::from_millis(50));
        drop(w);
        let before = counter(&*p, addr);
        assert!(before > held, "ran on after resume");
        std::thread::sleep(std::time::Duration::from_millis(100));
        let after = counter(&*p, addr);
        let _ = child.kill();
        let _ = child.wait();
        assert_ne!(before, after, "still running after the breakpoints");
    }

    #[test]
    fn finds_writes() {
        let (mut child, addr, _) = spawn_helper();
        let p = crate::WinApi::new().open(child.id()).unwrap();
        let main = p.modules().unwrap().remove(0);
        let mut w = p.watch(addr, 8, WatchKind::Write).expect("watch");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let hits = w.take_hits();
        drop(w);
        let mut before = [0u8; 8];
        p.read_exact(addr, &mut before).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let mut after = [0u8; 8];
        p.read_exact(addr, &mut after).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert!(hits.len() >= 5, "only {} hits", hits.len());
        let rip = hits[0].registers.rip;
        assert!(hits.iter().all(|h| h.registers.rip == rip), "one writing instruction");
        assert!(main.contains(rip));
        assert_ne!(before, after, "still running after the watch");
    }

    #[test]
    fn debugger_steps_and_runs_to_the_return() {
        use zidro_core::debug::{BreakKind, Breakpoint, StopReason};
        let wait_stop = |d: &dyn zidro_core::debug::Debugger| {
            let start = std::time::Instant::now();
            loop {
                if let Some(s) = d.stopped() {
                    return s;
                }
                assert!(start.elapsed().as_secs() < 5, "never stopped");
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        };
        for kind in [BreakKind::Software, BreakKind::Hardware] {
            let (mut child, addr, code) = spawn_helper();
            let p = crate::WinApi::new().open(child.id()).unwrap();
            let mut original = [0u8; 16];
            p.read_exact(code, &mut original).unwrap();
            let bp = |pause| Breakpoint { addr: code, kind, condition: None, pause };
            let mut d = p.debug(vec![bp(false)]).expect("debugger");
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(d.take_hits().len() >= 5, "{kind:?}: counts");

            d.set_breakpoints(vec![bp(true)]).unwrap();
            let s = wait_stop(&*d);
            assert_eq!((s.registers.rip, s.reason), (code, StopReason::Breakpoint(code)), "{kind:?}");
            let ret = p.read_pointer(s.registers.rsp).unwrap();
            let held = counter(&*p, addr);
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert_eq!(counter(&*p, addr), held, "held");
            d.step();
            let s2 = wait_stop(&*d);
            assert_eq!(s2.reason, StopReason::Step);
            assert!(s2.registers.rip > code && s2.registers.rip < code + 16, "{kind:?}: one instruction on");
            d.run_to(ret, s.registers.rsp + 8);
            let s3 = wait_stop(&*d);
            assert_eq!((s3.registers.rip, s3.reason), (ret, StopReason::Arrived), "{kind:?}");
            drop(d);

            let mut after = [0u8; 16];
            p.read_exact(code, &mut after).unwrap();
            assert_eq!(after, original, "code restored");
            let before = counter(&*p, addr);
            std::thread::sleep(std::time::Duration::from_millis(100));
            let running = counter(&*p, addr) != before;
            let _ = child.kill();
            let _ = child.wait();
            assert!(running, "{kind:?}: still running after the debugger");
        }
    }
}

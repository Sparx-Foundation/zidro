//! Hardware breakpoints with ptrace.
//!
//! A thread of our own attaches to every thread of the target with
//! `PTRACE_SEIZE`, sets debug registers 0 to 3 and DR7 through
//! `PTRACE_POKEUSER`, and from then on records every SIGTRAP that DR6 says
//! came from one of them. The kernel sets the resume flag after a
//! breakpoint on code, so the instruction runs when the thread continues.
//! Holding at a hit holds only the thread that hit. New
//! threads are followed through `PTRACE_O_TRACECLONE`. All ptrace calls for
//! a tracee must come from the thread that attached, hence the thread.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use libc::{c_long, c_void, pid_t};
use zidro_core::{Error, Registers, Result, Watch, WatchHit, WatchSlot, dr7_slot};

/// `offsetof(struct user, u_debugreg)` on x86_64.
const DEBUGREG: usize = 848;

pub(crate) fn dr(n: usize) -> *mut c_void {
    (DEBUGREG + n * 8) as *mut c_void
}

pub struct PtraceWatch {
    stop: Arc<AtomicBool>,
    hits: Receiver<WatchHit>,
    error: Arc<Mutex<Option<String>>>,
    /// The hit a thread is held at.
    paused: Arc<Mutex<Option<WatchHit>>>,
    thread: Option<JoinHandle<()>>,
}

impl PtraceWatch {
    pub fn start(pid: u32, slots: Vec<WatchSlot>, pause: bool) -> Result<PtraceWatch> {
        let stop = Arc::new(AtomicBool::new(false));
        let error = Arc::new(Mutex::new(None));
        let paused = Arc::new(Mutex::new(None));
        let (tx, hits) = channel();
        let (ready_tx, ready) = channel();
        let (s, e, p) = (stop.clone(), error.clone(), paused.clone());
        let thread = std::thread::Builder::new()
            .name("zidro-watch".into())
            .spawn(move || {
                let mut t = Tracer { pid: pid as pid_t, slots, pause, paused: p, held: None, threads: HashMap::new() };
                match t.attach() {
                    Ok(()) => {
                        let _ = ready_tx.send(Ok(()));
                        if let Err(msg) = t.run(&s, &tx) {
                            *e.lock().unwrap() = Some(msg);
                        }
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                    }
                }
                t.detach_all();
            })
            .map_err(|e| Error::Other(e.to_string()))?;
        match ready.recv() {
            Ok(Ok(())) => Ok(PtraceWatch { stop, hits, error, paused, thread: Some(thread) }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => Err(Error::Other("the debugger thread ended unexpectedly".into())),
        }
    }
}

impl Watch for PtraceWatch {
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

impl Drop for PtraceWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Seized, but its first stop hasn't arrived, so the registers aren't set yet.
    Pending,
    Armed,
}

struct Tracer {
    pid: pid_t,
    slots: Vec<WatchSlot>,
    /// Hold a thread at each hit until `paused` is cleared.
    pause: bool,
    paused: Arc<Mutex<Option<WatchHit>>>,
    /// The thread being held.
    held: Option<pid_t>,
    threads: HashMap<pid_t, State>,
}

pub(crate) fn ptrace(req: libc::c_uint, tid: pid_t, addr: *mut c_void, data: *mut c_void) -> c_long {
    // SAFETY: the requests used here take plain values or point at our own memory.
    unsafe { libc::ptrace(req, tid, addr, data) }
}

pub(crate) fn last_error() -> String {
    std::io::Error::last_os_error().to_string()
}

impl Tracer {
    /// Seizes all threads, repeating until no new ones turn up.
    fn attach(&mut self) -> Result<()> {
        loop {
            let tids: Vec<pid_t> = std::fs::read_dir(format!("/proc/{}/task", self.pid))
                .map_err(|_| Error::ProcessNotFound { pid: self.pid as u32 })?
                .flatten()
                .filter_map(|e| e.file_name().to_str()?.parse().ok())
                .filter(|t| !self.threads.contains_key(t))
                .collect();
            if tids.is_empty() {
                return Ok(());
            }
            for tid in tids {
                let opts = libc::PTRACE_O_TRACECLONE as usize as *mut c_void;
                if ptrace(libc::PTRACE_SEIZE, tid, std::ptr::null_mut(), opts) != 0 {
                    // A thread that just exited is fine; anything else is a rights problem.
                    if std::path::Path::new(&format!("/proc/{}/task/{tid}", self.pid)).exists() {
                        let msg = last_error();
                        self.detach_all();
                        return Err(Error::AccessDenied(format!(
                            "cannot debug process {}: {msg} (needs ptrace rights)",
                            self.pid
                        )));
                    }
                    continue;
                }
                ptrace(libc::PTRACE_INTERRUPT, tid, std::ptr::null_mut(), std::ptr::null_mut());
                self.threads.insert(tid, State::Pending);
            }
        }
    }

    fn arm(&self, tid: pid_t, on: bool) -> bool {
        ptrace(libc::PTRACE_POKEUSER, tid, dr(7), std::ptr::null_mut());
        let mut dr7 = 0;
        let mut ok = true;
        for (i, s) in self.slots.iter().enumerate() {
            let addr = if on { s.addr } else { 0 };
            ok &= ptrace(libc::PTRACE_POKEUSER, tid, dr(i), addr as *mut c_void) == 0;
            dr7 |= dr7_slot(i, s.len, s.kind);
        }
        if on { ok && ptrace(libc::PTRACE_POKEUSER, tid, dr(7), dr7 as *mut c_void) == 0 } else { ok }
    }

    /// DR6 bits of our slots.
    fn dr6_mask(&self) -> u64 {
        (1 << self.slots.len()) - 1
    }

    /// Lets the held thread go once the user resumed (or we're stopping).
    fn release(&mut self, force: bool) {
        if let Some(tid) = self.held
            && (force || self.paused.lock().unwrap().is_none())
        {
            *self.paused.lock().unwrap() = None;
            self.held = None;
            Self::cont(tid, 0);
        }
    }

    fn cont(tid: pid_t, sig: i32) {
        ptrace(libc::PTRACE_CONT, tid, std::ptr::null_mut(), sig as usize as *mut c_void);
    }

    fn run(&mut self, stop: &AtomicBool, hits: &Sender<WatchHit>) -> std::result::Result<(), String> {
        while !stop.load(Ordering::Relaxed) {
            self.release(false);
            if self.threads.is_empty() {
                return Err("the process exited".into());
            }
            let mut idle = true;
            let tids: Vec<pid_t> = self.threads.keys().copied().collect();
            for tid in tids {
                let mut status = 0;
                // SAFETY: `status` is a valid out pointer.
                let r = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
                if r == 0 {
                    continue;
                }
                idle = false;
                if r < 0 || libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    self.threads.remove(&tid);
                    continue;
                }
                if libc::WIFSTOPPED(status) {
                    self.stopped(tid, status, hits);
                }
            }
            if idle {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        Ok(())
    }

    fn stopped(&mut self, tid: pid_t, status: i32, hits: &Sender<WatchHit>) {
        let sig = libc::WSTOPSIG(status);
        let event = status >> 16;
        if event == libc::PTRACE_EVENT_CLONE {
            let mut new: libc::c_ulong = 0;
            ptrace(libc::PTRACE_GETEVENTMSG, tid, std::ptr::null_mut(), (&mut new as *mut libc::c_ulong).cast());
            self.threads.entry(new as pid_t).or_insert(State::Pending);
            return Self::cont(tid, 0);
        }
        if self.threads.get(&tid) == Some(&State::Pending) {
            self.arm(tid, true);
            self.threads.insert(tid, State::Armed);
            // The first stop is our interrupt or the new thread's start.
            let pass = if event == libc::PTRACE_EVENT_STOP { 0 } else { sig };
            return Self::cont(tid, pass);
        }
        if event == libc::PTRACE_EVENT_STOP {
            // A group stop (SIGSTOP and friends): let it go on.
            return Self::cont(tid, 0);
        }
        if sig == libc::SIGTRAP {
            let dr6 = ptrace(libc::PTRACE_PEEKUSER, tid, dr(6), std::ptr::null_mut()) as u64;
            if dr6 & self.dr6_mask() != 0 {
                let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
                ptrace(
                    libc::PTRACE_GETREGS,
                    tid,
                    std::ptr::null_mut(),
                    (&mut regs as *mut libc::user_regs_struct).cast(),
                );
                let hit = WatchHit { thread: tid as u32, registers: registers(&regs) };
                let _ = hits.send(hit);
                ptrace(libc::PTRACE_POKEUSER, tid, dr(6), std::ptr::null_mut());
                if self.pause && self.held.is_none() {
                    // Left stopped until `release`.
                    *self.paused.lock().unwrap() = Some(hit);
                    self.held = Some(tid);
                    return;
                }
                return Self::cont(tid, 0);
            }
        }
        // Not ours: deliver the signal as if we weren't there.
        Self::cont(tid, sig);
    }

    /// Stops every thread, clears its debug registers and lets it go.
    fn detach_all(&mut self) {
        self.release(true);
        for tid in std::mem::take(&mut self.threads).into_keys() {
            ptrace(libc::PTRACE_INTERRUPT, tid, std::ptr::null_mut(), std::ptr::null_mut());
            let mut pass = 0;
            loop {
                let mut status = 0;
                // SAFETY: `status` is a valid out pointer.
                let r = unsafe { libc::waitpid(tid, &mut status, libc::__WALL) };
                if r < 0 || libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    break;
                }
                let (sig, event) = (libc::WSTOPSIG(status), status >> 16);
                if event == libc::PTRACE_EVENT_STOP {
                    self.arm(tid, false);
                    ptrace(libc::PTRACE_DETACH, tid, std::ptr::null_mut(), pass as usize as *mut c_void);
                    break;
                }
                // A signal that arrived before our interrupt: keep it for the detach,
                // unless it is a trap from our own breakpoint.
                let ours = sig == libc::SIGTRAP
                    && ptrace(libc::PTRACE_PEEKUSER, tid, dr(6), std::ptr::null_mut()) as u64 & self.dr6_mask() != 0;
                if !ours && event == 0 {
                    pass = sig;
                }
                Self::cont(tid, 0);
            }
        }
    }
}

pub(crate) fn registers(r: &libc::user_regs_struct) -> Registers {
    Registers {
        rax: r.rax,
        rbx: r.rbx,
        rcx: r.rcx,
        rdx: r.rdx,
        rsi: r.rsi,
        rdi: r.rdi,
        rbp: r.rbp,
        rsp: r.rsp,
        r8: r.r8,
        r9: r.r9,
        r10: r.r10,
        r11: r.r11,
        r12: r.r12,
        r13: r.r13,
        r14: r.r14,
        r15: r.r15,
        rip: r.rip,
        // Without the resume flag the kernel sets after a breakpoint on code.
        rflags: r.eflags & !0x1_0000,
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
        let p = crate::Linux::new().open(child.id()).unwrap();
        let mut w = p.breakpoints(&[code], false).expect("breakpoint");
        std::thread::sleep(std::time::Duration::from_millis(300));
        let hits = w.take_hits();
        drop(w);
        assert!(hits.len() >= 5, "only {} hits", hits.len());
        assert!(hits.iter().all(|h| h.registers.rip == code), "stops before the instruction");

        // Holding: the only writing thread stops until resumed.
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
        std::thread::sleep(std::time::Duration::from_millis(30));
        drop(w);
        let before = counter(&*p, addr);
        assert!(before > held, "ran on after resume");
        std::thread::sleep(std::time::Duration::from_millis(50));
        let after = counter(&*p, addr);
        let _ = child.kill();
        let _ = child.wait();
        assert_ne!(before, after, "still running after the breakpoints");
    }

    #[test]
    fn finds_writes() {
        let (mut child, addr, _) = spawn_helper();
        let p = crate::Linux::new().open(child.id()).unwrap();
        let mut w = p.watch(addr, 8, WatchKind::Write).expect("watch");
        std::thread::sleep(std::time::Duration::from_millis(300));
        let hits = w.take_hits();
        drop(w);
        // The helper keeps running after the watch is gone.
        let mut before = [0u8; 8];
        p.read_exact(addr, &mut before).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut after = [0u8; 8];
        p.read_exact(addr, &mut after).unwrap();
        let main = p.modules().unwrap().remove(0);
        let _ = child.kill();
        let _ = child.wait();
        assert!(hits.len() >= 5, "only {} hits", hits.len());
        let rip = hits[0].registers.rip;
        assert!(hits.iter().all(|h| h.registers.rip == rip), "one writing instruction");
        assert!(main.contains(rip));
        assert_ne!(before, after, "still running after the watch");
    }

    fn wait_stop(d: &dyn zidro_core::debug::Debugger) -> zidro_core::debug::Stop {
        let start = std::time::Instant::now();
        loop {
            if let Some(s) = d.stopped() {
                return s;
            }
            assert!(start.elapsed().as_secs() < 5, "never stopped");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    #[test]
    fn debugger_steps_and_runs_to_the_return() {
        use zidro_core::debug::{BreakKind, Breakpoint, StopReason};
        for kind in [BreakKind::Software, BreakKind::Hardware] {
            let (mut child, addr, code) = spawn_helper();
            let p = crate::Linux::new().open(child.id()).unwrap();
            let mut original = [0u8; 16];
            p.read_exact(code, &mut original).unwrap();

            // Counting, with a condition that never holds and one that always does.
            let cond = |c: &str| Some(zidro_core::condition::Condition::parse(c).unwrap());
            let bp = |condition, pause| Breakpoint { addr: code, kind, condition, pause };
            let mut d = p.debug(vec![bp(cond("rip != rip"), false)]).expect("debugger");
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(d.take_hits().is_empty(), "{kind:?}: the condition filters");
            d.set_breakpoints(vec![bp(cond("rip == rip"), false)]).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(200));
            let hits = d.take_hits();
            assert!(hits.len() >= 5, "{kind:?}: only {} hits", hits.len());
            assert!(hits.iter().all(|h| h.registers.rip == code));

            // Holding, then a step and a register change.
            d.set_breakpoints(vec![bp(None, true)]).unwrap();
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
            let mut r = s2.registers;
            r.r15 = 0x1234_5678;
            d.set_registers(r);
            d.step();
            let s3 = wait_stop(&*d);
            assert_eq!(s3.registers.r15, 0x1234_5678, "registers changed");
            assert!(s3.registers.rip > s2.registers.rip);

            // Step out: to the return address, with the frame gone.
            d.run_to(ret, s.registers.rsp + 8);
            let s4 = wait_stop(&*d);
            assert_eq!((s4.registers.rip, s4.reason), (ret, StopReason::Arrived), "{kind:?}");
            assert_eq!(s4.registers.rsp, s.registers.rsp + 8);
            if kind == BreakKind::Software {
                assert_eq!(d.originals().len(), 1);
            }
            drop(d);

            let mut after = [0u8; 16];
            p.read_exact(code, &mut after).unwrap();
            assert_eq!(after, original, "code restored");
            let before = counter(&*p, addr);
            std::thread::sleep(std::time::Duration::from_millis(50));
            let running = counter(&*p, addr) != before;
            let _ = child.kill();
            let _ = child.wait();
            assert!(running, "{kind:?}: still running after the debugger");
        }
    }

    #[test]
    fn lists_threads() {
        let (mut child, _, _) = spawn_helper();
        let p = crate::Linux::new().open(child.id()).unwrap();
        let threads = p.threads().unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert!(threads.iter().any(|t| t.id == child.id()));
        assert!(threads.iter().all(|t| t.name.is_some()));
    }
}

//! An interactive debugger on top of a small OS backend.
//!
//! The backend ([`Backend`]) only knows how to wait for traps, read and write
//! registers and memory, set the hardware debug registers and continue a
//! thread, either running or for one instruction. Everything else lives here,
//! once for every OS:
//!
//! - Software breakpoints: an `int3` (0xCC) replaces the first byte of the
//!   instruction. On a hit the original byte goes back, the thread steps over
//!   the instruction, and the `int3` returns. Any number of them can be set.
//! - Hardware breakpoints: debug registers 0 to 3, so at most four, but they
//!   leave the code untouched.
//! - Conditions: a hit whose [`Condition`] is false is skipped silently.
//! - Holding: a breakpoint with `pause` stops the thread that hit until the
//!   user resumes, steps, or runs to an address.
//! - Steps: one instruction with the trap flag, and "run to" an address in
//!   the held thread once its stack is no deeper than a given `rsp`, which is
//!   how step over and step out work (see the app for how they pick the address).
//!
//! The engine runs on a thread of its own, because some OS debugging APIs
//! (ptrace, the Win32 debug loop) only work from the thread that attached.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::condition::Condition;
use crate::{Error, MAX_BREAKPOINTS, Registers, Result, WatchHit, WatchKind, WatchSlot};

/// EFLAGS bits the engine uses.
pub const TRAP_FLAG: u64 = 0x100;
pub const RESUME_FLAG: u64 = 0x1_0000;
/// DR6: the breakpoint conditions of registers 0 to 3, and "single step".
pub const DR6_HITS: u64 = 0xF;
pub const DR6_STEP: u64 = 0x4000;

const INT3: u8 = 0xCC;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BreakKind {
    /// A debug register: invisible to the program, at most four.
    Hardware,
    /// An `int3` written over the instruction: as many as you like.
    Software,
}

/// A breakpoint on code, as the user set it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Breakpoint {
    pub addr: u64,
    pub kind: BreakKind,
    /// Only hits where this holds count.
    pub condition: Option<Condition>,
    /// Hold the thread at a hit instead of just counting it.
    pub pause: bool,
}

/// Why a thread is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// It reached the breakpoint at this address.
    Breakpoint(u64),
    /// It ran one instruction.
    Step,
    /// It reached the address of [`Debugger::run_to`].
    Arrived,
}

/// The thread the debugger holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop {
    pub thread: u32,
    pub registers: Registers,
    pub reason: StopReason,
}

/// A running debugger. Dropping it removes all breakpoints, lets a held thread go and detaches.
pub trait Debugger: Send {
    /// Replaces the breakpoints. At most [`MAX_BREAKPOINTS`] can be hardware ones.
    fn set_breakpoints(&mut self, list: Vec<Breakpoint>) -> Result<()>;
    /// Hits since the last call whose condition held; `registers.rip` is the breakpoint.
    fn take_hits(&mut self) -> Vec<WatchHit>;
    /// The thread that is held, if one is.
    fn stopped(&self) -> Option<Stop>;
    /// Lets the held thread run on.
    fn resume(&mut self);
    /// Runs one instruction of the held thread and holds it again.
    fn step(&mut self);
    /// Lets the held thread run until it reaches `addr` with `rsp >= min_rsp`,
    /// then holds it again. Other threads pass `addr` undisturbed.
    fn run_to(&mut self, addr: u64, min_rsp: u64);
    /// Changes the registers of the held thread.
    fn set_registers(&mut self, registers: Registers);
    /// The original bytes under the `int3`s it wrote, to show code as it was.
    fn originals(&self) -> Vec<(u64, u8)>;
    /// Set when the debugger stopped by itself, e.g. because the process exited.
    fn error(&self) -> Option<String>;
}

/// What a backend reports. Everything else (new threads, other signals and
/// exceptions) it handles itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A debug exception: a hardware breakpoint or the end of a single step.
    /// `dr6` says which; the backend has cleared it in the thread.
    Trap { thread: u32, dr6: u64 },
    /// An `int3` at `addr` ran. Where `rip` points now differs between OSes;
    /// the engine sets it.
    Int3 { thread: u32, addr: u64 },
    /// The process is gone.
    Exited,
}

/// How a stopped thread continues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resume {
    Run,
    /// One instruction, then a [`Event::Trap`] with [`DR6_STEP`].
    Step,
    /// The event wasn't ours: deliver it to the program as if no debugger were there.
    Pass,
}

/// The OS part of a debugger. A thread that reported an event stays stopped
/// until [`Backend::resume`].
pub trait Backend {
    fn wait(&mut self, timeout: Duration) -> std::result::Result<Option<Event>, String>;
    fn registers(&mut self, thread: u32) -> Option<Registers>;
    fn set_registers(&mut self, thread: u32, registers: &Registers) -> bool;
    /// Sets the code breakpoints of every thread, now and for threads still to come.
    fn set_hardware(&mut self, slots: [Option<u64>; MAX_BREAKPOINTS]);
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> usize;
    /// Writes code, ignoring page protection, and flushes the instruction cache.
    fn write_code(&mut self, addr: u64, data: &[u8]) -> bool;
    fn resume(&mut self, thread: u32, how: Resume);
    /// Clears the hardware breakpoints, lets every thread go and detaches.
    fn detach(&mut self);
}

/// The slots a breakpoint list needs, checked.
pub fn hardware_slots(list: &[Breakpoint]) -> Result<[Option<u64>; MAX_BREAKPOINTS]> {
    let mut slots = [None; MAX_BREAKPOINTS];
    let hw: Vec<u64> = list.iter().filter(|b| b.kind == BreakKind::Hardware).map(|b| b.addr).collect();
    if hw.len() > MAX_BREAKPOINTS {
        return Err(Error::Other(format!("at most {MAX_BREAKPOINTS} hardware breakpoints, not {}", hw.len())));
    }
    for (slot, addr) in slots.iter_mut().zip(hw) {
        *slot = Some(addr);
    }
    Ok(slots)
}

/// The watch slots of hardware code breakpoints, for backends that arm debug registers.
pub fn code_slots(slots: &[Option<u64>; MAX_BREAKPOINTS]) -> Vec<Option<WatchSlot>> {
    slots.iter().map(|s| s.map(|addr| WatchSlot { addr, len: 1, kind: WatchKind::Execute })).collect()
}

enum Command {
    Set(Vec<Breakpoint>),
    Resume,
    Step,
    RunTo(u64, u64),
    Registers(Registers),
}

#[derive(Default)]
struct Shared {
    stopped: Option<Stop>,
    error: Option<String>,
    originals: Vec<(u64, u8)>,
}

/// Starts a debugger. `make` attaches and runs on the debugger's own thread.
pub fn spawn<B, F>(make: F, list: Vec<Breakpoint>) -> Result<Box<dyn Debugger>>
where
    B: Backend,
    F: FnOnce() -> Result<B> + Send + 'static,
{
    let slots = hardware_slots(&list)?;
    let stop = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(Mutex::new(Shared::default()));
    let (commands, rx) = channel();
    let (hit_tx, hits) = channel();
    let (ready_tx, ready) = channel();
    let (s, sh) = (stop.clone(), shared.clone());
    let thread = std::thread::Builder::new()
        .name("zidro-debugger".into())
        .spawn(move || {
            let backend = match make() {
                Ok(b) => b,
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            let mut e = Engine::new(backend, sh.clone(), hit_tx);
            e.set(list, slots);
            let _ = ready_tx.send(Ok(()));
            if let Err(msg) = e.run(&s, &rx) {
                sh.lock().unwrap().error = Some(msg);
            }
            e.shutdown();
        })
        .map_err(|e| Error::Other(e.to_string()))?;
    match ready.recv() {
        Ok(Ok(())) => Ok(Box::new(Handle { stop, shared, commands, hits, thread: Some(thread) })),
        Ok(Err(e)) => {
            let _ = thread.join();
            Err(e)
        }
        Err(_) => Err(Error::Other("the debugger thread ended unexpectedly".into())),
    }
}

struct Handle {
    stop: Arc<AtomicBool>,
    shared: Arc<Mutex<Shared>>,
    commands: Sender<Command>,
    hits: Receiver<WatchHit>,
    thread: Option<JoinHandle<()>>,
}

impl Handle {
    /// Sends a command for the held thread, and forgets the hold right away
    /// so the UI doesn't show a stale stop until the engine answers.
    fn release(&mut self, c: Command) {
        let mut s = self.shared.lock().unwrap();
        if s.stopped.take().is_some() {
            let _ = self.commands.send(c);
        }
    }
}

impl Debugger for Handle {
    fn set_breakpoints(&mut self, list: Vec<Breakpoint>) -> Result<()> {
        hardware_slots(&list)?;
        let _ = self.commands.send(Command::Set(list));
        Ok(())
    }
    fn take_hits(&mut self) -> Vec<WatchHit> {
        self.hits.try_iter().collect()
    }
    fn stopped(&self) -> Option<Stop> {
        self.shared.lock().unwrap().stopped
    }
    fn resume(&mut self) {
        self.release(Command::Resume);
    }
    fn step(&mut self) {
        self.release(Command::Step);
    }
    fn run_to(&mut self, addr: u64, min_rsp: u64) {
        self.release(Command::RunTo(addr, min_rsp));
    }
    fn set_registers(&mut self, registers: Registers) {
        let mut s = self.shared.lock().unwrap();
        if let Some(stop) = &mut s.stopped {
            stop.registers = registers;
            let _ = self.commands.send(Command::Registers(registers));
        }
    }
    fn originals(&self) -> Vec<(u64, u8)> {
        self.shared.lock().unwrap().originals.clone()
    }
    fn error(&self) -> Option<String> {
        self.shared.lock().unwrap().error.clone()
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A thread that runs one instruction for the engine.
#[derive(Clone, Copy, Debug)]
struct Stepping {
    /// Put the `int3` back here afterwards.
    reinsert: Option<u64>,
    /// Hold the thread afterwards (a user's step).
    hold: bool,
}

/// Where [`Debugger::run_to`] waits.
#[derive(Clone, Copy, Debug)]
struct Target {
    addr: u64,
    thread: u32,
    min_rsp: u64,
}

pub struct Engine<B: Backend> {
    b: B,
    shared: Arc<Mutex<Shared>>,
    hits: Sender<WatchHit>,
    list: Vec<Breakpoint>,
    hardware: [Option<u64>; MAX_BREAKPOINTS],
    /// Original bytes under our `int3`s.
    int3: HashMap<u64, u8>,
    target: Option<Target>,
    stepping: HashMap<u32, Stepping>,
    held: Option<u32>,
    /// Addresses that had an `int3` once.
    removed: HashSet<u64>,
}

impl<B: Backend> Engine<B> {
    fn new(b: B, shared: Arc<Mutex<Shared>>, hits: Sender<WatchHit>) -> Self {
        Engine {
            b,
            shared,
            hits,
            list: Vec::new(),
            hardware: [None; MAX_BREAKPOINTS],
            int3: HashMap::new(),
            target: None,
            stepping: HashMap::new(),
            held: None,
            removed: HashSet::new(),
        }
    }

    fn run(&mut self, stop: &AtomicBool, commands: &Receiver<Command>) -> std::result::Result<(), String> {
        while !stop.load(Ordering::Relaxed) {
            while let Ok(c) = commands.try_recv() {
                self.command(c);
            }
            match self.b.wait(Duration::from_millis(10))? {
                Some(Event::Exited) => return Err("the process exited".into()),
                Some(ev) => self.event(ev),
                None => {}
            }
        }
        Ok(())
    }

    fn command(&mut self, c: Command) {
        match c {
            Command::Set(list) => {
                if let Ok(slots) = hardware_slots(&list) {
                    self.set(list, slots);
                }
            }
            Command::Registers(r) => {
                if let Some(t) = self.held {
                    self.b.set_registers(t, &r);
                }
            }
            Command::Resume => {
                if let Some(t) = self.held.take() {
                    self.continue_thread(t, false);
                }
            }
            Command::Step => {
                if let Some(t) = self.held.take() {
                    self.continue_thread(t, true);
                }
            }
            Command::RunTo(addr, min_rsp) => {
                if let Some(t) = self.held.take() {
                    self.target = Some(Target { addr, thread: t, min_rsp });
                    self.sync_int3();
                    self.continue_thread(t, false);
                }
            }
        }
    }

    fn set(&mut self, list: Vec<Breakpoint>, slots: [Option<u64>; MAX_BREAKPOINTS]) {
        self.list = list;
        if slots != self.hardware {
            self.hardware = slots;
            self.b.set_hardware(slots);
        }
        self.sync_int3();
    }

    /// Writes and removes `int3`s to match the breakpoints and the run-to target.
    fn sync_int3(&mut self) {
        let mut want: Vec<u64> = self.list.iter().filter(|b| b.kind == BreakKind::Software).map(|b| b.addr).collect();
        want.extend(self.target.map(|t| t.addr));
        let gone: Vec<u64> = self.int3.keys().copied().filter(|a| !want.contains(a)).collect();
        for addr in gone {
            let orig = self.int3.remove(&addr).expect("listed");
            self.removed.insert(addr);
            // A thread stepping over it has the original byte in place already.
            if !self.stepping.values().any(|s| s.reinsert == Some(addr)) {
                self.b.write_code(addr, &[orig]);
            }
        }
        for addr in want {
            if self.int3.contains_key(&addr) {
                continue;
            }
            self.removed.remove(&addr);
            let mut orig = [0u8];
            if self.b.read(addr, &mut orig) == 1 && self.b.write_code(addr, &[INT3]) {
                self.int3.insert(addr, orig[0]);
            }
        }
        self.publish_originals();
    }

    fn publish_originals(&self) {
        let mut v: Vec<(u64, u8)> = self.int3.iter().map(|(&a, &b)| (a, b)).collect();
        v.sort_unstable();
        self.shared.lock().unwrap().originals = v;
    }

    /// Continues a stopped thread from where it is, stepping over an `int3` there.
    fn continue_thread(&mut self, thread: u32, hold_after: bool) {
        let Some(mut regs) = self.b.registers(thread) else {
            return self.b.resume(thread, Resume::Run);
        };
        let rip = regs.rip;
        // A hardware breakpoint right here would fire again before the instruction runs.
        if self.hardware.contains(&Some(rip)) {
            regs.rflags |= RESUME_FLAG;
            self.b.set_registers(thread, &regs);
        }
        if let Some(&orig) = self.int3.get(&rip) {
            self.b.write_code(rip, &[orig]);
            self.stepping.insert(thread, Stepping { reinsert: Some(rip), hold: hold_after });
            return self.b.resume(thread, Resume::Step);
        }
        if hold_after {
            self.stepping.insert(thread, Stepping { reinsert: None, hold: true });
            return self.b.resume(thread, Resume::Step);
        }
        self.b.resume(thread, Resume::Run);
    }

    fn hold(&mut self, thread: u32, registers: Registers, reason: StopReason) {
        self.held = Some(thread);
        self.shared.lock().unwrap().stopped = Some(Stop { thread, registers, reason });
    }

    fn event(&mut self, ev: Event) {
        match ev {
            Event::Exited => {}
            Event::Trap { thread, dr6 } => {
                if let Some(s) = self.stepping.remove(&thread)
                    && (dr6 & DR6_STEP != 0 || dr6 & DR6_HITS == 0)
                {
                    if let Some(addr) = s.reinsert
                        && self.int3.contains_key(&addr)
                    {
                        self.b.write_code(addr, &[INT3]);
                    }
                    if s.hold
                        && let Some(r) = self.b.registers(thread)
                    {
                        return self.hold(thread, r, StopReason::Step);
                    }
                    return self.b.resume(thread, Resume::Run);
                }
                let slot = (0..MAX_BREAKPOINTS).find(|&i| dr6 & (1 << i) != 0);
                match slot.map(|i| self.hardware[i]) {
                    Some(Some(addr)) => self.hit(thread, addr),
                    // A slot we just cleared, raised before it was gone.
                    Some(None) => self.b.resume(thread, Resume::Run),
                    None => self.b.resume(thread, Resume::Pass),
                }
            }
            Event::Int3 { thread, addr } => {
                if !self.int3.contains_key(&addr) {
                    if !self.removed.contains(&addr) {
                        return self.b.resume(thread, Resume::Pass);
                    }
                    // Ran into an `int3` just before it was removed: run the real instruction.
                    if let Some(mut regs) = self.b.registers(thread) {
                        regs.rip = addr;
                        self.b.set_registers(thread, &regs);
                    }
                    return self.b.resume(thread, Resume::Run);
                }
                let Some(mut regs) = self.b.registers(thread) else {
                    return self.b.resume(thread, Resume::Run);
                };
                regs.rip = addr;
                self.b.set_registers(thread, &regs);
                if let Some(t) = self.target
                    && t.addr == addr
                    && t.thread == thread
                    && regs.rsp >= t.min_rsp
                {
                    self.target = None;
                    self.sync_int3();
                    return self.hold(thread, regs, StopReason::Arrived);
                }
                if self.list.iter().any(|b| b.addr == addr && b.kind == BreakKind::Software) {
                    self.hit(thread, addr);
                } else {
                    // Only the run-to target, for another thread or a deeper call.
                    self.continue_thread(thread, false);
                }
            }
        }
    }

    /// A thread stopped at the breakpoint at `addr`, before the instruction.
    fn hit(&mut self, thread: u32, addr: u64) {
        let Some(mut regs) = self.b.registers(thread) else {
            return self.b.resume(thread, Resume::Run);
        };
        regs.rip = addr;
        regs.rflags &= !RESUME_FLAG;
        let Some(bp) = self.list.iter().find(|b| b.addr == addr).cloned() else {
            return self.continue_thread(thread, false);
        };
        if let Some(c) = &bp.condition {
            let b = std::cell::RefCell::new(&mut self.b);
            if !c.holds(&regs, &|a, buf| b.borrow_mut().read(a, buf) == buf.len()) {
                return self.continue_thread(thread, false);
            }
        }
        let _ = self.hits.send(WatchHit { thread, registers: regs });
        if bp.pause && self.held.is_none() {
            return self.hold(thread, regs, StopReason::Breakpoint(addr));
        }
        self.continue_thread(thread, false);
    }

    /// Removes every trace of the debugger and detaches.
    fn shutdown(&mut self) {
        self.list.clear();
        self.target = None;
        self.sync_int3();
        if self.hardware != [None; MAX_BREAKPOINTS] {
            self.hardware = [None; MAX_BREAKPOINTS];
            self.b.set_hardware(self.hardware);
        }
        if let Some(t) = self.held.take() {
            self.shared.lock().unwrap().stopped = None;
            self.continue_thread(t, false);
        }
        // Threads in the middle of a step must finish it while we're attached,
        // or the trap would reach the program.
        let start = Instant::now();
        while !self.stepping.is_empty() && start.elapsed() < Duration::from_secs(1) {
            match self.b.wait(Duration::from_millis(10)) {
                Ok(Some(Event::Exited)) | Err(_) => break,
                Ok(Some(ev)) => self.event(ev),
                Ok(None) => {}
            }
        }
        self.b.detach();
    }
}

#[cfg(test)]
mod tests;

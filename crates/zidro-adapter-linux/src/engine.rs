//! The ptrace backend of the interactive debugger in `zidro_core::debug`.
//!
//! Like the watch in `debug.rs`, it seizes every thread, follows new ones
//! with `PTRACE_O_TRACECLONE` and sets debug registers through
//! `PTRACE_POKEUSER`. Only the thread that hit stops; the others run on.
//! Changing the hardware breakpoints interrupts each running thread once to
//! set its registers.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};

use libc::{c_void, pid_t};
use zidro_core::debug::{Backend, DR6_HITS, DR6_STEP, Event, RESUME_FLAG, Resume};
use zidro_core::{Error, MAX_BREAKPOINTS, Registers, Result, WatchKind, dr7_slot};

use crate::debug::{dr, last_error, ptrace, registers};

/// `si_code` of a SIGTRAP from `int3`.
const SI_KERNEL: i32 = 0x80;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// Seized or interrupted; its debug registers get set at the next stop.
    Arming,
    Running,
    /// Reported to the engine, which resumes it.
    Stopped,
}

pub struct Ptrace {
    pid: pid_t,
    mem: File,
    threads: HashMap<pid_t, State>,
    slots: [Option<u64>; MAX_BREAKPOINTS],
    stepping: HashSet<pid_t>,
}

impl Ptrace {
    pub fn attach(pid: u32) -> Result<Ptrace> {
        let mem = File::options()
            .read(true)
            .write(true)
            .open(format!("/proc/{pid}/mem"))
            .map_err(|e| Error::AccessDenied(format!("cannot debug process {pid}: {e}")))?;
        let mut p = Ptrace {
            pid: pid as pid_t,
            mem,
            threads: HashMap::new(),
            slots: [None; MAX_BREAKPOINTS],
            stepping: HashSet::new(),
        };
        p.seize_all()?;
        Ok(p)
    }

    /// Seizes all threads, repeating until no new ones turn up.
    fn seize_all(&mut self) -> Result<()> {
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
                    if std::path::Path::new(&format!("/proc/{}/task/{tid}", self.pid)).exists() {
                        let msg = last_error();
                        self.detach();
                        return Err(Error::AccessDenied(format!(
                            "cannot debug process {}: {msg} (needs ptrace rights)",
                            self.pid
                        )));
                    }
                    continue;
                }
                ptrace(libc::PTRACE_INTERRUPT, tid, std::ptr::null_mut(), std::ptr::null_mut());
                self.threads.insert(tid, State::Arming);
            }
        }
    }

    fn arm(&self, tid: pid_t, slots: &[Option<u64>; MAX_BREAKPOINTS]) {
        ptrace(libc::PTRACE_POKEUSER, tid, dr(7), std::ptr::null_mut());
        let mut dr7 = 0;
        for (i, s) in slots.iter().enumerate() {
            ptrace(libc::PTRACE_POKEUSER, tid, dr(i), s.unwrap_or(0) as *mut c_void);
            if s.is_some() {
                dr7 |= dr7_slot(i, 1, WatchKind::Execute);
            }
        }
        if dr7 != 0 {
            ptrace(libc::PTRACE_POKEUSER, tid, dr(7), dr7 as *mut c_void);
        }
    }

    fn cont(tid: pid_t, sig: i32) {
        ptrace(libc::PTRACE_CONT, tid, std::ptr::null_mut(), sig as usize as *mut c_void);
    }

    fn get_regs(tid: pid_t) -> Option<libc::user_regs_struct> {
        // SAFETY: plain data; ptrace fills it.
        let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
        let r =
            ptrace(libc::PTRACE_GETREGS, tid, std::ptr::null_mut(), (&mut regs as *mut libc::user_regs_struct).cast());
        (r == 0).then_some(regs)
    }

    fn si_code(tid: pid_t) -> i32 {
        // SAFETY: plain data; ptrace fills it.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        ptrace(libc::PTRACE_GETSIGINFO, tid, std::ptr::null_mut(), (&mut info as *mut libc::siginfo_t).cast());
        info.si_code
    }

    /// Handles one stop; returns it if the engine needs to see it.
    fn stopped(&mut self, tid: pid_t, status: i32) -> Option<Event> {
        let sig = libc::WSTOPSIG(status);
        let event = status >> 16;
        if event == libc::PTRACE_EVENT_CLONE {
            let mut new: libc::c_ulong = 0;
            ptrace(libc::PTRACE_GETEVENTMSG, tid, std::ptr::null_mut(), (&mut new as *mut libc::c_ulong).cast());
            self.threads.entry(new as pid_t).or_insert(State::Arming);
            Self::cont(tid, 0);
            return None;
        }
        if self.threads.get(&tid) == Some(&State::Arming) {
            self.arm(tid, &self.slots);
            self.threads.insert(tid, State::Running);
            if event == libc::PTRACE_EVENT_STOP {
                Self::cont(tid, 0);
                return None;
            }
        }
        if event == libc::PTRACE_EVENT_STOP {
            Self::cont(tid, 0);
            return None;
        }
        if sig == libc::SIGTRAP {
            let mut dr6 = ptrace(libc::PTRACE_PEEKUSER, tid, dr(6), std::ptr::null_mut()) as u64 & DR6_HITS;
            let code = Self::si_code(tid);
            if self.stepping.remove(&tid) && code != SI_KERNEL {
                dr6 |= DR6_STEP;
            }
            if dr6 != 0 {
                ptrace(libc::PTRACE_POKEUSER, tid, dr(6), std::ptr::null_mut());
                self.threads.insert(tid, State::Stopped);
                return Some(Event::Trap { thread: tid as u32, dr6 });
            }
            if code == SI_KERNEL
                && let Some(r) = Self::get_regs(tid)
            {
                self.threads.insert(tid, State::Stopped);
                return Some(Event::Int3 { thread: tid as u32, addr: r.rip - 1 });
            }
        }
        // Not ours: deliver the signal as if we weren't there.
        Self::cont(tid, sig);
        None
    }
}

impl Backend for Ptrace {
    fn wait(&mut self, timeout: Duration) -> std::result::Result<Option<Event>, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.threads.is_empty() {
                return Ok(Some(Event::Exited));
            }
            let mut idle = true;
            let tids: Vec<pid_t> =
                self.threads.iter().filter(|(_, s)| **s != State::Stopped).map(|(&t, _)| t).collect();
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
                    self.stepping.remove(&tid);
                    continue;
                }
                if libc::WIFSTOPPED(status)
                    && let Some(ev) = self.stopped(tid, status)
                {
                    return Ok(Some(ev));
                }
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            if idle {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    fn registers(&mut self, thread: u32) -> Option<Registers> {
        Self::get_regs(thread as pid_t).map(|r| registers(&r))
    }

    fn set_registers(&mut self, thread: u32, r: &Registers) -> bool {
        let tid = thread as pid_t;
        let Some(mut regs) = Self::get_regs(tid) else { return false };
        regs.rax = r.rax;
        regs.rbx = r.rbx;
        regs.rcx = r.rcx;
        regs.rdx = r.rdx;
        regs.rsi = r.rsi;
        regs.rdi = r.rdi;
        regs.rbp = r.rbp;
        regs.rsp = r.rsp;
        regs.r8 = r.r8;
        regs.r9 = r.r9;
        regs.r10 = r.r10;
        regs.r11 = r.r11;
        regs.r12 = r.r12;
        regs.r13 = r.r13;
        regs.r14 = r.r14;
        regs.r15 = r.r15;
        if regs.rip != r.rip {
            regs.rip = r.rip;
            // A changed rip must not resume into a system call restart.
            regs.orig_rax = u64::MAX;
        }
        // Keep the resume flag the kernel set after a breakpoint on code.
        regs.eflags = r.rflags | (regs.eflags & RESUME_FLAG);
        ptrace(libc::PTRACE_SETREGS, tid, std::ptr::null_mut(), (&mut regs as *mut libc::user_regs_struct).cast()) == 0
    }

    fn set_hardware(&mut self, slots: [Option<u64>; MAX_BREAKPOINTS]) {
        self.slots = slots;
        let tids: Vec<(pid_t, State)> = self.threads.iter().map(|(&t, &s)| (t, s)).collect();
        for (tid, state) in tids {
            match state {
                State::Stopped => self.arm(tid, &slots),
                State::Running => {
                    ptrace(libc::PTRACE_INTERRUPT, tid, std::ptr::null_mut(), std::ptr::null_mut());
                    self.threads.insert(tid, State::Arming);
                }
                State::Arming => {}
            }
        }
    }

    fn read(&mut self, addr: u64, buf: &mut [u8]) -> usize {
        self.mem.read_at(buf, addr).unwrap_or(0)
    }

    fn write_code(&mut self, addr: u64, data: &[u8]) -> bool {
        self.mem.write_at(data, addr).is_ok_and(|n| n == data.len())
    }

    fn resume(&mut self, thread: u32, how: Resume) {
        let tid = thread as pid_t;
        if !self.threads.contains_key(&tid) {
            return;
        }
        self.threads.insert(tid, State::Running);
        match how {
            Resume::Run => Self::cont(tid, 0),
            Resume::Pass => Self::cont(tid, libc::SIGTRAP),
            Resume::Step => {
                self.stepping.insert(tid);
                ptrace(libc::PTRACE_SINGLESTEP, tid, std::ptr::null_mut(), std::ptr::null_mut());
            }
        }
    }

    fn detach(&mut self) {
        let none = [None; MAX_BREAKPOINTS];
        for (tid, state) in std::mem::take(&mut self.threads) {
            if state != State::Stopped {
                ptrace(libc::PTRACE_INTERRUPT, tid, std::ptr::null_mut(), std::ptr::null_mut());
            }
            let mut pass = 0;
            let mut stopped = state == State::Stopped;
            loop {
                if !stopped {
                    let mut status = 0;
                    // SAFETY: `status` is a valid out pointer.
                    let r = unsafe { libc::waitpid(tid, &mut status, libc::__WALL) };
                    if r < 0 || libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                        break;
                    }
                    let (sig, event) = (libc::WSTOPSIG(status), status >> 16);
                    if event != libc::PTRACE_EVENT_STOP {
                        // A signal from before our interrupt. Keep it for the
                        // detach, unless it is a trap of ours: a hardware hit,
                        // or an `int3` the engine already took out again.
                        let mut ours = sig == libc::SIGTRAP
                            && ptrace(libc::PTRACE_PEEKUSER, tid, dr(6), std::ptr::null_mut()) as u64 & DR6_HITS != 0;
                        if sig == libc::SIGTRAP
                            && Self::si_code(tid) == SI_KERNEL
                            && let Some(mut r) = Self::get_regs(tid)
                        {
                            let mut b = [0u8];
                            if self.mem.read_at(&mut b, r.rip - 1).is_ok() && b[0] != 0xCC {
                                r.rip -= 1;
                                ptrace(
                                    libc::PTRACE_SETREGS,
                                    tid,
                                    std::ptr::null_mut(),
                                    (&mut r as *mut libc::user_regs_struct).cast(),
                                );
                                ours = true;
                            }
                        }
                        if !ours && event == 0 {
                            pass = sig;
                        }
                        Self::cont(tid, 0);
                        continue;
                    }
                }
                stopped = false;
                self.arm(tid, &none);
                ptrace(libc::PTRACE_POKEUSER, tid, dr(6), std::ptr::null_mut());
                ptrace(libc::PTRACE_DETACH, tid, std::ptr::null_mut(), pass as usize as *mut c_void);
                break;
            }
        }
    }
}

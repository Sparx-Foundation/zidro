//! The Win32 backend of the interactive debugger in `zidro_core::debug`.
//!
//! Attaches with `DebugActiveProcess` like the watch in `debug.rs`. While a
//! debug event is unanswered Windows keeps every thread of the process
//! suspended, so a held thread holds the whole process, and debug registers
//! can be set in any thread then. Changing them while the process runs
//! suspends each thread around the change.

use std::collections::HashMap;
use std::ffi::c_void;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, EXCEPTION_BREAKPOINT, EXCEPTION_SINGLE_STEP, GetLastError,
    HANDLE,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT_CONTROL_AMD64, CONTEXT_DEBUG_REGISTERS_AMD64, CONTEXT_INTEGER_AMD64, CREATE_PROCESS_DEBUG_EVENT,
    CREATE_THREAD_DEBUG_EVENT, ContinueDebugEvent, DEBUG_EVENT, DebugActiveProcess, DebugActiveProcessStop,
    DebugSetProcessKillOnExit, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT,
    FlushInstructionCache, GetThreadContext, LOAD_DLL_DEBUG_EVENT, ReadProcessMemory, SetThreadContext,
    WriteProcessMemory,
};
use windows_sys::Win32::System::Memory::{PAGE_EXECUTE_READWRITE, VirtualProtectEx};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE, ResumeThread,
    SuspendThread,
};
use zidro_core::debug::{Backend, DR6_HITS, DR6_STEP, Event, Resume, TRAP_FLAG};
use zidro_core::{Error, MAX_BREAKPOINTS, Registers, Result, WatchKind, dr7_slot, dr7_slot_mask};

use crate::debug::Context;

/// The event the process is stopped at, unanswered.
#[derive(Clone, Copy)]
struct Pending {
    thread: u32,
    breakpoint: bool,
}

pub struct Win32 {
    pid: u32,
    process: HANDLE,
    threads: HashMap<u32, HANDLE>,
    slots: [Option<u64>; MAX_BREAKPOINTS],
    pending: Option<Pending>,
    /// Threads running one instruction for the engine.
    stepping: Vec<u32>,
}

impl Win32 {
    pub fn attach(pid: u32) -> Result<Win32> {
        let access = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION;
        // SAFETY: plain calls; failures are reported below.
        let process = unsafe { OpenProcess(access, 0, pid) };
        if process.is_null() {
            return Err(Error::AccessDenied(format!("cannot open process {pid} ({})", unsafe { GetLastError() })));
        }
        if unsafe { DebugActiveProcess(pid) } == 0 {
            let code = unsafe { GetLastError() };
            unsafe { CloseHandle(process) };
            return Err(Error::AccessDenied(format!(
                "cannot debug process {pid} ({code}); is another debugger attached?"
            )));
        }
        unsafe { DebugSetProcessKillOnExit(0) };
        Ok(Win32 {
            pid,
            process,
            threads: HashMap::new(),
            slots: [None; MAX_BREAKPOINTS],
            pending: None,
            stepping: Vec::new(),
        })
    }

    fn context(&self, thread: u32, flags: u32) -> Option<(HANDLE, Context)> {
        let &h = self.threads.get(&thread)?;
        let mut c = Context::new(flags);
        // SAFETY: `c` is an aligned CONTEXT; the handle came from a debug event.
        (unsafe { GetThreadContext(h, &mut c.0) } != 0).then_some((h, c))
    }

    /// Sets the debug registers of a thread that is stopped.
    fn arm(&self, h: HANDLE) {
        let mut c = Context::new(CONTEXT_DEBUG_REGISTERS_AMD64);
        // SAFETY: as in `context`.
        unsafe {
            if GetThreadContext(h, &mut c.0) == 0 {
                return;
            }
            let c = &mut c.0;
            for (i, s) in self.slots.iter().enumerate() {
                let addr = s.unwrap_or(0);
                match i {
                    0 => c.Dr0 = addr,
                    1 => c.Dr1 = addr,
                    2 => c.Dr2 = addr,
                    _ => c.Dr3 = addr,
                }
                c.Dr7 = (c.Dr7 & !dr7_slot_mask(i)) | if s.is_some() { dr7_slot(i, 1, WatchKind::Execute) } else { 0 };
            }
            SetThreadContext(h, c);
        }
    }

    fn answer(&mut self, thread: u32, status: i32) {
        // SAFETY: continuing the event we received.
        unsafe { ContinueDebugEvent(self.pid, thread, status) };
    }

    /// Handles one event; returns it if the engine needs to see it, leaving it unanswered.
    fn handle(&mut self, ev: &DEBUG_EVENT) -> Option<Event> {
        let tid = ev.dwThreadId;
        // SAFETY: each arm reads the union member that matches the event code.
        unsafe {
            match ev.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let info = ev.u.CreateProcessInfo;
                    if !info.hFile.is_null() {
                        CloseHandle(info.hFile);
                    }
                    self.threads.insert(tid, info.hThread);
                    self.arm(info.hThread);
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    let h = ev.u.CreateThread.hThread;
                    self.threads.insert(tid, h);
                    self.arm(h);
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    self.threads.remove(&tid);
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let f = ev.u.LoadDll.hFile;
                    if !f.is_null() {
                        CloseHandle(f);
                    }
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    self.answer(tid, DBG_CONTINUE);
                    return Some(Event::Exited);
                }
                EXCEPTION_DEBUG_EVENT => {
                    let rec = ev.u.Exception.ExceptionRecord;
                    if rec.ExceptionCode == EXCEPTION_BREAKPOINT {
                        self.pending = Some(Pending { thread: tid, breakpoint: true });
                        return Some(Event::Int3 { thread: tid, addr: rec.ExceptionAddress as u64 });
                    }
                    if rec.ExceptionCode == EXCEPTION_SINGLE_STEP
                        && let Some((h, mut c)) =
                            self.context(tid, CONTEXT_DEBUG_REGISTERS_AMD64 | CONTEXT_CONTROL_AMD64)
                    {
                        let mut dr6 = c.0.Dr6 & DR6_HITS;
                        let stepping = self.stepping.contains(&tid);
                        if stepping {
                            self.stepping.retain(|&t| t != tid);
                            dr6 |= DR6_STEP;
                        }
                        if dr6 != 0 {
                            c.0.Dr6 = 0;
                            c.0.EFlags &= !(TRAP_FLAG as u32);
                            SetThreadContext(h, &c.0);
                            self.pending = Some(Pending { thread: tid, breakpoint: false });
                            return Some(Event::Trap { thread: tid, dr6 });
                        }
                    }
                    self.answer(tid, DBG_EXCEPTION_NOT_HANDLED);
                    return None;
                }
                _ => {}
            }
        }
        self.answer(tid, DBG_CONTINUE);
        None
    }
}

impl Backend for Win32 {
    fn wait(&mut self, timeout: Duration) -> std::result::Result<Option<Event>, String> {
        if self.pending.is_some() {
            // The process is held; nothing can happen.
            std::thread::sleep(timeout);
            return Ok(None);
        }
        let deadline = Instant::now() + timeout;
        let mut ev = DEBUG_EVENT::default();
        loop {
            let left = deadline.saturating_duration_since(Instant::now()).as_millis() as u32;
            // SAFETY: `ev` is a valid out buffer.
            if unsafe { windows_sys::Win32::System::Diagnostics::Debug::WaitForDebugEvent(&mut ev, left) } == 0 {
                return Ok(None);
            }
            if let Some(e) = self.handle(&ev) {
                return Ok(Some(e));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }

    fn registers(&mut self, thread: u32) -> Option<Registers> {
        let (_, c) = self.context(thread, CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64)?;
        let c = &c.0;
        Some(Registers {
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
            rflags: c.EFlags as u64,
        })
    }

    fn set_registers(&mut self, thread: u32, r: &Registers) -> bool {
        let Some((h, mut c)) = self.context(thread, CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64) else {
            return false;
        };
        let x = &mut c.0;
        x.Rax = r.rax;
        x.Rbx = r.rbx;
        x.Rcx = r.rcx;
        x.Rdx = r.rdx;
        x.Rsi = r.rsi;
        x.Rdi = r.rdi;
        x.Rbp = r.rbp;
        x.Rsp = r.rsp;
        x.R8 = r.r8;
        x.R9 = r.r9;
        x.R10 = r.r10;
        x.R11 = r.r11;
        x.R12 = r.r12;
        x.R13 = r.r13;
        x.R14 = r.r14;
        x.R15 = r.r15;
        x.Rip = r.rip;
        x.EFlags = r.rflags as u32;
        // SAFETY: as in `context`.
        unsafe { SetThreadContext(h, x) != 0 }
    }

    fn set_hardware(&mut self, slots: [Option<u64>; MAX_BREAKPOINTS]) {
        self.slots = slots;
        let held = self.pending.is_some();
        for &h in self.threads.values() {
            // SAFETY: suspending around the change unless the process is held anyway.
            if !held {
                unsafe { SuspendThread(h) };
            }
            self.arm(h);
            if !held {
                unsafe { ResumeThread(h) };
            }
        }
    }

    fn read(&mut self, addr: u64, buf: &mut [u8]) -> usize {
        let mut n = 0;
        // SAFETY: `buf` is valid for `buf.len()` bytes.
        let ok = unsafe {
            ReadProcessMemory(self.process, addr as *const c_void, buf.as_mut_ptr().cast(), buf.len(), &mut n)
        };
        if ok != 0 { n } else { 0 }
    }

    fn write_code(&mut self, addr: u64, data: &[u8]) -> bool {
        let at = addr as *const c_void;
        let mut old = 0;
        let mut n = 0;
        // SAFETY: plain calls on our process handle; `data` is valid.
        unsafe {
            let unprotected = VirtualProtectEx(self.process, at, data.len(), PAGE_EXECUTE_READWRITE, &mut old) != 0;
            let ok = WriteProcessMemory(self.process, at, data.as_ptr().cast(), data.len(), &mut n) != 0;
            if unprotected {
                let mut ignored = 0;
                VirtualProtectEx(self.process, at, data.len(), old, &mut ignored);
            }
            FlushInstructionCache(self.process, at, data.len());
            ok && n == data.len()
        }
    }

    fn resume(&mut self, thread: u32, how: Resume) {
        let Some(p) = self.pending.take() else { return };
        let status = match how {
            Resume::Run => DBG_CONTINUE,
            Resume::Step => {
                if let Some((h, mut c)) = self.context(thread, CONTEXT_CONTROL_AMD64) {
                    c.0.EFlags |= TRAP_FLAG as u32;
                    // SAFETY: as in `context`.
                    unsafe { SetThreadContext(h, &c.0) };
                    self.stepping.push(thread);
                }
                DBG_CONTINUE
            }
            // A program's own int3 counts as handled, as without the debugger
            // it would have crashed the program anyway; other exceptions go to its handlers.
            Resume::Pass if p.breakpoint => DBG_CONTINUE,
            Resume::Pass => DBG_EXCEPTION_NOT_HANDLED,
        };
        self.answer(p.thread, status);
    }

    fn detach(&mut self) {
        if let Some(p) = self.pending.take() {
            self.answer(p.thread, DBG_CONTINUE);
        }
        self.slots = [None; MAX_BREAKPOINTS];
        for &h in self.threads.values() {
            // SAFETY: as in `set_hardware`.
            unsafe { SuspendThread(h) };
            self.arm(h);
            unsafe { ResumeThread(h) };
        }
        // Answer what is still queued, so no trap of ours reaches the program.
        let mut ev = DEBUG_EVENT::default();
        // SAFETY: as in `wait`.
        while unsafe { windows_sys::Win32::System::Diagnostics::Debug::WaitForDebugEvent(&mut ev, 0) } != 0 {
            let status = if ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT {
                DBG_CONTINUE
            } else {
                if ev.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT {
                    // SAFETY: the union member of this event.
                    let h = unsafe { ev.u.CreateThread.hThread };
                    self.arm(h);
                }
                DBG_CONTINUE
            };
            self.answer(ev.dwThreadId, status);
        }
        // SAFETY: we are the debugger of `pid`.
        unsafe {
            DebugActiveProcessStop(self.pid);
            CloseHandle(self.process);
        }
    }
}

use std::ffi::c_void;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_BAD_LENGTH, ERROR_INVALID_PARAMETER, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, MAX_PATH, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, HEAPENTRY32, HEAPLIST32, Heap32First, Heap32ListFirst, Heap32ListNext, Heap32Next,
    LF32_FREE, MODULEENTRY32W, Module32FirstW, Module32NextW, PROCESSENTRY32W, Process32FirstW, Process32NextW,
    TH32CS_SNAPHEAPLIST, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
    Thread32First, Thread32Next,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, VirtualAllocEx,
    VirtualFreeEx, VirtualProtectEx, VirtualQueryEx,
};
use windows_sys::Win32::System::Threading::{
    CreateRemoteThread, GetExitCodeThread, IsWow64Process, OpenProcess, OpenThread, PROCESS_ACCESS_RIGHTS,
    PROCESS_CREATE_THREAD, PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE, QueryFullProcessImageNameW, ResumeThread, SuspendThread,
    THREAD_SUSPEND_RESUME, WaitForSingleObject,
};
use zidro_core::debug::{Breakpoint, Debugger};
use zidro_core::{
    AdapterInfo, Capabilities, Error, HeapBlock, MemoryAdapter, Module, ProcessHandle, ProcessInfo, Protection, Region,
    Result, ThreadInfo, Watch, WatchKind,
};

const PAGE_SIZE: u64 = 0x1000;

/// The built-in Windows adapter.
#[derive(Default)]
pub struct WinApi;

impl WinApi {
    pub fn new() -> Self {
        WinApi
    }
}

impl MemoryAdapter for WinApi {
    fn info(&self) -> AdapterInfo {
        AdapterInfo {
            name: "WinAPI".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            description: "ReadProcessMemory / VirtualQueryEx".into(),
            capabilities: Capabilities { write: true, modules: true, change_protection: true, allocate: true },
        }
    }

    fn processes(&self) -> Result<Vec<ProcessInfo>> {
        let snap = Snapshot::new(TH32CS_SNAPPROCESS, 0).map_err(|code| snapshot_error(code, 0))?;
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut out = Vec::new();
        // SAFETY: `entry` is a properly sized PROCESSENTRY32W and `snap` is a valid snapshot.
        let mut ok = unsafe { Process32FirstW(snap.0, &mut entry) } != 0;
        while ok {
            let pid = entry.th32ProcessID;
            // pid 0 is the idle process; it can't be opened or read.
            if pid != 0 {
                let probe = Handle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok();
                // Only 64-bit targets are supported, so 32-bit (WOW64) processes are left out.
                if !probe.as_ref().is_some_and(Handle::is_wow64) {
                    let path = probe.as_ref().and_then(Handle::image_path);
                    out.push(ProcessInfo { pid, name: wide_to_string(&entry.szExeFile), path });
                }
            }
            // SAFETY: as above.
            ok = unsafe { Process32NextW(snap.0, &mut entry) } != 0;
        }
        Ok(out)
    }

    fn open(&self, pid: u32) -> Result<Box<dyn ProcessHandle>> {
        let full = PROCESS_VM_READ
            | PROCESS_VM_WRITE
            | PROCESS_VM_OPERATION
            | PROCESS_QUERY_INFORMATION
            | PROCESS_CREATE_THREAD;
        // Fall back to a read-only handle when writing is not allowed.
        let (handle, writable) = match Handle::open(pid, full) {
            Ok(h) => (h, true),
            Err(_) => (Handle::open(pid, PROCESS_VM_READ | PROCESS_QUERY_INFORMATION)?, false),
        };
        if handle.is_wow64() {
            return Err(Error::Unsupported("32-bit processes"));
        }
        Ok(Box::new(Process { pid, handle, writable }))
    }
}

/// An open process.
struct Process {
    pid: u32,
    handle: Handle,
    writable: bool,
}

impl Process {
    /// One `ReadProcessMemory` call. Returns the bytes read, 0 on failure.
    fn read_once(&self, addr: u64, buf: &mut [u8]) -> usize {
        let mut n = 0usize;
        // SAFETY: `buf` is valid for `buf.len()` bytes of writes; the target address is
        // only touched by the kernel, which checks it.
        let ok = unsafe {
            ReadProcessMemory(self.handle.0, addr as *const c_void, buf.as_mut_ptr().cast(), buf.len(), &mut n)
        };
        if ok != 0 { buf.len() } else { n }
    }
}

impl ProcessHandle for Process {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut done = self.read_once(addr, buf);
        // A read that crosses into an unreadable page can fail as a whole, so
        // continue page by page and stop at the first page that fails.
        while done < buf.len() {
            let at = addr + done as u64;
            let page_end = (at / PAGE_SIZE + 1) * PAGE_SIZE;
            let len = ((page_end - at) as usize).min(buf.len() - done);
            let n = self.read_once(at, &mut buf[done..done + len]);
            done += n;
            if n < len {
                break;
            }
        }
        if done == 0 { Err(Error::InvalidAddress { addr, len: buf.len() }) } else { Ok(done) }
    }

    fn write(&self, addr: u64, data: &[u8]) -> Result<usize> {
        if !self.writable {
            return Err(Error::AccessDenied("the process was opened read-only".into()));
        }
        let write = || {
            let mut n = 0usize;
            // SAFETY: `data` is valid for `data.len()` bytes of reads.
            let ok = unsafe {
                WriteProcessMemory(self.handle.0, addr as *const c_void, data.as_ptr().cast(), data.len(), &mut n)
            };
            (ok != 0).then_some(n)
        };
        if let Some(n) = write() {
            return Ok(n);
        }
        // Read-only pages (code, constants): make them writable for the write,
        // then restore the old protection.
        let mut old = 0;
        // SAFETY: plain call on our own process handle.
        let changed = unsafe {
            VirtualProtectEx(self.handle.0, addr as *const c_void, data.len(), PAGE_EXECUTE_READWRITE, &mut old)
        } != 0;
        if !changed {
            return Err(Error::InvalidAddress { addr, len: data.len() });
        }
        let result = write();
        let mut ignored = 0;
        // SAFETY: as above.
        unsafe { VirtualProtectEx(self.handle.0, addr as *const c_void, data.len(), old, &mut ignored) };
        result.ok_or(Error::InvalidAddress { addr, len: data.len() })
    }

    fn regions(&self) -> Result<Vec<Region>> {
        let mut out = Vec::new();
        let mut addr = 0u64;
        loop {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: `mbi` is a properly sized out buffer.
            let n = unsafe {
                VirtualQueryEx(self.handle.0, addr as *const c_void, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>())
            };
            if n == 0 {
                break;
            }
            let base = mbi.BaseAddress as u64;
            let size = mbi.RegionSize as u64;
            if mbi.State == MEM_COMMIT
                && let Some(protection) = super::protection(mbi.Protect)
            {
                out.push(Region { base, size, protection, kind: super::region_kind(mbi.Type) });
            }
            match base.checked_add(size) {
                Some(next) if next > addr => addr = next,
                _ => break,
            }
        }
        Ok(out)
    }

    fn alloc(&self, size: usize, protection: Protection) -> Result<u64> {
        if size == 0 {
            return Err(Error::Other("cannot allocate 0 bytes".into()));
        }
        // SAFETY: a null base lets the kernel choose the address; it checks `size`.
        let p = unsafe {
            VirtualAllocEx(
                self.handle.0,
                std::ptr::null(),
                size,
                MEM_COMMIT | MEM_RESERVE,
                super::page_flags(protection),
            )
        };
        if p.is_null() {
            return Err(Error::Other(format!("VirtualAllocEx failed ({})", unsafe { GetLastError() })));
        }
        Ok(p as u64)
    }

    fn free(&self, addr: u64, _size: usize) -> Result<()> {
        // MEM_RELEASE frees the whole allocation and needs a size of 0.
        // SAFETY: plain call on our own process handle.
        let ok = unsafe { VirtualFreeEx(self.handle.0, addr as *mut c_void, 0, MEM_RELEASE) } != 0;
        if ok { Ok(()) } else { Err(Error::Other(format!("VirtualFreeEx failed ({})", unsafe { GetLastError() }))) }
    }

    fn protect(&self, addr: u64, size: usize, protection: Protection) -> Result<Protection> {
        if size == 0 {
            return Ok(protection);
        }
        let mut old = 0u32;
        // SAFETY: `old` is a valid out pointer; the kernel checks the range.
        let ok = unsafe {
            VirtualProtectEx(self.handle.0, addr as *const c_void, size, super::page_flags(protection), &mut old)
        } != 0;
        if !ok {
            return Err(Error::Other(format!("VirtualProtectEx failed ({})", unsafe { GetLastError() })));
        }
        // A protection we can't represent (e.g. PAGE_EXECUTE only) restores as rwx, the safe superset.
        Ok(super::protection(old).unwrap_or(Protection { read: true, write: true, execute: true }))
    }

    fn run_thread(&self, entry: u64, param: u64, timeout: std::time::Duration) -> Result<Option<u32>> {
        if !self.writable {
            return Err(Error::Other("the process was opened read-only".into()));
        }
        // SAFETY: `entry` is an address in the target, interpreted there as a
        // thread start routine; nothing in this process is touched.
        let thread = unsafe {
            let start: unsafe extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(entry as usize);
            CreateRemoteThread(
                self.handle.0,
                std::ptr::null(),
                0,
                Some(start),
                param as *const c_void,
                0,
                std::ptr::null_mut(),
            )
        };
        if thread.is_null() {
            return Err(Error::Other(format!("CreateRemoteThread failed ({})", unsafe { GetLastError() })));
        }
        let thread = Handle(thread);
        let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: `thread` is a valid thread handle we own.
        match unsafe { WaitForSingleObject(thread.0, ms) } {
            WAIT_OBJECT_0 => {
                let mut code = 0u32;
                // SAFETY: as above; `code` is a valid out pointer.
                if unsafe { GetExitCodeThread(thread.0, &mut code) } == 0 {
                    return Err(Error::Other(format!("GetExitCodeThread failed ({})", unsafe { GetLastError() })));
                }
                Ok(Some(code))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(Error::Other(format!("WaitForSingleObject failed ({})", unsafe { GetLastError() }))),
        }
    }

    fn suspend(&self) -> Result<()> {
        each_thread(self.pid, |t| unsafe { SuspendThread(t) } != u32::MAX)
    }

    fn resume(&self) -> Result<()> {
        each_thread(self.pid, |t| unsafe { ResumeThread(t) } != u32::MAX)
    }

    fn heaps(&self, limit: usize) -> Result<Vec<HeapBlock>> {
        let snap = Snapshot::new(TH32CS_SNAPHEAPLIST, self.pid).map_err(|c| snapshot_error(c, self.pid))?;
        let mut out = Vec::new();
        let mut list = HEAPLIST32 { dwSize: size_of::<HEAPLIST32>(), ..unsafe { std::mem::zeroed() } };
        // SAFETY: `list` and `entry` are sized and owned; the snapshot is open.
        let mut more_lists = unsafe { Heap32ListFirst(snap.0, &mut list) } != 0;
        while more_lists && out.len() < limit {
            let mut entry = HEAPENTRY32 { dwSize: size_of::<HEAPENTRY32>(), ..unsafe { std::mem::zeroed() } };
            let mut more = unsafe { Heap32First(&mut entry, self.pid, list.th32HeapID) } != 0;
            while more && out.len() < limit {
                out.push(HeapBlock {
                    heap: list.th32HeapID as u64,
                    addr: entry.dwAddress as u64,
                    size: entry.dwBlockSize as u64,
                    used: entry.dwFlags & LF32_FREE == 0,
                });
                more = unsafe { Heap32Next(&mut entry) } != 0;
            }
            more_lists = unsafe { Heap32ListNext(snap.0, &mut list) } != 0;
        }
        Ok(out)
    }

    fn watch(&self, addr: u64, len: u8, kind: WatchKind) -> Result<Box<dyn Watch>> {
        let slots = vec![zidro_core::WatchSlot { addr, len, kind }];
        zidro_core::check_slots(&slots)?;
        Ok(Box::new(super::debug::DebugWatch::start(self.pid, slots, false)?))
    }

    fn breakpoints(&self, addrs: &[u64], pause: bool) -> Result<Box<dyn Watch>> {
        let slots: Vec<_> =
            addrs.iter().map(|&addr| zidro_core::WatchSlot { addr, len: 1, kind: WatchKind::Execute }).collect();
        zidro_core::check_slots(&slots)?;
        Ok(Box::new(super::debug::DebugWatch::start(self.pid, slots, pause)?))
    }

    fn debug(&self, breakpoints: Vec<Breakpoint>) -> Result<Box<dyn Debugger>> {
        let pid = self.pid;
        zidro_core::debug::spawn(move || super::engine::Win32::attach(pid), breakpoints)
    }

    fn threads(&self) -> Result<Vec<ThreadInfo>> {
        let snap = Snapshot::new(TH32CS_SNAPTHREAD, 0).map_err(|code| snapshot_error(code, self.pid))?;
        let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<THREADENTRY32>() as u32;
        let mut out = Vec::new();
        // SAFETY: `entry` is a properly sized THREADENTRY32 and `snap` is a valid snapshot.
        let mut ok = unsafe { Thread32First(snap.0, &mut entry) } != 0;
        while ok {
            if entry.th32OwnerProcessID == self.pid {
                out.push(ThreadInfo { id: entry.th32ThreadID, name: None });
            }
            // SAFETY: as above.
            ok = unsafe { Thread32Next(snap.0, &mut entry) } != 0;
        }
        out.sort_by_key(|t| t.id);
        Ok(out)
    }

    fn modules(&self) -> Result<Vec<Module>> {
        // The snapshot can fail with ERROR_BAD_LENGTH while the target is loading modules; retry.
        let mut attempt = Snapshot::new(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, self.pid);
        for _ in 0..4 {
            if attempt.as_ref().err() != Some(&ERROR_BAD_LENGTH) {
                break;
            }
            attempt = Snapshot::new(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, self.pid);
        }
        let snap = attempt.map_err(|code| snapshot_error(code, self.pid))?;
        let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<MODULEENTRY32W>() as u32;
        let mut out = Vec::new();
        // SAFETY: `entry` is a properly sized MODULEENTRY32W and `snap` is a valid snapshot.
        let mut ok = unsafe { Module32FirstW(snap.0, &mut entry) } != 0;
        while ok {
            out.push(Module {
                name: wide_to_string(&entry.szModule),
                base: entry.modBaseAddr as u64,
                size: entry.modBaseSize as u64,
                path: Some(PathBuf::from(wide_to_string(&entry.szExePath))),
            });
            // SAFETY: as above.
            ok = unsafe { Module32NextW(snap.0, &mut entry) } != 0;
        }
        Ok(out)
    }
}

/// An owned process handle, closed on drop.
struct Handle(HANDLE);

// SAFETY: Windows process handles may be used from any thread.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    fn open(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> Result<Handle> {
        // SAFETY: plain call; a null return is handled below.
        let h = unsafe { OpenProcess(access, 0, pid) };
        if h.is_null() {
            return Err(match unsafe { GetLastError() } {
                ERROR_ACCESS_DENIED => Error::AccessDenied(format!("cannot open process {pid}")),
                ERROR_INVALID_PARAMETER => Error::ProcessNotFound { pid },
                code => Error::Other(format!("OpenProcess failed ({code})")),
            });
        }
        Ok(Handle(h))
    }

    fn is_wow64(&self) -> bool {
        let mut wow = 0;
        // SAFETY: `wow` is a valid out pointer.
        unsafe { IsWow64Process(self.0, &mut wow) != 0 && wow != 0 }
    }

    fn image_path(&self) -> Option<PathBuf> {
        let mut buf = [0u16; MAX_PATH as usize * 4];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` holds `len` UTF-16 units.
        let ok = unsafe { QueryFullProcessImageNameW(self.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
        (ok != 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: we own the handle and close it once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Calls `f` with each thread of the process, opened for suspending and resuming.
fn each_thread(pid: u32, f: impl Fn(HANDLE) -> bool) -> Result<()> {
    let snap = Snapshot::new(TH32CS_SNAPTHREAD, 0).map_err(|c| snapshot_error(c, pid))?;
    let mut t = THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..unsafe { std::mem::zeroed() } };
    let mut failed = 0;
    // SAFETY: `t` is sized and owned; each thread handle is closed after use.
    let mut more = unsafe { Thread32First(snap.0, &mut t) } != 0;
    while more {
        if t.th32OwnerProcessID == pid {
            let h = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, t.th32ThreadID) };
            if h.is_null() || !f(h) {
                failed += 1;
            }
            if !h.is_null() {
                unsafe { CloseHandle(h) };
            }
        }
        more = unsafe { Thread32Next(snap.0, &mut t) } != 0;
    }
    if failed == 0 { Ok(()) } else { Err(Error::Other(format!("{failed} threads could not be changed"))) }
}

/// A Toolhelp snapshot, closed on drop.
struct Snapshot(HANDLE);

impl Snapshot {
    /// Fails with the Win32 error code.
    fn new(flags: u32, pid: u32) -> std::result::Result<Snapshot, u32> {
        // SAFETY: plain call; failure is handled below.
        let h = unsafe { CreateToolhelp32Snapshot(flags, pid) };
        if h == INVALID_HANDLE_VALUE { Err(unsafe { GetLastError() }) } else { Ok(Snapshot(h)) }
    }
}

fn snapshot_error(code: u32, pid: u32) -> Error {
    match code {
        ERROR_ACCESS_DENIED => Error::AccessDenied(format!("cannot inspect process {pid}")),
        _ => Error::Other(format!("CreateToolhelp32Snapshot failed ({code})")),
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        // SAFETY: we own the handle and close it once.
        unsafe { CloseHandle(self.0) };
    }
}

/// A NUL-terminated UTF-16 buffer as a String.
fn wide_to_string(w: &[u16]) -> String {
    let len = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..len])
}

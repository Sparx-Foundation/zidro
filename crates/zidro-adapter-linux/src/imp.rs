use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use zidro_core::debug::{Breakpoint, Debugger};
use zidro_core::{
    AdapterInfo, Capabilities, Error, HeapBlock, MemoryAdapter, Module, ProcessHandle, ProcessInfo, Protection, Region,
    Result, ThreadInfo, Watch, WatchKind,
};

use crate::inject;

const PAGE_SIZE: u64 = 0x1000;

/// The built-in Linux adapter.
#[derive(Default)]
pub struct Linux;

impl Linux {
    pub fn new() -> Self {
        Linux
    }
}

impl MemoryAdapter for Linux {
    fn info(&self) -> AdapterInfo {
        AdapterInfo {
            name: "Linux".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            description: "process_vm_readv / /proc".into(),
            capabilities: Capabilities { write: true, modules: true, change_protection: true, allocate: true },
        }
    }

    fn processes(&self) -> Result<Vec<ProcessInfo>> {
        let mut out = Vec::new();
        for entry in fs::read_dir("/proc").map_err(|e| Error::Other(e.to_string()))?.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let dir = entry.path();
            let path = fs::read_link(dir.join("exe")).ok();
            // Kernel threads have no executable and no user memory.
            if path.is_none() && fs::read(dir.join("cmdline")).map_or(true, |c| c.is_empty()) {
                continue;
            }
            // Only 64-bit targets are supported.
            if path.is_some() && !elf64(&dir.join("exe")).unwrap_or(true) {
                continue;
            }
            let name = fs::read_to_string(dir.join("comm")).map(|s| s.trim_end().to_owned()).unwrap_or_default();
            let name = path.as_ref().and_then(|p| p.file_name()).map_or(name, |n| n.to_string_lossy().into_owned());
            out.push(ProcessInfo { pid, name, path });
        }
        out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.pid.cmp(&b.pid)));
        Ok(out)
    }

    fn open(&self, pid: u32) -> Result<Box<dyn ProcessHandle>> {
        let dir = PathBuf::from(format!("/proc/{pid}"));
        if !dir.exists() {
            return Err(Error::ProcessNotFound { pid });
        }
        if elf64(&dir.join("exe")) == Some(false) {
            return Err(Error::Unsupported("32-bit processes"));
        }
        // Opening `mem` checks ptrace rights up front, so a failure shows in the
        // Attach dialog instead of as empty memory.
        let (mem, writable) = match File::options().read(true).write(true).open(dir.join("mem")) {
            Ok(f) => (f, true),
            Err(_) => (File::open(dir.join("mem")).map_err(|e| io_error(e, pid))?, false),
        };
        let p = Process { pid, dir, mem, writable };
        let mut probe = [0u8; 1];
        if let Some(r) = p.regions()?.first() {
            // process_vm_readv has the same rights check, but report it clearly.
            if p.read_once(r.base, &mut probe) == 0 && p.mem.read_at(&mut probe, r.base).is_err() {
                return Err(Error::AccessDenied(format!("cannot read the memory of process {pid}")));
            }
        }
        Ok(Box::new(p))
    }
}

/// Whether the executable is 64-bit; `None` if it can't be read.
fn elf64(exe: &Path) -> Option<bool> {
    let mut header = [0u8; 5];
    File::open(exe).and_then(|mut f| f.read_exact(&mut header)).ok()?;
    Some(super::is_elf64(&header))
}

fn io_error(e: std::io::Error, pid: u32) -> Error {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => Error::AccessDenied(format!(
            "cannot open process {pid}: needs the same user and ptrace rights (kernel.yama.ptrace_scope), or root"
        )),
        std::io::ErrorKind::NotFound => Error::ProcessNotFound { pid },
        _ => Error::Other(format!("process {pid}: {e}")),
    }
}

struct Process {
    pid: u32,
    dir: PathBuf,
    mem: File,
    writable: bool,
}

impl Process {
    /// One `process_vm_readv` call. Returns the bytes read, 0 on failure.
    fn read_once(&self, addr: u64, buf: &mut [u8]) -> usize {
        let local = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let remote = libc::iovec { iov_base: addr as *mut libc::c_void, iov_len: buf.len() };
        // SAFETY: `local` describes `buf`, which is valid for writes; the kernel checks `remote`.
        let n = unsafe { libc::process_vm_readv(self.pid as libc::pid_t, &local, 1, &remote, 1, 0) };
        n.max(0) as usize
    }

    fn maps(&self) -> Result<Vec<super::Mapping>> {
        let text = fs::read_to_string(self.dir.join("maps")).map_err(|e| io_error(e, self.pid))?;
        Ok(super::parse_maps(&text))
    }

    fn signal(&self, sig: libc::c_int) -> Result<()> {
        // SAFETY: plain syscall; the kernel checks the PID and our permission.
        if unsafe { libc::kill(self.pid as libc::pid_t, sig) } == 0 {
            Ok(())
        } else {
            Err(io_error(std::io::Error::last_os_error(), self.pid))
        }
    }

    /// An executable byte in the target, where a `syscall` instruction can sit
    /// for the length of one injected call.
    fn scratch(&self) -> Result<u64> {
        self.regions()?
            .iter()
            .find(|r| r.protection.execute)
            .map(|r| r.base)
            .ok_or_else(|| Error::Other("the process has no executable memory to inject a syscall into".into()))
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
        // A read that runs into an unmapped page stops there, or fails as a
        // whole if it starts there; continue page by page to be sure.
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
        // Writes through `mem` work on read-only pages too, like a debugger's.
        self.mem.write_at(data, addr).map_err(|_| Error::InvalidAddress { addr, len: data.len() })
    }

    fn regions(&self) -> Result<Vec<Region>> {
        Ok(super::regions(&self.maps()?))
    }

    fn alloc(&self, size: usize, protection: Protection) -> Result<u64> {
        if size == 0 {
            return Err(Error::Other("cannot allocate 0 bytes".into()));
        }
        if !self.writable {
            return Err(Error::AccessDenied("the process was opened read-only".into()));
        }
        let scratch = self.scratch()?;
        let ret = inject::remote_syscall(
            self.pid,
            &self.mem,
            scratch,
            inject::SYS_MMAP,
            [0, size as u64, super::prot_flags(protection), inject::MAP_PRIVATE | inject::MAP_ANONYMOUS, u64::MAX, 0],
        )?;
        inject::check_syscall(ret, "mmap")
    }

    fn free(&self, addr: u64, size: usize) -> Result<()> {
        if !self.writable {
            return Err(Error::AccessDenied("the process was opened read-only".into()));
        }
        let scratch = self.scratch()?;
        let ret =
            inject::remote_syscall(self.pid, &self.mem, scratch, inject::SYS_MUNMAP, [addr, size as u64, 0, 0, 0, 0])?;
        inject::check_syscall(ret, "munmap").map(|_| ())
    }

    fn protect(&self, addr: u64, size: usize, protection: Protection) -> Result<Protection> {
        if size == 0 {
            return Ok(protection);
        }
        if !self.writable {
            return Err(Error::AccessDenied("the process was opened read-only".into()));
        }
        // The protection the range had before, from the map that holds its start.
        let old = self.maps()?.iter().find(|m| addr >= m.start && addr < m.end).map(|m| Protection {
            read: m.read,
            write: m.write,
            execute: m.execute,
        });
        // mprotect wants whole pages; Windows and macOS round the same way.
        // SAFETY: sysconf only reads a constant.
        let page = (unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64).max(0x1000);
        let start = addr & !(page - 1);
        let len = (addr + size as u64).next_multiple_of(page) - start;
        let scratch = self.scratch()?;
        let ret = inject::remote_syscall(
            self.pid,
            &self.mem,
            scratch,
            inject::SYS_MPROTECT,
            [start, len, super::prot_flags(protection), 0, 0, 0],
        )?;
        inject::check_syscall(ret, "mprotect")?;
        Ok(old.unwrap_or(Protection { read: true, write: true, execute: true }))
    }

    fn suspend(&self) -> Result<()> {
        self.signal(libc::SIGSTOP)
    }

    fn resume(&self) -> Result<()> {
        self.signal(libc::SIGCONT)
    }

    fn heaps(&self, limit: usize) -> Result<Vec<HeapBlock>> {
        // Only the main arena lives in `[heap]`; other threads' arenas are anonymous maps.
        let maps = self.maps()?;
        let Some(heap) = maps.iter().find(|m| m.path == "[heap]") else { return Ok(Vec::new()) };
        let len = (heap.end - heap.start).min(1 << 30) as usize;
        let mut buf = vec![0u8; len];
        let n = self.read(heap.start, &mut buf)?;
        buf.truncate(n);
        Ok(super::glibc_chunks(&buf, heap.start, limit))
    }

    fn watch(&self, addr: u64, len: u8, kind: WatchKind) -> Result<Box<dyn Watch>> {
        let slots = vec![zidro_core::WatchSlot { addr, len, kind }];
        zidro_core::check_slots(&slots)?;
        Ok(Box::new(super::debug::PtraceWatch::start(self.pid, slots, false)?))
    }

    fn breakpoints(&self, addrs: &[u64], pause: bool) -> Result<Box<dyn Watch>> {
        let slots: Vec<_> =
            addrs.iter().map(|&addr| zidro_core::WatchSlot { addr, len: 1, kind: WatchKind::Execute }).collect();
        zidro_core::check_slots(&slots)?;
        Ok(Box::new(super::debug::PtraceWatch::start(self.pid, slots, pause)?))
    }

    fn debug(&self, breakpoints: Vec<Breakpoint>) -> Result<Box<dyn Debugger>> {
        let pid = self.pid;
        zidro_core::debug::spawn(move || super::engine::Ptrace::attach(pid), breakpoints)
    }

    fn threads(&self) -> Result<Vec<ThreadInfo>> {
        let tasks = fs::read_dir(self.dir.join("task")).map_err(|e| io_error(e, self.pid))?;
        let mut out: Vec<ThreadInfo> = tasks
            .flatten()
            .filter_map(|e| {
                let id = e.file_name().to_str()?.parse().ok()?;
                let name = fs::read_to_string(e.path().join("comm")).ok().map(|s| s.trim_end().to_owned());
                Some(ThreadInfo { id, name })
            })
            .collect();
        out.sort_by_key(|t| t.id);
        Ok(out)
    }

    fn modules(&self) -> Result<Vec<Module>> {
        let exe = fs::read_link(self.dir.join("exe")).ok();
        Ok(super::modules(&self.maps()?, exe.as_deref()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static DATA: [u8; 16] = *b"zidro-linux-test";

    #[test]
    fn reads_and_writes_own_process() {
        let me = Linux::new().open(std::process::id()).expect("open self");
        let mut buf = [0u8; 16];
        assert_eq!(me.read(DATA.as_ptr() as u64, &mut buf).unwrap(), 16);
        assert_eq!(&buf, &DATA);

        let target = Box::new(*b"0000");
        let addr = target.as_ptr() as u64;
        assert_eq!(me.write(addr, b"1234").unwrap(), 4);
        assert_eq!(**std::hint::black_box(&target), *b"1234");

        let regions = me.regions().unwrap();
        let r = regions.iter().find(|r| r.contains(DATA.as_ptr() as u64)).expect("region of a static");
        assert_eq!(r.kind, zidro_core::RegionKind::Image);
        let mods = me.modules().unwrap();
        assert!(mods[0].contains(DATA.as_ptr() as u64), "the test binary comes first");
        assert!(me.read(0x10, &mut buf).is_err());
    }

    #[test]
    fn lists_this_process() {
        let list = Linux::new().processes().unwrap();
        assert!(list.iter().any(|p| p.pid == std::process::id()));
    }

    /// A child that just sleeps, so a syscall can be injected into it.
    #[test]
    #[ignore]
    fn alloc_helper() {
        if std::env::var_os("ZIDRO_ALLOC_HELPER").is_none() {
            return;
        }
        println!("ready");
        loop {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[allow(clippy::zombie_processes)]
    fn spawn_alloc_helper() -> std::process::Child {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "imp::tests::alloc_helper", "--nocapture", "--test-threads=1"])
            .env("ZIDRO_ALLOC_HELPER", "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        loop {
            let mut line = String::new();
            assert!(out.read_line(&mut line).unwrap() > 0, "helper ended");
            if line.contains("ready") {
                return child;
            }
        }
    }

    /// The state letter in `/proc/<pid>/stat`: `T` when stopped.
    fn state(pid: u32) -> char {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        stat.rsplit(')').next().unwrap().trim().chars().next().unwrap()
    }

    #[test]
    fn suspends_and_resumes() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let p = Linux::new().open(child.id()).unwrap();
        p.suspend().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(state(child.id()), 'T');
        p.resume().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_ne!(state(child.id()), 'T');
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn walks_its_own_heap() {
        let p = Linux::new().open(std::process::id()).unwrap();
        let blocks = p.heaps(1_000_000).unwrap();
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let heap = crate::parse_maps(&maps).into_iter().find(|m| m.path == "[heap]").unwrap();
        // The chunks cover the heap from start to end.
        let last = blocks.last().unwrap();
        assert_eq!(blocks[0].addr, heap.start + 16);
        assert_eq!(last.addr + last.size, heap.end);
        assert!(blocks.iter().any(|b| b.used));
    }

    #[test]
    fn allocates_writes_protects_and_frees() {
        let mut child = spawn_alloc_helper();
        let p = Linux::new().open(child.id()).unwrap();

        let size = 0x1000;
        let rwx = Protection { read: true, write: true, execute: true };
        let base = match p.alloc(size, rwx) {
            Ok(b) => b,
            // Some sandboxes block PTRACE_ATTACH even on a child; skip rather than fail there.
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                eprintln!("skipping: alloc not permitted here: {e}");
                return;
            }
        };
        assert!(base != 0 && base % super::PAGE_SIZE == 0, "a page-aligned address, got {base:#x}");

        // The region shows up with the protection we asked for.
        let region = p.regions().unwrap().into_iter().find(|r| r.contains(base));
        assert!(region.as_ref().is_some_and(|r| r.protection == rwx), "new region is rwx: {region:?}");

        // Round-trip some bytes through it.
        let code = [0x90u8, 0x90, 0xC3]; // nop; nop; ret
        assert_eq!(p.write(base, &code).unwrap(), code.len());
        let mut back = [0u8; 3];
        p.read_exact(base, &mut back).unwrap();
        assert_eq!(back, code);

        // Make it read+execute and confirm the change took.
        let rx = Protection { read: true, write: false, execute: true };
        let old = p.protect(base, size, rx).unwrap();
        assert_eq!(old, rwx, "protect returns the previous protection");
        let region = p.regions().unwrap().into_iter().find(|r| r.contains(base));
        assert!(region.is_some_and(|r| r.protection == rx), "protection changed to r-x");

        p.free(base, size).unwrap();
        assert!(p.regions().unwrap().iter().all(|r| !r.contains(base)), "freed region is gone");

        let _ = child.kill();
        let _ = child.wait();
    }
}

use std::path::PathBuf;

use mach2::kern_return::KERN_SUCCESS;
use mach2::port::{MACH_PORT_NULL, mach_port_name_t, mach_port_t};
use mach2::task::{task_info, task_resume, task_suspend};
use mach2::task_info::{TASK_DYLD_INFO, task_dyld_info};
use mach2::traps::{mach_task_self, task_for_pid};
use mach2::vm::{
    mach_vm_allocate, mach_vm_deallocate, mach_vm_protect, mach_vm_read_overwrite, mach_vm_region, mach_vm_write,
};
use mach2::vm_prot::{VM_PROT_COPY, VM_PROT_READ, VM_PROT_WRITE};
use mach2::vm_region::{VM_REGION_BASIC_INFO_64, vm_region_basic_info_64, vm_region_info_t};
use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};
use zidro_core::{
    AdapterInfo, Capabilities, Error, MemoryAdapter, Module, ProcessHandle, ProcessInfo, Protection, Region,
    RegionKind, Result,
};

const PAGE_SIZE: u64 = 0x4000;
const PATH_MAX: usize = 4096;

/// The built-in macOS adapter.
#[derive(Default)]
pub struct MacOs;

impl MacOs {
    pub fn new() -> Self {
        MacOs
    }
}

impl MemoryAdapter for MacOs {
    fn info(&self) -> AdapterInfo {
        AdapterInfo {
            name: "macOS".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            description: "task_for_pid / mach_vm_read".into(),
            capabilities: Capabilities { write: true, modules: true, change_protection: true, allocate: true },
        }
    }

    fn processes(&self) -> Result<Vec<ProcessInfo>> {
        // SAFETY: a null buffer asks for the number of pids.
        let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if n <= 0 {
            return Err(Error::Other("proc_listallpids failed".into()));
        }
        let mut pids = vec![0 as libc::pid_t; n as usize + 64];
        let bytes = (pids.len() * size_of::<libc::pid_t>()) as libc::c_int;
        // SAFETY: `pids` holds `bytes` bytes.
        let n = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        pids.truncate(n.max(0) as usize);
        let mut out: Vec<ProcessInfo> = pids
            .into_iter()
            .filter(|&pid| pid > 0)
            .map(|pid| {
                let path = pid_path(pid);
                let name = path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map_or_else(|| pid_name(pid), |n| n.to_string_lossy().into_owned());
                ProcessInfo { pid: pid as u32, name, path }
            })
            .collect();
        out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.pid.cmp(&b.pid)));
        Ok(out)
    }

    fn open(&self, pid: u32) -> Result<Box<dyn ProcessHandle>> {
        let mut task: mach_port_name_t = MACH_PORT_NULL;
        // SAFETY: `task` is a valid out pointer.
        let kr = unsafe { task_for_pid(mach_task_self(), pid as libc::c_int, &mut task) };
        if kr != KERN_SUCCESS {
            return Err(Error::AccessDenied(format!(
                "task_for_pid({pid}) failed ({kr}): run as root or sign Zidro with the debugger entitlement; \
                 processes protected by SIP or the hardened runtime can't be opened"
            )));
        }
        Ok(Box::new(Process { pid, task }))
    }
}

fn pid_path(pid: libc::pid_t) -> Option<PathBuf> {
    let mut buf = vec![0u8; PATH_MAX];
    // SAFETY: `buf` holds PATH_MAX bytes.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    (n > 0).then(|| PathBuf::from(String::from_utf8_lossy(&buf[..n as usize]).into_owned()))
}

fn pid_name(pid: libc::pid_t) -> String {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` holds 256 bytes.
    let n = unsafe { libc::proc_name(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n > 0 { String::from_utf8_lossy(&buf[..n as usize]).into_owned() } else { format!("pid {pid}") }
}

struct Process {
    pid: u32,
    task: mach_port_t,
}

impl Process {
    /// One `mach_vm_read_overwrite` call. Returns the bytes read, 0 on failure.
    fn read_once(&self, addr: u64, buf: &mut [u8]) -> usize {
        let mut n: mach_vm_size_t = 0;
        // SAFETY: `buf` is valid for `buf.len()` bytes of writes; the kernel checks `addr`.
        let kr = unsafe {
            mach_vm_read_overwrite(self.task, addr, buf.len() as u64, buf.as_mut_ptr() as mach_vm_address_t, &mut n)
        };
        if kr == KERN_SUCCESS { n as usize } else { 0 }
    }

    fn write_once(&self, addr: u64, data: &[u8]) -> bool {
        // SAFETY: `data` is valid for `data.len()` bytes of reads.
        unsafe { mach_vm_write(self.task, addr, data.as_ptr() as usize, data.len() as u32) == KERN_SUCCESS }
    }

    /// Protection of the region containing `addr`.
    fn protection_at(&self, addr: u64) -> Option<i32> {
        let (mut base, mut size) = (addr, 0);
        let info = self.region_info(&mut base, &mut size)?;
        (base <= addr).then_some(info.protection)
    }

    /// The region at or after `*addr`.
    fn region_info(&self, addr: &mut mach_vm_address_t, size: &mut mach_vm_size_t) -> Option<vm_region_basic_info_64> {
        let mut info = vm_region_basic_info_64::default();
        let mut count = vm_region_basic_info_64::count();
        let mut object: mach_port_t = MACH_PORT_NULL;
        // SAFETY: `info` and `count` describe a properly sized out buffer.
        let kr = unsafe {
            mach_vm_region(
                self.task,
                addr,
                size,
                VM_REGION_BASIC_INFO_64,
                &mut info as *mut _ as vm_region_info_t,
                &mut count,
                &mut object,
            )
        };
        (kr == KERN_SUCCESS).then_some(info)
    }

    /// Whether a file backs the region at `addr`.
    fn is_file_backed(&self, addr: u64) -> bool {
        let mut buf = [0u8; 64];
        // SAFETY: `buf` holds 64 bytes; a truncated name still tells us there is one.
        unsafe { libc::proc_regionfilename(self.pid as libc::c_int, addr, buf.as_mut_ptr().cast(), 64) > 0 }
    }

    fn read_vec(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; len];
        self.read_exact(addr, &mut buf).ok()?;
        Some(buf)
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
        // A read that crosses an unreadable page fails as a whole, so continue
        // page by page and stop at the first page that fails.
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
        if self.write_once(addr, data) {
            return Ok(data.len());
        }
        // Read-only pages (code, constants): make a writable copy for the
        // write, then restore the old protection.
        let old = self.protection_at(addr).ok_or(Error::InvalidAddress { addr, len: data.len() })?;
        // SAFETY: plain calls on the target's task port.
        let changed = unsafe {
            mach_vm_protect(self.task, addr, data.len() as u64, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)
        } == KERN_SUCCESS;
        if !changed {
            return Err(Error::InvalidAddress { addr, len: data.len() });
        }
        let ok = self.write_once(addr, data);
        // SAFETY: as above.
        unsafe { mach_vm_protect(self.task, addr, data.len() as u64, 0, old) };
        if ok { Ok(data.len()) } else { Err(Error::InvalidAddress { addr, len: data.len() }) }
    }

    fn alloc(&self, size: usize, protection: Protection) -> Result<u64> {
        if size == 0 {
            return Err(Error::Other("cannot allocate 0 bytes".into()));
        }
        let mut addr: mach_vm_address_t = 0;
        // VM_FLAGS_ANYWHERE: let the kernel pick the address.
        const VM_FLAGS_ANYWHERE: i32 = 0x1;
        // SAFETY: `addr` is a valid out pointer.
        let kr = unsafe { mach_vm_allocate(self.task, &mut addr, size as u64, VM_FLAGS_ANYWHERE) };
        if kr != KERN_SUCCESS {
            return Err(Error::Other(format!("mach_vm_allocate failed ({kr})")));
        }
        // Fresh pages are rw-; set the asked-for protection (e.g. r-x for a cave).
        // SAFETY: plain call on the target's task port.
        let kr = unsafe { mach_vm_protect(self.task, addr, size as u64, 0, super::vm_prot(protection)) };
        if kr != KERN_SUCCESS {
            // SAFETY: free what we just allocated.
            unsafe { mach_vm_deallocate(self.task, addr, size as u64) };
            return Err(Error::Other(format!("mach_vm_protect after allocate failed ({kr})")));
        }
        Ok(addr)
    }

    fn free(&self, addr: u64, size: usize) -> Result<()> {
        // SAFETY: plain call on the target's task port.
        let kr = unsafe { mach_vm_deallocate(self.task, addr, size as u64) };
        if kr == KERN_SUCCESS { Ok(()) } else { Err(Error::Other(format!("mach_vm_deallocate failed ({kr})"))) }
    }

    fn suspend(&self) -> Result<()> {
        // SAFETY: plain Mach call on our task port.
        let kr = unsafe { task_suspend(self.task) };
        if kr == KERN_SUCCESS { Ok(()) } else { Err(Error::Other(format!("task_suspend failed ({kr})"))) }
    }

    fn resume(&self) -> Result<()> {
        // SAFETY: plain Mach call on our task port.
        let kr = unsafe { task_resume(self.task) };
        if kr == KERN_SUCCESS { Ok(()) } else { Err(Error::Other(format!("task_resume failed ({kr})"))) }
    }

    fn protect(&self, addr: u64, size: usize, protection: Protection) -> Result<Protection> {
        if size == 0 {
            return Ok(protection);
        }
        let old = self.protection_at(addr).and_then(super::protection);
        // SAFETY: plain call on the target's task port.
        let kr = unsafe { mach_vm_protect(self.task, addr, size as u64, 0, super::vm_prot(protection)) };
        if kr != KERN_SUCCESS {
            return Err(Error::Other(format!("mach_vm_protect failed ({kr})")));
        }
        Ok(old.unwrap_or(Protection { read: true, write: true, execute: true }))
    }

    fn regions(&self) -> Result<Vec<Region>> {
        let modules = self.modules().unwrap_or_default();
        let mut out = Vec::new();
        let mut addr: mach_vm_address_t = 0;
        loop {
            let mut size: mach_vm_size_t = 0;
            let Some(info) = self.region_info(&mut addr, &mut size) else { break };
            if let Some(protection) = super::protection(info.protection) {
                let kind = if modules.iter().any(|m| m.contains(addr)) {
                    RegionKind::Image
                } else if self.is_file_backed(addr) {
                    RegionKind::Mapped
                } else {
                    RegionKind::Private
                };
                out.push(Region { base: addr, size, protection, kind });
            }
            match addr.checked_add(size) {
                Some(next) if size > 0 => addr = next,
                _ => break,
            }
        }
        Ok(out)
    }

    fn modules(&self) -> Result<Vec<Module>> {
        let mut dyld = task_dyld_info::default();
        let mut count = (size_of::<task_dyld_info>() / size_of::<u32>()) as u32;
        // SAFETY: `dyld` and `count` describe a properly sized out buffer.
        let kr = unsafe { task_info(self.task, TASK_DYLD_INFO, &mut dyld as *mut _ as *mut i32, &mut count) };
        if kr != KERN_SUCCESS {
            return Err(Error::Other(format!("task_info(TASK_DYLD_INFO) failed ({kr})")));
        }
        // dyld_all_image_infos: version u32, infoArrayCount u32, infoArray pointer.
        let all =
            self.read_vec(dyld.all_image_info_addr, 16).ok_or(Error::Other("cannot read dyld's image list".into()))?;
        let count = u32::from_le_bytes(all[4..8].try_into().unwrap()) as usize;
        let array = u64::from_le_bytes(all[8..16].try_into().unwrap());
        let infos = self.read_vec(array, count * 24).map(|a| super::image_infos(&a, count)).unwrap_or_default();
        let mut out = Vec::new();
        for (base, path_addr) in infos {
            let mut path = vec![0u8; 1024];
            let n = self.read(path_addr, &mut path).unwrap_or(0);
            let path = PathBuf::from(super::c_string(&path[..n]));
            let header = self.read_vec(base, 32).and_then(|h| super::header_len(&h));
            let size = header.and_then(|len| self.read_vec(base, len)).and_then(|h| super::image_size(&h));
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            out.push(Module { name, base, size: size.unwrap_or(PAGE_SIZE), path: Some(path) });
        }
        // dyld lists the main executable first.
        Ok(out)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // SAFETY: we own one reference to the task port.
        unsafe { mach2::mach_port::mach_port_deallocate(mach_task_self(), self.task) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_self_when_allowed() {
        // task_for_pid on ourselves works without special rights.
        let me = MacOs::new().open(std::process::id()).expect("open self");
        static DATA: [u8; 8] = *b"zidro-mc";
        let mut buf = [0u8; 8];
        me.read_exact(DATA.as_ptr() as u64, &mut buf).unwrap();
        assert_eq!(&buf, &DATA);
        let mods = me.modules().unwrap();
        assert!(mods[0].contains(DATA.as_ptr() as u64), "the test binary comes first");
    }
}

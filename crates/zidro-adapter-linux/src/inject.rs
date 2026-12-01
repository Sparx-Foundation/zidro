//! Remote memory through syscall injection.
//!
//! Linux has no `VirtualAllocEx`: to run `mmap`, `munmap` or `mprotect` in the
//! target we briefly become its debugger, make one of its threads execute the
//! syscall for us, then put everything back.
//!
//! The steps for one call:
//! 1. `PTRACE_ATTACH` to the main thread and wait for it to stop.
//! 2. Save its registers and two bytes of an executable page.
//! 3. Write a `syscall` instruction (`0F 05`) over those bytes, point `rip` at
//!    it and load the syscall number and arguments into the registers.
//! 4. Single-step the one instruction and read the result from `rax`.
//! 5. Restore the registers and the two bytes, then detach.
//!
//! Only the thread we attached to runs the syscall; the rest stay as they were.
//! A thread sitting in a blocking syscall is left alone by `PTRACE_ATTACH`
//! until it next stops, which is why we attach rather than seize-and-interrupt
//! the whole process.

use std::fs::File;
use std::os::unix::fs::FileExt;

use libc::{c_long, c_void, pid_t, user_regs_struct};
use zidro_core::{Error, Result};

// x86-64 syscall numbers.
pub const SYS_MMAP: u64 = 9;
pub const SYS_MUNMAP: u64 = 11;
pub const SYS_MPROTECT: u64 = 10;

// mmap flags and protection bits.
pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const PROT_EXEC: u64 = 0x4;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_ANONYMOUS: u64 = 0x20;

/// `syscall` (`0F 05`), the two bytes we drop onto an executable page.
const SYSCALL: [u8; 2] = [0x0F, 0x05];

fn ptrace(req: libc::c_uint, tid: pid_t, addr: *mut c_void, data: *mut c_void) -> std::io::Result<c_long> {
    // SAFETY: the requests used here take plain values or point at our own memory.
    unsafe {
        *libc::__errno_location() = 0;
        let r = libc::ptrace(req, tid, addr, data);
        if r == -1 && *libc::__errno_location() != 0 { Err(std::io::Error::last_os_error()) } else { Ok(r) }
    }
}

/// Waits for `tid` to stop; returns an error if it exited instead.
fn wait_stop(tid: pid_t) -> Result<()> {
    let mut status = 0;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { libc::waitpid(tid, &mut status, 0) };
    if r < 0 {
        return Err(Error::Other(format!("waitpid failed: {}", std::io::Error::last_os_error())));
    }
    if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
        return Err(Error::Other("the process exited during the operation".into()));
    }
    Ok(())
}

fn get_regs(tid: pid_t) -> Result<user_regs_struct> {
    let mut regs: user_regs_struct = unsafe { std::mem::zeroed() };
    ptrace(libc::PTRACE_GETREGS, tid, std::ptr::null_mut(), (&mut regs as *mut user_regs_struct).cast())
        .map_err(|e| Error::Other(format!("PTRACE_GETREGS failed: {e}")))?;
    Ok(regs)
}

fn set_regs(tid: pid_t, regs: &user_regs_struct) -> Result<()> {
    ptrace(libc::PTRACE_SETREGS, tid, std::ptr::null_mut(), (regs as *const user_regs_struct as *mut c_void).cast())
        .map_err(|e| Error::Other(format!("PTRACE_SETREGS failed: {e}")))?;
    Ok(())
}

/// Runs syscall `nr` with `args` in the target and returns its result.
///
/// `scratch` is the address of an executable byte in the target, where the
/// `syscall` instruction is placed for the duration of the call. `mem` is the
/// target's open `/proc/<pid>/mem`, used to save and restore those bytes.
pub fn remote_syscall(pid: u32, mem: &File, scratch: u64, nr: u64, args: [u64; 6]) -> Result<u64> {
    let tid = pid as pid_t;
    ptrace(libc::PTRACE_ATTACH, tid, std::ptr::null_mut(), std::ptr::null_mut())
        .map_err(|e| Error::AccessDenied(format!("cannot attach to process {pid}: {e} (needs ptrace rights)")))?;
    // Everything after the attach must detach, so run it in a closure.
    let result = (|| {
        wait_stop(tid)?;
        let saved = get_regs(tid)?;

        // Save the two bytes we are about to overwrite, then write the syscall.
        let mut original = [0u8; 2];
        mem.read_at(&mut original, scratch).map_err(|e| Error::Other(format!("cannot read scratch page: {e}")))?;
        mem.write_at(&SYSCALL, scratch).map_err(|e| Error::Other(format!("cannot write scratch page: {e}")))?;

        let run = || -> Result<u64> {
            let mut regs = saved;
            regs.rip = scratch;
            regs.rax = nr;
            regs.rdi = args[0];
            regs.rsi = args[1];
            regs.rdx = args[2];
            regs.r10 = args[3];
            regs.r8 = args[4];
            regs.r9 = args[5];
            set_regs(tid, &regs)?;
            // Single-step until rip has moved past the syscall instruction. The
            // first step may stop at syscall-entry without advancing rip.
            for _ in 0..8 {
                ptrace(libc::PTRACE_SINGLESTEP, tid, std::ptr::null_mut(), std::ptr::null_mut())
                    .map_err(|e| Error::Other(format!("PTRACE_SINGLESTEP failed: {e}")))?;
                wait_stop(tid)?;
                let now = get_regs(tid)?;
                if now.rip != scratch {
                    return Ok(now.rax);
                }
            }
            Err(Error::Other("the injected syscall did not complete".into()))
        };
        let ret = run();

        // Restore the bytes and registers no matter how the syscall went.
        let _ = mem.write_at(&original, scratch);
        set_regs(tid, &saved)?;
        ret
    })();
    let _ = ptrace(libc::PTRACE_DETACH, tid, std::ptr::null_mut(), std::ptr::null_mut());
    result
}

/// A syscall that returns an address or a `-errno` in the top bits is an error
/// when it lands in the last page of the address space.
pub fn check_syscall(ret: u64, what: &str) -> Result<u64> {
    if ret > u64::MAX - 4096 {
        let errno = (!ret).wrapping_add(1);
        Err(Error::Other(format!("{what} failed in the target (errno {errno})")))
    } else {
        Ok(ret)
    }
}

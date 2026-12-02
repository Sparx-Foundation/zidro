//! Code injection: the Cheat Engine "auto assembler" building blocks.
//!
//! The one technique here is the **code cave**. An instruction in the target
//! is replaced with a jump to a freshly allocated region (the cave). The cave
//! runs some injected code, then the original ("stolen") instruction bytes,
//! then jumps back to just after the replaced instruction, so the program runs
//! on as if nothing happened — except for whatever the injected code did.
//!
//! An [`Injection`] records everything that was changed (the overwritten site
//! and the allocated cave) so it can be undone exactly: [`Injection::revert`]
//! restores the original bytes and frees the cave. Enabling and disabling a
//! cheat is then just [`inject_cave`] and [`Injection::revert`].
//!
//! [`aob_scan_module`] finds an address by a byte pattern inside one module,
//! the usual way an injection anchors itself to code that moves between runs
//! (Cheat Engine's `aobscanmodule`).
//!
//! Everything works through [`ProcessHandle`], so it does not care which
//! adapter (Windows, Linux, macOS, a plugin) is behind it; the adapter must
//! report [`Capabilities::allocate`](zidro_core::Capabilities::allocate).
//!
//! # Limits
//!
//! - The jump that redirects the site is a 5-byte relative jump, so the cave
//!   must land within ±2 GB of it; that is reported if it does not.
//! - The stolen bytes are copied verbatim. An instruction that is
//!   position-dependent (a relative jump or call, or a RIP-relative access)
//!   among the stolen bytes would not survive the move. Steal only
//!   position-independent instructions, which is the common case for the start
//!   of a value-writing instruction.

use zidro_core::{Error, ProcessHandle, Protection};
use zidro_disasm::AsmError;
use zidro_scan::{Pattern, PatternError, Progress, RegionFilter, ScanError, scan_pattern};

/// The shortest jump that can redirect a site: `E9` + rel32.
pub const JUMP_LEN: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum InjectError {
    #[error("the memory adapter cannot allocate memory, which code injection needs")]
    NoAllocate,
    #[error("need at least {JUMP_LEN} bytes to place a jump, but only {0} were given")]
    TooShort(usize),
    #[error("the cave at {cave:#x} is too far from the site at {site:#x} for a 32-bit jump")]
    OutOfRange { site: u64, cave: u64 },
    #[error("the injected code and stolen bytes ({got} bytes) do not fit the cave ({cap} bytes)")]
    CaveTooSmall { got: usize, cap: usize },
    #[error("assembling the injected code: {0}")]
    Asm(#[from] AsmError),
    #[error(transparent)]
    Pattern(#[from] PatternError),
    #[error(transparent)]
    Scan(#[from] ScanError),
    #[error(transparent)]
    Memory(#[from] Error),
}

/// One overwritten range of the target and the bytes that were there.
#[derive(Clone, Debug)]
pub struct Patch {
    pub addr: u64,
    pub original: Vec<u8>,
}

/// One region allocated in the target.
#[derive(Clone, Copy, Debug)]
pub struct Allocation {
    pub base: u64,
    pub size: usize,
}

/// Everything one injection changed, kept so it can be undone exactly. This is
/// the "enabled" state of a cheat; [`revert`](Self::revert) disables it.
#[derive(Clone, Debug)]
pub struct Injection {
    /// Where the cave starts, for reference and scripting.
    pub cave: u64,
    patches: Vec<Patch>,
    allocations: Vec<Allocation>,
}

impl Injection {
    /// Restores every overwritten site and frees every allocation. Carries on
    /// past a failing step and returns the first error, so a partial failure
    /// still undoes as much as it can.
    pub fn revert(self, handle: &dyn ProcessHandle) -> Result<(), InjectError> {
        let mut first = None;
        for p in &self.patches {
            if let Err(e) = handle.write(p.addr, &p.original) {
                first.get_or_insert(InjectError::Memory(e));
            }
        }
        for a in &self.allocations {
            if let Err(e) = handle.free(a.base, a.size) {
                first.get_or_insert(InjectError::Memory(e));
            }
        }
        match first {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// The cave address, so scripts can read or write the variables it holds.
    pub fn cave(&self) -> u64 {
        self.cave
    }

    /// Total number of bytes overwritten at the target's code sites.
    pub fn replaced(&self) -> usize {
        self.patches.iter().map(|p| p.original.len()).sum()
    }
}

/// How big a cave to allocate. One page is plenty for the small caves that
/// cheats use, and leaves room to store a value or two.
const CAVE_SIZE: usize = 0x1000;

/// Injects a code cave at `site`.
///
/// `stolen_len` is how many bytes at `site` to replace; it must be at least
/// [`JUMP_LEN`] and should end on an instruction boundary (the caller, which
/// has the disassembly, decides where). `code` is the injected logic in the
/// assembler's Intel syntax; it runs before the stolen instructions. It may be
/// empty to just relocate code (rarely useful on its own).
///
/// On success the site jumps to the cave and the returned [`Injection`] undoes
/// it.
pub fn inject_cave(
    handle: &dyn ProcessHandle,
    site: u64,
    stolen_len: usize,
    code: &str,
) -> Result<Injection, InjectError> {
    if !handle_allocates(handle) {
        return Err(InjectError::NoAllocate);
    }
    if stolen_len < JUMP_LEN {
        return Err(InjectError::TooShort(stolen_len));
    }

    // 1. Save the bytes we are about to overwrite.
    let mut stolen = vec![0u8; stolen_len];
    handle.read_exact(site, &mut stolen)?;

    // 2. Allocate the cave as read/write/execute.
    let rwx = Protection { read: true, write: true, execute: true };
    let cave = handle.alloc(CAVE_SIZE, rwx)?;

    // Build and write the cave; if anything fails, free it before returning.
    let build = || -> Result<Vec<u8>, InjectError> {
        // 3. The cave: [injected code][stolen bytes][jump back to after the site].
        let mut image = if code.trim().is_empty() { Vec::new() } else { zidro_disasm::assemble(code, cave)? };
        let stolen_at = cave + image.len() as u64;
        image.extend_from_slice(&stolen);
        let back_from = cave + image.len() as u64;
        let return_to = site + stolen_len as u64;
        let back = assemble_jump(return_to, back_from)?;
        image.extend_from_slice(&back);
        if image.len() > CAVE_SIZE {
            return Err(InjectError::CaveTooSmall { got: image.len(), cap: CAVE_SIZE });
        }
        let _ = stolen_at; // documents the layout; not needed further
        Ok(image)
    };
    let image = match build() {
        Ok(i) => i,
        Err(e) => {
            let _ = handle.free(cave, CAVE_SIZE);
            return Err(e);
        }
    };
    if let Err(e) = handle.write(cave, &image) {
        let _ = handle.free(cave, CAVE_SIZE);
        return Err(e.into());
    }

    // 4. Overwrite the site: jump to the cave, padded with NOPs to the full
    //    stolen length so the following instruction stays intact.
    let mut site_bytes = match assemble_jump(cave, site) {
        Ok(b) => b,
        Err(e) => {
            let _ = handle.free(cave, CAVE_SIZE);
            return Err(e);
        }
    };
    site_bytes.resize(stolen_len, 0x90);
    if let Err(e) = handle.write(site, &site_bytes) {
        let _ = handle.free(cave, CAVE_SIZE);
        return Err(e.into());
    }

    Ok(Injection {
        cave,
        patches: vec![Patch { addr: site, original: stolen }],
        allocations: vec![Allocation { base: cave, size: CAVE_SIZE }],
    })
}

/// Assembles a 5-byte `jmp` from `from` to `to`, mapping an out-of-range target
/// to a clear error.
fn assemble_jump(to: u64, from: u64) -> Result<Vec<u8>, InjectError> {
    match zidro_disasm::assemble(&format!("jmp 0x{to:x}"), from) {
        Ok(b) => Ok(b),
        // iced rejects a rel32 that doesn't reach; report it as distance.
        Err(_) => Err(InjectError::OutOfRange { site: from, cave: to }),
    }
}

/// Whether the handle's adapter can allocate. There is no capability on the
/// handle itself, so this probes with a zero-size allocation, which every
/// adapter rejects with either "unsupported" (cannot) or another error (can).
fn handle_allocates(handle: &dyn ProcessHandle) -> bool {
    !matches!(handle.alloc(0, Protection { read: true, write: true, execute: true }), Err(Error::Unsupported(_)))
}

/// Finds the first address matching `pattern` inside the module named
/// `module` (case-insensitive), like Cheat Engine's `aobscanmodule`.
///
/// Returns `Ok(None)` when the module is loaded but the pattern isn't found.
pub fn aob_scan_module(handle: &dyn ProcessHandle, module: &str, pattern: &str) -> Result<Option<u64>, InjectError> {
    let pattern = Pattern::parse(pattern)?;
    let modules = handle.modules()?;
    let m = modules
        .iter()
        .find(|m| m.name.eq_ignore_ascii_case(module))
        .ok_or_else(|| InjectError::Memory(Error::Other(format!("module \"{module}\" is not loaded"))))?;
    let regions = handle.regions()?;
    let filter = RegionFilter { range: Some((m.base, m.base.saturating_add(m.size))), ..RegionFilter::all() };
    let progress = Progress::default();
    let hits = scan_pattern(handle, &regions, &pattern, &filter, 1, &progress)?;
    Ok(hits.addresses.first().copied())
}

mod call;
pub mod speed;
pub use call::{CallError, CallResult, MAX_ARGS, call_function};

#[cfg(test)]
mod tests;

//! Bindings to [zigil](https://github.com/Sparx-Foundation/zigil), which finds
//! patterns of decoded x86-64 instructions in a PE image:
//!
//! ```text
//! mov $obj:r64, [rip+$global]
//! test $obj, $obj
//! ```
//!
//! [`Image::analyze`] disassembles a module once; [`Image::find`] matches a
//! [`Pattern`] against it and returns every match with its captures.
//!
//! [`ModuleCache`] analyzes modules of a live process on first use.
//!
//! zigil builds on Windows only, with the `build` feature. Otherwise
//! [`AVAILABLE`] is false and every constructor returns an error, so callers
//! need no `cfg` of their own.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use zidro_core::{Module, ProcessHandle};

/// Whether zigil is built into this binary.
pub const AVAILABLE: bool = cfg!(all(windows, feature = "build"));

/// Matches stop here unless asked for fewer.
pub const DEFAULT_LIMIT: usize = 10_000;

/// A captured variable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Capture {
    /// A register, by name, e.g. `rcx`.
    Register(String),
    /// An immediate, with the width it is encoded in, in bits.
    Immediate { value: i64, width: u32 },
    /// A resolved rip-relative or branch target, as an RVA.
    Address(u64),
    /// A memory operand; register names are empty when absent.
    Memory { segment: String, base: String, index: String, scale: u32, displacement: i64 },
}

impl fmt::Display for Capture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Capture::Register(r) => f.write_str(r),
            Capture::Immediate { value, .. } if *value < 0 => write!(f, "-0x{:X}", value.unsigned_abs()),
            Capture::Immediate { value, .. } => write!(f, "0x{value:X}"),
            Capture::Address(rva) => write!(f, "rva 0x{rva:X}"),
            Capture::Memory { segment, base, index, scale, displacement } => {
                if !segment.is_empty() {
                    write!(f, "{segment}:")?;
                }
                let mut terms = Vec::new();
                if !base.is_empty() {
                    terms.push(base.clone());
                }
                if !index.is_empty() {
                    terms.push(format!("{index}*{scale}"));
                }
                let mut s = terms.join("+");
                if *displacement < 0 {
                    s += &format!("-0x{:X}", displacement.unsigned_abs());
                } else if *displacement > 0 || s.is_empty() {
                    s += &format!("{}0x{displacement:X}", if s.is_empty() { "" } else { "+" });
                }
                write!(f, "[{s}]")
            }
        }
    }
}

/// One match: where it starts and ends, and what the pattern's variables captured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Match {
    pub rva: u64,
    /// RVA just past the last matched instruction.
    pub end_rva: u64,
    /// Variable name (without `$`) and its capture, in the pattern's order.
    pub captures: Vec<(String, Capture)>,
}

#[cfg(all(windows, feature = "build"))]
mod ffi;
#[cfg(all(windows, feature = "build"))]
mod imp;
#[cfg(all(windows, feature = "build"))]
pub use imp::{Image, Pattern};

#[cfg(not(all(windows, feature = "build")))]
mod stub;
#[cfg(not(all(windows, feature = "build")))]
pub use stub::{Image, Pattern};

/// Reads a loaded module out of a process and analyzes it. Unreadable pages
/// stay zero, so a guard page does not stop the analysis.
pub fn analyze_module(handle: &dyn ProcessHandle, module: &Module) -> Result<Image, String> {
    const PAGE: usize = 0x1000;
    let size = usize::try_from(module.size).map_err(|_| "module too large".to_string())?;
    let mut bytes = vec![0u8; size];
    let mut off = 0;
    while off < size {
        let chunk = (size - off).min(0x10_0000);
        match handle.read(module.base + off as u64, &mut bytes[off..off + chunk]) {
            Ok(n) if n == chunk => off += chunk,
            // Fall back to page by page around whatever is unreadable.
            _ => {
                let end = off + chunk;
                while off < end {
                    let n = (end - off).min(PAGE - (module.base as usize + off) % PAGE);
                    let _ = handle.read(module.base + off as u64, &mut bytes[off..off + n]);
                    off += n;
                }
            }
        }
    }
    if bytes.get(..2) != Some(b"MZ") {
        return Err(format!("{} has no readable PE header", module.name));
    }
    Image::analyze(&bytes, true)
}

/// Analyzed modules of one process, by name and base, analyzed on first use.
#[derive(Default)]
pub struct ModuleCache {
    images: Mutex<HashMap<(String, u64), Arc<Image>>>,
}

impl ModuleCache {
    /// The analyzed image of `module`, analyzing it now if needed.
    pub fn get(&self, handle: &dyn ProcessHandle, module: &Module) -> Result<Arc<Image>, String> {
        let key = (module.name.to_ascii_lowercase(), module.base);
        if let Some(image) = self.images.lock().unwrap().get(&key) {
            return Ok(image.clone());
        }
        let image = Arc::new(analyze_module(handle, module)?);
        self.images.lock().unwrap().insert(key, image.clone());
        Ok(image)
    }

    /// Whether `module` has been analyzed already, so a lookup is instant.
    pub fn contains(&self, module: &Module) -> bool {
        self.images.lock().unwrap().contains_key(&(module.name.to_ascii_lowercase(), module.base))
    }

    /// Forgets every image, e.g. after the code was patched or modules reloaded.
    pub fn clear(&self) {
        self.images.lock().unwrap().clear();
    }
}

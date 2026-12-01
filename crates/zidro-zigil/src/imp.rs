//! Safe wrappers over [`crate::ffi`].

use std::ffi::{CStr, CString, c_char};
use std::ptr::NonNull;

use crate::ffi;
use crate::{Capture, Match};

const ERROR_SIZE: usize = 512;

fn error_text(buf: &[c_char]) -> String {
    // SAFETY: the C side always NUL-terminates what it writes, and the buffer starts zeroed.
    unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned()
}

fn string(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: zigil hands out NUL-terminated strings with static or owner lifetime.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// An analyzed PE image.
pub struct Image {
    ptr: NonNull<ffi::zigil_image>,
}

// SAFETY: an image is never written after analysis; every scan builds its own scanner.
unsafe impl Send for Image {}
unsafe impl Sync for Image {}

impl Image {
    /// Disassembles a module. `loaded` means the bytes come from a running
    /// process (virtual layout); otherwise they are a file as on disk.
    pub fn analyze(bytes: &[u8], loaded: bool) -> Result<Image, String> {
        let mut err = [0 as c_char; ERROR_SIZE];
        // SAFETY: valid buffer and length; zigil copies the bytes.
        let p = unsafe {
            ffi::zigil_image_analyze(bytes.as_ptr(), bytes.len(), loaded as i32, err.as_mut_ptr(), err.len())
        };
        NonNull::new(p).map(|ptr| Image { ptr }).ok_or_else(|| error_text(&err))
    }

    /// The image base from the PE header.
    pub fn base(&self) -> u64 {
        // SAFETY: live handle.
        unsafe { ffi::zigil_image_base(self.ptr.as_ptr()) }
    }

    /// How many instructions the analysis found.
    pub fn instruction_count(&self) -> usize {
        // SAFETY: live handle.
        unsafe { ffi::zigil_image_instruction_count(self.ptr.as_ptr()) }
    }

    /// Every match of `pattern`, in address order, at most `limit` (0 = all).
    /// `bindings` pre-bind variables by name to an immediate or an RVA.
    pub fn find(&self, pattern: &Pattern, limit: usize, bindings: &[(&str, u64)]) -> Result<Vec<Match>, String> {
        let names: Vec<CString> = bindings
            .iter()
            .map(|(n, _)| CString::new(*n).map_err(|_| format!("bad variable name {n:?}")))
            .collect::<Result<_, _>>()?;
        let binds: Vec<ffi::zigil_binding> =
            names.iter().zip(bindings).map(|(n, (_, v))| ffi::zigil_binding { name: n.as_ptr(), value: *v }).collect();
        let mut err = [0 as c_char; ERROR_SIZE];
        // SAFETY: live handles; the bindings and their names outlive the call.
        let m = unsafe {
            ffi::zigil_find_all(
                self.ptr.as_ptr(),
                pattern.ptr.as_ptr(),
                limit,
                binds.as_ptr(),
                binds.len(),
                err.as_mut_ptr(),
                err.len(),
            )
        };
        if m.is_null() {
            return Err(error_text(&err));
        }
        let mut out = Vec::new();
        // SAFETY: `m` is live until freed below; indices stay in range.
        unsafe {
            for i in 0..ffi::zigil_matches_count(m) {
                let mut captures = Vec::new();
                for (v, name) in pattern.names.iter().enumerate() {
                    let mut c = std::mem::zeroed::<ffi::zigil_capture>();
                    if ffi::zigil_match_capture(m, i, v, &mut c) == 0 {
                        continue;
                    }
                    let capture = match c.kind {
                        ffi::CAPTURE_REGISTER => Capture::Register(string(c.reg)),
                        ffi::CAPTURE_IMMEDIATE => Capture::Immediate { value: c.value, width: c.width },
                        ffi::CAPTURE_ADDRESS => Capture::Address(c.value as u64),
                        ffi::CAPTURE_MEMORY => Capture::Memory {
                            segment: string(c.mem_segment),
                            base: string(c.mem_base),
                            index: string(c.mem_index),
                            scale: c.mem_scale,
                            displacement: c.value,
                        },
                        _ => continue,
                    };
                    captures.push((name.clone(), capture));
                }
                out.push(Match { rva: ffi::zigil_match_rva(m, i), end_rva: ffi::zigil_match_end_rva(m, i), captures });
            }
            ffi::zigil_matches_free(m);
        }
        Ok(out)
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        // SAFETY: owned handle, freed once.
        unsafe { ffi::zigil_image_free(self.ptr.as_ptr()) }
    }
}

/// A compiled pattern.
pub struct Pattern {
    ptr: NonNull<ffi::zigil_pattern>,
    names: Vec<String>,
}

// SAFETY: a pattern is immutable once compiled.
unsafe impl Send for Pattern {}
unsafe impl Sync for Pattern {}

impl Pattern {
    /// Compiles a pattern, one instruction per line. A syntax error comes back
    /// with its line and column.
    pub fn compile(text: &str) -> Result<Pattern, String> {
        let mut err = [0 as c_char; ERROR_SIZE];
        // SAFETY: the text is passed with its length and need not be NUL-terminated.
        let p = unsafe { ffi::zigil_pattern_compile(text.as_ptr().cast(), text.len(), err.as_mut_ptr(), err.len()) };
        let ptr = NonNull::new(p).ok_or_else(|| error_text(&err))?;
        // SAFETY: live handle; names live as long as it does and are copied here.
        let names = unsafe {
            (0..ffi::zigil_pattern_variable_count(ptr.as_ptr()))
                .map(|i| string(ffi::zigil_pattern_variable_name(ptr.as_ptr(), i)))
                .collect()
        };
        Ok(Pattern { ptr, names })
    }

    /// The variable names, without `$`, in order of first use.
    pub fn variables(&self) -> &[String] {
        &self.names
    }
}

impl Drop for Pattern {
    fn drop(&mut self) {
        // SAFETY: owned handle, freed once.
        unsafe { ffi::zigil_pattern_free(self.ptr.as_ptr()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_version_matches() {
        // SAFETY: a plain call.
        assert_eq!(unsafe { ffi::zigil_api_version() }, 1);
    }

    #[test]
    fn bad_pattern_reports_where() {
        let e = Pattern::compile("mov $x:r65, rcx").err().unwrap();
        assert!(e.contains("Line 1"), "{e}");
    }

    #[test]
    fn finds_rip_relative_loads_in_its_own_executable() {
        let bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let image = Image::analyze(&bytes, false).unwrap();
        assert!(image.instruction_count() > 1000);
        let pattern = Pattern::compile("mov $reg:r64, [rip+$global]").unwrap();
        assert_eq!(pattern.variables(), ["reg", "global"]);
        let hits = image.find(&pattern, 5, &[]).unwrap();
        assert_eq!(hits.len(), 5);
        let (name, reg) = &hits[0].captures[0];
        assert_eq!(name, "reg");
        assert!(matches!(reg, Capture::Register(r) if r.starts_with('r')), "{reg:?}");
        let Capture::Address(global) = hits[0].captures[1].1 else { panic!("{:?}", hits[0].captures) };
        // pre-binding the global turns the pattern into an xref search that finds the first hit again
        let xrefs = image.find(&pattern, 0, &[("global", global)]).unwrap();
        assert!(xrefs.iter().any(|m| m.rva == hits[0].rva));
        assert!(xrefs.iter().all(|m| m.captures[1].1 == Capture::Address(global)));
    }
}

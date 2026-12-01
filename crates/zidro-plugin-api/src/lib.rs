//! The C ABI of Zidro's plugin system, version 1.
//!
//! A plugin is a native library (`.dll`, `.so`, `.dylib`) in Zidro's plugin
//! folder that exports one function:
//!
//! ```c
//! const ZidroAdapterV1* zidro_plugin_entry(uint32_t host_api_version);
//! ```
//!
//! It returns a table of function pointers that stays valid while the library
//! is loaded, or NULL if it can't work with the host's version. The types here
//! mirror `include/zidro_plugin.h` exactly; a test checks the layout.
//!
//! Rules for the functions in the table:
//! - Return [`ZIDRO_OK`] or one of the `ZIDRO_ERR_*` codes. After an error,
//!   `last_error` may return a message (UTF-8, valid until the next call on
//!   the same thread).
//! - `read`, `write`, `regions` and `modules` can be called from several
//!   threads at once (the scanner reads in parallel).
//! - Strings are UTF-8 and NUL-terminated. Strings passed to callbacks only
//!   need to live for the duration of the callback.

#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_void};

pub const ZIDRO_PLUGIN_API_VERSION: u32 = 1;

/// Name of the one symbol a plugin exports.
pub const ENTRY_SYMBOL: &[u8] = b"zidro_plugin_entry\0";

/// Plugin kinds. Version 1 only knows memory adapters.
pub const ZIDRO_KIND_MEMORY_ADAPTER: u32 = 1;

pub const ZIDRO_CAP_WRITE: u64 = 1 << 0;
pub const ZIDRO_CAP_MODULES: u64 = 1 << 1;
pub const ZIDRO_CAP_CHANGE_PROTECTION: u64 = 1 << 2;

pub const ZIDRO_OK: i32 = 0;
pub const ZIDRO_ERR_NOT_FOUND: i32 = 1;
pub const ZIDRO_ERR_ACCESS: i32 = 2;
pub const ZIDRO_ERR_ADDRESS: i32 = 3;
pub const ZIDRO_ERR_UNSUPPORTED: i32 = 4;
pub const ZIDRO_ERR_OTHER: i32 = 5;

pub const ZIDRO_PROT_READ: u32 = 1 << 0;
pub const ZIDRO_PROT_WRITE: u32 = 1 << 1;
pub const ZIDRO_PROT_EXECUTE: u32 = 1 << 2;

pub const ZIDRO_REGION_IMAGE: u32 = 0;
pub const ZIDRO_REGION_MAPPED: u32 = 1;
pub const ZIDRO_REGION_PRIVATE: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ZidroProcess {
    pub pid: u32,
    pub name: *const c_char,
    /// May be NULL.
    pub path: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ZidroRegion {
    pub base: u64,
    pub size: u64,
    /// `ZIDRO_PROT_*` bits.
    pub protection: u32,
    /// `ZIDRO_REGION_*`.
    pub kind: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ZidroModule {
    pub base: u64,
    pub size: u64,
    pub name: *const c_char,
    /// May be NULL.
    pub path: *const c_char,
}

/// Callbacks return 0 to continue and anything else to stop early.
pub type ZidroProcessCb = unsafe extern "C" fn(user: *mut c_void, process: *const ZidroProcess) -> i32;
pub type ZidroRegionCb = unsafe extern "C" fn(user: *mut c_void, region: *const ZidroRegion) -> i32;
pub type ZidroModuleCb = unsafe extern "C" fn(user: *mut c_void, module: *const ZidroModule) -> i32;

#[repr(C)]
pub struct ZidroAdapterV1 {
    /// `ZIDRO_PLUGIN_API_VERSION` the plugin was built against.
    pub api_version: u32,
    /// `sizeof(ZidroAdapterV1)`; later versions append fields.
    pub struct_size: u32,
    /// `ZIDRO_KIND_MEMORY_ADAPTER`.
    pub kind: u32,
    pub reserved: u32,
    pub name: *const c_char,
    pub version: *const c_char,
    pub description: *const c_char,
    /// `ZIDRO_CAP_*` bits.
    pub caps: u64,
    /// Passed back to `list_processes`, `open` and `last_error`.
    pub ctx: *mut c_void,

    pub list_processes: unsafe extern "C" fn(ctx: *mut c_void, cb: ZidroProcessCb, user: *mut c_void) -> i32,
    pub open: unsafe extern "C" fn(ctx: *mut c_void, pid: u32, handle: *mut *mut c_void) -> i32,
    pub close: unsafe extern "C" fn(handle: *mut c_void),
    pub read: unsafe extern "C" fn(handle: *mut c_void, addr: u64, buf: *mut u8, len: usize, read: *mut usize) -> i32,
    pub write:
        unsafe extern "C" fn(handle: *mut c_void, addr: u64, buf: *const u8, len: usize, written: *mut usize) -> i32,
    pub regions: unsafe extern "C" fn(handle: *mut c_void, cb: ZidroRegionCb, user: *mut c_void) -> i32,
    pub modules: unsafe extern "C" fn(handle: *mut c_void, cb: ZidroModuleCb, user: *mut c_void) -> i32,
    /// `handle` is NULL for errors from `list_processes` and `open`. May return NULL.
    pub last_error: unsafe extern "C" fn(ctx: *mut c_void, handle: *mut c_void) -> *const c_char,
}

// SAFETY: the table is immutable after creation and the plugin contract
// requires its functions to be callable from any thread.
unsafe impl Send for ZidroAdapterV1 {}
unsafe impl Sync for ZidroAdapterV1 {}

pub type ZidroPluginEntry = unsafe extern "C" fn(host_api_version: u32) -> *const ZidroAdapterV1;

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    /// The header and these structs must agree; these are the offsets a C
    /// compiler produces for zidro_plugin.h on 64-bit targets.
    #[test]
    fn layout_matches_header() {
        assert_eq!(size_of::<ZidroProcess>(), 24);
        assert_eq!(size_of::<ZidroRegion>(), 24);
        assert_eq!(size_of::<ZidroModule>(), 32);
        assert_eq!(offset_of!(ZidroAdapterV1, name), 16);
        assert_eq!(offset_of!(ZidroAdapterV1, caps), 40);
        assert_eq!(offset_of!(ZidroAdapterV1, ctx), 48);
        assert_eq!(offset_of!(ZidroAdapterV1, list_processes), 56);
        assert_eq!(offset_of!(ZidroAdapterV1, last_error), 112);
        assert_eq!(size_of::<ZidroAdapterV1>(), 120);
    }

    #[test]
    fn header_has_the_same_constants() {
        let h = include_str!("../include/zidro_plugin.h");
        for (name, value) in [
            ("ZIDRO_PLUGIN_API_VERSION", ZIDRO_PLUGIN_API_VERSION as u64),
            ("ZIDRO_KIND_MEMORY_ADAPTER", ZIDRO_KIND_MEMORY_ADAPTER as u64),
            ("ZIDRO_OK", ZIDRO_OK as u64),
            ("ZIDRO_ERR_NOT_FOUND", ZIDRO_ERR_NOT_FOUND as u64),
            ("ZIDRO_ERR_ACCESS", ZIDRO_ERR_ACCESS as u64),
            ("ZIDRO_ERR_ADDRESS", ZIDRO_ERR_ADDRESS as u64),
            ("ZIDRO_ERR_UNSUPPORTED", ZIDRO_ERR_UNSUPPORTED as u64),
            ("ZIDRO_ERR_OTHER", ZIDRO_ERR_OTHER as u64),
            ("ZIDRO_REGION_IMAGE", ZIDRO_REGION_IMAGE as u64),
            ("ZIDRO_REGION_MAPPED", ZIDRO_REGION_MAPPED as u64),
            ("ZIDRO_REGION_PRIVATE", ZIDRO_REGION_PRIVATE as u64),
        ] {
            let line = format!("#define {name} {value}");
            assert!(h.lines().any(|l| l.split_whitespace().collect::<Vec<_>>().join(" ") == line), "{line}");
        }
    }
}

//! Write Zidro memory adapter plugins in Rust.
//!
//! Implement [`zidro_core::MemoryAdapter`] (and [`zidro_core::ProcessHandle`]
//! for the handles it opens), build the crate as a `cdylib` and export it:
//!
//! ```ignore
//! zidro_plugin_sdk::export_adapter!(MyAdapter::new());
//! ```
//!
//! The macro generates `zidro_plugin_entry` and the C function table, so the
//! plugin speaks the stable C ABI from `zidro_plugin.h` and works with any
//! Zidro build, whichever Rust compiler built it. Panics are caught at the
//! boundary and reported as errors.

use std::cell::RefCell;
use std::ffi::{CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};

pub use zidro_core;
pub use zidro_plugin_api as api;

use api::*;
use zidro_core::{Error, MemoryAdapter, ProcessHandle, RegionKind};

/// Generates `zidro_plugin_entry` for the adapter `$make` creates (once, on first use).
#[macro_export]
macro_rules! export_adapter {
    ($make:expr) => {
        /// Entry point of the plugin, see `zidro_plugin.h`.
        #[unsafe(no_mangle)]
        pub extern "C" fn zidro_plugin_entry(host_api_version: u32) -> *const $crate::api::ZidroAdapterV1 {
            static TABLE: ::std::sync::OnceLock<$crate::Table> = ::std::sync::OnceLock::new();
            if host_api_version < 1 {
                return ::std::ptr::null();
            }
            TABLE.get_or_init(|| $crate::Table::new($make)).as_ptr()
        }
    };
}

/// A function table for one adapter. Lives as long as the plugin is loaded.
pub struct Table(Box<ZidroAdapterV1>);

// SAFETY: the table is never changed after creation; the adapter behind `ctx`
// is `Send + Sync`.
unsafe impl Send for Table {}
unsafe impl Sync for Table {}

impl Table {
    pub fn new<A: MemoryAdapter + 'static>(adapter: A) -> Table {
        let info = adapter.info();
        let leak = |s: String| CString::new(s.replace('\0', "")).unwrap().into_raw() as *const c_char;
        let mut caps = 0;
        if info.capabilities.write {
            caps |= ZIDRO_CAP_WRITE;
        }
        if info.capabilities.modules {
            caps |= ZIDRO_CAP_MODULES;
        }
        if info.capabilities.change_protection {
            caps |= ZIDRO_CAP_CHANGE_PROTECTION;
        }
        let ctx = Box::into_raw(Box::new(adapter)) as *mut c_void;
        Table(Box::new(ZidroAdapterV1 {
            api_version: ZIDRO_PLUGIN_API_VERSION,
            struct_size: size_of::<ZidroAdapterV1>() as u32,
            kind: ZIDRO_KIND_MEMORY_ADAPTER,
            reserved: 0,
            name: leak(info.name),
            version: leak(info.version),
            description: leak(info.description),
            caps,
            ctx,
            list_processes: list_processes::<A>,
            open: open::<A>,
            close,
            read,
            write,
            regions,
            modules,
            last_error,
        }))
    }

    pub fn as_ptr(&self) -> *const ZidroAdapterV1 {
        &*self.0
    }
}

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

fn fail(e: Error) -> i32 {
    let code = match e {
        Error::ProcessNotFound { .. } => ZIDRO_ERR_NOT_FOUND,
        Error::AccessDenied(_) => ZIDRO_ERR_ACCESS,
        Error::InvalidAddress { .. } => ZIDRO_ERR_ADDRESS,
        Error::Unsupported(_) => ZIDRO_ERR_UNSUPPORTED,
        Error::Other(_) => ZIDRO_ERR_OTHER,
    };
    let msg = CString::new(e.to_string().replace('\0', "")).unwrap();
    LAST_ERROR.with(|l| *l.borrow_mut() = msg);
    code
}

/// Runs `f`, turning errors and panics into error codes.
fn guard(f: impl FnOnce() -> Result<(), Error>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => ZIDRO_OK,
        Ok(Err(e)) => fail(e),
        Err(_) => fail(Error::Other("the plugin panicked".into())),
    }
}

fn cstring(s: &str) -> CString {
    CString::new(s.replace('\0', "")).unwrap()
}

unsafe extern "C" fn list_processes<A: MemoryAdapter>(ctx: *mut c_void, cb: ZidroProcessCb, user: *mut c_void) -> i32 {
    // SAFETY: `ctx` is the adapter `Table::new` boxed.
    let adapter = unsafe { &*(ctx as *const A) };
    guard(|| {
        for p in adapter.processes()? {
            let name = cstring(&p.name);
            let path = p.path.map(|p| cstring(&p.to_string_lossy()));
            let item = ZidroProcess {
                pid: p.pid,
                name: name.as_ptr(),
                path: path.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
            };
            // SAFETY: the host passed a valid callback; `item` lives across the call.
            if unsafe { cb(user, &item) } != 0 {
                break;
            }
        }
        Ok(())
    })
}

/// What a plugin handle points to.
struct Handle(Box<dyn ProcessHandle>);

unsafe extern "C" fn open<A: MemoryAdapter>(ctx: *mut c_void, pid: u32, out: *mut *mut c_void) -> i32 {
    // SAFETY: `ctx` is the adapter `Table::new` boxed.
    let adapter = unsafe { &*(ctx as *const A) };
    guard(|| {
        let h = adapter.open(pid)?;
        // SAFETY: the host passes a valid out pointer.
        unsafe { *out = Box::into_raw(Box::new(Handle(h))) as *mut c_void };
        Ok(())
    })
}

unsafe extern "C" fn close(handle: *mut c_void) {
    if !handle.is_null() {
        // SAFETY: `handle` came from `open` and is closed once.
        drop(unsafe { Box::from_raw(handle as *mut Handle) });
    }
}

/// # Safety
/// `handle` must come from `open`.
unsafe fn process<'a>(handle: *mut c_void) -> &'a dyn ProcessHandle {
    // SAFETY: guaranteed by the caller.
    unsafe { &*(*(handle as *const Handle)).0 }
}

unsafe extern "C" fn read(handle: *mut c_void, addr: u64, buf: *mut u8, len: usize, n: *mut usize) -> i32 {
    // SAFETY: the host passes a handle from `open` and a buffer of `len` bytes.
    let (p, buf) = unsafe { (process(handle), std::slice::from_raw_parts_mut(buf, len)) };
    guard(|| {
        let read = p.read(addr, buf)?;
        // SAFETY: valid out pointer.
        unsafe { *n = read };
        Ok(())
    })
}

unsafe extern "C" fn write(handle: *mut c_void, addr: u64, buf: *const u8, len: usize, n: *mut usize) -> i32 {
    // SAFETY: the host passes a handle from `open` and a buffer of `len` bytes.
    let (p, data) = unsafe { (process(handle), std::slice::from_raw_parts(buf, len)) };
    guard(|| {
        let written = p.write(addr, data)?;
        // SAFETY: valid out pointer.
        unsafe { *n = written };
        Ok(())
    })
}

unsafe extern "C" fn regions(handle: *mut c_void, cb: ZidroRegionCb, user: *mut c_void) -> i32 {
    // SAFETY: the host passes a handle from `open`.
    let p = unsafe { process(handle) };
    guard(|| {
        for r in p.regions()? {
            let prot = |on, bit| if on { bit } else { 0 };
            let item = ZidroRegion {
                base: r.base,
                size: r.size,
                protection: prot(r.protection.read, ZIDRO_PROT_READ)
                    | prot(r.protection.write, ZIDRO_PROT_WRITE)
                    | prot(r.protection.execute, ZIDRO_PROT_EXECUTE),
                kind: match r.kind {
                    RegionKind::Image => ZIDRO_REGION_IMAGE,
                    RegionKind::Mapped => ZIDRO_REGION_MAPPED,
                    RegionKind::Private => ZIDRO_REGION_PRIVATE,
                },
            };
            // SAFETY: valid callback; `item` lives across the call.
            if unsafe { cb(user, &item) } != 0 {
                break;
            }
        }
        Ok(())
    })
}

unsafe extern "C" fn modules(handle: *mut c_void, cb: ZidroModuleCb, user: *mut c_void) -> i32 {
    // SAFETY: the host passes a handle from `open`.
    let p = unsafe { process(handle) };
    guard(|| {
        for m in p.modules()? {
            let name = cstring(&m.name);
            let path = m.path.map(|p| cstring(&p.to_string_lossy()));
            let item = ZidroModule {
                base: m.base,
                size: m.size,
                name: name.as_ptr(),
                path: path.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
            };
            // SAFETY: valid callback; `item` lives across the call.
            if unsafe { cb(user, &item) } != 0 {
                break;
            }
        }
        Ok(())
    })
}

unsafe extern "C" fn last_error(_ctx: *mut c_void, _handle: *mut c_void) -> *const c_char {
    LAST_ERROR.with(|l| l.borrow().as_ptr())
}

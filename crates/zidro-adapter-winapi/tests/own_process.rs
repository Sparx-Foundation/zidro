//! Runs the adapter against the test process itself.
#![cfg(windows)]

use zidro_adapter_winapi::WinApi;
use zidro_core::{MemoryAdapter, RegionKind};

#[test]
fn lists_this_process() {
    let me = std::process::id();
    let list = WinApi::new().processes().unwrap();
    assert!(list.iter().any(|p| p.pid == me), "own pid {me} missing from process list");
}

#[test]
fn reads_and_writes_own_memory() {
    let mut data = Box::new(*b"zidro test value");
    let addr = data.as_ptr() as u64;
    let p = WinApi::new().open(std::process::id()).unwrap();

    let mut buf = [0u8; 16];
    assert_eq!(p.read(addr, &mut buf).unwrap(), 16);
    assert_eq!(&buf, b"zidro test value");

    assert_eq!(p.write(addr + 6, b"TEST").unwrap(), 4);
    assert_eq!(&std::hint::black_box(&mut data)[..], b"zidro TEST value");
}

#[test]
fn regions_and_modules() {
    let p = WinApi::new().open(std::process::id()).unwrap();
    let regions = p.regions().unwrap();
    assert!(regions.windows(2).all(|w| w[0].end() <= w[1].base), "regions must be sorted and disjoint");

    let code = reads_and_writes_own_memory as fn() as usize as u64;
    let region = regions.iter().find(|r| r.contains(code)).expect("region of our own code");
    assert_eq!(region.kind, RegionKind::Image);
    assert!(region.protection.execute);

    let modules = p.modules().unwrap();
    assert!(modules[0].contains(code), "main executable must come first");
}

#[test]
fn short_read_at_region_end() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };
    // Two pages, the second one not accessible. Wine ignores page protection
    // for ReadProcessMemory, so this test only passes on real Windows.
    // SAFETY: plain allocation calls on our own process.
    let base = unsafe { VirtualAlloc(std::ptr::null(), 0x2000, MEM_RESERVE, PAGE_READWRITE) };
    assert!(!base.is_null());
    assert!(!unsafe { VirtualAlloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE) }.is_null());
    let second = unsafe { VirtualAlloc(base.byte_add(0x1000), 0x1000, MEM_COMMIT, PAGE_NOACCESS) };
    assert!(!second.is_null());
    let end = base as u64 + 0x1000;

    let p = WinApi::new().open(std::process::id()).unwrap();
    let mut buf = [0u8; 32];
    assert_eq!(p.read(end - 16, &mut buf).unwrap(), 16);
    assert!(p.read(end, &mut buf).is_err());
    assert!(p.regions().unwrap().iter().any(|r| r.base == base as u64 && r.size == 0x1000));

    // SAFETY: frees the reservation made above.
    unsafe { VirtualFree(base, 0, MEM_RELEASE) };
}

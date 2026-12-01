//! Calls functions of the test process itself through the Windows adapter.
#![cfg(windows)]

use std::time::Duration;

use zidro_adapter_winapi::WinApi;
use zidro_core::MemoryAdapter;
use zidro_inject::call_function;

extern "system" fn weighted(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64) -> u64 {
    a + 10 * b + 100 * c + 1_000 * d + 10_000 * e + 100_000 * f + 1_000_000 * g + 10_000_000 * h
}

extern "system" fn scale(a: f32, b: f64) -> f64 {
    a as f64 * b
}

#[test]
fn passes_eight_integer_arguments() {
    let p = WinApi::new().open(std::process::id()).unwrap();
    let f = weighted as *const () as u64;
    let r = call_function(&*p, f, &[1, 2, 3, 4, 5, 6, 7, 8], Duration::from_secs(5)).unwrap();
    assert_eq!(r.rax, 87_654_321);
}

#[test]
fn passes_and_returns_floats() {
    let p = WinApi::new().open(std::process::id()).unwrap();
    let f = scale as *const () as u64;
    let args = [1.5f32.to_bits() as u64, 4.0f64.to_bits()];
    let r = call_function(&*p, f, &args, Duration::from_secs(5)).unwrap();
    assert_eq!(r.as_f64(), 6.0);
}

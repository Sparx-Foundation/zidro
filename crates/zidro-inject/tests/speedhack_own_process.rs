//! Speeds up the test process's own clock through the Windows adapter:
//! `Instant` (QueryPerformanceCounter) runs faster while it is set.
#![cfg(all(windows, target_arch = "x86_64"))]

use std::time::{Duration, Instant};

use zidro_adapter_winapi::WinApi;
use zidro_core::MemoryAdapter;
use zidro_inject::speed;

/// How long a real sleep of `real` looks to `Instant`.
fn measured(real: Duration) -> Duration {
    let t = Instant::now();
    std::thread::sleep(real);
    t.elapsed()
}

#[test]
fn speeds_up_and_restores_the_own_clock() {
    let p = WinApi::new().open(std::process::id()).unwrap();
    let real = Duration::from_millis(300);

    let st = speed::set(&*p, 4.0).unwrap();
    assert!(st.hooked > 0, "{st:?}");
    let fast = measured(real);
    assert!(fast >= real * 3, "at 4× a {real:?} sleep took {fast:?}");

    speed::set(&*p, 1.0).unwrap();
    let normal = measured(real);
    assert!(normal < real * 2, "at 1× a {real:?} sleep took {normal:?}");

    let before = Instant::now();
    assert!(speed::remove(&*p).unwrap() > 0);
    assert!(speed::status(&*p).unwrap().is_none());
    // Back on the real clock, which is behind the fake one: Instant saturates instead of panicking.
    let _ = before.elapsed();
}

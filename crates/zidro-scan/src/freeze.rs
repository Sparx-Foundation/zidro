//! Keeps values fixed by writing them again and again from a background thread.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use zidro_core::ProcessHandle;

/// Addresses and the bytes to keep there.
type Entries = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;

pub struct Freezer {
    entries: Entries,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Freezer {
    pub fn new(handle: Arc<dyn ProcessHandle>, interval: Duration) -> Freezer {
        let entries: Entries = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (entries, stop) = (entries.clone(), stop.clone());
            std::thread::Builder::new()
                .name("zidro-freeze".into())
                .spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let list = entries.lock().unwrap().clone();
                        for (addr, bytes) in &list {
                            // A failed write (page gone, protection) is retried next round.
                            let _ = handle.write(*addr, bytes);
                        }
                        std::thread::park_timeout(interval);
                    }
                })
                .expect("spawn freeze thread")
        };
        Freezer { entries, stop, thread: Some(thread) }
    }

    /// Replaces the set of frozen values.
    pub fn set(&self, entries: Vec<(u64, Vec<u8>)>) {
        *self.entries.lock().unwrap() = entries;
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Drop for Freezer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.thread().unpark();
            let _ = t.join();
        }
    }
}

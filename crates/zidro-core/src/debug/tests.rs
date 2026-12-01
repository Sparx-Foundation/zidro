//! The engine against a tiny simulated CPU with one thread.
//!
//! Code at 0x1000, one byte per instruction: `CC` is int3, `E8` calls 0x1008,
//! `C3` returns, `EB` jumps back to 0x1000, anything else adds 1 to rax.

use super::*;

const CODE: [u8; 11] = [0x90, 0x90, 0xE8, 0x90, 0xEB, 0, 0, 0, 0x90, 0x90, 0xC3];
const BASE: u64 = 0x1000;
const STACK: u64 = 0x8000;

struct Cpu {
    code: Vec<u8>,
    regs: Registers,
    stack: Vec<u64>,
    hardware: [Option<u64>; MAX_BREAKPOINTS],
    /// Reported an event and waits for `resume`.
    stopped: bool,
    detached: bool,
    steps: u64,
}

#[derive(Clone)]
struct Fake(Arc<Mutex<Cpu>>);

impl Fake {
    fn new() -> Fake {
        Fake(Arc::new(Mutex::new(Cpu {
            code: CODE.to_vec(),
            regs: Registers { rip: BASE, rsp: STACK, ..Default::default() },
            stack: Vec::new(),
            hardware: [None; MAX_BREAKPOINTS],
            stopped: false,
            detached: false,
            steps: 0,
        })))
    }
    fn cpu(&self) -> std::sync::MutexGuard<'_, Cpu> {
        self.0.lock().unwrap()
    }
}

impl Cpu {
    /// Runs one instruction, or reports why it can't.
    fn exec(&mut self) -> Option<Event> {
        let rip = self.regs.rip;
        if self.regs.rflags & RESUME_FLAG == 0
            && let Some(i) = self.hardware.iter().position(|&s| s == Some(rip))
        {
            return Some(Event::Trap { thread: 1, dr6: 1 << i });
        }
        self.regs.rflags &= !RESUME_FLAG;
        self.steps += 1;
        match self.code[(rip - BASE) as usize] {
            0xCC => {
                self.regs.rip += 1;
                return Some(Event::Int3 { thread: 1, addr: rip });
            }
            0xE8 => {
                self.stack.push(rip + 1);
                self.regs.rsp -= 8;
                self.regs.rip = BASE + 8;
            }
            0xC3 => {
                self.regs.rip = self.stack.pop().unwrap();
                self.regs.rsp += 8;
            }
            0xEB => self.regs.rip = BASE,
            _ => {
                self.regs.rax += 1;
                self.regs.rip += 1;
            }
        }
        None
    }
}

impl Backend for Fake {
    fn wait(&mut self, _: Duration) -> std::result::Result<Option<Event>, String> {
        let mut c = self.cpu();
        if c.stopped {
            drop(c);
            std::thread::sleep(Duration::from_millis(1));
            return Ok(None);
        }
        for _ in 0..50 {
            if let Some(ev) = c.exec() {
                c.stopped = true;
                return Ok(Some(ev));
            }
        }
        Ok(None)
    }
    fn registers(&mut self, _: u32) -> Option<Registers> {
        Some(self.cpu().regs)
    }
    fn set_registers(&mut self, _: u32, r: &Registers) -> bool {
        self.cpu().regs = *r;
        true
    }
    fn set_hardware(&mut self, slots: [Option<u64>; MAX_BREAKPOINTS]) {
        self.cpu().hardware = slots;
    }
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> usize {
        let c = self.cpu();
        let off = (addr - BASE) as usize;
        buf.copy_from_slice(&c.code[off..off + buf.len()]);
        buf.len()
    }
    fn write_code(&mut self, addr: u64, data: &[u8]) -> bool {
        let mut c = self.cpu();
        let off = (addr - BASE) as usize;
        c.code[off..off + data.len()].copy_from_slice(data);
        true
    }
    fn resume(&mut self, _: u32, how: Resume) {
        let mut c = self.cpu();
        assert!(c.stopped, "resumed a running thread");
        c.stopped = false;
        if how == Resume::Step {
            match c.exec() {
                // Single steps over an int3 aren't used by the engine.
                Some(Event::Int3 { .. }) => panic!("stepped into an int3"),
                Some(ev) => {
                    c.stopped = true;
                    drop(c);
                    PENDING.with(|p| p.set(Some(ev)));
                }
                None => {
                    c.stopped = true;
                    drop(c);
                    PENDING.with(|p| p.set(Some(Event::Trap { thread: 1, dr6: DR6_STEP })));
                }
            }
        }
    }
    fn detach(&mut self) {
        let mut c = self.cpu();
        c.detached = true;
        c.stopped = false;
    }
}

thread_local! {
    /// The trap a step produced, reported by the next `wait`.
    static PENDING: std::cell::Cell<Option<Event>> = const { std::cell::Cell::new(None) };
}

/// Wraps `Fake` so `wait` reports a pending step first.
struct Stepper(Fake);

impl Backend for Stepper {
    fn wait(&mut self, t: Duration) -> std::result::Result<Option<Event>, String> {
        if let Some(ev) = PENDING.with(|p| p.take()) {
            return Ok(Some(ev));
        }
        self.0.wait(t)
    }
    fn registers(&mut self, t: u32) -> Option<Registers> {
        self.0.registers(t)
    }
    fn set_registers(&mut self, t: u32, r: &Registers) -> bool {
        self.0.set_registers(t, r)
    }
    fn set_hardware(&mut self, s: [Option<u64>; MAX_BREAKPOINTS]) {
        self.0.set_hardware(s)
    }
    fn read(&mut self, a: u64, b: &mut [u8]) -> usize {
        self.0.read(a, b)
    }
    fn write_code(&mut self, a: u64, d: &[u8]) -> bool {
        self.0.write_code(a, d)
    }
    fn resume(&mut self, t: u32, h: Resume) {
        self.0.resume(t, h)
    }
    fn detach(&mut self) {
        self.0.detach()
    }
}

fn start(list: Vec<Breakpoint>) -> (Fake, Box<dyn Debugger>) {
    let fake = Fake::new();
    let f = fake.clone();
    let d = spawn(move || Ok(Stepper(f)), list).unwrap();
    (fake, d)
}

fn bp(addr: u64, kind: BreakKind, pause: bool) -> Breakpoint {
    Breakpoint { addr, kind, condition: None, pause }
}

fn wait_stop(d: &dyn Debugger) -> Stop {
    let start = Instant::now();
    loop {
        if let Some(s) = d.stopped() {
            return s;
        }
        assert!(start.elapsed() < Duration::from_secs(5), "never stopped");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn wait_hits(d: &mut dyn Debugger, n: usize) -> Vec<WatchHit> {
    let start = Instant::now();
    let mut hits = Vec::new();
    while hits.len() < n {
        hits.extend(d.take_hits());
        assert!(start.elapsed() < Duration::from_secs(5), "only {} hits", hits.len());
        std::thread::sleep(Duration::from_millis(1));
    }
    hits
}

#[test]
fn counts_software_and_hardware_hits() {
    for kind in [BreakKind::Software, BreakKind::Hardware] {
        let (fake, mut d) = start(vec![bp(0x1001, kind, false)]);
        let hits = wait_hits(&mut *d, 20);
        assert!(hits.iter().all(|h| h.registers.rip == 0x1001), "{kind:?}");
        if kind == BreakKind::Software {
            assert_eq!(d.originals(), vec![(0x1001, 0x90)]);
        }
        drop(d);
        let c = fake.cpu();
        assert!(c.detached);
        assert_eq!(c.code, CODE, "{kind:?}: code restored");
        assert_eq!(c.hardware, [None; 4]);
        // Every loop adds 5 to rax; each hit must still run the instruction once.
        assert!(c.regs.rax >= 4 * 19, "{kind:?}: rax {}", c.regs.rax);
    }
}

#[test]
fn holds_steps_and_runs_to_the_return() {
    for kind in [BreakKind::Software, BreakKind::Hardware] {
        let (fake, mut d) = start(vec![bp(0x1001, kind, true)]);
        let s = wait_stop(&*d);
        assert_eq!((s.registers.rip, s.reason), (0x1001, StopReason::Breakpoint(0x1001)), "{kind:?}");
        let rax = s.registers.rax;
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(fake.cpu().regs.rax, rax, "held");

        d.step();
        let s = wait_stop(&*d);
        assert_eq!((s.registers.rip, s.reason, s.registers.rax), (0x1002, StopReason::Step, rax + 1));
        d.step();
        let s = wait_stop(&*d);
        assert_eq!(s.registers.rip, 0x1008, "stepped into the call");
        assert_eq!(s.registers.rsp, STACK - 8);

        // Step out: run to the return address once the frame is gone.
        d.run_to(0x1003, STACK);
        let s = wait_stop(&*d);
        assert_eq!((s.registers.rip, s.reason, s.registers.rsp), (0x1003, StopReason::Arrived, STACK));
        assert_eq!(fake.cpu().code, if kind == BreakKind::Software { with_int3(1) } else { CODE.to_vec() });

        // Resuming runs a whole loop and stops at the breakpoint again.
        d.resume();
        let s = wait_stop(&*d);
        assert_eq!(s.registers.rip, 0x1001);
        assert_eq!(s.registers.rax, rax + 5);
        drop(d);
        assert_eq!(fake.cpu().code, CODE);
    }
}

fn with_int3(at: usize) -> Vec<u8> {
    let mut c = CODE.to_vec();
    c[at] = INT3;
    c
}

#[test]
fn conditions_filter_hits() {
    let mut b = bp(0x1001, BreakKind::Software, false);
    // rax is 5n+1 at 0x1001, so even every other loop.
    b.condition = Some(Condition::parse("rax & 1 == 0").unwrap());
    let (_fake, mut d) = start(vec![b]);
    let hits = wait_hits(&mut *d, 10);
    assert!(hits.iter().all(|h| h.registers.rax & 1 == 0));
    let rax: Vec<u64> = hits.iter().map(|h| h.registers.rax).collect();
    assert!(rax.windows(2).all(|w| w[1] - w[0] == 10), "{rax:?}");
}

#[test]
fn edits_registers_and_changes_breakpoints() {
    let (fake, mut d) = start(vec![bp(0x1001, BreakKind::Software, true)]);
    let mut s = wait_stop(&*d);
    s.registers.rax = 0x1000;
    d.set_registers(s.registers);
    // A second breakpoint, in hardware, and the first one gone.
    d.set_breakpoints(vec![bp(0x1009, BreakKind::Hardware, true)]).unwrap();
    d.resume();
    let s = wait_stop(&*d);
    assert_eq!(s.registers.rip, 0x1009);
    assert_eq!(s.registers.rax, 0x1000 + 2);
    assert_eq!(fake.cpu().code, CODE);
    assert!(d.set_breakpoints((0..5).map(|i| bp(0x1000 + i, BreakKind::Hardware, false)).collect()).is_err());
}

#[test]
fn run_to_skips_deeper_frames() {
    // Run to 0x1009 (inside the call) but only with rsp >= STACK, which never
    // happens there: the thread keeps running and nothing stops.
    let (fake, mut d) = start(vec![bp(0x1000, BreakKind::Software, true)]);
    wait_stop(&*d);
    d.run_to(0x1009, STACK);
    std::thread::sleep(Duration::from_millis(30));
    assert!(d.stopped().is_none_or(|s| s.registers.rip == 0x1000), "never arrives in the deeper frame");
    drop(d);
    assert_eq!(fake.cpu().code, CODE);
}

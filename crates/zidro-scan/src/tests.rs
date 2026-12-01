use std::sync::Mutex;

use zidro_core::{Error, Module, ProcessHandle, Protection, Region, RegionKind};

use crate::*;

/// A process with a few regions backed by buffers that tests can change.
struct Fake {
    regions: Vec<(Region, Mutex<Vec<u8>>)>,
}

impl Fake {
    fn new(regions: Vec<(u64, usize, bool, RegionKind)>) -> Fake {
        Fake {
            regions: regions
                .into_iter()
                .map(|(base, size, write, kind)| {
                    let protection = Protection { read: true, write, execute: false };
                    (Region { base, size: size as u64, protection, kind }, Mutex::new(vec![0; size]))
                })
                .collect(),
        }
    }

    fn poke(&self, addr: u64, data: &[u8]) {
        self.write(addr, data).unwrap();
    }

    fn list(&self) -> Vec<Region> {
        self.regions.iter().map(|(r, _)| r.clone()).collect()
    }
}

impl ProcessHandle for Fake {
    fn pid(&self) -> u32 {
        1
    }
    fn read(&self, addr: u64, buf: &mut [u8]) -> zidro_core::Result<usize> {
        let (r, mem) =
            self.regions.iter().find(|(r, _)| r.contains(addr)).ok_or(Error::InvalidAddress { addr, len: 0 })?;
        let mem = mem.lock().unwrap();
        let off = (addr - r.base) as usize;
        let n = buf.len().min(mem.len() - off);
        buf[..n].copy_from_slice(&mem[off..off + n]);
        Ok(n)
    }
    fn write(&self, addr: u64, data: &[u8]) -> zidro_core::Result<usize> {
        let (r, mem) =
            self.regions.iter().find(|(r, _)| r.contains(addr)).ok_or(Error::InvalidAddress { addr, len: 0 })?;
        let off = (addr - r.base) as usize;
        mem.lock().unwrap()[off..off + data.len()].copy_from_slice(data);
        Ok(data.len())
    }
    fn regions(&self) -> zidro_core::Result<Vec<Region>> {
        Ok(self.list())
    }
    fn modules(&self) -> zidro_core::Result<Vec<Module>> {
        Ok(vec![])
    }
}

fn opts(ty: ValueType, compare: Compare, value: &str) -> ScanOptions {
    ScanOptions {
        ty: ty.into(),
        compare,
        value: value.into(),
        value2: String::new(),
        align: ty.size(),
        filter: RegionFilter::default(),
        rounding: Rounding::default(),
    }
}

fn run(p: &Fake, o: &ScanOptions, prev: Option<&Results>) -> Results {
    scan(p, &p.list(), o, prev, &Progress::default()).unwrap()
}

fn addrs(r: &Results) -> Vec<u64> {
    r.iter().map(|h| h.address).collect()
}

fn private(base: u64, size: usize) -> (u64, usize, bool, RegionKind) {
    (base, size, true, RegionKind::Private)
}

#[test]
fn exact_respects_alignment() {
    let p = Fake::new(vec![private(0x1000, 0x1000)]);
    p.poke(0x1010, &100i32.to_le_bytes());
    p.poke(0x1021, &100i32.to_le_bytes());
    let r = run(&p, &opts(ValueType::I32, Compare::Exact, "100"), None);
    assert_eq!(addrs(&r), [0x1010]);
    assert_eq!(r.get(0).unwrap().previous, 100i32.to_le_bytes());

    let mut o = opts(ValueType::I32, Compare::Exact, "100");
    o.align = 1;
    assert_eq!(addrs(&run(&p, &o, None)), [0x1010, 0x1021]);
}

#[test]
fn finds_values_across_chunk_boundaries_and_at_region_end() {
    let size = 5 << 20;
    let p = Fake::new(vec![private(0x10_0000, size)]);
    let across = 0x10_0000 + (2 << 20) - 2;
    let last = 0x10_0000 + size as u64 - 4;
    p.poke(across, &0x1234_5678u32.to_le_bytes());
    p.poke(last, &0x1234_5678u32.to_le_bytes());
    let mut o = opts(ValueType::U32, Compare::Exact, "0x12345678");
    o.align = 1;
    assert_eq!(addrs(&run(&p, &o, None)), [across, last]);
}

#[test]
fn next_scan_narrows() {
    let p = Fake::new(vec![private(0x1000, 0x100), private(0x8000, 0x100)]);
    for a in [0x1000, 0x1008, 0x8010] {
        p.poke(a, &100u16.to_le_bytes());
    }
    let first = run(&p, &opts(ValueType::U16, Compare::Exact, "100"), None);
    assert_eq!(first.len(), 3);
    p.poke(0x1008, &97u16.to_le_bytes());
    let next = run(&p, &opts(ValueType::U16, Compare::Exact, "100"), Some(&first));
    assert_eq!(addrs(&next), [0x1000, 0x8010]);
    let changed = run(&p, &opts(ValueType::U16, Compare::Changed, ""), Some(&first));
    assert_eq!(addrs(&changed), [0x1008]);
    assert_eq!(changed.get(0).unwrap().previous, 97u16.to_le_bytes());
}

#[test]
fn unknown_initial_value_then_changes() {
    let p = Fake::new(vec![private(0x1000, 0x40)]);
    p.poke(0x1010, &50i32.to_le_bytes());
    p.poke(0x1020, &50i32.to_le_bytes());
    let all = run(&p, &opts(ValueType::I32, Compare::Unknown, ""), None);
    assert_eq!(all.len(), 16);
    assert_eq!(all.get(4).unwrap().address, 0x1010);
    assert_eq!(all.get(4).unwrap().previous, 50i32.to_le_bytes());

    p.poke(0x1010, &60i32.to_le_bytes());
    p.poke(0x1020, &40i32.to_le_bytes());
    let up = run(&p, &opts(ValueType::I32, Compare::Increased, ""), Some(&all));
    assert_eq!(addrs(&up), [0x1010]);
    let down = run(&p, &opts(ValueType::I32, Compare::Decreased, ""), Some(&all));
    assert_eq!(addrs(&down), [0x1020]);
    let same = run(&p, &opts(ValueType::I32, Compare::Unchanged, ""), Some(&all));
    assert_eq!(same.len(), 14);
}

#[test]
fn floats_match_as_typed() {
    let p = Fake::new(vec![private(0x1000, 0x40)]);
    p.poke(0x1000, &87.46f32.to_le_bytes());
    p.poke(0x1004, &87.56f32.to_le_bytes());
    p.poke(0x1008, &87.0f32.to_le_bytes());
    let r = run(&p, &opts(ValueType::F32, Compare::Exact, "87.5"), None);
    assert_eq!(addrs(&r), [0x1000]);
    // Without decimals, everything that rounds to 87 matches.
    let r = run(&p, &opts(ValueType::F32, Compare::Exact, "87"), None);
    assert_eq!(addrs(&r), [0x1000, 0x1008]);
}

#[test]
fn bigger_smaller_between() {
    let p = Fake::new(vec![private(0x1000, 0x10)]);
    for (i, v) in [5i8, -3, 10, 7].into_iter().enumerate() {
        p.poke(0x1000 + i as u64, &v.to_le_bytes());
    }
    // The remaining bytes are 0.
    let r = run(&p, &opts(ValueType::I8, Compare::Bigger, "6"), None);
    assert_eq!(addrs(&r), [0x1002, 0x1003]);
    let r = run(&p, &opts(ValueType::I8, Compare::Smaller, "0"), None);
    assert_eq!(addrs(&r), [0x1001]);
    let mut o = opts(ValueType::I8, Compare::Between, "8");
    o.value2 = "5".into();
    assert_eq!(addrs(&run(&p, &o, None)), [0x1000, 0x1003]);
}

#[test]
fn region_filter() {
    let p = Fake::new(vec![
        private(0x1000, 0x10),
        (0x2000, 0x10, false, RegionKind::Private),
        (0x3000, 0x10, true, RegionKind::Image),
    ]);
    for a in [0x1000, 0x2000, 0x3000] {
        p.poke(a, &[7]);
    }
    let mut o = opts(ValueType::U8, Compare::Exact, "7");
    assert_eq!(addrs(&run(&p, &o, None)), [0x1000, 0x3000]);
    o.filter.include_images = false;
    assert_eq!(addrs(&run(&p, &o, None)), [0x1000]);
    o.filter = RegionFilter { range: Some((0x2000, 0x3001)), ..RegionFilter::all() };
    assert_eq!(addrs(&run(&p, &o, None)), [0x2000, 0x3000]);
}

#[test]
fn errors() {
    let p = Fake::new(vec![private(0x1000, 0x10)]);
    let err = |o: &ScanOptions, prev| scan(&p, &p.list(), o, prev, &Progress::default()).unwrap_err().to_string();
    assert_eq!(err(&opts(ValueType::U8, Compare::Exact, "300"), None), "\"300\" is not a valid u8 value");
    assert_eq!(err(&opts(ValueType::U8, Compare::Changed, ""), None), "this comparison needs a previous scan");
    let first = run(&p, &opts(ValueType::U8, Compare::Unknown, ""), None);
    assert!(err(&opts(ValueType::U8, Compare::Unknown, ""), Some(&first)).contains("new scan"));
    assert!(err(&opts(ValueType::U16, Compare::Exact, "1"), Some(&first)).contains("used u8"));

    let progress = Progress::default();
    progress.cancel();
    let r = scan(&p, &p.list(), &opts(ValueType::U8, Compare::Exact, "0"), None, &progress);
    assert!(matches!(r, Err(ScanError::Cancelled)));
}

#[test]
fn freezer_keeps_writing() {
    let p = std::sync::Arc::new(Fake::new(vec![private(0x1000, 0x10)]));
    let f = Freezer::new(p.clone(), std::time::Duration::from_millis(5));
    f.set(vec![(0x1004, vec![42])]);
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(5));
        p.poke(0x1004, &[0]);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut b = [0u8];
        p.read(0x1004, &mut b).unwrap();
        if b[0] == 42 {
            return;
        }
    }
    panic!("value was not written back");
}

/// `cargo test -p zidro-scan --release -- --ignored --nocapture throughput`
#[test]
#[ignore]
fn throughput() {
    let size = 64 << 20;
    let regions: Vec<_> = (0..16).map(|i| private(0x1_0000_0000 + i * 0x1000_0000, size)).collect();
    let p = Fake::new(regions);
    let total = 16 * size as u64;
    for (name, o) in [
        ("exact i32", opts(ValueType::I32, Compare::Exact, "100")),
        ("exact f32", opts(ValueType::F32, Compare::Exact, "87.5")),
        ("unknown i32", opts(ValueType::I32, Compare::Unknown, "")),
    ] {
        let t = std::time::Instant::now();
        let r = run(&p, &o, None);
        let s = t.elapsed().as_secs_f64();
        println!("{name}: {:.0} MB/s ({} hits)", total as f64 / s / 1e6, r.len());
    }
    let all = run(&p, &opts(ValueType::I32, Compare::Unknown, ""), None);
    let t = std::time::Instant::now();
    let r = run(&p, &opts(ValueType::I32, Compare::Unchanged, ""), Some(&all));
    println!("next unchanged over {} slots: {:.2} s", all.len(), t.elapsed().as_secs_f64());
    assert_eq!(r.len(), all.len());
}

#[test]
fn pattern_parsing() {
    let p = Pattern::parse("48 8b 05 ?? ? 4? ?8 C3").unwrap();
    assert_eq!(p.to_string(), "48 8B 05 ?? ?? 4? ?8 C3");
    assert_eq!(Pattern::parse("488B05").unwrap().to_string(), "48 8B 05");
    assert_eq!(Pattern::from_bytes(&[Some(0x90), None]).unwrap().to_string(), "90 ??");
    assert_eq!(Pattern::parse("  "), Err(PatternError::Empty));
    assert_eq!(Pattern::parse("?? ??"), Err(PatternError::AllWildcards));
    assert_eq!(Pattern::parse("48 XY"), Err(PatternError::BadByte("XY".into())));
    assert_eq!(Pattern::parse("123"), Err(PatternError::BadByte("3".into())));
    assert!(p.matches(&[0x48, 0x8B, 0x05, 1, 2, 0x4F, 0x18, 0xC3]));
    assert!(!p.matches(&[0x48, 0x8B, 0x05, 1, 2, 0x5F, 0x18, 0xC3]));
    assert!(!p.matches(&[0x48, 0x8B]));
}

#[test]
fn pattern_scan_finds_matches_across_chunks() {
    let size = 5 << 20;
    let p = Fake::new(vec![private(0x10_0000, size), (0x80_0000, 0x1000, false, RegionKind::Image)]);
    let code = [0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44, 0xC3];
    let across = 0x10_0000 + (2 << 20) - 3;
    let last = 0x10_0000 + size as u64 - code.len() as u64;
    p.poke(0x10_0010, &code);
    p.poke(across, &code);
    p.poke(last, &code);
    p.poke(0x80_0100, &code);
    let pat = Pattern::parse("48 8B 05 ?? ?? ?? ?? C3").unwrap();
    let filter = RegionFilter::all();
    let hits = scan_pattern(&p, &p.list(), &pat, &filter, 0, &Progress::default()).unwrap();
    assert_eq!(hits.addresses, [0x10_0010, across, last, 0x80_0100]);
    assert!(!hits.truncated);
    let hits = scan_pattern(&p, &p.list(), &pat, &filter, 2, &Progress::default()).unwrap();
    assert_eq!((hits.addresses.len(), hits.truncated), (2, true));
    let only_images = RegionFilter { range: Some((0x80_0000, 0x80_1000)), ..filter };
    let hits = scan_pattern(&p, &p.list(), &pat, &only_images, 0, &Progress::default()).unwrap();
    assert_eq!(hits.addresses, [0x80_0100]);
}

#[test]
fn text_patterns() {
    let exact = Pattern::text("Hero", false, true).unwrap();
    assert_eq!(exact.find_all(b"xHero hero HERO"), [1]);
    let any_case = Pattern::text("Hero", false, false).unwrap();
    assert_eq!(any_case.find_all(b"xHero hero HERO Herb"), [1, 6, 11]);
    let wide: Vec<u8> = "a Hero, HERO".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(Pattern::text("hero", true, false).unwrap().find_all(&wide), [4, 16]);
    assert_eq!(Pattern::text("Hero", true, true).unwrap().find_all(&wide), [4]);
    // non-ASCII stays exact, and digits are not letters
    assert_eq!(Pattern::text("Größe 2", false, false).unwrap().find_all("GRÖßE 2 größe 2".as_bytes()), [10]);
    assert_eq!(Pattern::text("", false, false), Err(PatternError::Empty));
}

#[test]
fn pointer_scan_finds_chains_from_modules() {
    // game.exe's data at 0x40_0000, a heap at 0x100_0000
    let p = Fake::new(vec![(0x40_0000, 0x1000, true, RegionKind::Image), private(0x100_0000, 0x10_0000)]);
    let game = Module { name: "game.exe".into(), base: 0x3F_F000, size: 0x2000, path: None };
    let (world, player, health) = (0x100_2000u64, 0x100_8000u64, 0x100_8038u64);
    p.poke(0x40_0120, &world.to_le_bytes()); // game.exe+1120 -> world
    p.poke(world + 0x10, &player.to_le_bytes()); // world+10 -> player
    p.poke(0x40_0200, &player.to_le_bytes()); // game.exe+1200 -> player as well
    let scan = |depth| {
        let o = PointerOptions { max_depth: depth, max_offset: 0x100, limit: 100, ..Default::default() };
        scan_pointers(&p, &p.list(), std::slice::from_ref(&game), health, &o, &Progress::default()).unwrap()
    };
    let one = scan(1);
    assert_eq!(one.paths.iter().map(ToString::to_string).collect::<Vec<_>>(), ["[game.exe+1200]+38"]);
    let two = scan(2);
    let texts: Vec<String> = two.paths.iter().map(ToString::to_string).collect();
    assert_eq!(texts, ["[game.exe+1200]+38", "[[game.exe+1120]+10]+38"]);
    assert_eq!(two.paths[1].offsets, [0x10, 0x38]);
    // The text is an address expression, as the address list takes it.
    let expr = zidro_core::address::Expr::parse(&texts[1]).unwrap();
    let read_ptr = |a| {
        let mut b = [0u8; 8];
        p.read(a, &mut b).ok().map(|_| u64::from_le_bytes(b))
    };
    assert_eq!(expr.eval(std::slice::from_ref(&game), &read_ptr), Ok(health));
    // Paths still resolve after the heap moved things around.
    let read = |a| {
        let mut b = [0u8; 8];
        p.read(a, &mut b).ok().map(|_| u64::from_le_bytes(b))
    };
    assert_eq!(two.paths[1].resolve(std::slice::from_ref(&game), &read), Some(health));
    let moved = 0x100_9000u64;
    p.poke(world + 0x10, &moved.to_le_bytes());
    assert_eq!(two.paths[1].resolve(std::slice::from_ref(&game), &read), Some(moved + 0x38));
    assert_eq!(two.paths[0].resolve(&[], &read), None);
}

#[test]
fn protection_filter() {
    let region = |write, execute| Region {
        base: 0,
        size: 1,
        protection: Protection { read: true, write, execute },
        kind: RegionKind::Private,
    };
    let (rw, rx, r) = (region(true, false), region(false, true), region(false, false));
    let f = RegionFilter::default();
    assert!(f.accepts(&rw) && !f.accepts(&rx) && !f.accepts(&r));
    let f = RegionFilter { writable: Tri::Any, executable: Tri::Yes, ..f };
    assert!(!f.accepts(&rw) && f.accepts(&rx) && !f.accepts(&r));
    let f = RegionFilter { writable: Tri::No, executable: Tri::No, ..f };
    assert!(!f.accepts(&rw) && !f.accepts(&rx) && f.accepts(&r));
    assert!(RegionFilter::all().accepts(&rx));
    assert_eq!(Tri::Yes.next().next().next(), Tri::Yes);
}

fn typed(ty: ScanType, compare: Compare, value: &str, align: usize) -> ScanOptions {
    ScanOptions {
        ty,
        compare,
        value: value.into(),
        value2: String::new(),
        align,
        filter: RegionFilter::default(),
        rounding: Rounding::default(),
    }
}

fn values(r: &Results) -> Vec<(u64, String)> {
    r.iter().map(|h| (h.address, h.format())).collect()
}

#[test]
fn all_types_keep_their_type() {
    let p = Fake::new(vec![private(0x1000, 0x40)]);
    p.poke(0x1000, &100i32.to_le_bytes());
    p.poke(0x1010, &100.25f32.to_le_bytes());
    p.poke(0x1018, &100u16.to_le_bytes());
    let o = typed(ScanType::All, Compare::Exact, "100", 2);
    let r = run(&p, &o, None);
    let found: Vec<(u64, Option<ValueType>)> = r.iter().map(|h| (h.address, h.layout.value_type())).collect();
    for want in [
        (0x1000, Some(ValueType::I32)),
        (0x1000, Some(ValueType::U8)),
        (0x1000, Some(ValueType::I64)),
        (0x1010, Some(ValueType::F32)),
        (0x1018, Some(ValueType::U16)),
    ] {
        assert!(found.contains(&want), "{want:X?} in {found:X?}");
    }
    // A float value skips the integer types.
    let r = run(&p, &typed(ScanType::All, Compare::Exact, "100.3", 2), None);
    assert_eq!(
        r.iter().map(|h| (h.address, h.layout.value_type())).collect::<Vec<_>>(),
        [(0x1010, Some(ValueType::F32))]
    );
    // Next scans keep the types: the i32 grows.
    let r = run(&p, &o, None);
    p.poke(0x1000, &150i32.to_le_bytes());
    let next = run(&p, &typed(ScanType::All, Compare::Increased, "", 2), Some(&r));
    assert!(next.iter().any(|h| h.address == 0x1000 && h.layout.value_type() == Some(ValueType::I32)));
    assert!(next.iter().all(|h| h.address != 0x1018));
    let err = scan(&p, &p.list(), &typed(ScanType::All, Compare::Unknown, "", 4), None, &Progress::default());
    assert!(matches!(err, Err(ScanError::Unsupported(..))));
}

#[test]
fn text_and_bytes_with_next_scans() {
    let p = Fake::new(vec![private(0x1000, 0x100)]);
    p.poke(0x1010, b"Gold: 50");
    p.poke(0x1080, b"gold: 70");
    let text = |v: &str, case_sensitive| typed(ScanType::Text { utf16: false, case_sensitive }, Compare::Exact, v, 1);
    let r = run(&p, &text("GOLD", false), None);
    assert_eq!(values(&r), [(0x1010, "Gold".into()), (0x1080, "gold".into())]);
    // Next scan with a longer text, case sensitive this time.
    let r = run(&p, &text("Gold: 5", true), Some(&r));
    assert_eq!(values(&r), [(0x1010, "Gold: 5".into())]);
    p.poke(0x1016, b"9");
    let changed =
        run(&p, &typed(ScanType::Text { utf16: false, case_sensitive: true }, Compare::Changed, "", 1), Some(&r));
    assert_eq!(values(&changed), [(0x1010, "Gold: 9".into())]);

    let bytes = run(&p, &typed(ScanType::Bytes, Compare::Exact, "6F 6C ?? 3A", 1), None);
    assert_eq!(addrs(&bytes), [0x1011, 0x1081]);
    p.poke(0x1082, b"X");
    let bytes = run(&p, &typed(ScanType::Bytes, Compare::Unchanged, "", 1), Some(&bytes));
    assert_eq!(values(&bytes), [(0x1011, "6F 6C 64 3A".into())]);
    let err = scan(&p, &p.list(), &typed(ScanType::Bytes, Compare::Bigger, "1", 1), None, &Progress::default());
    assert!(matches!(err, Err(ScanError::Unsupported(..))));

    let utf16: Vec<u8> = "Kraft".encode_utf16().flat_map(u16::to_le_bytes).collect();
    p.poke(0x10C0, &utf16);
    let r = run(&p, &typed(ScanType::Text { utf16: true, case_sensitive: false }, Compare::Exact, "kraft", 2), None);
    assert_eq!(values(&r), [(0x10C0, "Kraft".into())]);
}

#[test]
fn binary_and_groups() {
    let p = Fake::new(vec![private(0x1000, 0x40)]);
    p.poke(0x1004, &[0b1011_0101]);
    p.poke(0x1020, &100i32.to_le_bytes());
    p.poke(0x1024, &1.5f32.to_le_bytes());
    p.poke(0x102C, &7u8.to_le_bytes());
    let r = run(&p, &typed(ScanType::Binary, Compare::Exact, "1?11 0101", 1), None);
    assert_eq!(values(&r), [(0x1004, "10110101".into())]);

    let o = typed(ScanType::Group, Compare::Exact, "i32:100 f32:1.5 skip:4 u8:*", 4);
    let r = run(&p, &o, None);
    assert_eq!(values(&r), [(0x1020, "100, 1.5, 7".into())]);
    p.poke(0x1020, &101i32.to_le_bytes());
    assert!(run(&p, &o, Some(&r)).is_empty());
    let changed = run(&p, &typed(ScanType::Group, Compare::Changed, "", 4), Some(&r));
    assert_eq!(addrs(&changed), [0x1020]);
}

#[test]
fn custom_types() {
    let p = Fake::new(vec![private(0x1000, 0x20)]);
    let ty = CustomType { big_endian: true, scale: 0.125, ..CustomType::new("pos", ValueType::I32) };
    p.poke(0x1008, &ty.encode("40").unwrap());
    let o = typed(ScanType::Custom(ty.clone()), Compare::Exact, "40", 4);
    let r = run(&p, &o, None);
    assert_eq!(values(&r), [(0x1008, "40".into())]);
    p.poke(0x1008, &ty.encode("41").unwrap());
    let next = run(&p, &typed(ScanType::Custom(ty), Compare::Increased, "", 4), Some(&r));
    assert_eq!(values(&next), [(0x1008, "41".into())]);
}

#[test]
fn not_equal_and_changed_by() {
    let p = Fake::new(vec![private(0x1000, 0x20)]);
    for (i, v) in [10i32, 20, 30, 40].iter().enumerate() {
        p.poke(0x1000 + 4 * i as u64, &v.to_le_bytes());
    }
    let first = run(&p, &opts(ValueType::I32, Compare::NotEqual, "0"), None);
    assert_eq!(addrs(&first), vec![0x1000, 0x1004, 0x1008, 0x100C]);
    // +5, -5, +6, unchanged
    p.poke(0x1000, &15i32.to_le_bytes());
    p.poke(0x1004, &15i32.to_le_bytes());
    p.poke(0x1008, &36i32.to_le_bytes());
    let up = run(&p, &opts(ValueType::I32, Compare::IncreasedBy, "5"), Some(&first));
    assert_eq!(addrs(&up), vec![0x1000]);
    let down = run(&p, &opts(ValueType::I32, Compare::DecreasedBy, "5"), Some(&first));
    assert_eq!(addrs(&down), vec![0x1004]);
    let ne = run(&p, &opts(ValueType::I32, Compare::NotEqual, "15"), Some(&first));
    assert_eq!(addrs(&ne), vec![0x1008, 0x100C]);
    // Unsigned values wrap: 3 - 5 is a decrease by 5... and 0 grew by 1 from 255.
    let q = Fake::new(vec![private(0x2000, 0x10)]);
    q.poke(0x2000, &[255]);
    let o = |c, v| ScanOptions { align: 1, ..opts(ValueType::U8, c, v) };
    let r = run(&q, &o(Compare::Exact, "255"), None);
    q.poke(0x2000, &[0]);
    assert_eq!(addrs(&run(&q, &o(Compare::IncreasedBy, "1"), Some(&r))), vec![0x2000]);
}

#[test]
fn floats_changed_by_and_rounding() {
    let p = Fake::new(vec![private(0x1000, 0x10)]);
    p.poke(0x1000, &87.46f32.to_le_bytes());
    p.poke(0x1004, &87.58f32.to_le_bytes());
    p.poke(0x1008, &(-2.58f32).to_le_bytes());
    let with = |rounding, value: &str| ScanOptions { rounding, ..opts(ValueType::F32, Compare::Exact, value) };
    assert_eq!(addrs(&run(&p, &with(Rounding::Rounded, "87.5"), None)), vec![0x1000]);
    assert_eq!(addrs(&run(&p, &with(Rounding::Extreme, "87.5"), None)), vec![0x1000, 0x1004]);
    assert_eq!(addrs(&run(&p, &with(Rounding::Truncated, "87.5"), None)), vec![0x1004]);
    assert_eq!(addrs(&run(&p, &with(Rounding::Truncated, "-2.5"), None)), vec![0x1008]);
    assert_eq!(addrs(&run(&p, &with(Rounding::Rounded, "-2.5"), None)), Vec::<u64>::new());

    let first = run(&p, &opts(ValueType::F32, Compare::Bigger, "0"), None);
    p.poke(0x1000, &(87.46f32 + 1.5).to_le_bytes());
    let up = run(&p, &opts(ValueType::F32, Compare::IncreasedBy, "1.5"), Some(&first));
    assert_eq!(addrs(&up), vec![0x1000]);
}

#[test]
fn compares_against_an_earlier_scan() {
    let p = Fake::new(vec![private(0x1000, 0x10)]);
    p.poke(0x1000, &100i32.to_le_bytes());
    p.poke(0x1004, &100i32.to_le_bytes());
    let first = run(&p, &opts(ValueType::I32, Compare::Unknown, ""), None);
    // One value goes down and back up, the other just down.
    p.poke(0x1000, &90i32.to_le_bytes());
    p.poke(0x1004, &90i32.to_le_bytes());
    let second = run(&p, &opts(ValueType::I32, Compare::Decreased, ""), Some(&first));
    assert_eq!(addrs(&second), vec![0x1000, 0x1004]);
    p.poke(0x1000, &100i32.to_le_bytes());
    // Against the previous scan both changed or not; against the first only 0x1000 is back.
    let o = opts(ValueType::I32, Compare::Unchanged, "");
    let progress = Progress::default();
    let back = scan_against(&p, &p.list(), &o, Some(&second), Some(&first), &progress).unwrap();
    assert_eq!(addrs(&back), vec![0x1000]);
    let o = opts(ValueType::I32, Compare::DecreasedBy, "10");
    let down = scan_against(&p, &p.list(), &o, Some(&second), Some(&first), &progress).unwrap();
    assert_eq!(addrs(&down), vec![0x1004]);
    // A baseline of another type is refused.
    let other = run(&p, &opts(ValueType::I16, Compare::Unknown, ""), None);
    assert!(matches!(
        scan_against(&p, &p.list(), &o, Some(&second), Some(&other), &progress),
        Err(ScanError::TypeChanged(_))
    ));
    // Exact compares only with memory; the baseline changes nothing.
    let o = opts(ValueType::I32, Compare::Exact, "90");
    let exact = scan_against(&p, &p.list(), &o, Some(&second), Some(&first), &progress).unwrap();
    assert_eq!(addrs(&exact), vec![0x1004]);
}

#[test]
fn pointer_scan_options() {
    let p = Fake::new(vec![(0x40_0000, 0x1000, true, RegionKind::Image), private(0x100_0000, 0x10_0000)]);
    let game = Module { name: "game.exe".into(), base: 0x3F_F000, size: 0x2000, path: None };
    let other = Module { name: "other.dll".into(), base: 0x40_0800, size: 0x800, path: None };
    let mods = [game, other];
    let (world, player, health) = (0x100_2000u64, 0x100_8000u64, 0x100_8038u64);
    p.poke(0x40_0120, &world.to_le_bytes()); // game.exe+1120 -> world
    p.poke(world + 0x10, &player.to_le_bytes()); // world+10 -> player
    p.poke(0x40_0200, &player.to_le_bytes()); // game.exe+1200 -> player
    p.poke(0x40_0900, &(health + 0x8).to_le_bytes()); // other.dll+100 -> just past health
    let scan = |o: PointerOptions| {
        let o = PointerOptions { max_offset: 0x100, limit: 100, ..o };
        let s = scan_pointers(&p, &p.list(), &mods, health, &o, &Progress::default()).unwrap();
        s.paths.iter().map(ToString::to_string).collect::<Vec<_>>()
    };
    let base = PointerOptions { max_depth: 2, ..Default::default() };
    assert_eq!(scan(base.clone()), ["[game.exe+1200]+38", "[[game.exe+1120]+10]+38"]);
    // A pointer just past the target needs a negative offset.
    let neg = PointerOptions { max_negative: 0x10, ..base.clone() };
    assert!(scan(neg.clone()).contains(&"[other.dll+100]-8".to_owned()));
    // Only some modules.
    assert_eq!(scan(PointerOptions { modules: vec!["OTHER.DLL".into()], ..neg }), ["[other.dll+100]-8"]);
    // Paths that end with given offsets, and are at least that long.
    let ends = |text: &str| PointerOptions { ends_with: parse_offsets(text).unwrap(), ..base.clone() };
    assert_eq!(scan(ends("10 38")), ["[[game.exe+1120]+10]+38"]);
    assert_eq!(scan(ends("* 38")), ["[[game.exe+1120]+10]+38"]);
    assert_eq!(scan(ends("38")), ["[game.exe+1200]+38", "[[game.exe+1120]+10]+38"]);
    assert!(scan(ends("20")).is_empty());
    assert_eq!(parse_offsets("38, -8 *"), Some(vec![Some(0x38), Some(8u64.wrapping_neg()), None]));
    assert_eq!(parse_offsets("zz"), None);
    // Paths read back from their text.
    for text in ["[game.exe+1200]+38", "[[game.exe+1120]+10]+38", "[[a.dll+0]]-8", "[b+FF]"] {
        let path = PointerPath::parse(text).unwrap();
        assert_eq!(path.to_string(), text);
    }
    assert_eq!(PointerPath::parse("[[x+10]+8]").unwrap().depth(), 2);
    assert_eq!(PointerPath::parse("[x+10]+zz"), None);
}

#[test]
fn pointer_maps_save_and_compare_runs() {
    let run = |player: u64| {
        let p = Fake::new(vec![(0x40_0000, 0x1000, true, RegionKind::Image), private(0x100_0000, 0x10_0000)]);
        p.poke(0x40_0200, &player.to_le_bytes()); // game.exe+1200 -> player
        p.poke(0x40_0300, &0x100_0100u64.to_le_bytes()); // game.exe+1300 -> something else
        p
    };
    let game = Module { name: "game.exe".into(), base: 0x3F_F000, size: 0x2000, path: None };
    let first = run(0x100_8000);
    let mut map =
        PointerMap::capture(&first, &first.list(), std::slice::from_ref(&game), &Progress::default()).unwrap();
    map.target = Some(0x100_8038);
    let mut file = Vec::new();
    map.write(&mut file).unwrap();
    let back = PointerMap::read(&mut file.as_slice()).unwrap();
    assert_eq!(back, map);
    assert!(PointerMap::read(&mut &b"nonsense"[..]).is_err());
    assert!(PointerMap::read(&mut &file[..file.len() - 3]).is_err());
    // A second run has the player elsewhere; the paths found in both runs are the ones that hold.
    let o = PointerOptions { max_depth: 1, max_offset: 0x8000, ..Default::default() };
    let a = back.scan(0x100_8038, &o, &Progress::default()).unwrap().paths;
    let second = run(0x100_9000);
    let b = scan_pointers(&second, &second.list(), &[game], 0x100_9038, &o, &Progress::default()).unwrap().paths;
    let both: Vec<String> = a.iter().filter(|p| b.contains(p)).map(ToString::to_string).collect();
    assert!(a.len() > 1);
    assert_eq!(both, ["[game.exe+1200]+38"]);
}

use zidro_core::Module;

use crate::*;

/// A tiny PE32+ image: entry point 0x1010, exports `damage` (0x1000) and
/// `tick` (0x1010), plus a forwarded export that must be skipped.
fn image() -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    let put = |b: &mut Vec<u8>, off: usize, data: &[u8]| b[off..off + data.len()].copy_from_slice(data);
    put(&mut b, 0, b"MZ");
    put(&mut b, 0x3C, &0x80u32.to_le_bytes());
    put(&mut b, 0x80, b"PE\0\0");
    let opt = 0x80 + 24;
    put(&mut b, opt, &0x20Bu16.to_le_bytes());
    put(&mut b, opt + 16, &0x1010u32.to_le_bytes());
    put(&mut b, opt + 56, &0x2000u32.to_le_bytes());
    put(&mut b, opt + 108, &16u32.to_le_bytes());
    put(&mut b, opt + 112, &0x200u32.to_le_bytes());
    put(&mut b, opt + 116, &0x100u32.to_le_bytes());
    // Export directory.
    put(&mut b, 0x200 + 20, &3u32.to_le_bytes());
    put(&mut b, 0x200 + 24, &3u32.to_le_bytes());
    put(&mut b, 0x200 + 28, &0x240u32.to_le_bytes());
    put(&mut b, 0x200 + 32, &0x250u32.to_le_bytes());
    put(&mut b, 0x200 + 36, &0x260u32.to_le_bytes());
    for (i, rva) in [0x1010u32, 0x1000, 0x2C0].into_iter().enumerate() {
        put(&mut b, 0x240 + i * 4, &rva.to_le_bytes());
    }
    for (i, rva) in [0x2A0u32, 0x2C0, 0x2B0].into_iter().enumerate() {
        put(&mut b, 0x250 + i * 4, &rva.to_le_bytes());
    }
    for (i, ord) in [1u16, 2, 0].into_iter().enumerate() {
        put(&mut b, 0x260 + i * 2, &ord.to_le_bytes());
    }
    put(&mut b, 0x2A0, b"damage\0");
    put(&mut b, 0x2B0, b"tick\0");
    put(&mut b, 0x2C0, b"other.Forward\0");
    b
}

const BASE: u64 = 0x1_4000_0000;

fn reader(mem: &[u8]) -> impl Fn(u64, &mut [u8]) -> usize + '_ {
    move |addr, buf| {
        let Some(off) = addr.checked_sub(BASE).map(|o| o as usize).filter(|&o| o < mem.len()) else { return 0 };
        let n = buf.len().min(mem.len() - off);
        buf[..n].copy_from_slice(&mem[off..off + n]);
        n
    }
}

#[test]
fn reads_exports_and_entry_point() {
    let mem = image();
    let read = reader(&mem);
    let h = pe::headers(&read, BASE).unwrap();
    assert_eq!((h.entry_point, h.size_of_image), (0x1010, 0x2000));
    let e = pe::exports(&read, BASE);
    let names: Vec<_> = e.iter().map(|e| (e.name.as_str(), e.rva)).collect();
    assert_eq!(names, [("damage", 0x1000), ("tick", 0x1010)]);
    // Not an image.
    assert!(pe::exports(&read, BASE + 0x1000).is_empty());
    assert!(pe::exports(&read, 0x10).is_empty());
}

#[test]
fn symbols_name_and_find() {
    let mem = image();
    let read = reader(&mem);
    let modules = [Module { name: "game.exe".into(), base: BASE, size: 0x2000, path: None }];
    let s = Symbols::load(&read, &modules);
    assert_eq!(s.len(), 2);
    assert_eq!(s.entry_points, [Some(BASE + 0x1010)]);
    assert_eq!(s.name(BASE + 0x1000, &modules).as_deref(), Some("game.exe!damage"));
    assert_eq!(s.name(BASE + 0x1014, &modules).as_deref(), Some("game.exe!tick+4"));
    assert_eq!(s.name(BASE + 0x500, &modules), None);
    assert_eq!(s.find("GAME.EXE", "tick"), Some(BASE + 0x1010));
    assert_eq!(s.find("game.exe", "nope"), None);
    assert_eq!(s.at(BASE + 0x1000).map(|x| x.name.as_str()), Some("damage"));
    assert!(s.at(BASE + 0x1001).is_none());
}

#[test]
fn labels_win_over_exports() {
    let mem = image();
    let read = reader(&mem);
    let modules = [Module { name: "game.exe".into(), base: BASE, size: 0x2000, path: None }];
    let mut s = Symbols::load(&read, &modules);
    s.add_labels(
        &modules,
        [(BASE + 0x1000, "hurt".to_string()), (BASE + 0x1800, "helper".into()), (0x10, "outside".into())],
    );
    assert_eq!(s.len(), 4);
    // Both names find the address; the label is the one shown.
    assert_eq!(s.find("game.exe", "damage"), Some(BASE + 0x1000));
    assert_eq!(s.find("game.exe", "hurt"), Some(BASE + 0x1000));
    assert_eq!(s.name(BASE + 0x1004, &modules).as_deref(), Some("game.exe!hurt+4"));
    assert_eq!(s.at(BASE + 0x1800).map(|x| x.kind), Some(SymbolKind::Label));
    assert_eq!((s.count(SymbolKind::Export), s.count(SymbolKind::Label)), (2, 2));
}

#[test]
fn file_symbols_of_this_test_binary() {
    // The test executable is an ELF file with a symbol table on Linux.
    if !cfg!(target_os = "linux") {
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let modules = [Module { name: "t".into(), base: 0x10_0000_0000, size: 1 << 40, path: Some(exe) }];
    let mut s = Symbols::default();
    s.modules.push("t".into());
    s.add_files(&modules, &FileSymbolCache::default(), &[]);
    assert!(s.count(SymbolKind::File) > 100);
    assert!(s.iter().any(|x| x.name.contains("file_symbols_of_this_test_binary")));
}

/// The demo plugin's `tick`: sub, rip-relative mov, mov, call, add, ret.
const TICK: &[u8] = &[
    0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0x0D, 0xF5, 0x0F, 0x00, 0x00, 0xBA, 0x01, 0x00, 0x00, 0x00, 0xE8, 0xDB, 0xFF,
    0xFF, 0xFF, 0x48, 0x83, 0xC4, 0x28, 0xC3,
];

#[test]
fn decodes_with_targets() {
    let insns = decode(TICK, 0x1010, 100);
    let text: Vec<_> = insns.iter().map(Insn::text).collect();
    assert_eq!(text, ["sub rsp, 0x28", "mov rcx, [0x2010]", "mov edx, 1", "call 0x1000", "add rsp, 0x28", "ret",]);
    assert_eq!(insns[1].target, Some(0x2010));
    assert_eq!((insns[3].flow, insns[3].target), (Flow::Call, Some(0x1000)));
    assert_eq!(insns[5].flow, Flow::Return);
    assert_eq!(insns[2].target, None);
    assert_eq!(decode(TICK, 0x1010, 2).len(), 2);
}

#[test]
fn invalid_bytes_become_db() {
    // 0x06 is invalid in 64-bit mode; a truncated instruction at the end too.
    let insns = decode(&[0x06, 0x90, 0x48, 0x8B], 0x100, 10);
    let text: Vec<_> = insns.iter().map(Insn::text).collect();
    assert_eq!(text, ["db 0x06", "nop", "db 0x48", "db 0x8B"]);
    assert_eq!(insns[0].flow, Flow::Invalid);
}

#[test]
fn back_finds_earlier_instructions() {
    let mut mem = vec![0xCCu8; 0x2000];
    mem[0x1010..0x1010 + TICK.len()].copy_from_slice(TICK);
    let read = reader(&mem);
    let starts: Vec<u64> = decode(TICK, BASE + 0x1010, 100).iter().map(|i| i.addr).collect();
    // From `ret`, two back is `call`; from `call`, three back is the start.
    assert_eq!(back(&read, starts[5], 2), starts[3]);
    assert_eq!(back(&read, starts[3], 3), starts[0]);
    assert_eq!(back(&read, starts[3], 0), starts[3]);
    // Before the readable memory there is nothing to decode.
    assert_eq!(back(&read, BASE + 2, 5), BASE);
}

#[test]
fn signatures_leave_out_addresses() {
    let insns = decode(TICK, 0x1010, 100);
    let sig = |i: usize| {
        insns[i].signature().iter().map(|b| b.map_or("??".into(), |b| format!("{b:02X}"))).collect::<Vec<_>>().join(" ")
    };
    assert_eq!(sig(0), "48 83 EC 28");
    assert_eq!(sig(1), "48 8B 0D ?? ?? ?? ??");
    assert_eq!(sig(2), "BA 01 00 00 00");
    assert_eq!(sig(3), "E8 ?? ?? ?? ??");
    // mov rax, 0x1122334455667788; jmp short +2
    let other = decode(&[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8, 0xEB, 0x02], 0, 10);
    assert_eq!(other[0].signature()[2..], [None; 8]);
    assert_eq!(other[1].signature(), [Some(0xEB), None]);
}

#[test]
fn zigil_patterns_use_zydis_names_and_wildcards() {
    let insns = decode(TICK, 0x1010, 100);
    let lines: Vec<&str> = insns.iter().take(5).map(|i| i.pattern.as_str()).collect();
    assert_eq!(lines, ["sub rsp, 0x28", "mov rcx, [rip+?]", "mov edx, 0x1", "call ?", "add rsp, 0x28"]);
    let bytes = [
        0x74, 0x02, // je +2
        0x0F, 0x47, 0xC1, // cmova eax, ecx
        0x48, 0x8B, 0x44, 0x8B, 0xF8, // mov rax, [rbx+rcx*4-8]
        0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0, 0, 0, // mov rax, gs:[0x30]
        0x48, 0x83, 0xE4, 0xF0, // and rsp, -16
        0xF3, 0xA4, // rep movsb
    ];
    let lines: Vec<String> = decode(&bytes, 0, 10).into_iter().map(|i| i.pattern).collect();
    assert_eq!(
        lines,
        ["jz ?", "cmovnbe eax, ecx", "mov rax, [rbx+rcx*4-0x8]", "mov rax, gs:[?]", "and rsp, -0x10", "movsb"]
    );
}

#[test]
fn xrefs_find_calls_and_rip_relative_operands() {
    // damage at 0x1000, then tick at 0x1010 calling it and loading [0x2010]
    let mut code = vec![0xCC; 0x10];
    code[..2].copy_from_slice(&[0x29, 0x11]);
    code[2] = 0xC3;
    code.extend_from_slice(TICK);
    // lea rax, [rip+0xFE9] -> 0x2010, then jmp back to 0x1000
    let lea_at = 0x1000 + code.len() as u64;
    code.extend_from_slice(&[0x48, 0x8D, 0x05]);
    code.extend_from_slice(&((0x2010 - (lea_at + 7)) as u32).to_le_bytes());
    let jmp_at = 0x1000 + code.len() as u64;
    code.extend_from_slice(&[0xEB, (0x1000i64 - (jmp_at as i64 + 2)) as u8]);
    let index = XrefIndex::build(&[(0x1000, code)]);
    assert_eq!(
        index.to(0x1000),
        [Xref { from: 0x1020, kind: XrefKind::Call }, Xref { from: jmp_at, kind: XrefKind::Jump }]
    );
    assert_eq!(
        index.to(0x2010),
        [Xref { from: 0x1014, kind: XrefKind::Data }, Xref { from: lea_at, kind: XrefKind::Address }]
    );
    assert!(index.to(0x1001).is_empty());
}

#[test]
fn memory_operands_follow_the_registers() {
    use crate::{MemOperand, memory_operands};
    use zidro_core::Registers;
    let regs = Registers { rip: 0x1000, rbx: 0x5000, rcx: 3, rsp: 0x9000, ..Default::default() };
    // mov eax, [rbx+rcx*4+10h]
    let ops = memory_operands(&[0x8B, 0x44, 0x8B, 0x10], &regs);
    assert_eq!(ops, [MemOperand { address: 0x5000 + 12 + 0x10, size: 4, float: false }]);
    // movss xmm0, [rip+20h]: relative to the next instruction
    let ops = memory_operands(&[0xF3, 0x0F, 0x10, 0x05, 0x20, 0, 0, 0], &regs);
    assert_eq!(ops, [MemOperand { address: 0x1008 + 0x20, size: 4, float: true }]);
    // add qword ptr [rbx-8], 1
    let ops = memory_operands(&[0x48, 0x83, 0x43, 0xF8, 0x01], &regs);
    assert_eq!(ops, [MemOperand { address: 0x4FF8, size: 8, float: false }]);
    // mov eax, ebx; push rax: nothing explicit; mov rax, gs:[30h]: base unknown
    assert!(memory_operands(&[0x89, 0xD8], &regs).is_empty());
    assert!(memory_operands(&[0x50], &regs).is_empty());
    assert!(memory_operands(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0, 0, 0], &regs).is_empty());
    assert!(memory_operands(&[0xFF; 2], &regs).is_empty());
    // Each element of an array once, with how often.
    let mut reached = crate::Reached::default();
    let insn = [0x8B, 0x44, 0x8B, 0x10];
    reached.add(&insn, (0..3).chain(0..2).map(|i| Registers { rcx: i, ..regs }));
    let seen: Vec<(u64, u64)> = reached.list.iter().map(|r| (r.operand.address, r.count)).collect();
    assert_eq!(seen, [(0x5010, 2), (0x5014, 2), (0x5018, 1)]);
}

#[test]
fn finds_import_slots() {
    let mut mem = image();
    let put = |b: &mut Vec<u8>, off: usize, data: &[u8]| b[off..off + data.len()].copy_from_slice(data);
    let opt = 0x80 + 24;
    put(&mut mem, opt + 120, &0x300u32.to_le_bytes()); // imports
    put(&mut mem, opt + 216, &0x380u32.to_le_bytes()); // delay imports
    // One import descriptor (FirstThunk 0x340) and the zero one after it.
    put(&mut mem, 0x300 + 16, &0x340u32.to_le_bytes());
    put(&mut mem, 0x340, &0x7FF0_0000_1000u64.to_le_bytes());
    put(&mut mem, 0x348, &0x7FF0_0000_2000u64.to_le_bytes());
    // One delay descriptor (address table 0x3C0).
    put(&mut mem, 0x380, &1u32.to_le_bytes());
    put(&mut mem, 0x380 + 12, &0x3C0u32.to_le_bytes());
    put(&mut mem, 0x3C0, &0x1_4000_1234u64.to_le_bytes());
    let read = reader(&mem);
    assert_eq!(pe::import_slots(&read, BASE), [BASE + 0x340, BASE + 0x348, BASE + 0x3C0]);
    // The image without import directories has none.
    let plain = image();
    assert!(pe::import_slots(&reader(&plain), BASE).is_empty());
}

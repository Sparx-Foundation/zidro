use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};

use super::assemble;

/// Decodes the first instruction of `bytes` (placed at `rip`) to Intel text.
fn decode_one(bytes: &[u8], rip: u64) -> String {
    let mut d = Decoder::with_ip(64, bytes, rip, DecoderOptions::NONE);
    let insn = d.decode();
    let mut f = IntelFormatter::new();
    let mut s = String::new();
    f.format(&insn, &mut s);
    // The branch-distance hints aren't part of what we're checking.
    s.replace(" short ", " ").replace(" near ", " ")
}

/// Assembling `text` at `rip` and decoding it again gives `expect`.
fn round_trip(text: &str, rip: u64, expect: &str) {
    let bytes = assemble(text, rip).unwrap_or_else(|e| panic!("assemble {text:?}: {e}"));
    let got = decode_one(&bytes, rip);
    assert_eq!(got, expect, "round-trip of {text:?}");
}

#[test]
fn exact_bytes_of_well_known_encodings() {
    assert_eq!(assemble("mov eax, 999", 0x1000).unwrap(), [0xB8, 0xE7, 0x03, 0x00, 0x00]);
    assert_eq!(assemble("ret", 0).unwrap(), [0xC3]);
    assert_eq!(assemble("int3", 0).unwrap(), [0xCC]);
    assert_eq!(assemble("xor eax, eax", 0).unwrap(), [0x31, 0xC0]);
    assert_eq!(assemble("add rax, 1", 0).unwrap(), [0x48, 0x83, 0xC0, 0x01]);
    assert_eq!(assemble("mov rax, 1", 0).unwrap(), [0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00]);
    assert_eq!(assemble("sub esp, 8", 0).unwrap(), [0x83, 0xEC, 0x08]);
    assert_eq!(assemble("push rbp", 0).unwrap(), [0x55]);
    assert_eq!(assemble("pop rbp", 0).unwrap(), [0x5D]);
    assert_eq!(assemble("mov eax, dword ptr [rbx+0x10]", 0).unwrap(), [0x8B, 0x43, 0x10]);
    assert_eq!(assemble("lea rax, [rbx+8]", 0).unwrap(), [0x48, 0x8D, 0x43, 0x08]);
    // A 1-byte NOP, not a multi-byte one.
    assert_eq!(assemble("nop", 0).unwrap(), [0x90]);
}

#[test]
fn big_immediate_uses_the_10_byte_mov() {
    // 0x1_0000_0000 does not fit in 32 bits, so the full movabs is used.
    let bytes = assemble("mov rax, 0x100000000", 0).unwrap();
    assert_eq!(bytes.len(), 10);
    assert_eq!(bytes[0], 0x48);
    assert_eq!(bytes[1], 0xB8);
}

#[test]
fn round_trips_a_range_of_instructions() {
    round_trip("mov eax, 999", 0x1000, "mov eax,3E7h");
    round_trip("add rax, rbx", 0x1000, "add rax,rbx");
    round_trip("sub rcx, 10", 0x1000, "sub rcx,0Ah");
    round_trip("and eax, 0xFF", 0x1000, "and eax,0FFh");
    round_trip("or r8, r9", 0x1000, "or r8,r9");
    round_trip("cmp dword ptr [rax], 5", 0x1000, "cmp dword ptr [rax],5");
    round_trip("test al, 1", 0x1000, "test al,1");
    round_trip("inc qword ptr [rbx+8]", 0x1000, "inc qword ptr [rbx+8]");
    round_trip("movzx eax, byte ptr [rcx]", 0x1000, "movzx eax,byte ptr [rcx]");
    round_trip("shl eax, 4", 0x1000, "shl eax,4");
    round_trip("imul rax, rcx", 0x1000, "imul rax,rcx");
    round_trip("mov qword ptr [rsp+0x20], rax", 0x1000, "mov [rsp+20h],rax");
}

#[test]
fn branches_target_the_right_address() {
    // Jump to self: a 2-byte short jump back.
    let bytes = assemble("jmp 0x1000", 0x1000).unwrap();
    assert_eq!(decode_one(&bytes, 0x1000), "jmp 0000000000001000h");

    // A far-away call becomes a 5-byte rel32.
    let bytes = assemble("call 0x401000", 0x1000).unwrap();
    assert_eq!(bytes.len(), 5);
    assert_eq!(decode_one(&bytes, 0x1000), "call 0000000000401000h");

    // Indirect forms.
    assert_eq!(assemble("jmp rax", 0).unwrap(), [0xFF, 0xE0]);
    round_trip("call qword ptr [rax+0x8]", 0x1000, "call qword ptr [rax+8]");
    round_trip("je 0x1010", 0x1000, "je 0000000000001010h");
}

#[test]
fn assembles_a_block_with_an_internal_jump() {
    // The jump to 0x2000 and the label-free flow across two lines must resolve
    // against the block's base address.
    let bytes = assemble("xor eax, eax\njmp 0x100A", 0x1000).unwrap();
    // xor eax,eax (2) then jmp. The jmp starts at 0x1002.
    assert_eq!(&bytes[..2], &[0x31, 0xC0]);
    assert_eq!(decode_one(&bytes[2..], 0x1002), "jmp 000000000000100Ah");
}

#[test]
fn comments_and_blank_lines_are_ignored() {
    let bytes = assemble("  ; set it to zero\n\nxor eax, eax  // clear\n", 0).unwrap();
    assert_eq!(bytes, [0x31, 0xC0]);
}

#[test]
fn raw_data_directives() {
    assert_eq!(assemble("db 0x90, 0xCC", 0).unwrap(), [0x90, 0xCC]);
    assert_eq!(assemble("dd 0x11223344", 0).unwrap(), [0x44, 0x33, 0x22, 0x11]);
    assert_eq!(assemble("dq 1", 0).unwrap(), [1, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn clear_errors_for_unsupported_input() {
    let e = assemble("frobnicate rax", 0x1000).unwrap_err().to_string();
    assert!(e.contains("line 1") && e.contains("frobnicate"), "{e}");

    let e = assemble("mov [rax], 1", 0x1000).unwrap_err().to_string();
    assert!(e.contains("size"), "ambiguous memory size should be reported: {e}");

    assert!(assemble("", 0).is_err(), "empty input");
}

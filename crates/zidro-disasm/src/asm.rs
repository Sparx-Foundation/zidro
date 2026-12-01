//! A small x86-64 assembler: Intel-syntax text in, machine code out.
//!
//! It is built on iced-x86's encoder, so the bytes are iced's; this module
//! only turns text into [`Instruction`]s and picks the right encoding form. It
//! is meant for the everyday instructions of patching and code injection, not
//! the whole instruction set, and says clearly when an instruction is beyond
//! it rather than guessing.
//!
//! What it understands:
//! - general-purpose registers of every size (`al`, `ax`, `eax`, `rax`,
//!   `r8`..`r15` and their `d`/`w`/`b` forms),
//! - immediates in decimal or `0x` hex, with an optional `-`,
//! - memory operands `[base]`, `[base+disp]`, `[base+index*scale+disp]` and
//!   `[rip+disp]`, with an optional `byte`/`word`/`dword`/`qword` `ptr` size,
//! - branch targets as absolute addresses (`jmp 0x401000`), turned into a
//!   relative branch from where the code is assembled.
//!
//! Several instructions, one per line, are assembled as a block at `rip`, so a
//! jump from one line to another lands correctly. `;` and `//` start a comment.

use iced_x86::{BlockEncoder, BlockEncoderOptions, Code, Instruction, InstructionBlock, MemoryOperand, Register};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AsmError {
    #[error("line {line}: {msg}")]
    Line { line: usize, msg: String },
    #[error("{0}")]
    Encode(String),
}

fn err(line: usize, msg: impl Into<String>) -> AsmError {
    AsmError::Line { line, msg: msg.into() }
}

/// Assembles `text` as if it were placed at `rip`, returning the machine code.
pub fn assemble(text: &str, rip: u64) -> Result<Vec<u8>, AsmError> {
    let mut insns = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = n + 1;
        // Strip comments and surrounding space.
        let code = raw.split(';').next().unwrap_or("").split("//").next().unwrap_or("");
        let code = code.trim();
        if code.is_empty() {
            continue;
        }
        parse_line(code, line, &mut insns)?;
    }
    if insns.is_empty() {
        return Err(AsmError::Encode("nothing to assemble".into()));
    }
    let block = InstructionBlock::new(&insns, rip);
    match BlockEncoder::encode(64, block, BlockEncoderOptions::NONE) {
        Ok(out) => Ok(out.code_buffer),
        Err(e) => Err(AsmError::Encode(e.to_string())),
    }
}

/// Assembles a single instruction at `rip` and returns its bytes. A convenience
/// for callers that only ever pass one instruction.
pub fn assemble_one(text: &str, rip: u64) -> Result<Vec<u8>, AsmError> {
    assemble(text, rip)
}

fn parse_line(code: &str, line: usize, out: &mut Vec<Instruction>) -> Result<(), AsmError> {
    let (mnemonic, rest) = match code.split_once(char::is_whitespace) {
        Some((m, r)) => (m, r.trim()),
        None => (code, ""),
    };
    let mnemonic = mnemonic.to_ascii_lowercase();

    // `db`/`dw`/`dd`/`dq` lay down raw data.
    if let Some(unit) = data_unit(&mnemonic) {
        return data_bytes(rest, unit, line, out);
    }

    let ops: Vec<Op> = if rest.is_empty() {
        Vec::new()
    } else {
        split_operands(rest).iter().map(|o| parse_operand(o, line)).collect::<Result<_, _>>()?
    };

    let insn = build(&mnemonic, &ops, line)?;
    out.push(insn);
    Ok(())
}

/// How wide a `db`/`dw`/`dd`/`dq` element is, in bytes.
fn data_unit(m: &str) -> Option<usize> {
    match m {
        "db" => Some(1),
        "dw" => Some(2),
        "dd" => Some(4),
        "dq" => Some(8),
        _ => None,
    }
}

fn data_bytes(rest: &str, unit: usize, line: usize, out: &mut Vec<Instruction>) -> Result<(), AsmError> {
    for item in rest.split(',') {
        let item = item.trim();
        if item.is_empty() {
            return Err(err(line, "empty value in a data directive"));
        }
        let v = parse_number(item).ok_or_else(|| err(line, format!("\"{item}\" is not a number")))?;
        for b in v.to_le_bytes()[..unit].iter() {
            out.push(Instruction::with_declare_byte_1(*b));
        }
    }
    Ok(())
}

/// A parsed operand.
enum Op {
    /// A register and its width in bits.
    Reg(Register, u32),
    /// A memory reference and an optional explicit size in bits.
    Mem(MemoryOperand, Option<u32>),
    /// An immediate or an absolute address.
    Imm(i64),
}

impl Op {
    /// The operand's width in bits, if it fixes one.
    fn bits(&self) -> Option<u32> {
        match self {
            Op::Reg(_, b) => Some(*b),
            Op::Mem(_, b) => *b,
            Op::Imm(_) => None,
        }
    }
}

/// Splits an operand list on top-level commas (memory operands hold none).
fn split_operands(s: &str) -> Vec<String> {
    s.split(',').map(|p| p.trim().to_owned()).filter(|p| !p.is_empty()).collect()
}

fn parse_operand(s: &str, line: usize) -> Result<Op, AsmError> {
    let lower = s.to_ascii_lowercase();
    // An optional size: "dword ptr [..]", "dword [..]", "byte [..]".
    let mut rest = lower.as_str();
    let mut size = None;
    for (word, bits) in [("byte", 8u32), ("word", 16), ("dword", 32), ("qword", 64)] {
        if let Some(after) = rest.strip_prefix(word).map(str::trim_start)
            && (after.starts_with('[') || after.starts_with("ptr"))
        {
            size = Some(bits);
            rest = after.strip_prefix("ptr").map(str::trim_start).unwrap_or(after);
            break;
        }
    }
    if rest.starts_with('[') {
        let mem = parse_memory(rest, line)?;
        return Ok(Op::Mem(mem, size));
    }
    if let Some((reg, bits)) = register(rest) {
        return Ok(Op::Reg(reg, bits));
    }
    if let Some(v) = parse_number(rest) {
        return Ok(Op::Imm(v));
    }
    Err(err(line, format!("\"{s}\" is not a register, number or memory operand")))
}

/// Parses `[ base + index*scale + disp ]`.
fn parse_memory(s: &str, line: usize) -> Result<MemoryOperand, AsmError> {
    let inner =
        s.trim().strip_prefix('[').and_then(|r| r.strip_suffix(']')).ok_or_else(|| err(line, "unclosed `[`"))?;
    let mut base = Register::None;
    let mut index = Register::None;
    let mut scale = 1u32;
    let mut disp: i64 = 0;
    // Normalize "- x" to "+ -x" so a simple split on '+' works.
    let normalized = inner.replace('-', "+-");
    for term in normalized.split('+') {
        let term = term.trim();
        if term.is_empty() {
            continue;
        }
        if let Some((r, s)) = term.split_once('*') {
            // index*scale
            let (reg, bits) = register(r.trim()).ok_or_else(|| err(line, format!("\"{r}\" is not a register")))?;
            if bits != 64 {
                return Err(err(line, "memory index must be a 64-bit register"));
            }
            scale = parse_number(s.trim())
                .filter(|&v| [1, 2, 4, 8].contains(&v))
                .ok_or_else(|| err(line, "scale must be 1, 2, 4 or 8"))? as u32;
            index = reg;
        } else if let Some((reg, bits)) = register(term) {
            if bits != 64 {
                return Err(err(line, "memory base must be a 64-bit register"));
            }
            if base == Register::None {
                base = reg;
            } else if index == Register::None {
                index = reg;
            } else {
                return Err(err(line, "too many registers in a memory operand"));
            }
        } else if let Some(v) = parse_number(term) {
            disp = disp.wrapping_add(v);
        } else {
            return Err(err(line, format!("\"{term}\" is not valid inside `[]`")));
        }
    }
    if base == Register::None && index == Register::None {
        return Err(err(line, "a memory operand needs at least one register (absolute addresses are not supported)"));
    }
    // `displ_size`: 0 means no displacement, 1 means "auto, as small as fits".
    let displ_size = if disp != 0 { 1 } else { 0 };
    Ok(MemoryOperand::with_base_index_scale_displ_size(base, index, scale, disp, displ_size))
}

fn parse_number(s: &str) -> Option<i64> {
    let s = s.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r.trim()),
        None => (false, s),
    };
    let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(&h.replace('_', ""), 16).ok()?
    } else {
        // Decimal by default, like NASM.
        s.replace('_', "").parse::<i64>().ok()?
    };
    Some(if neg { v.wrapping_neg() } else { v })
}

/// Looks up a general-purpose register by name, returning it and its bit width.
fn register(name: &str) -> Option<(Register, u32)> {
    use Register::*;
    let r = match name {
        "rax" => (RAX, 64),
        "rbx" => (RBX, 64),
        "rcx" => (RCX, 64),
        "rdx" => (RDX, 64),
        "rsi" => (RSI, 64),
        "rdi" => (RDI, 64),
        "rbp" => (RBP, 64),
        "rsp" => (RSP, 64),
        "r8" => (R8, 64),
        "r9" => (R9, 64),
        "r10" => (R10, 64),
        "r11" => (R11, 64),
        "r12" => (R12, 64),
        "r13" => (R13, 64),
        "r14" => (R14, 64),
        "r15" => (R15, 64),

        "eax" => (EAX, 32),
        "ebx" => (EBX, 32),
        "ecx" => (ECX, 32),
        "edx" => (EDX, 32),
        "esi" => (ESI, 32),
        "edi" => (EDI, 32),
        "ebp" => (EBP, 32),
        "esp" => (ESP, 32),
        "r8d" => (R8D, 32),
        "r9d" => (R9D, 32),
        "r10d" => (R10D, 32),
        "r11d" => (R11D, 32),
        "r12d" => (R12D, 32),
        "r13d" => (R13D, 32),
        "r14d" => (R14D, 32),
        "r15d" => (R15D, 32),

        "ax" => (AX, 16),
        "bx" => (BX, 16),
        "cx" => (CX, 16),
        "dx" => (DX, 16),
        "si" => (SI, 16),
        "di" => (DI, 16),
        "bp" => (BP, 16),
        "sp" => (SP, 16),
        "r8w" => (R8W, 16),
        "r9w" => (R9W, 16),
        "r10w" => (R10W, 16),
        "r11w" => (R11W, 16),
        "r12w" => (R12W, 16),
        "r13w" => (R13W, 16),
        "r14w" => (R14W, 16),
        "r15w" => (R15W, 16),

        "al" => (AL, 8),
        "bl" => (BL, 8),
        "cl" => (CL, 8),
        "dl" => (DL, 8),
        "sil" => (SIL, 8),
        "dil" => (DIL, 8),
        "bpl" => (BPL, 8),
        "spl" => (SPL, 8),
        "r8b" => (R8L, 8),
        "r9b" => (R9L, 8),
        "r10b" => (R10L, 8),
        "r11b" => (R11L, 8),
        "r12b" => (R12L, 8),
        "r13b" => (R13L, 8),
        "r14b" => (R14L, 8),
        "r15b" => (R15L, 8),
        _ => return Option::None,
    };
    Some(r)
}

/// Encodings of one ALU-style mnemonic, indexed by size (8, 16, 32, 64 bits).
struct Alu {
    /// `rm, r`.
    rm_r: [Code; 4],
    /// `r, rm`.
    r_rm: [Code; 4],
    /// `rm, imm` at the operand's full width (imm32 for 64-bit).
    rm_imm: [Code; 4],
    /// `rm, imm8` (sign-extended), for 16/32/64-bit operands.
    rm_imm8: [Option<Code>; 4],
}

/// `bits` (8/16/32/64) as an index 0..4.
fn size_index(bits: u32, line: usize) -> Result<usize, AsmError> {
    match bits {
        8 => Ok(0),
        16 => Ok(1),
        32 => Ok(2),
        64 => Ok(3),
        _ => Err(err(line, "unsupported operand size")),
    }
}

fn fits_i8(v: i64) -> bool {
    (i8::MIN as i64..=i8::MAX as i64).contains(&v)
}

fn fits_i32(v: i64) -> bool {
    (i32::MIN as i64..=i32::MAX as i64).contains(&v)
}

/// Dispatches a mnemonic and its operands to an [`Instruction`].
fn build(m: &str, ops: &[Op], line: usize) -> Result<Instruction, AsmError> {
    match m {
        // Zero-operand instructions.
        "ret" | "retn" => zero(ops, line, Code::Retnq),
        "nop" => zero(ops, line, Code::Nopd),
        "int3" => zero(ops, line, Code::Int3),
        "leave" => zero(ops, line, Code::Leaveq),
        "cdq" => zero(ops, line, Code::Cdq),
        "cqo" => zero(ops, line, Code::Cqo),
        "cdqe" => zero(ops, line, Code::Cdqe),

        "mov" => mov(ops, line),
        "lea" => lea(ops, line),
        "push" => push(ops, line),
        "pop" => pop(ops, line),
        "xchg" => xchg(ops, line),
        "movzx" => mov_extend(ops, line, false),
        "movsx" => mov_extend(ops, line, true),

        "add" => alu(ops, line, alu_codes(m)),
        "or" => alu(ops, line, alu_codes(m)),
        "adc" => alu(ops, line, alu_codes(m)),
        "sbb" => alu(ops, line, alu_codes(m)),
        "and" => alu(ops, line, alu_codes(m)),
        "sub" => alu(ops, line, alu_codes(m)),
        "xor" => alu(ops, line, alu_codes(m)),
        "cmp" => alu(ops, line, alu_codes(m)),
        "test" => test(ops, line),

        "inc" => unary(ops, line, [Code::Inc_rm8, Code::Inc_rm16, Code::Inc_rm32, Code::Inc_rm64]),
        "dec" => unary(ops, line, [Code::Dec_rm8, Code::Dec_rm16, Code::Dec_rm32, Code::Dec_rm64]),
        "neg" => unary(ops, line, [Code::Neg_rm8, Code::Neg_rm16, Code::Neg_rm32, Code::Neg_rm64]),
        "not" => unary(ops, line, [Code::Not_rm8, Code::Not_rm16, Code::Not_rm32, Code::Not_rm64]),

        "shl" | "sal" => shift(
            ops,
            line,
            [Code::Shl_rm8_imm8, Code::Shl_rm16_imm8, Code::Shl_rm32_imm8, Code::Shl_rm64_imm8],
            [Code::Shl_rm8_CL, Code::Shl_rm16_CL, Code::Shl_rm32_CL, Code::Shl_rm64_CL],
        ),
        "shr" => shift(
            ops,
            line,
            [Code::Shr_rm8_imm8, Code::Shr_rm16_imm8, Code::Shr_rm32_imm8, Code::Shr_rm64_imm8],
            [Code::Shr_rm8_CL, Code::Shr_rm16_CL, Code::Shr_rm32_CL, Code::Shr_rm64_CL],
        ),
        "sar" => shift(
            ops,
            line,
            [Code::Sar_rm8_imm8, Code::Sar_rm16_imm8, Code::Sar_rm32_imm8, Code::Sar_rm64_imm8],
            [Code::Sar_rm8_CL, Code::Sar_rm16_CL, Code::Sar_rm32_CL, Code::Sar_rm64_CL],
        ),

        "imul" => imul(ops, line),

        "jmp" => branch(ops, line, Code::Jmp_rel32_64, Some([Code::Jmp_rm16, Code::Jmp_rm32, Code::Jmp_rm64])),
        "call" => branch(ops, line, Code::Call_rel32_64, Some([Code::Call_rm16, Code::Call_rm32, Code::Call_rm64])),

        _ => {
            if let Some(code) = jcc(m) {
                branch(ops, line, code, None)
            } else {
                Err(err(line, format!("the assembler does not know the instruction \"{m}\"")))
            }
        }
    }
}

fn alu_codes(m: &str) -> Alu {
    use Code::*;
    match m {
        "add" => Alu {
            rm_r: [Add_rm8_r8, Add_rm16_r16, Add_rm32_r32, Add_rm64_r64],
            r_rm: [Add_r8_rm8, Add_r16_rm16, Add_r32_rm32, Add_r64_rm64],
            rm_imm: [Add_rm8_imm8, Add_rm16_imm16, Add_rm32_imm32, Add_rm64_imm32],
            rm_imm8: [None, Some(Add_rm16_imm8), Some(Add_rm32_imm8), Some(Add_rm64_imm8)],
        },
        "or" => Alu {
            rm_r: [Or_rm8_r8, Or_rm16_r16, Or_rm32_r32, Or_rm64_r64],
            r_rm: [Or_r8_rm8, Or_r16_rm16, Or_r32_rm32, Or_r64_rm64],
            rm_imm: [Or_rm8_imm8, Or_rm16_imm16, Or_rm32_imm32, Or_rm64_imm32],
            rm_imm8: [None, Some(Or_rm16_imm8), Some(Or_rm32_imm8), Some(Or_rm64_imm8)],
        },
        "adc" => Alu {
            rm_r: [Adc_rm8_r8, Adc_rm16_r16, Adc_rm32_r32, Adc_rm64_r64],
            r_rm: [Adc_r8_rm8, Adc_r16_rm16, Adc_r32_rm32, Adc_r64_rm64],
            rm_imm: [Adc_rm8_imm8, Adc_rm16_imm16, Adc_rm32_imm32, Adc_rm64_imm32],
            rm_imm8: [None, Some(Adc_rm16_imm8), Some(Adc_rm32_imm8), Some(Adc_rm64_imm8)],
        },
        "sbb" => Alu {
            rm_r: [Sbb_rm8_r8, Sbb_rm16_r16, Sbb_rm32_r32, Sbb_rm64_r64],
            r_rm: [Sbb_r8_rm8, Sbb_r16_rm16, Sbb_r32_rm32, Sbb_r64_rm64],
            rm_imm: [Sbb_rm8_imm8, Sbb_rm16_imm16, Sbb_rm32_imm32, Sbb_rm64_imm32],
            rm_imm8: [None, Some(Sbb_rm16_imm8), Some(Sbb_rm32_imm8), Some(Sbb_rm64_imm8)],
        },
        "and" => Alu {
            rm_r: [And_rm8_r8, And_rm16_r16, And_rm32_r32, And_rm64_r64],
            r_rm: [And_r8_rm8, And_r16_rm16, And_r32_rm32, And_r64_rm64],
            rm_imm: [And_rm8_imm8, And_rm16_imm16, And_rm32_imm32, And_rm64_imm32],
            rm_imm8: [None, Some(And_rm16_imm8), Some(And_rm32_imm8), Some(And_rm64_imm8)],
        },
        "sub" => Alu {
            rm_r: [Sub_rm8_r8, Sub_rm16_r16, Sub_rm32_r32, Sub_rm64_r64],
            r_rm: [Sub_r8_rm8, Sub_r16_rm16, Sub_r32_rm32, Sub_r64_rm64],
            rm_imm: [Sub_rm8_imm8, Sub_rm16_imm16, Sub_rm32_imm32, Sub_rm64_imm32],
            rm_imm8: [None, Some(Sub_rm16_imm8), Some(Sub_rm32_imm8), Some(Sub_rm64_imm8)],
        },
        "xor" => Alu {
            rm_r: [Xor_rm8_r8, Xor_rm16_r16, Xor_rm32_r32, Xor_rm64_r64],
            r_rm: [Xor_r8_rm8, Xor_r16_rm16, Xor_r32_rm32, Xor_r64_rm64],
            rm_imm: [Xor_rm8_imm8, Xor_rm16_imm16, Xor_rm32_imm32, Xor_rm64_imm32],
            rm_imm8: [None, Some(Xor_rm16_imm8), Some(Xor_rm32_imm8), Some(Xor_rm64_imm8)],
        },
        // "cmp" and anything else routed here.
        _ => Alu {
            rm_r: [Cmp_rm8_r8, Cmp_rm16_r16, Cmp_rm32_r32, Cmp_rm64_r64],
            r_rm: [Cmp_r8_rm8, Cmp_r16_rm16, Cmp_r32_rm32, Cmp_r64_rm64],
            rm_imm: [Cmp_rm8_imm8, Cmp_rm16_imm16, Cmp_rm32_imm32, Cmp_rm64_imm32],
            rm_imm8: [None, Some(Cmp_rm16_imm8), Some(Cmp_rm32_imm8), Some(Cmp_rm64_imm8)],
        },
    }
}

/// Maps a conditional-jump mnemonic (and its synonyms) to its `rel32` code.
fn jcc(m: &str) -> Option<Code> {
    use Code::*;
    Some(match m {
        "je" | "jz" => Je_rel32_64,
        "jne" | "jnz" => Jne_rel32_64,
        "jg" | "jnle" => Jg_rel32_64,
        "jge" | "jnl" => Jge_rel32_64,
        "jl" | "jnge" => Jl_rel32_64,
        "jle" | "jng" => Jle_rel32_64,
        "ja" | "jnbe" => Ja_rel32_64,
        "jae" | "jnb" | "jnc" => Jae_rel32_64,
        "jb" | "jnae" | "jc" => Jb_rel32_64,
        "jbe" | "jna" => Jbe_rel32_64,
        "js" => Js_rel32_64,
        "jns" => Jns_rel32_64,
        "jo" => Jo_rel32_64,
        "jno" => Jno_rel32_64,
        "jp" | "jpe" => Jp_rel32_64,
        "jnp" | "jpo" => Jnp_rel32_64,
        _ => return None,
    })
}

fn finish(r: Result<Instruction, iced_x86::IcedError>, line: usize) -> Result<Instruction, AsmError> {
    r.map_err(|e| err(line, e.to_string()))
}

fn zero(ops: &[Op], line: usize, code: Code) -> Result<Instruction, AsmError> {
    if !ops.is_empty() {
        return Err(err(line, "this instruction takes no operands"));
    }
    Ok(Instruction::with(code))
}

fn mov(ops: &[Op], line: usize) -> Result<Instruction, AsmError> {
    let [dst, src] = two(ops, line)?;
    let bits =
        dst.bits().or(src.bits()).ok_or_else(|| err(line, "cannot tell the operand size; add a size like `dword`"))?;
    let i = size_index(bits, line)?;
    match (dst, src) {
        (Op::Reg(d, _), Op::Imm(v)) => {
            if bits == 64 {
                if fits_i32(*v) {
                    return finish(Instruction::with2(Code::Mov_rm64_imm32, *d, *v as i32), line);
                }
                return finish(Instruction::with2(Code::Mov_r64_imm64, *d, *v as u64), line);
            }
            let code = [Code::Mov_r8_imm8, Code::Mov_r16_imm16, Code::Mov_r32_imm32][i];
            finish(Instruction::with2(code, *d, *v as i32), line)
        }
        (Op::Mem(mem, _), Op::Imm(v)) => {
            let code = [Code::Mov_rm8_imm8, Code::Mov_rm16_imm16, Code::Mov_rm32_imm32, Code::Mov_rm64_imm32][i];
            if bits == 64 && !fits_i32(*v) {
                return Err(err(line, "a 64-bit memory store takes a 32-bit immediate at most"));
            }
            finish(Instruction::with2(code, *mem, *v as i32), line)
        }
        (Op::Reg(d, _), Op::Reg(s, _)) => {
            let code = [Code::Mov_rm8_r8, Code::Mov_rm16_r16, Code::Mov_rm32_r32, Code::Mov_rm64_r64][i];
            finish(Instruction::with2(code, *d, *s), line)
        }
        (Op::Reg(d, _), Op::Mem(mem, _)) => {
            let code = [Code::Mov_r8_rm8, Code::Mov_r16_rm16, Code::Mov_r32_rm32, Code::Mov_r64_rm64][i];
            finish(Instruction::with2(code, *d, *mem), line)
        }
        (Op::Mem(mem, _), Op::Reg(s, _)) => {
            let code = [Code::Mov_rm8_r8, Code::Mov_rm16_r16, Code::Mov_rm32_r32, Code::Mov_rm64_r64][i];
            finish(Instruction::with2(code, *mem, *s), line)
        }
        _ => Err(err(line, "unsupported operands for mov")),
    }
}

fn lea(ops: &[Op], line: usize) -> Result<Instruction, AsmError> {
    let [dst, src] = two(ops, line)?;
    let (Op::Reg(d, bits), Op::Mem(mem, _)) = (dst, src) else {
        return Err(err(line, "lea needs a register and a memory operand, e.g. `lea rax, [rbx+8]`"));
    };
    let code = match bits {
        16 => Code::Lea_r16_m,
        32 => Code::Lea_r32_m,
        64 => Code::Lea_r64_m,
        _ => return Err(err(line, "lea destination must be 16, 32 or 64 bits")),
    };
    finish(Instruction::with2(code, *d, *mem), line)
}

fn push(ops: &[Op], line: usize) -> Result<Instruction, AsmError> {
    match one(ops, line)? {
        Op::Reg(r, 64) => finish(Instruction::with1(Code::Push_r64, *r), line),
        Op::Reg(r, 16) => finish(Instruction::with1(Code::Push_r16, *r), line),
        Op::Reg(_, _) => Err(err(line, "push takes a 16- or 64-bit register in 64-bit mode")),
        Op::Mem(mem, _) => finish(Instruction::with1(Code::Push_rm64, *mem), line),
        Op::Imm(v) if fits_i8(*v) => finish(Instruction::with1(Code::Pushq_imm8, *v as i32), line),
        Op::Imm(v) if fits_i32(*v) => finish(Instruction::with1(Code::Pushq_imm32, *v as i32), line),
        Op::Imm(_) => Err(err(line, "push immediate must fit in 32 bits")),
    }
}

fn pop(ops: &[Op], line: usize) -> Result<Instruction, AsmError> {
    match one(ops, line)? {
        Op::Reg(r, 64) => finish(Instruction::with1(Code::Pop_r64, *r), line),
        Op::Reg(r, 16) => finish(Instruction::with1(Code::Pop_r16, *r), line),
        Op::Reg(_, _) => Err(err(line, "pop takes a 16- or 64-bit register in 64-bit mode")),
        Op::Mem(mem, _) => finish(Instruction::with1(Code::Pop_rm64, *mem), line),
        Op::Imm(_) => Err(err(line, "pop needs a register or memory operand")),
    }
}

fn xchg(ops: &[Op], line: usize) -> Result<Instruction, AsmError> {
    let [a, b] = two(ops, line)?;
    let bits = a.bits().or(b.bits()).ok_or_else(|| err(line, "cannot tell the operand size"))?;
    let code =
        [Code::Xchg_rm8_r8, Code::Xchg_rm16_r16, Code::Xchg_rm32_r32, Code::Xchg_rm64_r64][size_index(bits, line)?];
    match (a, b) {
        (Op::Reg(x, _), Op::Reg(y, _)) => finish(Instruction::with2(code, *x, *y), line),
        (Op::Mem(mem, _), Op::Reg(y, _)) => finish(Instruction::with2(code, *mem, *y), line),
        (Op::Reg(x, _), Op::Mem(mem, _)) => finish(Instruction::with2(code, *mem, *x), line),
        _ => Err(err(line, "xchg needs two registers or a register and memory")),
    }
}

fn mov_extend(ops: &[Op], line: usize, signed: bool) -> Result<Instruction, AsmError> {
    let [dst, src] = two(ops, line)?;
    let Op::Reg(d, dbits) = dst else {
        return Err(err(line, "the destination of movzx/movsx must be a register"));
    };
    let sbits = src.bits().ok_or_else(|| err(line, "add a size to the source, e.g. `byte ptr [rax]`"))?;
    use Code::*;
    let code = match (signed, *dbits, sbits) {
        (false, 16, 8) => Movzx_r16_rm8,
        (false, 32, 8) => Movzx_r32_rm8,
        (false, 64, 8) => Movzx_r64_rm8,
        (false, 32, 16) => Movzx_r32_rm16,
        (false, 64, 16) => Movzx_r64_rm16,
        (true, 16, 8) => Movsx_r16_rm8,
        (true, 32, 8) => Movsx_r32_rm8,
        (true, 64, 8) => Movsx_r64_rm8,
        (true, 32, 16) => Movsx_r32_rm16,
        (true, 64, 16) => Movsx_r64_rm16,
        _ => return Err(err(line, "unsupported size combination for movzx/movsx")),
    };
    match src {
        Op::Reg(s, _) => finish(Instruction::with2(code, *d, *s), line),
        Op::Mem(mem, _) => finish(Instruction::with2(code, *d, *mem), line),
        Op::Imm(_) => unreachable!("source size came from a reg or mem"),
    }
}

fn alu(ops: &[Op], line: usize, codes: Alu) -> Result<Instruction, AsmError> {
    let [dst, src] = two(ops, line)?;
    let bits =
        dst.bits().or(src.bits()).ok_or_else(|| err(line, "cannot tell the operand size; add a size like `dword`"))?;
    let i = size_index(bits, line)?;
    match (dst, src) {
        (Op::Reg(d, _), Op::Reg(s, _)) => finish(Instruction::with2(codes.rm_r[i], *d, *s), line),
        (Op::Mem(mem, _), Op::Reg(s, _)) => finish(Instruction::with2(codes.rm_r[i], *mem, *s), line),
        (Op::Reg(d, _), Op::Mem(mem, _)) => finish(Instruction::with2(codes.r_rm[i], *d, *mem), line),
        (Op::Reg(d, _), Op::Imm(v)) => alu_imm(codes, i, line, bits, *v, |c, imm| Instruction::with2(c, *d, imm)),
        (Op::Mem(mem, _), Op::Imm(v)) => alu_imm(codes, i, line, bits, *v, |c, imm| Instruction::with2(c, *mem, imm)),
        _ => Err(err(line, "unsupported operands")),
    }
}

fn alu_imm(
    codes: Alu,
    i: usize,
    line: usize,
    bits: u32,
    v: i64,
    make: impl Fn(Code, i32) -> Result<Instruction, iced_x86::IcedError>,
) -> Result<Instruction, AsmError> {
    if bits > 8
        && fits_i8(v)
        && let Some(code) = codes.rm_imm8[i]
    {
        return finish(make(code, v as i32), line);
    }
    if bits == 64 && !fits_i32(v) {
        return Err(err(line, "a 64-bit immediate here must fit in 32 bits (sign-extended)"));
    }
    finish(make(codes.rm_imm[i], v as i32), line)
}

fn test(ops: &[Op], line: usize) -> Result<Instruction, AsmError> {
    let [dst, src] = two(ops, line)?;
    let bits = dst.bits().or(src.bits()).ok_or_else(|| err(line, "cannot tell the operand size"))?;
    let i = size_index(bits, line)?;
    use Code::*;
    match (dst, src) {
        (Op::Reg(d, _), Op::Reg(s, _)) => {
            let code = [Test_rm8_r8, Test_rm16_r16, Test_rm32_r32, Test_rm64_r64][i];
            finish(Instruction::with2(code, *d, *s), line)
        }
        (Op::Mem(mem, _), Op::Reg(s, _)) => {
            let code = [Test_rm8_r8, Test_rm16_r16, Test_rm32_r32, Test_rm64_r64][i];
            finish(Instruction::with2(code, *mem, *s), line)
        }
        (Op::Reg(d, _), Op::Imm(v)) => {
            let code = [Test_rm8_imm8, Test_rm16_imm16, Test_rm32_imm32, Test_rm64_imm32][i];
            finish(Instruction::with2(code, *d, *v as i32), line)
        }
        (Op::Mem(mem, _), Op::Imm(v)) => {
            let code = [Test_rm8_imm8, Test_rm16_imm16, Test_rm32_imm32, Test_rm64_imm32][i];
            finish(Instruction::with2(code, *mem, *v as i32), line)
        }
        _ => Err(err(line, "unsupported operands for test")),
    }
}

fn unary(ops: &[Op], line: usize, codes: [Code; 4]) -> Result<Instruction, AsmError> {
    let op = one(ops, line)?;
    let bits = op.bits().ok_or_else(|| err(line, "add a size, e.g. `dword ptr [rax]`"))?;
    let code = codes[size_index(bits, line)?];
    match op {
        Op::Reg(r, _) => finish(Instruction::with1(code, *r), line),
        Op::Mem(mem, _) => finish(Instruction::with1(code, *mem), line),
        Op::Imm(_) => Err(err(line, "this instruction needs a register or memory operand")),
    }
}

fn shift(ops: &[Op], line: usize, by_imm: [Code; 4], by_cl: [Code; 4]) -> Result<Instruction, AsmError> {
    let [dst, amount] = two(ops, line)?;
    let bits = dst.bits().ok_or_else(|| err(line, "add a size to the shift destination"))?;
    let i = size_index(bits, line)?;
    let dst_op = |code: Code, extra: Option<Register>| -> Result<Instruction, AsmError> {
        match (dst, extra) {
            (Op::Reg(r, _), None) => finish(Instruction::with1(code, *r), line),
            (Op::Mem(mem, _), None) => finish(Instruction::with1(code, *mem), line),
            (Op::Reg(r, _), Some(cl)) => finish(Instruction::with2(code, *r, cl), line),
            (Op::Mem(mem, _), Some(cl)) => finish(Instruction::with2(code, *mem, cl), line),
            _ => Err(err(line, "unsupported shift destination")),
        }
    };
    match amount {
        Op::Imm(v) => {
            let code = by_imm[i];
            match dst {
                Op::Reg(r, _) => finish(Instruction::with2(code, *r, *v as i32), line),
                Op::Mem(mem, _) => finish(Instruction::with2(code, *mem, *v as i32), line),
                Op::Imm(_) => Err(err(line, "unsupported shift destination")),
            }
        }
        Op::Reg(Register::CL, _) => dst_op(by_cl[i], Some(Register::CL)),
        _ => Err(err(line, "shift amount must be an immediate or cl")),
    }
}

fn imul(ops: &[Op], line: usize) -> Result<Instruction, AsmError> {
    use Code::*;
    match ops.len() {
        1 => {
            let op = &ops[0];
            let bits = op.bits().ok_or_else(|| err(line, "add a size to imul's operand"))?;
            let code = [Imul_rm8, Imul_rm16, Imul_rm32, Imul_rm64][size_index(bits, line)?];
            match op {
                Op::Reg(r, _) => finish(Instruction::with1(code, *r), line),
                Op::Mem(mem, _) => finish(Instruction::with1(code, *mem), line),
                Op::Imm(_) => Err(err(line, "imul needs a register or memory operand")),
            }
        }
        2 => {
            let [dst, src] = two(ops, line)?;
            let Op::Reg(d, bits) = dst else { return Err(err(line, "two-operand imul needs a register destination")) };
            let code = match bits {
                16 => Imul_r16_rm16,
                32 => Imul_r32_rm32,
                64 => Imul_r64_rm64,
                _ => return Err(err(line, "imul destination must be 16, 32 or 64 bits")),
            };
            match src {
                Op::Reg(s, _) => finish(Instruction::with2(code, *d, *s), line),
                Op::Mem(mem, _) => finish(Instruction::with2(code, *d, *mem), line),
                Op::Imm(_) => Err(err(line, "three-operand imul is not supported")),
            }
        }
        _ => Err(err(line, "imul takes one or two operands")),
    }
}

fn branch(ops: &[Op], line: usize, rel: Code, rm: Option<[Code; 3]>) -> Result<Instruction, AsmError> {
    match one(ops, line)? {
        Op::Imm(v) => finish(Instruction::with_branch(rel, *v as u64), line),
        Op::Reg(r, bits) => {
            let rm = rm.ok_or_else(|| err(line, "a conditional jump needs a target address"))?;
            let code = match bits {
                16 => rm[0],
                32 => rm[1],
                64 => rm[2],
                _ => return Err(err(line, "indirect jump register must be 16, 32 or 64 bits")),
            };
            finish(Instruction::with1(code, *r), line)
        }
        Op::Mem(mem, _) => {
            let rm = rm.ok_or_else(|| err(line, "a conditional jump needs a target address"))?;
            finish(Instruction::with1(rm[2], *mem), line)
        }
    }
}

/// Exactly one operand.
fn one(ops: &[Op], line: usize) -> Result<&Op, AsmError> {
    match ops {
        [a] => Ok(a),
        _ => Err(err(line, "this instruction takes one operand")),
    }
}

/// Exactly two operands.
fn two(ops: &[Op], line: usize) -> Result<[&Op; 2], AsmError> {
    match ops {
        [a, b] => Ok([a, b]),
        _ => Err(err(line, "this instruction takes two operands")),
    }
}

#[cfg(test)]
#[path = "asm_tests.rs"]
mod asm_tests;

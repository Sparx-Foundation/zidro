//! Cross references: which instructions call, jump to, or address a location.
//!
//! [`XrefIndex::build`] sweeps a module's executable code once, linearly, and
//! records every direct branch target and rip-relative operand. Lookups are
//! then a binary search. A linear sweep can decode data in code sections as
//! instructions, so the odd reference may be bogus; it never misses a
//! direct reference in code it decodes in step.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};
use zidro_core::{Module, ProcessHandle};

/// How an instruction refers to an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum XrefKind {
    Call,
    Jump,
    /// A memory operand: the instruction reads or writes there.
    Data,
    /// `lea`: the address itself is taken.
    Address,
}

impl XrefKind {
    pub fn name(self) -> &'static str {
        match self {
            XrefKind::Call => "call",
            XrefKind::Jump => "jump",
            XrefKind::Data => "data",
            XrefKind::Address => "address",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Xref {
    /// The referring instruction.
    pub from: u64,
    pub kind: XrefKind,
}

/// Every reference found in some code, sorted by target.
#[derive(Default)]
pub struct XrefIndex {
    refs: Vec<(u64, Xref)>,
    instructions: usize,
}

impl XrefIndex {
    /// Sweeps each `(address, bytes)` block of code.
    pub fn build(blocks: &[(u64, Vec<u8>)]) -> XrefIndex {
        let mut refs = Vec::new();
        let mut instructions = 0;
        for (base, bytes) in blocks {
            let mut decoder = Decoder::with_ip(64, bytes, *base, DecoderOptions::NONE);
            let mut insn = iced_x86::Instruction::default();
            while decoder.can_decode() {
                decoder.decode_out(&mut insn);
                instructions += 1;
                if insn.is_invalid() {
                    continue;
                }
                let from = insn.ip();
                if matches!(insn.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64) {
                    let kind = match insn.flow_control() {
                        FlowControl::Call => XrefKind::Call,
                        _ => XrefKind::Jump,
                    };
                    refs.push((insn.near_branch_target(), Xref { from, kind }));
                } else if insn.is_ip_rel_memory_operand() {
                    let kind = if insn.mnemonic() == Mnemonic::Lea { XrefKind::Address } else { XrefKind::Data };
                    refs.push((insn.ip_rel_memory_address(), Xref { from, kind }));
                }
            }
        }
        refs.sort_unstable_by_key(|&(target, x)| (target, x.from));
        XrefIndex { refs, instructions }
    }

    /// References to exactly `addr`, by address of the referring instruction.
    pub fn to(&self, addr: u64) -> Vec<Xref> {
        let start = self.refs.partition_point(|&(t, _)| t < addr);
        self.refs[start..].iter().take_while(|&&(t, _)| t == addr).map(|&(_, x)| x).collect()
    }

    /// Instructions swept.
    pub fn instructions(&self) -> usize {
        self.instructions
    }

    /// References recorded.
    pub fn len(&self) -> usize {
        self.refs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.refs.is_empty()
    }
}

/// The executable regions of `module`, read out of the process.
pub fn module_code(handle: &dyn ProcessHandle, module: &Module) -> Vec<(u64, Vec<u8>)> {
    let regions = handle.regions().unwrap_or_default();
    regions
        .iter()
        .filter(|r| r.protection.execute && r.base >= module.base && r.end() <= module.base + module.size)
        .filter_map(|r| {
            let mut bytes = vec![0u8; usize::try_from(r.size).ok()?];
            let n = handle.read(r.base, &mut bytes).ok()?;
            bytes.truncate(n);
            (n > 0).then_some((r.base, bytes))
        })
        .collect()
}

/// Indexes of a process's modules, built on first use.
#[derive(Default)]
pub struct XrefCache {
    indexes: Mutex<HashMap<(String, u64), Arc<XrefIndex>>>,
}

impl XrefCache {
    /// The index of the module containing `addr`, building it now if needed.
    pub fn for_address(
        &self,
        handle: &dyn ProcessHandle,
        modules: &[Module],
        addr: u64,
    ) -> Result<(Module, Arc<XrefIndex>), String> {
        let module = modules
            .iter()
            .find(|m| m.contains(addr))
            .ok_or_else(|| format!("{addr:X} is not in a module; references are searched per module"))?;
        let key = (module.name.to_ascii_lowercase(), module.base);
        if let Some(i) = self.indexes.lock().unwrap().get(&key) {
            return Ok((module.clone(), i.clone()));
        }
        let index = Arc::new(XrefIndex::build(&module_code(handle, module)));
        self.indexes.lock().unwrap().insert(key, index.clone());
        Ok((module.clone(), index))
    }

    /// Whether the module containing `addr` is indexed already.
    pub fn has(&self, modules: &[Module], addr: u64) -> bool {
        let indexes = self.indexes.lock().unwrap();
        modules
            .iter()
            .find(|m| m.contains(addr))
            .is_some_and(|m| indexes.contains_key(&(m.name.to_ascii_lowercase(), m.base)))
    }

    pub fn clear(&self) {
        self.indexes.lock().unwrap().clear();
    }
}

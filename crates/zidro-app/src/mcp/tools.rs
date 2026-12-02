//! The tools the MCP server offers. They work on a [`Host`]: the running app,
//! whose attached process, address list and breakpoints they share, or a
//! stand-in in tests.
//!
//! Every tool answers with text for the model: JSON for structured results,
//! plain text for listings such as disassembly and hex dumps.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use zidro_core::address::Expr;

use crate::entry_type::EntryType;
use zidro_core::{MemoryAdapter, Module, ProcessHandle, ProcessInfo, Region, RegionKind, WatchHit};
use zidro_disasm::{Flow, SymbolKind, Symbols};

use crate::notes::NoteEdit;
use zidro_scan::{
    Compare, Pattern, PointerOptions, PointerPath, Progress, RegionFilter, Results, Rounding, ScanOptions, ScanType,
    Tri, ValueType,
};
use zidro_script::{Caches, Current, Env, Event, Level, Outcome, Script};

/// Most bytes `read_memory` returns at once.
const MAX_READ: usize = 64 * 1024;
/// Most instructions `disassemble` decodes at once.
const MAX_INSNS: usize = 500;
/// Most lines of script output a call returns; the rest is dropped.
const MAX_LOG_LINES: usize = 2000;

/// The attached process, as the tools see it: cheap clones of the session's
/// handle, maps and caches, taken when a call starts.
#[derive(Clone)]
pub struct Target {
    pub info: ProcessInfo,
    pub adapter: String,
    pub handle: Arc<dyn ProcessHandle>,
    pub regions: Vec<Region>,
    pub modules: Vec<Module>,
    pub symbols: Arc<Symbols>,
    /// The user's comments, by address.
    pub comments: BTreeMap<u64, String>,
    pub caches: Caches,
}

impl Target {
    /// Evaluates an address expression such as `game.exe+1F3A20` or `[[game.exe+10]+8]+38`.
    pub fn resolve(&self, text: &str) -> Result<u64, String> {
        let expr = Expr::parse(text).map_err(|e| format!("bad address {text:?}: {e}"))?;
        expr.eval_with(&self.modules, &|m, n| self.symbols.find(m, n), &|a| self.handle.read_pointer(a).ok())
            .map_err(|e| format!("can't resolve {text:?}: {e}"))
    }

    /// `module!symbol+off`, `module+off`, or the plain address.
    pub fn label(&self, addr: u64) -> String {
        self.symbols.name(addr, &self.modules).unwrap_or_else(|| match self.modules.iter().find(|m| m.contains(addr)) {
            Some(m) => format!("{}+{:X}", m.name, addr - m.base),
            None => format!("{addr:X}"),
        })
    }

    /// Reads up to `len` bytes; stops at the first unreadable byte.
    pub fn read_some(&self, addr: u64, len: usize) -> Vec<u8> {
        let mut buf = vec![0; len];
        let mut done = 0;
        while done < len {
            match self.handle.read(addr + done as u64, &mut buf[done..]) {
                Ok(n) if n > 0 => done += n,
                _ => break,
            }
        }
        buf.truncate(done);
        buf
    }

    pub fn read_vec(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut b = vec![0; len];
        self.handle.read_exact(addr, &mut b).ok().map(|_| b)
    }

    /// The regions as they are now; the session's list can be stale.
    fn fresh_regions(&self) -> Vec<Region> {
        self.handle.regions().unwrap_or_else(|_| self.regions.clone())
    }
}

/// An address list entry.
#[derive(Clone, Debug)]
pub struct ListEntry {
    pub description: String,
    pub address: String,
    pub ty: EntryType,
    /// The value kept while frozen.
    pub frozen: Option<Vec<u8>>,
    /// A group header; `depth` is how many groups the entry is in.
    pub group: bool,
    pub depth: usize,
    /// Where the address points, filled in by the list (relative addresses
    /// need the groups above).
    pub resolved: Option<u64>,
}

pub enum BreakpointOp {
    Get,
    Set(u64),
    Remove(u64),
    Pause(bool),
    Resume,
    /// Steps the held thread: into, over or out.
    Step(Step),
    /// Sets (or with an empty text clears) the condition of the breakpoint at the address.
    Condition(u64, String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Into,
    Over,
    Out,
}

#[derive(Clone, Debug, Default)]
pub struct BreakpointState {
    /// Address, hit count and the last hit of each breakpoint.
    pub list: Vec<(u64, u64, Option<WatchHit>)>,
    /// Whether the process is held at every hit.
    pub pause: bool,
    /// Where the process is held right now.
    pub paused: Option<WatchHit>,
    pub error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Memory,
    Disassembler,
}

/// Memory adapters by name.
pub type Adapters = Vec<(String, Arc<dyn MemoryAdapter>)>;

/// What the tools need from the app. Every call can fail, e.g. when the
/// window doesn't answer in time.
pub trait Host: Send + Sync {
    fn target(&self) -> Result<Option<Target>, String>;
    /// The adapters by name, and the index of the one picked in the attach dialog.
    fn adapters(&self) -> Result<(Adapters, usize), String>;
    fn attach(&self, adapter: usize, process: ProcessInfo) -> Result<(), String>;
    fn detach(&self) -> Result<(), String>;
    /// Re-reads regions, modules and symbols of the attached process.
    fn reload_maps(&self) -> Result<(), String>;
    fn list(&self) -> Result<Vec<ListEntry>, String>;
    fn list_add(&self, entry: ListEntry) -> Result<(), String>;
    fn list_remove(&self, index: usize) -> Result<(), String>;
    fn list_set_frozen(&self, index: usize, value: Option<Vec<u8>>) -> Result<(), String>;
    fn breakpoints(&self, op: BreakpointOp) -> Result<BreakpointState, String>;
    fn show(&self, addr: u64, view: View) -> Result<(), String>;
    /// Changes the user's label or comment at an address.
    fn set_note(&self, addr: u64, edit: NoteEdit) -> Result<(), String>;
    /// Stops or resumes the attached process; the window shows the state.
    fn set_suspended(&self, on: bool) -> Result<(), String>;
    /// Changes or reads the attached process's speedhack; the window shows the state.
    fn speedhack(&self, op: SpeedOp) -> Result<Option<zidro_inject::speed::SpeedStatus>, String>;
}

/// What [`Host::speedhack`] does.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SpeedOp {
    Status,
    Set(f64),
    Remove,
}

/// The last value scan, for next scans and paging.
struct ScanState {
    pid: u32,
    results: Arc<Results>,
    /// The first scan of this series, to compare with.
    first: Arc<Results>,
    /// The scans before `results`, for undo; the oldest first.
    earlier: Vec<Arc<Results>>,
}

type Args = Map<String, Value>;
type Run = fn(&Tools, &Args) -> Result<Value, String>;

struct Tool {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    /// Properties of the input object, and which of them are required.
    params: fn() -> (Value, &'static [&'static str]),
    read_only: bool,
    destructive: bool,
    run: Run,
}

/// The last pointer scan, narrowed down by rescans.
struct PointerState {
    pid: u32,
    paths: Vec<PointerPath>,
    /// The path lists before each rescan, for undo; the oldest first.
    earlier: Vec<Vec<PointerPath>>,
    /// What the scan was run with, for scanning saved maps alike.
    options: PointerOptions,
}

pub struct Tools {
    host: Arc<dyn Host>,
    scan: Mutex<Option<ScanState>>,
    pointers: Mutex<Option<PointerState>>,
    /// The Mono runtime read for a process, by PID.
    mono: Mutex<Option<(u32, Arc<zidro_mono::Mono>)>>,
}

/// Text the client shows the model when it connects.
pub const INSTRUCTIONS: &str = "Zidro is a memory editor for running processes (like Cheat Engine). \
Most tools need an attached process: check `status`, otherwise use `list_processes` and `attach`. \
Addresses are expressions: hex numbers (`7FF6A1B20000`), `module+offset` (`game.exe+1F3A20`, numbers are hex), \
exports (`kernel32.dll!CreateFileW`) and pointer reads in brackets (`[game.exe+1F3A20]+38`). \
To find a value: `scan` with its current value, change it in the target, then `scan` again with next=true \
until few results are left; then `address_list_add` it so the user sees it. \
The user watches the same session in Zidro's window: the address list, breakpoints and the attached process are shared. \
Write tools change the target process's memory and can crash it; prefer reading first. \
For anything the tools don't cover, `run_script` runs JavaScript against the process (see `script_api`).";

impl Tools {
    pub fn new(host: Arc<dyn Host>) -> Tools {
        Tools { host, scan: Mutex::new(None), pointers: Mutex::new(None), mono: Mutex::new(None) }
    }

    /// The `tools/list` result.
    pub fn list() -> Value {
        let tools: Vec<Value> = TOOLS
            .iter()
            .map(|t| {
                let (properties, required) = (t.params)();
                json!({
                    "name": t.name,
                    "title": t.title,
                    "description": t.description,
                    "inputSchema": {
                        "type": "object",
                        "properties": properties,
                        "required": required,
                    },
                    "annotations": {
                        "title": t.title,
                        "readOnlyHint": t.read_only,
                        "destructiveHint": t.destructive,
                        "idempotentHint": t.read_only,
                        "openWorldHint": false,
                    },
                })
            })
            .collect();
        json!({ "tools": tools })
    }

    /// Runs a tool; `Err` is a protocol error (unknown tool), a failing tool
    /// is an `Ok` result with `isError`.
    pub fn call(&self, name: &str, args: &Args) -> Result<Value, String> {
        let tool = TOOLS.iter().find(|t| t.name == name).ok_or_else(|| format!("unknown tool: {name}"))?;
        Ok(match (tool.run)(self, args) {
            Ok(Value::String(text)) => result(text, false),
            Ok(v) => result(serde_json::to_string_pretty(&v).unwrap_or_default(), false),
            Err(e) => result(e, true),
        })
    }

    /// The attached process, or an error that says how to attach.
    fn target(&self) -> Result<Target, String> {
        self.host.target()?.ok_or_else(|| {
            "no process attached: use list_processes and attach first (or attach in Zidro's window)".to_owned()
        })
    }
}

/// A result that ends the call without a protocol error.
pub fn result(text: String, is_error: bool) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })
}

fn p(ty: &str, description: &str) -> Value {
    json!({ "type": ty, "description": description })
}

const ADDRESS: &str = "Address expression: hex (7FF6A1B20000), module+offset (game.exe+1A20), module!export, \
or pointer reads in brackets ([game.exe+1F3A20]+38).";
const TYPE: &str = "Value type: i8, u8, i16, u16, i32, u32, i64, u64, f32 or f64.";
const LIST_TYPE: &str = "Value type: i8, u8, i16, u16, i32, u32, i64, u64, f32, f64, text[n] (UTF-8, n bytes), \
utf16[n] (n characters), bytes[n] or custom:<name> for a saved custom type.";
const SCAN_TYPE: &str = "Value type: i8, u8, i16, u16, i32, u32, i64, u64, f32, f64; all (every number type at once); \
text or utf16 (value is the text); bytes (value like 48 8B ?? 05); binary (value like 1?01 0110, last bit lowest); \
group (value like i32:100 f32:1.5 skip:4 u8:*). Text, bytes, binary and group compare by exact, changed or unchanged.";

static TOOLS: &[Tool] = &[
    Tool {
        name: "status",
        title: "Status",
        description: "Which process Zidro is attached to (name, PID, adapter, region and module counts), \
and whether a scan is in progress.",
        params: || (json!({}), &[]),
        read_only: true,
        destructive: false,
        run: status,
    },
    Tool {
        name: "list_processes",
        title: "List processes",
        description: "Lists running processes that the selected adapter can open.",
        params: || {
            (json!({ "filter": p("string", "Only processes whose name contains this (case-insensitive).") }), &[])
        },
        read_only: true,
        destructive: false,
        run: list_processes,
    },
    Tool {
        name: "attach",
        title: "Attach to process",
        description: "Attaches Zidro to a process by PID or name, replacing the current one. \
The window shows the new process too.",
        params: || {
            (
                json!({
                    "pid": p("integer", "Process ID."),
                    "name": p("string", "Process name, e.g. game.exe. Exact matches win over partial ones."),
                }),
                &[],
            )
        },
        read_only: false,
        destructive: false,
        run: attach,
    },
    Tool {
        name: "detach",
        title: "Detach",
        description: "Detaches from the process. Removes breakpoints and lets a held process run on.",
        params: || (json!({}), &[]),
        read_only: false,
        destructive: false,
        run: |t, _| t.host.detach().map(|_| json!("detached")),
    },
    Tool {
        name: "list_modules",
        title: "List modules",
        description: "Modules (exe, dll, so) loaded in the process with base address and size, the main executable first.",
        params: || (json!({ "filter": p("string", "Only modules whose name contains this (case-insensitive).") }), &[]),
        read_only: true,
        destructive: false,
        run: list_modules,
    },
    Tool {
        name: "list_regions",
        title: "List memory regions",
        description: "Committed memory regions with protection (rwx) and kind (image, mapped, private).",
        params: || {
            (
                json!({
                    "writable": p("boolean", "Only writable (true) or read-only (false) regions."),
                    "executable": p("boolean", "Only executable (true) or non-executable (false) regions."),
                    "address": p("string", "Only the region containing this address."),
                    "limit": p("integer", "Most regions to return (default 200)."),
                }),
                &[],
            )
        },
        read_only: true,
        destructive: false,
        run: list_regions,
    },
    Tool {
        name: "refresh",
        title: "Refresh modules and regions",
        description: "Re-reads the process's regions, modules and symbols, after it loaded libraries \
or allocated memory.",
        params: || (json!({}), &[]),
        read_only: true,
        destructive: false,
        run: |t, _| {
            t.host.reload_maps()?;
            status(t, &Args::new())
        },
    },
    Tool {
        name: "resolve_address",
        title: "Resolve address",
        description: "Evaluates an address expression and names the address (module!symbol+offset or module+offset).",
        params: || (json!({ "address": p("string", ADDRESS) }), &["address"]),
        read_only: true,
        destructive: false,
        run: |t, a| {
            let target = t.target()?;
            let addr = address(&target, a, "address")?;
            Ok(json!({ "address": hex(addr), "label": target.label(addr), "region": region_of(&target, addr) }))
        },
    },
    Tool {
        name: "read_memory",
        title: "Read memory",
        description: "Hex dump of process memory with ASCII, 16 bytes per line. Stops at the first unreadable byte.",
        params: || {
            (
                json!({
                    "address": p("string", ADDRESS),
                    "size": p("integer", "Bytes to read (default 256, at most 65536)."),
                }),
                &["address"],
            )
        },
        read_only: true,
        destructive: false,
        run: read_memory,
    },
    Tool {
        name: "read_value",
        title: "Read values",
        description: "Reads one or more consecutive values of a type.",
        params: || {
            (
                json!({
                    "address": p("string", ADDRESS),
                    "type": p("string", TYPE),
                    "count": p("integer", "How many consecutive values (default 1, at most 1024)."),
                }),
                &["address", "type"],
            )
        },
        read_only: true,
        destructive: false,
        run: read_value,
    },
    Tool {
        name: "write_value",
        title: "Write value",
        description: "Writes a value of a type (integers also as 0x hex). Changes the target process.",
        params: || {
            (
                json!({
                    "address": p("string", ADDRESS),
                    "type": p("string", TYPE),
                    "value": p("string", "The value, e.g. 100, -5, 0x7F or 87.5."),
                }),
                &["address", "type", "value"],
            )
        },
        read_only: false,
        destructive: true,
        run: write_value,
    },
    Tool {
        name: "write_bytes",
        title: "Write bytes",
        description: "Writes raw bytes, e.g. to patch code with 90 90 (NOPs). Changes the target process.",
        params: || {
            (
                json!({
                    "address": p("string", ADDRESS),
                    "bytes": p("string", "Hex bytes, spaces optional: \"90 90\" or \"9090\"."),
                }),
                &["address", "bytes"],
            )
        },
        read_only: false,
        destructive: true,
        run: write_bytes,
    },
    Tool {
        name: "scan",
        title: "Value scan",
        description: "Scans memory for a value like Cheat Engine. A first scan searches the memory the filters allow; \
with next=true it narrows the previous results instead (e.g. after the value changed in the target). \
Comparisons: exact, not_equal, bigger, smaller, between (value..value2), unknown (first scan only: snapshot everything), \
changed, unchanged, increased, decreased, increased_by, decreased_by (next scans only; these compare with the previous \
scan, or with the first one when against=first). scan_undo goes back one scan. Returns the count and the first results.",
        params: || {
            (
                json!({
                    "type": p("string", SCAN_TYPE),
                    "case_sensitive": p("boolean", "text and utf16: match the case of letters (default false)."),
                    "compare": p("string", "exact (default), not_equal, bigger, smaller, between, unknown, changed, unchanged, increased, decreased, increased_by or decreased_by."),
                    "value": p("string", "The value to compare with, or the amount for increased_by and decreased_by; floats match when they round to it."),
                    "rounding": p("string", "How typed floats match: rounded (default: 87.5 finds 87.45..87.55), extreme (87.4..87.6) or truncated (87.5 up to below 87.6)."),
                    "against": p("string", "Next scans: compare changes with the previous scan (default) or the first scan of the series (first)."),
                    "value2": p("string", "Upper bound for between."),
                    "next": p("boolean", "Narrow the previous results instead of starting a new scan (default false)."),
                    "writable": p("boolean", "First scan: only writable memory (default true), or only read-only memory (false)."),
                    "any_protection": p("boolean", "First scan: ignore whether memory is writable."),
                    "executable": p("boolean", "First scan: only executable (true) or non-executable (false) memory."),
                    "module": p("string", "First scan: only inside this module."),
                    "start": p("string", "First scan: lowest address."),
                    "end": p("string", "First scan: address to stop before."),
                    "align": p("integer", "Slot alignment 1, 2, 4 or 8 (default: the type's size, a fast scan)."),
                    "limit": p("integer", "Results to return (default 20); page with scan_results."),
                }),
                &["type"],
            )
        },
        read_only: true,
        destructive: false,
        run: scan,
    },
    Tool {
        name: "scan_undo",
        title: "Undo scan",
        description: "Goes back to the results before the last next scan.",
        params: || (json!({}), &[]),
        read_only: false,
        destructive: false,
        run: scan_undo,
    },
    Tool {
        name: "scan_results",
        title: "Scan results",
        description: "Pages through the last scan's results: the current value and the value the last scan saw (scanned).",
        params: || {
            (
                json!({
                    "offset": p("integer", "First result (default 0)."),
                    "limit": p("integer", "How many (default 50, at most 1000)."),
                }),
                &[],
            )
        },
        read_only: true,
        destructive: false,
        run: scan_results,
    },
    Tool {
        name: "pointer_scan",
        title: "Pointer scan",
        description: "Finds pointer paths like [[game.exe+1F3A20]+38]+10 from modules to an address, so the address \
can be found again after the game restarts. Narrow the paths down with pointer_rescan after a restart, then \
address_list_add the one that is left. Offsets are hex.",
        params: || {
            (
                json!({
                    "address": p("string", "The address to find paths to."),
                    "max_depth": p("integer", "Most pointers to follow, 1 to 8 (default 4)."),
                    "max_offset": p("string", "Largest offset, hex (default 1000)."),
                    "max_negative": p("string", "Largest negative offset, hex (default 0: none)."),
                    "ends_with": p("string", "Offsets the paths must end with, the last one nearest the address, hex, * for any: \"* 38 10\"."),
                    "modules": p("string", "Only paths that start in these modules, comma-separated."),
                    "limit": p("integer", "Most paths to find (default 10000, at most 1000000)."),
                    "show": p("integer", "How many paths to return (default 50)."),
                    "save_map": p("string", "Also save every pointer in memory, with the address, to this file (.zpmap), to compare with after a restart."),
                }),
                &["address"],
            )
        },
        read_only: true,
        destructive: false,
        run: pointer_scan,
    },
    Tool {
        name: "pointer_rescan",
        title: "Narrow pointer paths",
        description: "Keeps the paths of the last pointer_scan that lead to an address now, or to a value of a type \
(floats match to the digits given). undo=true goes back one step instead.",
        params: || {
            (
                json!({
                    "address": p("string", "Keep the paths that lead here."),
                    "value": p("string", "Or: keep the paths whose value is this."),
                    "type": p("string", LIST_TYPE),
                    "map": p("string", "Or: keep the paths that a pointer map saved with pointer_scan's save_map also has to its address (same options as the last scan)."),
                    "undo": p("boolean", "Go back to the paths before the last rescan."),
                    "show": p("integer", "How many paths to return (default 50)."),
                }),
                &[],
            )
        },
        read_only: true,
        destructive: false,
        run: pointer_rescan,
    },
    Tool {
        name: "pointer_results",
        title: "Pointer paths",
        description: "Pages through the paths of the last pointer scan, with where each leads now.",
        params: || {
            (
                json!({
                    "offset": p("integer", "First path (default 0)."),
                    "limit": p("integer", "How many (default 50, at most 1000)."),
                    "filter": p("string", "Only paths whose text contains this."),
                }),
                &[],
            )
        },
        read_only: true,
        destructive: false,
        run: pointer_results,
    },
    Tool {
        name: "instruction_addresses",
        title: "What addresses an instruction accesses",
        description: "Sets a breakpoint on an instruction for a few seconds and lists every address its memory \
operand pointed to, with how often and the value there now. Useful to find all objects one piece of code works on \
(every enemy's health, say). Attaches as a debugger while it runs.",
        params: || {
            (
                json!({
                    "address": p("string", "The instruction's address."),
                    "seconds": p("number", "How long to watch (default 3, at most 30)."),
                }),
                &["address"],
            )
        },
        read_only: true,
        destructive: false,
        run: instruction_addresses,
    },
    Tool {
        name: "pattern_search",
        title: "Search bytes or text",
        description: "Finds a byte pattern (\"48 8B 05 ?? ?? ?? ??\", nibble wildcards like 4? allowed) or a text \
in memory. Useful for signatures (AOB scans) and strings.",
        params: || {
            (
                json!({
                    "pattern": p("string", "Hex bytes with ?? wildcards."),
                    "text": p("string", "Text to find instead of a pattern."),
                    "utf16": p("boolean", "Search the text as UTF-16 (default false: UTF-8)."),
                    "case_sensitive": p("boolean", "Text only (default false)."),
                    "module": p("string", "Only inside this module."),
                    "executable": p("boolean", "Only executable (true) or non-executable (false) memory."),
                    "limit": p("integer", "Most matches (default 100)."),
                }),
                &[],
            )
        },
        read_only: true,
        destructive: false,
        run: pattern_search,
    },
    Tool {
        name: "disassemble",
        title: "Disassemble",
        description: "Disassembles x86-64 code at an address (Intel syntax) with labels for branch targets and \
rip-relative addresses.",
        params: || {
            (
                json!({
                    "address": p("string", ADDRESS),
                    "count": p("integer", "Instructions (default 30, at most 500)."),
                }),
                &["address"],
            )
        },
        read_only: true,
        destructive: false,
        run: disassemble,
    },
    Tool {
        name: "find_symbols",
        title: "Find symbols",
        description: "Searches the named addresses of the loaded modules: exports, symbols from the module files \
(ELF and Mach-O symbol tables, PDBs of PE files) and the user's labels.",
        params: || {
            (
                json!({
                    "filter": p("string", "Only names that contain this (case-insensitive)."),
                    "module": p("string", "Only this module."),
                    "limit": p("integer", "Most symbols (default 100)."),
                }),
                &[],
            )
        },
        read_only: true,
        destructive: false,
        run: find_symbols,
    },
    Tool {
        name: "suspend_process",
        title: "Suspend or resume the process",
        description: "Stops all threads of the attached process (suspend: true) or lets it run again (false). \
Zidro resumes it when it detaches.",
        params: || (json!({ "suspend": p("boolean", "true stops the process, false resumes it.") }), &["suspend"]),
        read_only: false,
        destructive: false,
        run: suspend_process,
    },
    Tool {
        name: "speedhack",
        title: "Speed up or slow down the process's clock",
        description: "Makes time in the attached process run faster or slower by hooking QueryPerformanceCounter, \
GetTickCount, GetTickCount64 and timeGetTime (Windows x64). With speed, sets it: 1 is normal, 2 twice as fast, \
0.5 half as fast, 0 stops time (max 100); the game's time goes on from where it is, without a jump. \
With remove: true, restores the time functions (time then jumps back to the real one; speed 1 avoids that). \
With neither, returns the current state. The window's speed chip shows the same speedhack.",
        params: || {
            (
                json!({
                    "speed": p("number", "How fast the clock runs: 1 normal, 2 double, 0.5 half, 0 stopped."),
                    "remove": p("boolean", "true removes the hooks."),
                }),
                &[],
            )
        },
        read_only: false,
        destructive: false,
        run: speedhack,
    },
    Tool {
        name: "dump_memory",
        title: "Save memory to a file",
        description: "Writes a range of the target's memory to a file on this computer; unreadable pages become zeros.",
        params: || {
            (
                json!({
                    "address": p("string", ADDRESS),
                    "size": p("string", "Bytes, hex (1000 is 4096)."),
                    "path": p("string", "The file to write, absolute."),
                }),
                &["address", "size", "path"],
            )
        },
        read_only: false,
        destructive: false,
        run: dump_memory,
    },
    Tool {
        name: "protect_memory",
        title: "Change memory protection",
        description: "Changes the protection of a range (whole pages) to r, rw, rx or rwx and returns what it was. \
Changes the target process.",
        params: || {
            (
                json!({
                    "address": p("string", ADDRESS),
                    "size": p("string", "Bytes, hex."),
                    "protection": p("string", "r, rw, rx or rwx."),
                }),
                &["address", "size", "protection"],
            )
        },
        read_only: false,
        destructive: true,
        run: protect_memory,
    },
    Tool {
        name: "heap_list",
        title: "List heap blocks",
        description: "The blocks of the process's heaps: address, size and whether they're in use. On Windows all \
heaps (Toolhelp); on Linux glibc's main heap.",
        params: || {
            (
                json!({
                    "min_size": p("string", "Only blocks at least this big, hex."),
                    "used_only": p("boolean", "Only blocks in use."),
                    "limit": p("integer", "Most blocks listed (default 200)."),
                }),
                &[],
            )
        },
        read_only: true,
        destructive: false,
        run: heap_list,
    },
    Tool {
        name: "mono_classes",
        title: "List Mono classes",
        description: "Lists the classes a Unity game built with Mono has loaded, read from outside without injecting. \
Games built with IL2CPP have no Mono runtime. The game loads more classes as it needs them; `refresh: true` reads \
them again.",
        params: || {
            (
                json!({
                    "filter": p("string", "Only classes whose full name contains this (case-insensitive)."),
                    "assembly": p("string", "Only this assembly, such as Assembly-CSharp."),
                    "limit": p("integer", "Most classes (default 200)."),
                    "refresh": p("boolean", "Read assemblies and classes again."),
                }),
                &[],
            )
        },
        read_only: true,
        destructive: false,
        run: mono_classes,
    },
    Tool {
        name: "mono_class",
        title: "Show a Mono class",
        description: "Fields of a Mono class with offsets and types (inherited ones too), the values of its static \
fields, its methods, vtable and static data address. With `instance`, also the values of that object's fields. \
Instance offsets count from the object's start, header included.",
        params: || {
            (
                json!({
                    "class": p("string", "Full name (Namespace.Class, Outer/Inner for nested ones) or MonoClass address."),
                    "instance": p("string", "Address of an object of the class, to read its fields."),
                }),
                &["class"],
            )
        },
        read_only: true,
        destructive: false,
        run: mono_class,
    },
    Tool {
        name: "mono_instances",
        title: "Find objects of a Mono class",
        description: "Searches writable memory for objects of a Mono class: places that start with its vtable and \
whose reference fields hold objects.",
        params: || {
            (
                json!({
                    "class": p("string", "Full name or MonoClass address."),
                    "limit": p("integer", "Most objects (default 100)."),
                }),
                &["class"],
            )
        },
        read_only: true,
        destructive: false,
        run: mono_instances,
    },
    Tool {
        name: "set_label",
        title: "Label or comment an address",
        description: "Names an address in a module, or comments it. Labels work in addresses as `module!label` and \
show wherever the address is named; comments show in the disassembly. An empty text removes it. Saved with the \
module and offset, so they still fit when the module loads elsewhere.",
        params: || {
            (
                json!({
                    "address": p("string", "The address, in a module."),
                    "label": p("string", "The new label, empty to remove it."),
                    "comment": p("string", "The new comment, empty to remove it."),
                }),
                &["address"],
            )
        },
        read_only: false,
        destructive: false,
        run: set_label,
    },
    Tool {
        name: "address_list",
        title: "Address list",
        description: "The entries of Zidro's address list (shared with the window) with their current values.",
        params: || (json!({}), &[]),
        read_only: true,
        destructive: false,
        run: address_list,
    },
    Tool {
        name: "address_list_add",
        title: "Add to address list",
        description: "Adds an address to Zidro's address list, where the user sees it. Optionally freezes it.",
        params: || {
            (
                json!({
                    "address": p("string", "Address expression to store; keep module+offset or pointer paths so it survives restarts."),
                    "type": p("string", LIST_TYPE),
                    "description": p("string", "What the value is, e.g. Health."),
                    "freeze": p("string", "Freeze at this value (Zidro keeps writing it)."),
                }),
                &["address", "type"],
            )
        },
        read_only: false,
        destructive: false,
        run: address_list_add,
    },
    Tool {
        name: "address_list_remove",
        title: "Remove from address list",
        description: "Removes an address list entry by its index (from address_list).",
        params: || (json!({ "index": p("integer", "Entry index, from 0.") }), &["index"]),
        read_only: false,
        destructive: false,
        run: |t, a| {
            t.host.list_remove(uint(a, "index")?.ok_or("index is missing")? as usize)?;
            address_list(t, a)
        },
    },
    Tool {
        name: "address_list_freeze",
        title: "Freeze or unfreeze",
        description: "Freezes an address list entry at a value (default: its current value) or unfreezes it.",
        params: || {
            (
                json!({
                    "index": p("integer", "Entry index, from 0."),
                    "frozen": p("boolean", "true to freeze, false to unfreeze."),
                    "value": p("string", "Value to freeze at (default: the current one)."),
                }),
                &["index", "frozen"],
            )
        },
        read_only: false,
        destructive: true,
        run: address_list_freeze,
    },
    Tool {
        name: "breakpoints",
        title: "Breakpoints",
        description: "Breakpoints on code (shared with the disassembler): hit counts, the registers of the last hit, \
and where a thread is held if pausing is on.",
        params: || (json!({}), &[]),
        read_only: true,
        destructive: false,
        run: |t, _| breakpoint_op(t, BreakpointOp::Get),
    },
    Tool {
        name: "breakpoint_set",
        title: "Set breakpoint",
        description: "Sets a breakpoint on an instruction: a hardware one while debug registers are free (4), a \
software int3 after that. Zidro attaches as a debugger and counts every time the instruction is about to run. Check \
breakpoints for hits.",
        params: || (json!({ "address": p("string", ADDRESS) }), &["address"]),
        read_only: false,
        destructive: false,
        run: |t, a| {
            let addr = address(&t.target()?, a, "address")?;
            breakpoint_op(t, BreakpointOp::Set(addr))
        },
    },
    Tool {
        name: "breakpoint_remove",
        title: "Remove breakpoint",
        description: "Removes the breakpoint at an address.",
        params: || (json!({ "address": p("string", ADDRESS) }), &["address"]),
        read_only: false,
        destructive: false,
        run: |t, a| {
            let addr = address(&t.target()?, a, "address")?;
            breakpoint_op(t, BreakpointOp::Remove(addr))
        },
    },
    Tool {
        name: "breakpoint_pause",
        title: "Pause at breakpoints",
        description: "With enabled=true the process is held at every breakpoint hit until breakpoint_resume; \
the game freezes meanwhile.",
        params: || (json!({ "enabled": p("boolean", "Hold the process at hits.") }), &["enabled"]),
        read_only: false,
        destructive: false,
        run: |t, a| breakpoint_op(t, BreakpointOp::Pause(flag(a, "enabled")?.ok_or("enabled is missing")?)),
    },
    Tool {
        name: "breakpoint_resume",
        title: "Resume",
        description: "Lets a process held at a breakpoint run on.",
        params: || (json!({}), &[]),
        read_only: false,
        destructive: false,
        run: |t, _| breakpoint_op(t, BreakpointOp::Resume),
    },
    Tool {
        name: "breakpoint_step",
        title: "Step",
        description: "Runs the held thread one step and holds it again: into (one instruction, following calls), \
over (a call runs as a whole) or out (until the current function returns). Answers with where it stopped.",
        params: || (json!({ "mode": p("string", "into (default), over or out.") }), &[]),
        read_only: false,
        destructive: false,
        run: |t, a| {
            let step = match string(a, "mode")?.unwrap_or("into") {
                "into" => Step::Into,
                "over" => Step::Over,
                "out" => Step::Out,
                m => return Err(format!("unknown mode {m:?}: use into, over or out")),
            };
            breakpoint_op(t, BreakpointOp::Step(step))?;
            // The step takes a moment; answer with where it ended up.
            let start = std::time::Instant::now();
            loop {
                let state = breakpoint_op(t, BreakpointOp::Get)?;
                if !state["held_at"].is_null() || start.elapsed() > Duration::from_secs(2) {
                    return Ok(state);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        },
    },
    Tool {
        name: "breakpoint_condition",
        title: "Breakpoint condition",
        description: "Only counts (and holds at) hits of the breakpoint where the condition holds, e.g. \
`rcx == 1F && dword[rbx+10] > 0`. Registers rax … r15, rip, eax …; numbers are hex, #100 is decimal; [addr] reads 8 \
bytes, byte/word/dword/qword[addr] 1 to 8. An empty condition removes it.",
        params: || {
            (
                json!({ "address": p("string", ADDRESS), "condition": p("string", "The condition, or empty.") }),
                &["address", "condition"],
            )
        },
        read_only: false,
        destructive: false,
        run: |t, a| {
            let addr = address(&t.target()?, a, "address")?;
            let condition = string(a, "condition")?.unwrap_or("").to_owned();
            breakpoint_op(t, BreakpointOp::Condition(addr, condition))
        },
    },
    Tool {
        name: "show",
        title: "Show in Zidro",
        description: "Shows an address to the user in Zidro's memory view or disassembler.",
        params: || {
            (
                json!({
                    "address": p("string", ADDRESS),
                    "view": p("string", "memory (default) or disassembler."),
                }),
                &["address"],
            )
        },
        read_only: true,
        destructive: false,
        run: |t, a| {
            let addr = address(&t.target()?, a, "address")?;
            let view = match string(a, "view")?.unwrap_or("memory") {
                "memory" => View::Memory,
                "disassembler" | "disasm" => View::Disassembler,
                v => return Err(format!("unknown view {v:?}: use memory or disassembler")),
            };
            t.host.show(addr, view)?;
            Ok(json!("shown"))
        },
    },
    Tool {
        name: "run_script",
        title: "Run script",
        description: "Runs JavaScript with Zidro's script API against the attached process (zidro.current) and returns \
its console output. Call script_api first for the API. Scripts that use modules or the overlay keep running \
until the timeout stops them; use Zidro's Scripts tab for long-running ones. ui.addAddress adds to the address list.",
        params: || {
            (
                json!({
                    "source": p("string", "The script."),
                    "timeout_seconds": p("integer", "Stop the script after this long (default 30, at most 600)."),
                }),
                &["source"],
            )
        },
        read_only: false,
        destructive: true,
        run: run_script,
    },
    Tool {
        name: "script_api",
        title: "Script API",
        description: "TypeScript definitions of the script API that run_script provides.",
        params: || (json!({}), &[]),
        read_only: true,
        destructive: false,
        run: |_, _| Ok(Value::String(zidro_script::TYPE_DEFINITIONS.to_owned())),
    },
];

// --- Arguments ---

fn string<'a>(a: &'a Args, key: &str) -> Result<Option<&'a str>, String> {
    match a.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("{key} must be a string")),
    }
}

/// A string argument that may also be given as a number, such as a value to write.
fn text(a: &Args, key: &str) -> Result<Option<String>, String> {
    match a.get(key) {
        Some(Value::Number(n)) => Ok(Some(n.to_string())),
        _ => Ok(string(a, key)?.map(str::to_owned)),
    }
}

fn uint(a: &Args, key: &str) -> Result<Option<u64>, String> {
    match a.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_u64().map(Some).ok_or_else(|| format!("{key} must be a positive integer")),
        Some(Value::String(s)) => s.trim().parse().map(Some).map_err(|_| format!("{key} must be a positive integer")),
        Some(_) => Err(format!("{key} must be a positive integer")),
    }
}

fn flag(a: &Args, key: &str) -> Result<Option<bool>, String> {
    match a.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(Value::String(s)) if s == "true" => Ok(Some(true)),
        Some(Value::String(s)) if s == "false" => Ok(Some(false)),
        Some(_) => Err(format!("{key} must be true or false")),
    }
}

fn count(a: &Args, key: &str, default: usize, max: usize) -> Result<usize, String> {
    Ok(uint(a, key)?.map_or(default, |n| n as usize).clamp(1, max))
}

/// An address argument: an expression, or a number (taken as is, not as hex digits).
fn address(t: &Target, a: &Args, key: &str) -> Result<u64, String> {
    match a.get(key) {
        Some(Value::Number(n)) => n.as_u64().ok_or_else(|| format!("{key} must be a positive number")),
        _ => t.resolve(string(a, key)?.ok_or_else(|| format!("{key} is missing"))?),
    }
}

fn value_type(a: &Args) -> Result<ValueType, String> {
    let name = string(a, "type")?.ok_or("type is missing")?;
    ValueType::from_name(&name.to_ascii_lowercase()).ok_or_else(|| format!("unknown type {name:?}: {TYPE}"))
}

fn module<'a>(t: &'a Target, name: &str) -> Result<&'a Module, String> {
    t.modules.iter().find(|m| m.name.eq_ignore_ascii_case(name)).ok_or_else(|| format!("module {name} is not loaded"))
}

fn hex(addr: u64) -> String {
    format!("{addr:X}")
}

fn contains(haystack: &str, needle: Option<&str>) -> bool {
    needle.is_none_or(|n| haystack.to_lowercase().contains(&n.to_lowercase()))
}

fn region_of(t: &Target, addr: u64) -> Option<String> {
    let r = t.regions.iter().find(|r| r.contains(addr))?;
    Some(format!("{:X}+{:X} {} {}", r.base, r.size, r.protection, kind(r.kind)))
}

fn kind(k: RegionKind) -> &'static str {
    match k {
        RegionKind::Image => "image",
        RegionKind::Mapped => "mapped",
        RegionKind::Private => "private",
    }
}

fn registers(hit: &WatchHit) -> Value {
    let mut regs = Map::new();
    for (name, value) in hit.registers.list() {
        regs.insert(name.to_owned(), json!(format!("{value:X}")));
    }
    json!({ "thread": hit.thread, "registers": regs })
}

// --- Process ---

fn status(t: &Tools, _: &Args) -> Result<Value, String> {
    let scan = t
        .scan
        .lock()
        .unwrap()
        .as_ref()
        .map(|s| json!({ "pid": s.pid, "type": s.results.ty().name(), "results": s.results.len() }));
    Ok(match t.host.target()? {
        Some(target) => json!({
            "attached": true,
            "process": target.info.name,
            "pid": target.info.pid,
            "path": target.info.path,
            "adapter": target.adapter,
            "regions": target.regions.len(),
            "modules": target.modules.len(),
            "main_module": target.modules.first().map(|m| json!({ "name": m.name, "base": hex(m.base), "size": hex(m.size) })),
            "last_scan": scan,
        }),
        None => json!({ "attached": false, "hint": "use list_processes and attach" }),
    })
}

fn list_processes(t: &Tools, a: &Args) -> Result<Value, String> {
    let filter = string(a, "filter")?;
    let (adapters, selected) = t.host.adapters()?;
    let (name, adapter) = adapters.get(selected).ok_or("no memory adapter is available")?;
    let mut list = adapter.processes().map_err(|e| e.to_string())?;
    list.retain(|p| contains(&p.name, filter));
    list.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.pid.cmp(&b.pid)));
    let processes: Vec<Value> = list.iter().map(|p| json!({ "pid": p.pid, "name": p.name })).collect();
    Ok(json!({ "adapter": name, "count": processes.len(), "processes": processes }))
}

fn attach(t: &Tools, a: &Args) -> Result<Value, String> {
    let pid = uint(a, "pid")?;
    let name = string(a, "name")?;
    if pid.is_none() && name.is_none() {
        return Err("give pid or name".into());
    }
    let (adapters, selected) = t.host.adapters()?;
    let (_, adapter) = adapters.get(selected).ok_or("no memory adapter is available")?;
    let list = adapter.processes().map_err(|e| e.to_string())?;
    let process = if let Some(pid) = pid {
        list.into_iter().find(|p| p.pid as u64 == pid).ok_or_else(|| format!("no process with PID {pid}"))?
    } else {
        let name = name.unwrap_or_default();
        let exact: Vec<_> = list.iter().filter(|p| p.name.eq_ignore_ascii_case(name)).collect();
        let partial: Vec<_> = list.iter().filter(|p| contains(&p.name, Some(name))).collect();
        let found = if exact.is_empty() { partial } else { exact };
        match found.as_slice() {
            [p] => (*p).clone(),
            [] => return Err(format!("no process named {name:?}")),
            more => {
                let names: Vec<String> = more.iter().take(20).map(|p| format!("{} ({})", p.name, p.pid)).collect();
                return Err(format!("{name:?} matches several processes, pick one by pid: {}", names.join(", ")));
            }
        }
    };
    t.host.attach(selected, process)?;
    *t.scan.lock().unwrap() = None;
    status(t, a)
}

fn list_modules(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let filter = string(a, "filter")?;
    let modules: Vec<Value> = target
        .modules
        .iter()
        .filter(|m| contains(&m.name, filter))
        .map(|m| json!({ "name": m.name, "base": hex(m.base), "size": hex(m.size), "path": m.path }))
        .collect();
    Ok(json!({ "count": modules.len(), "modules": modules }))
}

fn list_regions(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let writable = flag(a, "writable")?;
    let executable = flag(a, "executable")?;
    let at = match a.get("address") {
        None | Some(Value::Null) => None,
        Some(_) => Some(address(&target, a, "address")?),
    };
    let limit = count(a, "limit", 200, 100_000)?;
    let regions = target.fresh_regions();
    let matching: Vec<&Region> = regions
        .iter()
        .filter(|r| writable.is_none_or(|w| r.protection.write == w))
        .filter(|r| executable.is_none_or(|x| r.protection.execute == x))
        .filter(|r| at.is_none_or(|a| r.contains(a)))
        .collect();
    let list: Vec<Value> = matching
        .iter()
        .take(limit)
        .map(|r| {
            let module = target.modules.iter().find(|m| m.contains(r.base)).map(|m| m.name.as_str());
            json!({ "base": hex(r.base), "size": hex(r.size), "protection": r.protection.to_string(), "kind": kind(r.kind), "module": module })
        })
        .collect();
    Ok(json!({ "count": matching.len(), "shown": list.len(), "regions": list }))
}

// --- Memory ---

fn read_memory(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let addr = address(&target, a, "address")?;
    let size = count(a, "size", 256, MAX_READ)?;
    let bytes = target.read_some(addr, size);
    if bytes.is_empty() {
        return Err(format!("{} is not readable", target.label(addr)));
    }
    let mut out = format!("{} ({}), {} bytes", hex(addr), target.label(addr), bytes.len());
    if bytes.len() < size {
        let _ = write!(out, ", unreadable from {:X}", addr + bytes.len() as u64);
    }
    out.push('\n');
    out.push_str(&hex_dump(addr, &bytes));
    Ok(Value::String(out))
}

/// Lines of `address  16 hex bytes  ascii`.
pub fn hex_dump(addr: u64, bytes: &[u8]) -> String {
    let mut out = String::new();
    for (n, line) in bytes.chunks(16).enumerate() {
        let _ = write!(out, "{:012X}  ", addr + n as u64 * 16);
        for i in 0..16 {
            match line.get(i) {
                Some(b) => {
                    let _ = write!(out, "{b:02X} ");
                }
                None => out.push_str("   "),
            }
        }
        out.push(' ');
        out.extend(line.iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' }));
        out.push('\n');
    }
    out
}

fn read_value(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let addr = address(&target, a, "address")?;
    let ty = value_type(a)?;
    let n = count(a, "count", 1, 1024)?;
    let bytes = target.read_some(addr, n * ty.size());
    if bytes.len() < ty.size() {
        return Err(format!("{} is not readable", target.label(addr)));
    }
    let values: Vec<Value> = bytes
        .chunks_exact(ty.size())
        .enumerate()
        .map(|(i, b)| json!({ "address": hex(addr + (i * ty.size()) as u64), "value": ty.format(b) }))
        .collect();
    if n == 1 {
        return Ok(
            json!({ "address": hex(addr), "label": target.label(addr), "type": ty.name(), "value": values[0]["value"] }),
        );
    }
    Ok(json!({ "type": ty.name(), "values": values }))
}

fn write_value(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let addr = address(&target, a, "address")?;
    let ty = value_type(a)?;
    let value = text(a, "value")?.ok_or("value is missing")?;
    let bytes = ty.encode(&value).ok_or_else(|| format!("{value:?} is not a valid {} value", ty.name()))?;
    write(&target, addr, &bytes)?;
    let now = target.read_vec(addr, ty.size()).map(|b| ty.format(&b));
    Ok(json!({ "address": hex(addr), "written": value, "now": now }))
}

fn write_bytes(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let addr = address(&target, a, "address")?;
    let bytes = parse_hex(string(a, "bytes")?.ok_or("bytes is missing")?)?;
    let before = target.read_vec(addr, bytes.len());
    write(&target, addr, &bytes)?;
    Ok(json!({
        "address": hex(addr),
        "label": target.label(addr),
        "written": bytes.len(),
        "before": before.map(|b| hex_bytes(&b)),
    }))
}

fn write(target: &Target, addr: u64, bytes: &[u8]) -> Result<(), String> {
    match target.handle.write(addr, bytes) {
        Ok(n) if n == bytes.len() => Ok(()),
        Ok(n) => Err(format!("only {n} of {} bytes could be written at {}", bytes.len(), hex(addr))),
        Err(e) => Err(format!("write failed at {}: {e}", hex(addr))),
    }
}

/// `"90 90"`, `"9090"` or `"0x90 0x90"`.
pub fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    let digits: String = text
        .split_whitespace()
        .map(|w| w.trim_start_matches("0x").trim_start_matches("0X"))
        .collect::<Vec<_>>()
        .concat();
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return Err(format!("{text:?} is not a whole number of hex bytes"));
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).map_err(|_| format!("{text:?} is not hex")))
        .collect()
}

fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
}

// --- Scans ---

fn compare(name: &str) -> Result<Compare, String> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "exact" | "equal" | "=" => Compare::Exact,
        "bigger" | "greater" | ">" => Compare::Bigger,
        "smaller" | "less" | "<" => Compare::Smaller,
        "between" => Compare::Between,
        "unknown" => Compare::Unknown,
        "not_equal" | "notequal" | "!=" => Compare::NotEqual,
        "increased_by" => Compare::IncreasedBy,
        "decreased_by" => Compare::DecreasedBy,
        "changed" => Compare::Changed,
        "unchanged" => Compare::Unchanged,
        "increased" => Compare::Increased,
        "decreased" => Compare::Decreased,
        _ => return Err(format!("unknown comparison {name:?}")),
    })
}

fn scan_type(a: &Args) -> Result<ScanType, String> {
    let name = string(a, "type")?.ok_or("type is missing")?.to_ascii_lowercase();
    let case_sensitive = flag(a, "case_sensitive")?.unwrap_or(false);
    Ok(match name.as_str() {
        "all" => ScanType::All,
        "text" | "string" => ScanType::Text { utf16: false, case_sensitive },
        "utf16" => ScanType::Text { utf16: true, case_sensitive },
        "bytes" | "aob" => ScanType::Bytes,
        "binary" => ScanType::Binary,
        "group" => ScanType::Group,
        _ => ScanType::Value(ValueType::from_name(&name).ok_or_else(|| format!("unknown type {name:?}: {SCAN_TYPE}"))?),
    })
}

fn scan(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let ty = scan_type(a)?;
    let compare = compare(string(a, "compare")?.unwrap_or("exact"))?;
    let next = flag(a, "next")?.unwrap_or(false);
    let value = text(a, "value")?.unwrap_or_default();
    let value2 = text(a, "value2")?.unwrap_or_default();
    if compare.values() >= 1 && value.is_empty() {
        return Err("value is missing".into());
    }
    if compare.values() == 2 && value2.is_empty() {
        return Err("value2 is missing".into());
    }

    let mut filter = RegionFilter::default();
    if flag(a, "any_protection")?.unwrap_or(false) {
        filter.writable = Tri::Any;
    } else if let Some(w) = flag(a, "writable")? {
        filter.writable = Tri::from_option(Some(w));
    }
    filter.executable = Tri::from_option(flag(a, "executable")?);
    let mut range = match string(a, "module")? {
        Some(name) => {
            let m = module(&target, name)?;
            Some((m.base, m.base + m.size))
        }
        None => None,
    };
    if a.get("start").is_some_and(|v| !v.is_null()) || a.get("end").is_some_and(|v| !v.is_null()) {
        let (lo, hi) = range.unwrap_or((0, u64::MAX));
        let start = if a.get("start").is_some_and(|v| !v.is_null()) { address(&target, a, "start")? } else { lo };
        let end = if a.get("end").is_some_and(|v| !v.is_null()) { address(&target, a, "end")? } else { hi };
        range = Some((start.max(lo), end.min(hi)));
    }
    filter.range = range;
    let align = uint(a, "align")?.map_or(ty.natural_align(), |n| n as usize);
    let name = ty.name();
    let rounding = match string(a, "rounding")?.unwrap_or("rounded") {
        "rounded" => Rounding::Rounded,
        "extreme" => Rounding::Extreme,
        "truncated" => Rounding::Truncated,
        other => return Err(format!("unknown rounding {other:?}: rounded, extreme or truncated")),
    };
    let against_first = match string(a, "against")?.unwrap_or("previous") {
        "previous" => false,
        "first" => true,
        other => return Err(format!("unknown scan to compare with {other:?}: previous or first")),
    };
    let options = ScanOptions { ty, compare, value, value2, align, filter, rounding };

    // The previous results move into the scan and back if it fails.
    let previous = if next {
        let mut state = t.scan.lock().unwrap();
        match state.take() {
            Some(s) if s.pid == target.info.pid => Some(s),
            Some(s) => {
                *state = Some(s);
                return Err("the last scan was in another process: start a new scan (next=false)".into());
            }
            None => return Err("there is no previous scan: start with next=false".into()),
        }
    } else {
        None
    };
    let regions = target.fresh_regions();
    let started = Instant::now();
    let outcome = zidro_scan::scan_against(
        target.handle.as_ref(),
        &regions,
        &options,
        previous.as_ref().map(|s| &*s.results),
        previous.as_ref().filter(|_| against_first).map(|s| &*s.first),
        &Progress::default(),
    );
    let results = match outcome {
        Ok(r) => r,
        Err(e) => {
            if previous.is_some() {
                *t.scan.lock().unwrap() = previous;
            }
            return Err(e.to_string());
        }
    };
    let limit = count(a, "limit", 20, 1000)?;
    let mut out = json!({
        "count": results.len(),
        "type": name,
        "bytes_read": results.bytes_read,
        "seconds": (started.elapsed().as_secs_f64() * 100.0).round() / 100.0,
    });
    out["results"] = hits(&target, &results, 0, limit);
    if results.len() > limit as u64 {
        out["more"] = json!("page with scan_results, or narrow with another scan (next=true)");
    }
    let results = Arc::new(results);
    let state = match previous {
        Some(mut s) => {
            s.earlier.push(std::mem::replace(&mut s.results, results));
            s
        }
        None => ScanState { pid: target.info.pid, first: results.clone(), results, earlier: Vec::new() },
    };
    *t.scan.lock().unwrap() = Some(state);
    Ok(out)
}

fn hits(target: &Target, results: &Results, offset: u64, limit: usize) -> Value {
    let all = *results.ty() == ScanType::All;
    let list: Vec<Value> = (offset..results.len())
        .take(limit)
        .filter_map(|i| results.get(i))
        .map(|h| {
            let mut v = json!({
                "address": hex(h.address),
                "label": target.label(h.address),
                "value": target.read_vec(h.address, h.previous.len()).map(|b| h.layout.format(&b)),
                "scanned": h.format(),
            });
            if all && let Some(t) = h.layout.value_type() {
                v["type"] = json!(t.name());
            }
            v
        })
        .collect();
    Value::Array(list)
}

fn scan_undo(t: &Tools, _: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let mut state = t.scan.lock().unwrap();
    let s = state.as_mut().filter(|s| s.pid == target.info.pid).ok_or("there is no scan for this process yet")?;
    s.results = s.earlier.pop().ok_or("there is no earlier scan to go back to")?;
    Ok(json!({
        "count": s.results.len(),
        "type": s.results.ty().name(),
        "scans": s.earlier.len() + 1,
        "results": hits(&target, &s.results, 0, 20),
    }))
}

fn scan_results(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let offset = uint(a, "offset")?.unwrap_or(0);
    let limit = count(a, "limit", 50, 1000)?;
    let state = t.scan.lock().unwrap();
    let s = state.as_ref().filter(|s| s.pid == target.info.pid).ok_or("there is no scan for this process yet")?;
    Ok(json!({
        "count": s.results.len(),
        "offset": offset,
        "type": s.results.ty().name(),
        "results": hits(&target, &s.results, offset, limit),
    }))
}

fn hex_arg(a: &Args, key: &str) -> Result<Option<u64>, String> {
    match a.get(key) {
        Some(Value::Number(n)) => n.as_u64().map(Some).ok_or_else(|| format!("{key} must be positive")),
        _ => string(a, key)?
            .map(|s| {
                u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).map_err(|_| format!("{key} must be hex"))
            })
            .transpose(),
    }
}

fn paths_json(target: &Target, paths: &[PointerPath], offset: usize, limit: usize, filter: Option<&str>) -> Value {
    let read_ptr = |a| target.handle.read_pointer(a).ok();
    let filter = filter.map(str::to_lowercase);
    let list: Vec<Value> = paths
        .iter()
        .map(|p| (p.to_string(), p))
        .filter(|(text, _)| filter.as_ref().is_none_or(|f| text.to_lowercase().contains(f)))
        .skip(offset)
        .take(limit)
        .map(|(text, p)| {
            let now = p.resolve(&target.modules, &read_ptr);
            json!({ "path": text, "depth": p.depth(), "address": now.map(hex) })
        })
        .collect();
    Value::Array(list)
}

fn pointer_scan(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let addr = address(&target, a, "address")?;
    let defaults = PointerOptions::default();
    let ends_with = match string(a, "ends_with")? {
        Some(text) => zidro_scan::parse_offsets(text).ok_or("ends_with: hex offsets or * separated by spaces")?,
        None => Vec::new(),
    };
    let modules: Vec<String> =
        string(a, "modules")?.unwrap_or("").split([',', ' ']).filter(|m| !m.is_empty()).map(str::to_owned).collect();
    for m in &modules {
        module(&target, m)?;
    }
    let options = PointerOptions {
        max_depth: count(a, "max_depth", defaults.max_depth, 8)?,
        max_offset: hex_arg(a, "max_offset")?.unwrap_or(defaults.max_offset).clamp(8, 0x10000),
        max_negative: hex_arg(a, "max_negative")?.unwrap_or(0).min(0x1000),
        limit: count(a, "limit", defaults.limit, 1_000_000)?,
        ends_with,
        modules,
    };
    let regions = target.fresh_regions();
    let started = Instant::now();
    let progress = Progress::default();
    let mut map = zidro_scan::PointerMap::capture(target.handle.as_ref(), &regions, &target.modules, &progress)
        .map_err(|e| e.to_string())?;
    let scan = map.scan(addr, &options, &progress).map_err(|e| e.to_string())?;
    let saved = match string(a, "save_map")? {
        Some(path) => {
            map.target = Some(addr);
            let mut file = std::fs::File::create(path).map_err(|e| format!("can't write {path}: {e}"))?;
            map.write(&mut file).map_err(|e| format!("can't write {path}: {e}"))?;
            Some(path.to_owned())
        }
        None => None,
    };
    let show = count(a, "show", 50, 1000)?;
    let out = json!({
        "count": scan.paths.len(),
        "truncated": scan.truncated,
        "pointers_in_memory": scan.pointers,
        "seconds": (started.elapsed().as_secs_f64() * 100.0).round() / 100.0,
        "map_saved": saved,
        "paths": paths_json(&target, &scan.paths, 0, show, None),
    });
    *t.pointers.lock().unwrap() =
        Some(PointerState { pid: target.info.pid, paths: scan.paths, earlier: Vec::new(), options });
    Ok(out)
}

fn pointer_rescan(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let show = count(a, "show", 50, 1000)?;
    let mut state = t.pointers.lock().unwrap();
    let s =
        state.as_mut().filter(|s| s.pid == target.info.pid).ok_or("there is no pointer scan for this process yet")?;
    let read_ptr = |a| target.handle.read_pointer(a).ok();
    let mut paths = s.paths.clone();
    if flag(a, "undo")?.unwrap_or(false) {
        s.paths = s.earlier.pop().ok_or("there is no earlier step to go back to")?;
    } else {
        match (a.contains_key("address"), text(a, "value")?) {
            (false, None) if a.contains_key("map") => {
                let path = string(a, "map")?.ok_or("map must be a file path")?;
                let mut file = std::fs::File::open(path).map_err(|e| format!("can't open {path}: {e}"))?;
                let map = zidro_scan::PointerMap::read(&mut file).map_err(|e| format!("can't read {path}: {e}"))?;
                let to = map.target.ok_or("the map has no address saved with it")?;
                let found = map.scan(to, &s.options, &Progress::default()).map_err(|e| e.to_string())?;
                let found: std::collections::HashSet<PointerPath> = found.paths.into_iter().collect();
                paths.retain(|p| found.contains(p));
            }
            (true, None) => {
                let addr = address(&target, a, "address")?;
                crate::pointers::keep_leading_to(&mut paths, &target.modules, &read_ptr, addr);
            }
            (false, Some(value)) => {
                let name = string(a, "type")?.ok_or("type is missing")?;
                let ty = EntryType::from_name(name, &crate::custom_types::load())
                    .ok_or_else(|| format!("unknown type {name:?}: {LIST_TYPE}"))?;
                let test = crate::pointers::value_test(&ty, &value)
                    .ok_or_else(|| format!("{value:?} is not a {}", ty.name()))?;
                let read = |a, n| target.read_vec(a, n);
                crate::pointers::keep_with_value(&mut paths, &target.modules, &read_ptr, &read, ty.size(), &test);
            }
            _ => return Err("give either address, or value and type, or map, or undo".into()),
        }
        s.earlier.push(std::mem::replace(&mut s.paths, paths));
    }
    Ok(json!({
        "count": s.paths.len(),
        "steps": s.earlier.len(),
        "paths": paths_json(&target, &s.paths, 0, show, None),
    }))
}

fn pointer_results(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let offset = uint(a, "offset")?.unwrap_or(0) as usize;
    let limit = count(a, "limit", 50, 1000)?;
    let state = t.pointers.lock().unwrap();
    let s =
        state.as_ref().filter(|s| s.pid == target.info.pid).ok_or("there is no pointer scan for this process yet")?;
    Ok(json!({
        "count": s.paths.len(),
        "offset": offset,
        "paths": paths_json(&target, &s.paths, offset, limit, string(a, "filter")?),
    }))
}

fn instruction_addresses(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let addr = address(&target, a, "address")?;
    let seconds = match a.get("seconds") {
        None | Some(Value::Null) => 3.0,
        Some(v) => v.as_f64().ok_or("seconds must be a number")?,
    }
    .clamp(0.1, 30.0);
    let bytes = target.read_some(addr, 16);
    let insn = zidro_disasm::decode(&bytes, addr, 1).into_iter().next().ok_or("no instruction there")?;
    let mut watch = target
        .handle
        .watch(addr, 1, zidro_core::WatchKind::Execute)
        .map_err(|e| format!("can't set a breakpoint there: {e}"))?;
    let mut reached = zidro_disasm::Reached::default();
    let (mut hits, end) = (0u64, Instant::now() + Duration::from_secs_f64(seconds));
    while Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
        let new = watch.take_hits();
        hits += new.len() as u64;
        reached.add(&insn.bytes, new.into_iter().map(|h| h.registers));
        if let Some(e) = watch.error() {
            return Err(e);
        }
    }
    drop(watch);
    let list: Vec<Value> = reached
        .list
        .iter()
        .take(1000)
        .map(|r| {
            let ty = crate::reached::operand_type(&r.operand);
            let value = target.read_vec(r.operand.address, ty.size()).map(|b| ty.format(&b, false));
            json!({
                "address": hex(r.operand.address),
                "label": target.label(r.operand.address),
                "count": r.count,
                "type": ty.name(),
                "value": value,
            })
        })
        .collect();
    Ok(json!({
        "instruction": insn.text(),
        "hits": hits,
        "count": reached.list.len(),
        "addresses": list,
    }))
}

fn pattern_search(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let pattern = match (string(a, "pattern")?, string(a, "text")?) {
        (Some(p), None) => Pattern::parse(p).map_err(|e| format!("bad pattern: {e}"))?,
        (None, Some(text)) => {
            Pattern::text(text, flag(a, "utf16")?.unwrap_or(false), flag(a, "case_sensitive")?.unwrap_or(false))
                .map_err(|e| format!("bad text: {e}"))?
        }
        _ => return Err("give either pattern or text".into()),
    };
    let mut filter = RegionFilter::all();
    filter.executable = Tri::from_option(flag(a, "executable")?);
    if let Some(name) = string(a, "module")? {
        let m = module(&target, name)?;
        filter.range = Some((m.base, m.base + m.size));
    }
    let limit = count(a, "limit", 100, 100_000)?;
    let regions = target.fresh_regions();
    let found =
        zidro_scan::scan_pattern(target.handle.as_ref(), &regions, &pattern, &filter, limit, &Progress::default())
            .map_err(|e| e.to_string())?;
    let matches: Vec<Value> =
        found.addresses.iter().map(|&a| json!({ "address": hex(a), "label": target.label(a) })).collect();
    Ok(json!({
        "pattern": pattern.to_string(),
        "count": matches.len(),
        "truncated": found.truncated,
        "matches": matches,
    }))
}

fn disassemble(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let addr = address(&target, a, "address")?;
    let n = count(a, "count", 30, MAX_INSNS)?;
    let bytes = target.read_some(addr, n * 15);
    if bytes.is_empty() {
        return Err(format!("{} is not readable", target.label(addr)));
    }
    let mut out = String::new();
    for insn in zidro_disasm::decode(&bytes, addr, n) {
        // A label line where a symbol starts.
        if let Some(s) = target.symbols.at(insn.addr) {
            let _ = writeln!(out, "{}:", target.symbols.full_name(s));
        }
        let _ = write!(out, "{:012X}  {:<24} {}", insn.addr, hex_bytes(&insn.bytes), insn.text());
        if let Some(to) = insn.target {
            let arrow = match insn.flow {
                Flow::Call | Flow::Jump | Flow::ConditionalJump => "->",
                _ => "=",
            };
            let _ = write!(out, "  ; {arrow} {}", target.label(to));
        }
        if let Some(c) = target.comments.get(&insn.addr) {
            let _ = write!(out, "  ; {c}");
        }
        out.push('\n');
    }
    Ok(Value::String(format!("{} ({})\n{out}", hex(addr), target.label(addr))))
}

// --- Memory tools ---

fn suspend_process(t: &Tools, a: &Args) -> Result<Value, String> {
    let on = a.get("suspend").and_then(Value::as_bool).ok_or("suspend must be true or false")?;
    t.host.set_suspended(on)?;
    Ok(json!({ "suspended": on }))
}

fn speedhack(t: &Tools, a: &Args) -> Result<Value, String> {
    let speed = a.get("speed").and_then(Value::as_f64);
    let remove = a.get("remove").and_then(Value::as_bool).unwrap_or(false);
    let op = match (speed, remove) {
        (Some(_), true) => return Err("give speed or remove, not both".into()),
        (Some(v), false) => SpeedOp::Set(v),
        (None, true) => SpeedOp::Remove,
        (None, false) if a.contains_key("speed") => return Err("speed must be a number".into()),
        (None, false) => SpeedOp::Status,
    };
    Ok(match t.host.speedhack(op)? {
        Some(st) => {
            json!({ "active": st.speed != 1.0, "speed": st.speed, "hooked_imports": st.hooked, "cave": hex(st.cave) })
        }
        None => json!({ "active": false, "speed": 1.0, "hooked_imports": 0 }),
    })
}

fn dump_memory(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let addr = address(&target, a, "address")?;
    let size = hex_arg(a, "size")?.ok_or("size is required")?;
    let path = string(a, "path")?.ok_or("path is required")?;
    if size == 0 || size > 1 << 32 {
        return Err("size must be between 1 byte and 4 GiB".into());
    }
    use std::io::Write;
    let mut file = std::io::BufWriter::new(std::fs::File::create(path).map_err(|e| e.to_string())?);
    let (mut at, mut readable) = (addr, 0u64);
    let mut buf = vec![0u8; 0x1000];
    while at < addr + size {
        // Page by page, so one unreadable page doesn't hide the rest.
        let n = (((at | 0xFFF) + 1).min(addr + size) - at) as usize;
        let chunk = &mut buf[..n];
        chunk.fill(0);
        if target.handle.read_exact(at, chunk).is_ok() {
            readable += n as u64;
        }
        file.write_all(chunk).map_err(|e| e.to_string())?;
        at += n as u64;
    }
    file.flush().map_err(|e| e.to_string())?;
    Ok(json!({ "path": path, "size": hex(size), "readable": hex(readable) }))
}

fn protect_memory(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let addr = address(&target, a, "address")?;
    let size = hex_arg(a, "size")?.ok_or("size is required")?;
    let text = string(a, "protection")?.ok_or("protection is required")?;
    let p = match text.to_lowercase().replace('-', "").as_str() {
        "r" => zidro_core::Protection { read: true, write: false, execute: false },
        "rw" => zidro_core::Protection { read: true, write: true, execute: false },
        "rx" => zidro_core::Protection { read: true, write: false, execute: true },
        "rwx" => zidro_core::Protection { read: true, write: true, execute: true },
        _ => return Err(format!("protection must be r, rw, rx or rwx, not {text:?}")),
    };
    let old = target.handle.protect(addr, size as usize, p).map_err(|e| e.to_string())?;
    t.host.reload_maps()?;
    Ok(json!({ "address": hex(addr), "protection": p.to_string(), "was": old.to_string() }))
}

fn heap_list(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let min = hex_arg(a, "min_size")?.unwrap_or(0);
    let used_only = a.get("used_only").and_then(Value::as_bool).unwrap_or(false);
    let limit = count(a, "limit", 200, 100_000)?;
    let blocks = target.handle.heaps(1_000_000).map_err(|e| e.to_string())?;
    let matching: Vec<_> = blocks.iter().filter(|b| b.size >= min && (b.used || !used_only)).collect();
    let used: u64 = blocks.iter().filter(|b| b.used).map(|b| b.size).sum();
    let list: Vec<Value> = matching
        .iter()
        .take(limit)
        .map(|b| json!({ "address": hex(b.addr), "size": hex(b.size), "used": b.used, "heap": hex(b.heap) }))
        .collect();
    Ok(
        json!({ "blocks": blocks.len(), "used_bytes": hex(used), "matching": matching.len(), "shown": list.len(), "list": list }),
    )
}

// --- Mono ---

impl Tools {
    /// The attached process's Mono runtime, read once (or again with `fresh`).
    fn mono(&self, target: &Target, fresh: bool) -> Result<Arc<zidro_mono::Mono>, String> {
        let mut cached = self.mono.lock().map_err(|_| "lock poisoned")?;
        if !fresh && let Some((_, m)) = cached.as_ref().filter(|(pid, _)| *pid == target.info.pid) {
            return Ok(m.clone());
        }
        let m = zidro_mono::Mono::attach(target.handle.clone(), &target.modules, &target.symbols)
            .map_err(|e| e.to_string())?;
        let m = Arc::new(m);
        *cached = Some((target.info.pid, m.clone()));
        Ok(m)
    }
}

/// A class by full name (`Namespace.Class`, `Outer/Inner`) or `MonoClass` address.
fn mono_class_arg(m: &zidro_mono::Mono, a: &Args) -> Result<zidro_mono::Class, String> {
    let name = string(a, "class")?.ok_or("class is required")?;
    let addr = match m.find_class(name) {
        Some(c) => c.addr,
        None => {
            u64::from_str_radix(name.trim_start_matches("0x"), 16).map_err(|_| format!("no loaded class {name:?}"))?
        }
    };
    m.class(addr).ok_or_else(|| format!("{name} is not a class"))
}

fn mono_classes(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let fresh = a.get("refresh").and_then(Value::as_bool).unwrap_or(false);
    let m = t.mono(&target, fresh)?;
    let filter = string(a, "filter")?;
    let assembly = string(a, "assembly")?;
    let limit = count(a, "limit", 200, 20_000)?;
    let mut matching = Vec::new();
    for asm in m.assemblies().iter().filter(|x| assembly.is_none_or(|n| x.name.eq_ignore_ascii_case(n))) {
        for c in m.classes(asm.image) {
            if contains(&c.full_name(), filter) {
                matching.push(json!({ "class": c.full_name(), "assembly": asm.name, "address": hex(c.addr) }));
            }
        }
    }
    let assemblies: Vec<&str> = m.assemblies().iter().map(|x| x.name.as_str()).collect();
    let n = matching.len();
    matching.truncate(limit);
    Ok(
        json!({ "module": m.module, "assemblies": assemblies, "count": n, "shown": matching.len(), "classes": matching }),
    )
}

fn mono_class(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let m = t.mono(&target, false)?;
    let c = mono_class_arg(&m, a)?;
    let instance = match string(a, "instance")? {
        Some(e) => Some(target.resolve(e)?),
        None => None,
    };
    let read = |at: u64, n: usize| {
        let mut b = vec![0; n];
        target.handle.read_exact(at, &mut b).ok().map(|_| b)
    };
    let fields: Vec<Value> = c
        .fields
        .iter()
        .map(|f| {
            let at = if f.is_const {
                None
            } else if f.is_static {
                c.static_data.map(|s| s + f.offset as u64)
            } else {
                instance.map(|o| o + f.offset as u64)
            };
            let mut v = json!({
                "name": f.name,
                "type": f.type_name,
                "offset": format!("{:X}", f.offset),
                "static": f.is_static,
            });
            if f.is_const {
                v["const"] = json!(true);
            }
            if f.declared_in != c.full_name() {
                v["declared_in"] = json!(f.declared_in);
            }
            if let Some(at) = at {
                v["address"] = json!(hex(at));
                v["value"] = json!(crate::mono_view::value_text(&read, &m, f, at));
            }
            v
        })
        .collect();
    let methods: Vec<&str> = c.methods.iter().map(|x| x.name.as_str()).collect();
    Ok(json!({
        "class": c.full_name(),
        "address": hex(c.addr),
        "parent": c.parent.as_ref().map(|p| p.full_name()),
        "instance_size": c.instance_size.map(|s| format!("{s:X}")),
        "vtable": c.vtable.map(hex),
        "static_data": c.static_data.map(hex),
        "fields": fields,
        "methods": methods,
    }))
}

fn mono_instances(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let m = t.mono(&target, false)?;
    let c = mono_class_arg(&m, a)?;
    if c.vtable.is_none() {
        return Err(format!("{} is not in use yet, so it has no instances", c.full_name()));
    }
    let limit = count(a, "limit", 100, 10_000)?;
    let found = m.instances(&c, limit, &std::sync::atomic::AtomicBool::new(false));
    Ok(
        json!({ "class": c.full_name(), "count": found.len(), "instances": found.iter().map(|&o| hex(o)).collect::<Vec<_>>() }),
    )
}

fn symbol_kind(k: SymbolKind) -> &'static str {
    match k {
        SymbolKind::Label => "label",
        SymbolKind::Export => "export",
        SymbolKind::File => "file",
    }
}

fn set_label(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let addr = address(&target, a, "address")?;
    let edit = NoteEdit { label: string(a, "label")?.map(Into::into), comment: string(a, "comment")?.map(Into::into) };
    if edit.label.is_none() && edit.comment.is_none() {
        return Err("give a label, a comment or both".into());
    }
    t.host.set_note(addr, edit)?;
    let target = t.target()?;
    Ok(json!({ "address": hex(addr), "label": target.label(addr), "comment": target.comments.get(&addr) }))
}

fn find_symbols(t: &Tools, a: &Args) -> Result<Value, String> {
    let target = t.target()?;
    let filter = string(a, "filter")?;
    let module = string(a, "module")?;
    let limit = count(a, "limit", 100, 10_000)?;
    let s = &target.symbols;
    let matching: Vec<_> = s
        .iter()
        .filter(|sym| module.is_none_or(|m| s.modules.get(sym.module).is_some_and(|n| n.eq_ignore_ascii_case(m))))
        .filter(|sym| contains(&sym.name, filter))
        .collect();
    let list: Vec<Value> = matching
        .iter()
        .take(limit)
        .map(|sym| json!({ "name": s.full_name(sym), "address": hex(sym.addr), "kind": symbol_kind(sym.kind) }))
        .collect();
    Ok(json!({ "count": matching.len(), "shown": list.len(), "symbols": list }))
}

// --- Address list ---

fn address_list(t: &Tools, _: &Args) -> Result<Value, String> {
    let entries = t.host.list()?;
    let target = t.host.target()?;
    let list: Vec<Value> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            if e.group {
                return json!({
                    "index": i,
                    "group": true,
                    "depth": e.depth,
                    "description": e.description,
                    "address": e.address,
                    "resolved": e.resolved.map(hex),
                });
            }
            let addr = e.resolved.or_else(|| target.as_ref().and_then(|t| t.resolve(&e.address).ok()));
            let value =
                target.as_ref().zip(addr).and_then(|(t, a)| t.read_vec(a, e.ty.size())).map(|b| e.ty.format(&b, false));
            json!({
                "index": i,
                "depth": e.depth,
                "description": e.description,
                "address": e.address,
                "resolved": addr.map(hex),
                "type": e.ty.name(),
                "value": value,
                "frozen": e.frozen.as_ref().map(|b| e.ty.format(b, false)),
            })
        })
        .collect();
    Ok(json!({ "count": list.len(), "entries": list }))
}

fn address_list_add(t: &Tools, a: &Args) -> Result<Value, String> {
    let name = string(a, "type")?.ok_or("type is missing")?;
    let ty = EntryType::from_name(name, &crate::custom_types::load())
        .ok_or_else(|| format!("unknown type {name:?}: {LIST_TYPE}"))?;
    let address = match a.get("address") {
        Some(Value::Number(n)) => format!("{:X}", n.as_u64().ok_or("address must be positive")?),
        _ => string(a, "address")?.ok_or("address is missing")?.trim().to_owned(),
    };
    // `+38` is relative to the group the entry ends up in.
    let expr = address.strip_prefix(['+', '-']).unwrap_or(&address);
    Expr::parse(expr).map_err(|e| format!("bad address {address:?}: {e}"))?;
    let frozen = match text(a, "freeze")? {
        Some(v) => Some(ty.encode(&v, false).ok_or_else(|| format!("{v:?} is not a valid {} value", ty.name()))?),
        None => None,
    };
    let description = string(a, "description")?.unwrap_or_default().to_owned();
    t.host.list_add(ListEntry { description, address, ty, frozen, group: false, depth: 0, resolved: None })?;
    address_list(t, a)
}

fn address_list_freeze(t: &Tools, a: &Args) -> Result<Value, String> {
    let index = uint(a, "index")?.ok_or("index is missing")? as usize;
    let on = flag(a, "frozen")?.ok_or("frozen is missing")?;
    let entries = t.host.list()?;
    let e = entries.get(index).ok_or_else(|| format!("there is no entry {index}"))?;
    if e.group {
        return Err(format!("entry {index} is a group; freeze the entries in it"));
    }
    let value = if on {
        Some(match text(a, "value")? {
            Some(v) => e.ty.encode(&v, false).ok_or_else(|| format!("{v:?} is not a valid {} value", e.ty.name()))?,
            None => {
                let target = t.target()?;
                let addr = match e.resolved {
                    Some(a) => a,
                    None => target.resolve(&e.address)?,
                };
                target.read_vec(addr, e.ty.size()).ok_or_else(|| format!("{} is not readable", e.address))?
            }
        })
    } else {
        None
    };
    t.host.list_set_frozen(index, value)?;
    address_list(t, a)
}

// --- Breakpoints ---

fn breakpoint_op(t: &Tools, op: BreakpointOp) -> Result<Value, String> {
    let target = t.target()?;
    let state = t.host.breakpoints(op)?;
    let list: Vec<Value> = state
        .list
        .iter()
        .map(|(addr, hits, last)| {
            json!({
                "address": hex(*addr),
                "label": target.label(*addr),
                "hits": hits,
                "last_hit": last.as_ref().map(registers),
            })
        })
        .collect();
    Ok(json!({
        "breakpoints": list,
        "pause_at_hits": state.pause,
        "held_at": state.paused.as_ref().map(|h| {
            let mut v = registers(h);
            v["address"] = json!(target.label(h.registers.rip));
            v
        }),
        "error": state.error,
    }))
}

// --- Scripts ---

fn run_script(t: &Tools, a: &Args) -> Result<Value, String> {
    let source = string(a, "source")?.ok_or("source is missing")?.to_owned();
    let timeout = Duration::from_secs(uint(a, "timeout_seconds")?.unwrap_or(30).clamp(1, 600));
    let (adapters, selected) = t.host.adapters()?;
    let mut list: Vec<Arc<dyn MemoryAdapter>> = adapters.into_iter().map(|(_, a)| a).collect();
    // zidro.attach tries the adapter picked in the window first, like the Scripts tab.
    if selected < list.len() {
        let first = list.remove(selected);
        list.insert(0, first);
    }
    let current = t.host.target()?.map(|t| Current { info: t.info, handle: t.handle, caches: t.caches });
    let script = Script::start("mcp.js", source, Env { adapters: list, current, dir: None });

    let mut log = Vec::new();
    let mut dropped = 0usize;
    let mut outcome = None;
    let mut deadline = Instant::now() + timeout;
    let mut timed_out = false;
    while outcome.is_none() {
        for event in script.poll() {
            let line = match event {
                Event::Log(Level::Info, text) => text,
                Event::Log(Level::Warn, text) => format!("[warn] {text}"),
                Event::Log(Level::Error, text) => format!("[error] {text}"),
                Event::Notify(text) => format!("[notify] {text}"),
                Event::AddAddress { address, ty, description, freeze } => {
                    let frozen = freeze.and_then(|v| ty.encode(&v));
                    let line = format!("[address list] {address} {} {description}", ty.name());
                    let ty = ty.into();
                    t.host.list_add(ListEntry {
                        description,
                        address,
                        ty,
                        frozen,
                        group: false,
                        depth: 0,
                        resolved: None,
                    })?;
                    line
                }
                Event::Done(o) => {
                    outcome = Some(o);
                    continue;
                }
            };
            if log.len() < MAX_LOG_LINES {
                log.push(line);
            } else {
                dropped += 1;
            }
        }
        if outcome.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            if timed_out {
                // It didn't stop either; leave it to the drop.
                break;
            }
            timed_out = true;
            script.stop();
            deadline = Instant::now() + Duration::from_secs(5);
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    if dropped > 0 {
        log.push(format!("… {dropped} more lines"));
    }
    let (status, error) = match outcome {
        Some(Outcome::Finished) => ("finished", None),
        Some(Outcome::Failed(e)) => ("failed", Some(e)),
        Some(Outcome::Stopped) if timed_out => ("stopped after the timeout", None),
        Some(Outcome::Stopped) => ("stopped", None),
        None => ("did not stop", None),
    };
    let out = json!({ "status": status, "error": error, "output": log.join("\n") });
    if error.is_some() { Err(serde_json::to_string_pretty(&out).unwrap_or_default()) } else { Ok(out) }
}

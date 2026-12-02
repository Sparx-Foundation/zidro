use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use zidro_core::{
    AdapterInfo, Error, MemoryAdapter, Module, ProcessHandle, ProcessInfo, Protection, Region, RegionKind, Result,
};

use super::tools::{Adapters, BreakpointOp, BreakpointState, Host, ListEntry, SpeedOp, Target, Tools, View};
use super::{bridge, http, protocol};

const BASE: u64 = 0x1000_0000;

/// A process whose memory is one writable buffer at [`BASE`].
struct Fake {
    mem: Mutex<Vec<u8>>,
}

impl Fake {
    fn new() -> Arc<Fake> {
        let mut mem = vec![0u8; 0x4000];
        // Code: mov eax, 1; ret
        mem[..6].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
        // Health 100 at +0x2000, a string at +0x3000.
        mem[0x2000..0x2004].copy_from_slice(&100i32.to_le_bytes());
        mem[0x3000..0x3005].copy_from_slice(b"Hello");
        Arc::new(Fake { mem: Mutex::new(mem) })
    }

    fn set_i32(&self, off: usize, v: i32) {
        self.mem.lock().unwrap()[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
}

impl ProcessHandle for Fake {
    fn pid(&self) -> u32 {
        42
    }
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
        let mem = self.mem.lock().unwrap();
        let Some(off) = addr.checked_sub(BASE).map(|o| o as usize).filter(|&o| o < mem.len()) else {
            return Err(Error::InvalidAddress { addr, len: buf.len() });
        };
        let n = buf.len().min(mem.len() - off);
        buf[..n].copy_from_slice(&mem[off..off + n]);
        Ok(n)
    }
    fn write(&self, addr: u64, data: &[u8]) -> Result<usize> {
        let mut mem = self.mem.lock().unwrap();
        let off = (addr - BASE) as usize;
        mem[off..off + data.len()].copy_from_slice(data);
        Ok(data.len())
    }
    fn regions(&self) -> Result<Vec<Region>> {
        let rw = Protection { read: true, write: true, execute: false };
        let rx = Protection { read: true, write: false, execute: true };
        Ok(vec![
            Region { base: BASE, size: 0x1000, protection: rx, kind: RegionKind::Image },
            Region { base: BASE + 0x1000, size: 0x3000, protection: rw, kind: RegionKind::Private },
        ])
    }
    fn modules(&self) -> Result<Vec<Module>> {
        Ok(vec![
            Module { name: "game.exe".into(), base: BASE, size: 0x1000, path: None },
            // The start of the writable memory, as a module's data.
            Module { name: "data.dll".into(), base: BASE + 0x1000, size: 0x800, path: None },
        ])
    }
}

struct FakeAdapter;

impl MemoryAdapter for FakeAdapter {
    fn info(&self) -> AdapterInfo {
        AdapterInfo {
            name: "fake".into(),
            version: "1".into(),
            description: String::new(),
            capabilities: Default::default(),
        }
    }
    fn processes(&self) -> Result<Vec<ProcessInfo>> {
        Ok(vec![
            ProcessInfo { pid: 42, name: "game.exe".into(), path: None },
            ProcessInfo { pid: 7, name: "other.exe".into(), path: None },
        ])
    }
    fn open(&self, _: u32) -> Result<Box<dyn ProcessHandle>> {
        Err(Error::Unsupported("open"))
    }
}

struct FakeHost {
    process: Arc<Fake>,
    attached: Mutex<bool>,
    list: Mutex<Vec<ListEntry>>,
    breakpoints: Mutex<Vec<u64>>,
}

impl FakeHost {
    fn new() -> Arc<FakeHost> {
        Arc::new(FakeHost {
            process: Fake::new(),
            attached: Mutex::new(true),
            list: Mutex::new(Vec::new()),
            breakpoints: Mutex::new(Vec::new()),
        })
    }
}

impl Host for FakeHost {
    fn target(&self) -> std::result::Result<Option<Target>, String> {
        if !*self.attached.lock().unwrap() {
            return Ok(None);
        }
        let handle: Arc<dyn ProcessHandle> = self.process.clone();
        Ok(Some(Target {
            info: ProcessInfo { pid: 42, name: "game.exe".into(), path: None },
            adapter: "fake".into(),
            regions: handle.regions().unwrap(),
            modules: handle.modules().unwrap(),
            handle,
            symbols: Default::default(),
            comments: Default::default(),
            caches: Default::default(),
        }))
    }
    fn adapters(&self) -> std::result::Result<(Adapters, usize), String> {
        Ok((vec![("fake".into(), Arc::new(FakeAdapter))], 0))
    }
    fn attach(&self, _: usize, p: ProcessInfo) -> std::result::Result<(), String> {
        assert_eq!(p.pid, 42);
        *self.attached.lock().unwrap() = true;
        Ok(())
    }
    fn detach(&self) -> std::result::Result<(), String> {
        *self.attached.lock().unwrap() = false;
        Ok(())
    }
    fn reload_maps(&self) -> std::result::Result<(), String> {
        Ok(())
    }
    fn list(&self) -> std::result::Result<Vec<ListEntry>, String> {
        Ok(self.list.lock().unwrap().clone())
    }
    fn list_add(&self, e: ListEntry) -> std::result::Result<(), String> {
        self.list.lock().unwrap().push(e);
        Ok(())
    }
    fn list_remove(&self, i: usize) -> std::result::Result<(), String> {
        self.list.lock().unwrap().remove(i);
        Ok(())
    }
    fn list_set_frozen(&self, i: usize, v: Option<Vec<u8>>) -> std::result::Result<(), String> {
        self.list.lock().unwrap()[i].frozen = v;
        Ok(())
    }
    fn breakpoints(&self, op: BreakpointOp) -> std::result::Result<BreakpointState, String> {
        let mut list = self.breakpoints.lock().unwrap();
        match op {
            BreakpointOp::Set(a) => list.push(a),
            BreakpointOp::Remove(a) => list.retain(|&b| b != a),
            _ => {}
        }
        Ok(BreakpointState { list: list.iter().map(|&a| (a, 0, None)).collect(), ..Default::default() })
    }
    fn set_suspended(&self, _: bool) -> std::result::Result<(), String> {
        Err("not in the fake".into())
    }
    fn speedhack(&self, _: SpeedOp) -> std::result::Result<Option<zidro_inject::speed::SpeedStatus>, String> {
        Err("not in the fake".into())
    }
    fn set_note(&self, _: u64, _: crate::notes::NoteEdit) -> std::result::Result<(), String> {
        Err("not in the fake".into())
    }
    fn show(&self, _: u64, _: View) -> std::result::Result<(), String> {
        Ok(())
    }
}

/// Calls a tool and returns its text and whether it failed.
fn call(tools: &Tools, name: &str, args: Value) -> (String, bool) {
    let r = tools.call(name, args.as_object().unwrap()).unwrap();
    (r["content"][0]["text"].as_str().unwrap().to_owned(), r["isError"].as_bool().unwrap())
}

fn call_ok(tools: &Tools, name: &str, args: Value) -> Value {
    let (text, error) = call(tools, name, args);
    assert!(!error, "{name} failed: {text}");
    serde_json::from_str(&text).unwrap_or(Value::String(text))
}

fn setup() -> (Arc<FakeHost>, Tools) {
    let host = FakeHost::new();
    let tools = Tools::new(host.clone());
    (host, tools)
}

#[test]
fn initialize_negotiates_the_version() {
    let none = |_: &str, _: &serde_json::Map<String, Value>| Err("unused".to_owned());
    let msg =
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } });
    let r = protocol::handle(&msg, &none).unwrap();
    assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(r["result"]["serverInfo"]["name"], "zidro");
    let msg =
        json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize", "params": { "protocolVersion": "1999-01-01" } });
    assert_eq!(protocol::handle(&msg, &none).unwrap()["result"]["protocolVersion"], protocol::VERSIONS[0]);
    // Notifications get no answer; unknown methods an error; batches a list.
    assert!(protocol::handle(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }), &none).is_none());
    let r = protocol::handle(&json!({ "jsonrpc": "2.0", "id": 3, "method": "nope" }), &none).unwrap();
    assert_eq!(r["error"]["code"], -32601);
    let batch =
        json!([{ "jsonrpc": "2.0", "id": 4, "method": "ping" }, { "jsonrpc": "2.0", "method": "notifications/x" }]);
    assert_eq!(protocol::handle(&batch, &none).unwrap().as_array().unwrap().len(), 1);
    assert_eq!(protocol::handle_text("{", &none).unwrap()["error"]["code"], protocol::PARSE_ERROR);
}

#[test]
fn every_tool_is_listed_with_a_schema() {
    let list = Tools::list();
    let tools = list["tools"].as_array().unwrap();
    assert!(tools.len() > 20);
    let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for t in tools {
        assert_eq!(t["inputSchema"]["type"], "object");
        for r in t["inputSchema"]["required"].as_array().unwrap() {
            assert!(t["inputSchema"]["properties"].get(r.as_str().unwrap()).is_some(), "{}: {r}", t["name"]);
        }
    }
    names.sort();
    names.dedup();
    assert_eq!(names.len(), tools.len(), "duplicate tool names");
}

#[test]
fn scan_narrows_like_cheat_engine() {
    let (host, tools) = setup();
    let first = call_ok(&tools, "scan", json!({ "type": "i32", "value": "100" }));
    assert_eq!(first["count"], 1);
    assert_eq!(first["results"][0]["address"], format!("{:X}", BASE + 0x2000));
    // Another 100 appears, then health drops to 95: only health is left.
    host.process.set_i32(0x2100, 100);
    let again = call_ok(&tools, "scan", json!({ "type": "i32", "value": 100 }));
    assert_eq!(again["count"], 2);
    host.process.set_i32(0x2000, 95);
    let next = call_ok(&tools, "scan", json!({ "type": "i32", "compare": "decreased", "next": true }));
    assert_eq!(next["count"], 1);
    assert_eq!(next["results"][0]["value"], "95");
    assert_eq!(next["results"][0]["scanned"], "95");
    let page = call_ok(&tools, "scan_results", json!({}));
    assert_eq!(page["count"], 1);
    // A next scan needs a matching type.
    assert!(call(&tools, "scan", json!({ "type": "f32", "value": "1", "next": true })).1);
}

#[test]
fn read_write_and_resolve() {
    let (_, tools) = setup();
    let v = call_ok(&tools, "read_value", json!({ "address": "game.exe+2000", "type": "i32" }));
    assert_eq!(v["value"], "100");
    call_ok(&tools, "write_value", json!({ "address": format!("{:X}", BASE + 0x2000), "type": "i32", "value": "250" }));
    let v = call_ok(&tools, "read_value", json!({ "address": "game.exe+2000", "type": "i32", "count": 2 }));
    assert_eq!(v["values"][0]["value"], "250");
    call_ok(&tools, "write_bytes", json!({ "address": "game.exe+2004", "bytes": "DE AD" }));
    let dump = call_ok(&tools, "read_memory", json!({ "address": "game.exe+2000", "size": 16 }));
    assert!(dump.as_str().unwrap().contains("FA 00 00 00 DE AD"), "{dump}");
    let r = call_ok(&tools, "resolve_address", json!({ "address": "game.exe+10" }));
    assert_eq!(r["label"], "game.exe+10");
    // Past the end of memory: an error result, not a protocol error.
    assert!(call(&tools, "read_memory", json!({ "address": "1" })).1);
    assert!(call(&tools, "read_value", json!({ "address": "game.exe", "type": "i33" })).1);
}

#[test]
fn patterns_text_and_disassembly() {
    let (_, tools) = setup();
    let hits = call_ok(&tools, "pattern_search", json!({ "pattern": "B8 ?? 00 00 00 C3" }));
    assert_eq!(hits["count"], 1);
    assert_eq!(hits["matches"][0]["label"], "game.exe+0");
    let hits = call_ok(&tools, "pattern_search", json!({ "text": "hello" }));
    assert_eq!(hits["matches"][0]["address"], format!("{:X}", BASE + 0x3000));
    let code = call_ok(&tools, "disassemble", json!({ "address": "game.exe", "count": 2 }));
    let code = code.as_str().unwrap();
    assert!(code.contains("mov eax, 1"), "{code}");
    assert!(code.contains("ret"), "{code}");
}

#[test]
fn address_list_and_breakpoints_go_to_the_host() {
    let (host, tools) = setup();
    let list = call_ok(
        &tools,
        "address_list_add",
        json!({ "address": "game.exe+2000", "type": "i32", "description": "Health" }),
    );
    assert_eq!(list["entries"][0]["value"], "100", "{list}");
    call_ok(&tools, "address_list_freeze", json!({ "index": 0, "frozen": true, "value": "999" }));
    assert_eq!(host.list.lock().unwrap()[0].frozen, Some(999i32.to_le_bytes().to_vec()));
    call_ok(&tools, "address_list_remove", json!({ "index": 0 }));
    assert!(host.list.lock().unwrap().is_empty());

    let bp = call_ok(&tools, "breakpoint_set", json!({ "address": "game.exe" }));
    assert_eq!(bp["breakpoints"][0]["label"], "game.exe+0");
    call_ok(&tools, "breakpoint_remove", json!({ "address": "game.exe" }));
    assert!(host.breakpoints.lock().unwrap().is_empty());
}

#[test]
fn process_tools() {
    let (_, tools) = setup();
    let list = call_ok(&tools, "list_processes", json!({ "filter": "GAME" }));
    assert_eq!(list["count"], 1);
    call_ok(&tools, "detach", json!({}));
    let (text, error) = call(&tools, "read_value", json!({ "address": "1000", "type": "u8" }));
    assert!(error && text.contains("attach"), "{text}");
    let status = call_ok(&tools, "attach", json!({ "name": "game" }));
    assert_eq!(status["pid"], 42);
    let modules = call_ok(&tools, "list_modules", json!({}));
    assert_eq!(modules["modules"][0]["name"], "game.exe");
    let regions = call_ok(&tools, "list_regions", json!({ "writable": true }));
    assert_eq!(regions["count"], 1);
}

#[test]
fn scripts_run_against_the_process() {
    let (host, tools) = setup();
    let out = call_ok(
        &tools,
        "run_script",
        json!({ "source": "const p = zidro.current; console.log(p.name, p.readI32('game.exe+2000'));\
            ui.addAddress('game.exe+2000', 'i32', 'Health');" }),
    );
    assert_eq!(out["status"], "finished");
    assert!(out["output"].as_str().unwrap().contains("game.exe 100"), "{out}");
    assert_eq!(host.list.lock().unwrap().len(), 1);
    let (text, error) = call(&tools, "run_script", json!({ "source": "throw new Error('boom')" }));
    assert!(error && text.contains("boom"), "{text}");
}

#[test]
fn http_refuses_web_pages_and_other_hosts() {
    let ok = |origin| http::check("POST", "/mcp", Some("127.0.0.1:47823"), origin, Some("application/json"), 47823);
    assert!(ok(None).is_ok());
    assert!(ok(Some("http://localhost:3000")).is_ok());
    assert_eq!(ok(Some("https://evil.example")).unwrap_err().0, 403);
    assert_eq!(ok(Some("null")).unwrap_err().0, 403);
    let host = |h| http::check("POST", "/mcp", Some(h), None, Some("application/json"), 47823);
    assert!(host("localhost:47823").is_ok());
    assert_eq!(host("evil.example:47823").unwrap_err().0, 403);
    assert_eq!(host("127.0.0.1:1").unwrap_err().0, 403);
    let get = http::check("GET", "/mcp", Some("127.0.0.1:47823"), None, None, 47823);
    assert_eq!(get.unwrap_err().0, 405);
    let form = http::check("POST", "/mcp", Some("127.0.0.1:47823"), None, Some("text/plain"), 47823);
    assert_eq!(form.unwrap_err().0, 415);
}

#[test]
fn bridge_talks_to_the_http_server() {
    let (_, tools) = setup();
    let server = http::Server::start(0, Arc::new(tools)).unwrap();
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#;
    let answer: Value = serde_json::from_str(&bridge::post(server.port, init).unwrap()).unwrap();
    assert_eq!(answer["result"]["serverInfo"]["name"], "zidro");
    assert_eq!(bridge::post(server.port, r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).unwrap(), "");
    let call = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_value","arguments":{"address":"game.exe+2000","type":"i32"}}}"#;
    let answer: Value = serde_json::from_str(&bridge::post(server.port, call).unwrap()).unwrap();
    assert!(answer["result"]["content"][0]["text"].as_str().unwrap().contains("\"100\""), "{answer}");
}

#[test]
fn chunked_responses_are_decoded() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
    assert_eq!(bridge::parse_response(raw).unwrap(), "{\"a\":1}");
    assert!(bridge::parse_response(b"HTTP/1.1 403 Forbidden\r\n\r\nno").is_err());
}

#[test]
fn hex_parsing() {
    assert_eq!(super::tools::parse_hex("90 90").unwrap(), vec![0x90, 0x90]);
    assert_eq!(super::tools::parse_hex("0x90 0xC3").unwrap(), vec![0x90, 0xC3]);
    assert!(super::tools::parse_hex("909").is_err());
}

#[test]
fn pointer_scan_and_rescan() {
    let (host, tools) = setup();
    let set_ptr = |off: usize, v: u64| host.process.mem.lock().unwrap()[off..off + 8].copy_from_slice(&v.to_le_bytes());
    // data.dll+100 -> player at +0x2800; data.dll+200 -> +0x2800 too; health at player+38.
    let player = BASE + 0x2800;
    set_ptr(0x1100, player);
    set_ptr(0x1200, player);
    host.process.set_i32(0x2838, 77);
    let map = std::env::temp_dir().join(format!("zidro-test-{}.zpmap", std::process::id()));
    let map_path = map.to_str().unwrap();
    let scan = call_ok(
        &tools,
        "pointer_scan",
        json!({ "address": format!("{:X}", player + 0x38), "max_depth": 1, "save_map": map_path }),
    );
    assert_eq!(scan["map_saved"], map_path);
    assert_eq!(scan["count"], 2, "{scan}");
    assert_eq!(scan["paths"][0]["path"], "[data.dll+100]+38");
    assert_eq!(scan["paths"][0]["address"], format!("{:X}", player + 0x38));
    let only = call_ok(&tools, "pointer_results", json!({ "filter": "+200" }));
    assert_eq!(only["paths"].as_array().unwrap().len(), 1);
    // The player moves; only data.dll+200 is updated.
    let moved = BASE + 0x3800;
    set_ptr(0x1200, moved);
    host.process.set_i32(0x3838, 77);
    host.process.set_i32(0x2838, 0);
    let by_value = call_ok(&tools, "pointer_rescan", json!({ "value": "77", "type": "i32" }));
    assert_eq!(by_value["count"], 1);
    assert_eq!(by_value["paths"][0]["path"], "[data.dll+200]+38");
    let back = call_ok(&tools, "pointer_rescan", json!({ "undo": true }));
    assert_eq!(back["count"], 2);
    let by_addr = call_ok(&tools, "pointer_rescan", json!({ "address": format!("{:X}", moved + 0x38) }));
    assert_eq!(by_addr["count"], 1);
    // The map from before the move has both paths: nothing more is dropped.
    let compared = call_ok(&tools, "pointer_rescan", json!({ "map": map_path }));
    assert_eq!(compared["count"], 1);
    call_ok(&tools, "pointer_rescan", json!({ "undo": true }));
    call_ok(&tools, "pointer_rescan", json!({ "undo": true }));
    // Scanned again after the move, the old map keeps only the path valid in both runs.
    call_ok(&tools, "pointer_scan", json!({ "address": format!("{:X}", moved + 0x38), "max_depth": 1 }));
    let compared = call_ok(&tools, "pointer_rescan", json!({ "map": map_path }));
    assert_eq!(compared["count"], 1);
    assert_eq!(compared["paths"][0]["path"], "[data.dll+200]+38");
    let _ = std::fs::remove_file(&map);
    assert!(call(&tools, "pointer_rescan", json!({})).1);
    assert!(call(&tools, "pointer_scan", json!({ "address": "1000", "modules": "nope.dll" })).1);
}

#[test]
fn speedhack_checks_its_arguments_before_asking_the_window() {
    let (_, tools) = setup();
    let (text, error) = call(&tools, "speedhack", json!({ "speed": 2, "remove": true }));
    assert!(error && text.contains("not both"), "{text}");
    let (text, error) = call(&tools, "speedhack", json!({ "speed": "fast" }));
    assert!(error && text.contains("number"), "{text}");
    // The fake host has no speedhack, so a valid call reaches it.
    let (text, error) = call(&tools, "speedhack", json!({ "speed": 2 }));
    assert!(error && text.contains("not in the fake"), "{text}");
}

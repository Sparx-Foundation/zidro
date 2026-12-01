//! Reads a real Mono process. Needs `mono` and `mcs`; skipped without them.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;

use zidro_core::MemoryAdapter;
use zidro_disasm::{FileSymbolCache, Symbols};
use zidro_mono::{Kind, Mono};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}

#[test]
fn reads_a_mono_game() {
    if !have("mono") || !have("mcs") {
        eprintln!("mono or mcs missing: skipped");
        return;
    }
    let dir = std::env::temp_dir().join(format!("zidro-mono-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("game.exe");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/game.cs");
    assert!(Command::new("mcs").arg(format!("-out:{}", exe.display())).arg(src).status().unwrap().success());
    let mut child = Command::new("mono").arg(&exe).stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "ready");

    let result = std::panic::catch_unwind(|| check(child.id()));
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

fn check(pid: u32) {
    let handle: std::sync::Arc<dyn zidro_core::ProcessHandle> =
        zidro_adapter_linux::Linux::new().open(pid).unwrap().into();
    let modules = handle.modules().unwrap();
    let mut symbols = Symbols::load(&|a, b| handle.read(a, b).unwrap_or(0), &modules);
    symbols.add_files(&modules, &FileSymbolCache::default(), &[]);
    let mono = Mono::attach(handle.clone(), &modules, &symbols).unwrap();
    eprintln!("{:#?}", mono.layout);
    let names: Vec<&str> = mono.assemblies().iter().map(|a| a.name.as_str()).collect();
    assert!(names.contains(&"mscorlib") && names.contains(&"game"), "{names:?}");
    assert!(mono.layout.vtable_slots.is_some());

    let player = mono.find_class("Demo.Game.Player").expect("Player class");
    let c = mono.class(player.addr).unwrap();
    assert_eq!(c.parent.as_ref().map(|p| p.full_name()).as_deref(), Some("Demo.Game.Entity"));
    let field =
        |n: &str| c.fields.iter().find(|f| f.name == n).unwrap_or_else(|| panic!("no field {n}: {:?}", c.fields));
    assert_eq!(field("health").kind, Kind::I32);
    assert_eq!(field("speed").kind, Kind::F64);
    assert_eq!(field("name").type_name, "string");
    assert_eq!(field("weapon").type_name, "Demo.Game.Weapon");
    // Inherited fields come first.
    assert_eq!(field("x").declared_in, "Demo.Game.Entity");
    assert!(field("x").offset < field("health").offset);
    assert!(field("Local").is_static && field("Count").is_static);
    let methods: Vec<&str> = c.methods.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(methods, [".ctor", "Damage"]);

    // Statics: Count is 3, Local is Alice.
    let statics = c.static_data.expect("static data");
    let count = read_i32(&*handle, statics + field("Count").offset as u64);
    assert_eq!(count, 3);
    let local = read_u64(&*handle, statics + field("Local").offset as u64);
    let name = read_u64(&*handle, local + field("name").offset as u64);
    assert_eq!(mono.read_string(name).as_deref(), Some("Alice"));
    assert_eq!(mono.class_of(local).map(|c| c.full_name()).as_deref(), Some("Demo.Game.Player"));

    // Three players in the heap.
    let found = mono.instances(&c, 100, &AtomicBool::new(false));
    assert_eq!(found.len(), 3, "{found:X?}");
    assert!(found.contains(&local));
}

fn read_u64(h: &dyn zidro_core::ProcessHandle, a: u64) -> u64 {
    h.read_pointer(a).unwrap()
}

fn read_i32(h: &dyn zidro_core::ProcessHandle, a: u64) -> i32 {
    let mut b = [0; 4];
    h.read_exact(a, &mut b).unwrap();
    i32::from_le_bytes(b)
}

use std::sync::{Arc, Mutex};

use zidro_core::{
    AdapterInfo, Capabilities, Error, MemoryAdapter, Module, ProcessHandle, ProcessInfo, Protection, Region, RegionKind,
};

use crate::*;

const BASE: u64 = 0x10000;
const SIZE: usize = 0x1000;

/// One process, "game.exe", with one module whose memory tests can see.
struct Fake {
    memory: Arc<Mutex<Vec<u8>>>,
}

struct FakeProcess {
    memory: Arc<Mutex<Vec<u8>>>,
}

impl MemoryAdapter for Fake {
    fn info(&self) -> AdapterInfo {
        AdapterInfo {
            name: "Fake".into(),
            version: "1".into(),
            description: String::new(),
            capabilities: Capabilities::default(),
        }
    }
    fn processes(&self) -> zidro_core::Result<Vec<ProcessInfo>> {
        Ok(vec![ProcessInfo { pid: 7, name: "game.exe".into(), path: None }])
    }
    fn open(&self, pid: u32) -> zidro_core::Result<Box<dyn ProcessHandle>> {
        if pid != 7 {
            return Err(Error::ProcessNotFound { pid });
        }
        Ok(Box::new(FakeProcess { memory: self.memory.clone() }))
    }
}

impl ProcessHandle for FakeProcess {
    fn pid(&self) -> u32 {
        7
    }
    fn read(&self, addr: u64, buf: &mut [u8]) -> zidro_core::Result<usize> {
        let mem = self.memory.lock().unwrap();
        let off =
            addr.checked_sub(BASE).filter(|&o| o < SIZE as u64).ok_or(Error::InvalidAddress { addr, len: 0 })? as usize;
        let n = buf.len().min(SIZE - off);
        buf[..n].copy_from_slice(&mem[off..off + n]);
        Ok(n)
    }
    fn write(&self, addr: u64, data: &[u8]) -> zidro_core::Result<usize> {
        let mut mem = self.memory.lock().unwrap();
        let off =
            addr.checked_sub(BASE).filter(|&o| o < SIZE as u64).ok_or(Error::InvalidAddress { addr, len: 0 })? as usize;
        let n = data.len().min(SIZE - off);
        mem[off..off + n].copy_from_slice(&data[..n]);
        Ok(n)
    }
    fn regions(&self) -> zidro_core::Result<Vec<Region>> {
        let protection = Protection { read: true, write: true, execute: true };
        Ok(vec![Region { base: BASE, size: SIZE as u64, protection, kind: RegionKind::Image }])
    }
    fn modules(&self) -> zidro_core::Result<Vec<Module>> {
        Ok(vec![Module { name: "game.exe".into(), base: BASE, size: SIZE as u64, path: None }])
    }
}

fn setup() -> (Arc<Mutex<Vec<u8>>>, Env) {
    let memory = Arc::new(Mutex::new(vec![0u8; SIZE]));
    {
        let mut m = memory.lock().unwrap();
        m[0x100..0x104].copy_from_slice(&100i32.to_le_bytes());
        m[0x200..0x208].copy_from_slice(&(BASE + 0x300).to_le_bytes());
        m[0x300..0x305].copy_from_slice(b"Hero\0");
        // sub rsp, 0x28; call +0; ret
        m[0x400..0x40A].copy_from_slice(&[0x48, 0x83, 0xEC, 0x28, 0xE8, 0x00, 0x00, 0x00, 0x00, 0xC3]);
    }
    let env = Env { adapters: vec![Arc::new(Fake { memory: memory.clone() })], current: None, dir: None };
    (memory, env)
}

/// Runs a script and returns its console output and outcome.
fn run(source: &str, env: Env) -> (Vec<String>, Outcome) {
    let mut out = Vec::new();
    let outcome = run_blocking("test.js", source.into(), env, |e| match e {
        Event::Log(_, t) | Event::Notify(t) => out.push(t),
        Event::AddAddress { address, ty, description, freeze } => {
            out.push(format!("add {address} {ty} {description} {freeze:?}"))
        }
        Event::Done(_) => {}
    });
    (out, outcome)
}

#[test]
fn reads_and_writes() {
    let (memory, env) = setup();
    let (out, outcome) = run(
        r#"
        const p = zidro.attach("GAME.EXE");
        console.log(p.pid, p.name, hex(p.module("game.exe").base));
        console.log(p.readI32("game.exe+100"));
        p.writeI32(0x10100, -5);
        console.log(p.readI32(0x10100), p.readU32(0x10100), p.readI64(0x10100));
        const player = p.readPtr("game.exe+200");
        console.log(hex(player), p.readString(player), p.readString("[game.exe+200]"));
        p.writeF32(0x10500, 87.5);
        console.log(p.readF32(0x10500));
        p.write(0x10600, [1, 2, 3]);
        console.log(p.read(0x10600, 4));
        p.writeString(0x10700, "Zidrö");
        console.log(p.readString(0x10700), p.symbol(0x10010));
        "#,
        env,
    );
    assert_eq!(outcome, Outcome::Finished, "{out:?}");
    assert_eq!(
        out,
        [
            "7 game.exe 10000",
            "100",
            "-5 4294967291 4294967291n",
            "10300 Hero Hero",
            "87.5",
            "01 02 03 00",
            "Zidrö game.exe+10",
        ]
    );
    assert_eq!(memory.lock().unwrap()[0x100..0x104], (-5i32).to_le_bytes());
}

#[test]
fn scans_and_disassembles() {
    let (_, env) = setup();
    let (out, outcome) = run(
        r#"
        const p = zidro.attach(7);
        console.log(p.scanValue("i32", 100).map(a => hex(a)));
        console.log(p.scanValue("u8", 0, { limit: 3 }).length);
        console.log(p.scanValue("i32", 50, { compare: "between", value2: 200, module: "game.exe" }).map(a => hex(a)));
        console.log(p.scanPattern("48 83 EC ?? E8").map(a => hex(a)), p.scanPattern("C3", "game.exe").length);
        console.log(p.scanValue("i32", 100, { executable: false }).length, p.scanValue("i32", 100, { writable: null, executable: true }).length);
        console.log(p.scanPattern("C3", { writable: false }).length, p.scanPattern("C3", { executable: true }).length);
        for (const i of p.disasm("game.exe+400", 3)) console.log(hex(i.address), i.text, i.target && hex(i.target));
        "#,
        env,
    );
    assert_eq!(outcome, Outcome::Finished, "{out:?}");
    assert_eq!(
        out,
        [
            "[\n  \"10100\"\n]",
            "3",
            "[\n  \"10100\"\n]",
            "[\n  \"10400\"\n] 1",
            "0 1",
            "0 1",
            "10400 sub rsp, 0x28 null",
            "10404 call 0x10409 10409",
            "10409 ret null",
        ]
    );
}

#[test]
fn ui_events() {
    let (_, env) = setup();
    let (out, _) = run(
        r#"
        ui.addAddress(0x10100, "i32", "Health", { freeze: 100 });
        ui.addAddress("game.exe+200", "ptr", "Player");
        ui.notify({ done: true });
        "#,
        env,
    );
    assert_eq!(
        out,
        ["add 10100 i32 Health Some(\"100\")", "add game.exe+200 u64 Player None", "{\n  \"done\": true\n}"]
    );
}

#[test]
fn errors_name_the_line() {
    let (_, env) = setup();
    let (_, outcome) = run("const p = zidro.attach(\"game.exe\");\n\np.readI32(0x99999);\n", env.clone());
    let Outcome::Failed(msg) = outcome else { panic!("{outcome:?}") };
    assert!(msg.starts_with("cannot access memory at 0x99999"), "{msg}");
    assert!(msg.contains("test.js:3"), "{msg}");

    let (_, outcome) = run("zidro.attach(\"nope.exe\")", env.clone());
    assert!(matches!(&outcome, Outcome::Failed(m) if m.starts_with("no process nope.exe found")), "{outcome:?}");

    let (_, outcome) = run("zidro.attach(7).writeI8(0x10000, 300)", env.clone());
    assert!(matches!(&outcome, Outcome::Failed(m) if m.starts_with("300 is not a valid i8 value")), "{outcome:?}");

    let (_, outcome) = run("syntax error here", env);
    assert!(
        matches!(&outcome, Outcome::Failed(m) if m.contains("SyntaxError") || m.contains("expecting")),
        "{outcome:?}"
    );
}

#[test]
fn stop_ends_endless_loops_and_sleeps() {
    for source in ["while (true) {}", "for (;;) sleep(1000)", "try { sleep(100000) } catch {} while (true) {}"] {
        let (_, env) = setup();
        let script = Script::start("loop.js", source.into(), env);
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(script.is_running());
        script.stop();
        let mut last = None;
        while let Some(e) = script.next() {
            last = Some(e);
        }
        assert_eq!(last, Some(Event::Done(Outcome::Stopped)), "{source}");
    }
}

#[test]
fn freezes_while_running() {
    let (memory, env) = setup();
    let script = Script::start(
        "freeze.js",
        r#"const p = zidro.attach(7); p.freeze(0x10100, "i32", 1234); sleep(10000);"#.into(),
        env,
    );
    std::thread::sleep(std::time::Duration::from_millis(150));
    memory.lock().unwrap()[0x100..0x104].copy_from_slice(&0i32.to_le_bytes());
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert_eq!(memory.lock().unwrap()[0x100..0x104], 1234i32.to_le_bytes());
    script.stop();
}

#[test]
fn strings_and_xrefs() {
    let (_, env) = setup();
    let (out, outcome) = run(
        r#"
        const p = zidro.attach(7);
        console.log(p.scanString("Hero").map(a => hex(a)), p.scanString("hero").length);
        console.log(p.scanString("hero", { caseSensitive: false, module: "game.exe" }).map(a => hex(a)));
        console.log(p.scanString("Hero", { encoding: "utf16" }).length);
        for (const x of p.xrefs("game.exe+409")) console.log(hex(x.address), x.kind, x.text);
        "#,
        env,
    );
    assert_eq!(outcome, Outcome::Finished, "{out:?}");
    assert_eq!(out, ["[\n  \"10300\"\n] 0", "[\n  \"10300\"\n]", "0", "10404 call call 0x10409"]);
}

#[test]
fn zigil_reports_what_is_missing() {
    let (_, env) = setup();
    let (out, outcome) = run("console.log(zidro.zigil); zidro.attach(7).zigil(\"ret\", \"game.exe\")", env.clone());
    let Outcome::Failed(msg) = outcome else { panic!("{outcome:?}") };
    if zidro_zigil::AVAILABLE {
        // the fake module has no PE header to analyze
        assert_eq!(out, ["true"]);
        assert!(msg.contains("no readable PE header"), "{msg}");
    } else {
        assert_eq!(out, ["false"]);
        assert!(msg.starts_with("zigil is not built into this Zidro"), "{msg}");
    }
    let (_, outcome) = run("zidro.attach(7).zigil(\"ret\", \"nope.dll\")", env);
    let Outcome::Failed(msg) = outcome else { panic!("{outcome:?}") };
    assert!(msg.contains("nope.dll") || msg.starts_with("zigil is not built"), "{msg}");
}

#[test]
fn type_definitions_cover_the_api() {
    for name in [
        "zigil",
        "ZigilMatch",
        "scanPattern",
        "scanValue",
        "disasm",
        "readPtr",
        "writeString",
        "addAddress",
        "freeze",
        "current",
        "module",
        "ModuleDefinition",
        "drawLine",
        "drawRect",
        "drawCircle",
        "drawText",
        "worldToScreen",
        "isDown",
    ] {
        assert!(TYPE_DEFINITIONS.contains(name), "{name}");
    }
}

#[test]
fn shares_the_windows_caches() {
    let (memory, mut env) = setup();
    let fake = Fake { memory };
    let info = fake.processes().unwrap().remove(0);
    let handle: Arc<dyn ProcessHandle> = fake.open(info.pid).unwrap().into();
    let modules = handle.modules().unwrap();
    let caches = crate::Caches::default();
    env.current = Some(crate::Current { info, handle, caches: caches.clone() });
    let (out, outcome) = run(r#"zidro.current.xrefs("game.exe+409");"#, env);
    assert_eq!(outcome, Outcome::Finished, "{out:?}");
    assert!(caches.xrefs.has(&modules, BASE + 0x409), "the index outlives the script");

    // Attaching by name to the window's process uses the same caches.
    let (memory, mut env) = setup();
    let fake = Fake { memory };
    let info = fake.processes().unwrap().remove(0);
    let handle: Arc<dyn ProcessHandle> = fake.open(info.pid).unwrap().into();
    let caches = crate::Caches::default();
    env.current = Some(crate::Current { info, handle, caches: caches.clone() });
    let (out, outcome) = run(r#"zidro.attach("game.exe").xrefs("game.exe+409");"#, env);
    assert_eq!(outcome, Outcome::Finished, "{out:?}");
    assert!(caches.xrefs.has(&modules, BASE + 0x409));
}

/// Waits until `f` holds, for at most two seconds.
fn wait_for(mut f: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while !f() {
        assert!(std::time::Instant::now() < end, "timed out");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

const ESP: &str = r##"
const esp = zidro.module({
  name: "Box ESP",
  category: "Visuals",
  key: "F6",
  settings: {
    color: { type: "color", default: "#7ea6ff" },
    thickness: { type: "slider", label: "Dicke", min: 1, max: 5, step: 0.5, default: 1.5 },
    distance: { type: "range", min: 0, max: 200, default: [5, 150], unit: "m" },
    style: { type: "select", options: ["2D", "Ecken"] },
    names: true,
    nameSize: { type: "slider", min: 8, max: 24, default: 12, visible: "names" },
    hold: { type: "key" },
    reset: { type: "button", onClick() { this.settings.thickness = 1; } },
  },
  onEnable() { console.log("on"); },
  onDisable() { console.log("off"); },
  onChange(key, value) { console.log("changed", key, value); },
  onRender(o, s) {
    o.drawRect(10, 20, 30, 40, s.color, s.thickness);
    o.drawLine(0, 0, o.width, o.height, [255, 0, 0]);
    o.fillCircle(5, 5, 2, "#0f08");
    if (s.names) o.drawText(25, 15, "Ziel", "#fff", { size: s.nameSize, align: "center" });
    o.fillPolygon([[0, 0], { x: 4, y: 0 }, [2, 3]], "#abc");
  },
});
overlay.onRender((o) => o.drawCircle(1, 2, 3));
"##;

#[test]
fn modules_publish_settings_and_draw() {
    use crate::overlay::*;
    let (_, env) = setup();
    let script = Script::start("esp.js", ESP.into(), env);
    let link = script.link().clone();
    link.set_input(Input { size: [800.0, 600.0], ..Default::default() });
    wait_for(|| link.modules().0 > 0);
    let (_, m) = link.modules();
    assert!(m.default_gui);
    let esp = &m.modules[0];
    assert_eq!((esp.name.as_str(), esp.category.as_str(), esp.enabled), ("Box ESP", "Visuals", false));
    assert_eq!(esp.key.as_deref(), Some("F6"));
    let kinds: Vec<_> = esp.settings.iter().map(|s| (s.key.as_str(), s.label.as_str(), s.kind.clone())).collect();
    assert_eq!(kinds[0], ("color", "Color", SettingKind::Color { value: [0x7e, 0xa6, 0xff, 255] }));
    assert_eq!(
        kinds[1],
        ("thickness", "Dicke", SettingKind::Slider { value: 1.5, min: 1.0, max: 5.0, step: 0.5, unit: String::new() })
    );
    assert_eq!(
        kinds[2].2,
        SettingKind::Range { value: [5.0, 150.0], min: 0.0, max: 200.0, step: 1.0, unit: "m".into() }
    );
    assert_eq!(kinds[3].2, SettingKind::Select { value: "2D".into(), options: vec!["2D".into(), "Ecken".into()] });
    assert_eq!(kinds[4].2, SettingKind::Toggle { value: true });
    assert_eq!(kinds[5].1, "Name Size");
    assert_eq!(kinds[6].2, SettingKind::Key { value: None });
    assert_eq!(kinds[7].2, SettingKind::Button);

    // Disabled: only the script-wide renderer draws.
    wait_for(|| link.frame().is_some());
    assert_eq!(
        link.frame().unwrap().shapes,
        vec![Shape::Circle { center: [1.0, 2.0], radius: 3.0, color: [255; 4], thickness: 1.0, filled: false }]
    );

    // The toggle key turns it on.
    let mut down = std::collections::HashSet::new();
    down.insert("f6".to_owned());
    link.set_input(Input { size: [800.0, 600.0], down, ..Default::default() });
    wait_for(|| link.modules().1.modules[0].enabled);
    link.set_input(Input { size: [800.0, 600.0], ..Default::default() });
    wait_for(|| link.frame().is_some_and(|f| f.shapes.len() == 6));
    let shapes = link.frame().unwrap().shapes.clone();
    assert_eq!(
        shapes[1],
        Shape::Rect {
            min: [10.0, 20.0],
            max: [40.0, 60.0],
            color: [0x7e, 0xa6, 0xff, 255],
            thickness: 1.5,
            rounding: 0.0,
            filled: false
        }
    );
    assert_eq!(
        shapes[2],
        Shape::Line { from: [0.0, 0.0], to: [800.0, 600.0], color: [255, 0, 0, 255], thickness: 1.0 }
    );
    assert!(matches!(&shapes[3], Shape::Circle { color: [0, 255, 0, 0x88], filled: true, .. }));
    assert!(
        matches!(&shapes[4], Shape::Text { text, size, align: Align::Center, outline: true, .. } if text == "Ziel" && *size == 12.0)
    );
    assert!(
        matches!(&shapes[5], Shape::Poly { points, filled: true, .. } if points == &vec![[0.0, 0.0], [4.0, 0.0], [2.0, 3.0]])
    );

    // Settings from the UI; hiding a toggle hides what depends on it.
    link.send(Command::Set { module: 0, key: "names".into(), value: Value::Bool(false) });
    link.send(Command::Set { module: 0, key: "thickness".into(), value: Value::Number(9.0) });
    link.send(Command::Set { module: 0, key: "color".into(), value: Value::Color([1, 2, 3, 4]) });
    wait_for(|| {
        let m = link.modules().1;
        let s = &m.modules[0].settings;
        !s[5].visible
            && s[1].kind == SettingKind::Slider { value: 5.0, min: 1.0, max: 5.0, step: 0.5, unit: String::new() }
    });
    assert_eq!(link.modules().1.modules[0].settings[0].kind, SettingKind::Color { value: [1, 2, 3, 4] });
    link.send(Command::Press { module: 0, key: "reset".into() });
    link.send(Command::Bind { module: 0, key: Some("Insert".into()) });
    wait_for(|| {
        let m = link.modules().1;
        m.modules[0].key.as_deref() == Some("Insert")
            && matches!(m.modules[0].settings[1].kind, SettingKind::Slider { value: 1.0, .. })
    });
    link.send(Command::Enable { module: 0, enabled: false });
    wait_for(|| !link.modules().1.modules[0].enabled);

    script.stop();
    let mut log = Vec::new();
    while let Some(e) = script.next() {
        match e {
            Event::Log(_, t) => log.push(t),
            Event::Done(o) => assert_eq!(o, Outcome::Stopped),
            _ => {}
        }
    }
    assert_eq!(
        log,
        ["on", "changed names false", "changed thickness 5", "changed color #01020304", "changed thickness 1", "off"]
    );
}

#[test]
fn module_errors_turn_the_module_off() {
    let (_, env) = setup();
    let source = r#"
        zidro.module({ name: "Bad", enabled: true, onTick() { throw new Error("boom"); } });
        zidro.module({ name: "Good", enabled: true });
    "#;
    let script = Script::start("bad.js", source.into(), env);
    let link = script.link().clone();
    wait_for(|| {
        let m = link.modules().1;
        m.modules.len() == 2 && !m.modules[0].enabled && m.modules[1].enabled
    });
    script.stop();
    let log: Vec<_> = std::iter::from_fn(|| script.next())
        .filter_map(|e| if let Event::Log(_, t) = e { Some(t) } else { None })
        .collect();
    assert!(log[0].starts_with("Bad: onTick failed: Error: boom"), "{log:?}");
    assert_eq!(log[1], "Bad was turned off");
}

#[test]
fn bad_module_definitions_throw() {
    for (source, message) in [
        ("zidro.module({})", "needs a name"),
        ("zidro.module({ name: 'a', settings: { x: { type: 'wheel' } } })", "unknown type \"wheel\""),
        ("zidro.module({ name: 'a', settings: { x: { type: 'select' } } })", "select needs options"),
        ("zidro.module({ name: 'a', settings: { x: { type: 'slider', min: 5, max: 1 } } })", "max must be greater"),
        ("zidro.module({ name: 'a' }); zidro.module({ name: 'a' })", "already is a module"),
        ("overlay.drawLine(0, 0, 1, 1, 'red')", "bad color"),
    ] {
        let (_, env) = setup();
        let (_, outcome) = run(source, env);
        assert!(matches!(&outcome, Outcome::Failed(m) if m.contains(message)), "{source}: {outcome:?}");
    }
}

#[test]
fn plain_scripts_still_finish() {
    let (_, env) = setup();
    let (_, outcome) = run(
        "overlay.drawLine(0, 0, 1, 1); const p = overlay.worldToScreen([0, 0, 1], [1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,1,0]);",
        env,
    );
    assert_eq!(outcome, Outcome::Finished);
}

#[test]
fn call_checks_its_arguments_and_reports_the_adapter() {
    let (_memory, env) = setup();
    let (out, outcome) = run(
        r#"
        const p = zidro.attach("game.exe");
        for (const args of [[1.5], [{ x: 1 }], [1, 2n, true, "game.exe+10", { f32: 1.5 }, { f64: 2 }]]) {
            try { p.call("game.exe+100", args); console.log("returned"); }
            catch (e) { console.log(String(e.message ?? e).split("\n")[0]); }
        }
        try { p.alloc(16); } catch (e) { console.log(String(e.message ?? e)); }
        "#,
        env,
    );
    assert_eq!(outcome, Outcome::Finished, "{out:?}");
    assert_eq!(
        out,
        [
            "call: pass floats as {f32: x} or {f64: x}",
            "call: an object argument must be {f32: x} or {f64: x}",
            "the adapter does not support allocating memory",
            "the adapter does not support allocating memory",
        ]
    );
}

#[test]
fn imports_scripts_next_to_the_script() {
    let dir = std::env::temp_dir().join(format!("zidro-import-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("features")).unwrap();
    std::fs::write(dir.join("features").join("a.js"), "export const name = 'a'; console.log('a loaded');").unwrap();
    std::fs::write(
        dir.join("features").join("b.js"),
        "import { name } from '../features/a.js'; export const both = name + 'b';",
    )
    .unwrap();
    let (_memory, mut env) = setup();
    env.dir = Some(dir.clone());
    let (out, outcome) = run(
        "import { name } from './features/a.js';\nimport { both } from './features/b';\nconsole.log(name, both);",
        env,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(outcome, Outcome::Finished, "{out:?}");
    // a.js runs once, although both the script and b.js import it.
    assert_eq!(out, ["a loaded", "a ab"]);
}

#[test]
fn imports_fail_without_a_folder() {
    let (_memory, env) = setup();
    let (_, outcome) = run("import './x.js';", env);
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
}

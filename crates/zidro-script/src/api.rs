//! The native functions behind the script API. `prelude.js` wraps them into
//! `zidro`, `Process`, `ui` and `console`; scripts never see these directly.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Display;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use rquickjs::function::Opt;
use rquickjs::{BigInt, Ctx, Exception, Function, Object, Persistent, Result, TypedArray, Value};
use zidro_core::address::Expr;
use zidro_core::{Module, ProcessHandle, ProcessInfo, Protection, RegionKind};
use zidro_disasm::Symbols;
use zidro_scan::{Compare, Freezer, Pattern, Progress, RegionFilter, ScanError, ScanOptions, Tri, ValueType};

use crate::overlay::{Align, Command, Frame, Link, Modules, Shape};
use crate::{Caches, Control, Env, Event, Level};

/// Results `scanValue` returns at most, unless the script asks for more.
const DEFAULT_SCAN_LIMIT: usize = 100_000;
const MAX_STRING: usize = 1 << 20;

/// An attached process as scripts use it.
struct Proc {
    handle: Arc<dyn ProcessHandle>,
    modules: RefCell<Vec<Module>>,
    /// Loaded on first use; reading all export tables takes a moment.
    symbols: RefCell<Option<Symbols>>,
    freezer: Freezer,
    frozen: RefCell<BTreeMap<u64, Vec<u8>>>,
    /// Modules analyzed for zigil, on first use.
    zigil: Arc<zidro_zigil::ModuleCache>,
    /// Cross reference indexes, built on first use.
    xrefs: Arc<zidro_disasm::XrefCache>,
    files: Arc<zidro_disasm::FileSymbolCache>,
    pdb_dirs: Vec<std::path::PathBuf>,
}

impl Proc {
    fn new(handle: Arc<dyn ProcessHandle>, caches: Caches) -> Proc {
        let modules = handle.modules().unwrap_or_default();
        let freezer = Freezer::new(handle.clone(), Duration::from_millis(50));
        Proc {
            handle,
            modules: RefCell::new(modules),
            symbols: RefCell::new(None),
            freezer,
            frozen: RefCell::new(BTreeMap::new()),
            zigil: caches.zigil,
            xrefs: caches.xrefs,
            files: caches.files,
            pdb_dirs: caches.pdb_dirs,
        }
    }

    fn with_symbols<T>(&self, f: impl FnOnce(&Symbols) -> T) -> T {
        let mut s = self.symbols.borrow_mut();
        let s = s.get_or_insert_with(|| {
            let modules = self.modules.borrow();
            let mut s = Symbols::load(&|a, b| read_some(&*self.handle, a, b), &modules);
            s.add_files(&modules, &self.files, &self.pdb_dirs);
            s
        });
        f(s)
    }

    fn resolve(&self, expr: &Expr) -> std::result::Result<u64, String> {
        let modules = self.modules.borrow();
        let read = |a| self.handle.read_pointer(a).ok();
        let plain = expr.eval(&modules, &read);
        match plain {
            // Only load symbols when the expression needs them.
            Err(zidro_core::address::EvalError::UnknownSymbol(..)) => {
                self.with_symbols(|s| expr.eval_with(&modules, &|m, n| s.find(m, n), &read)).map_err(|e| e.to_string())
            }
            other => other.map_err(|e| e.to_string()),
        }
    }

    fn label(&self, addr: u64) -> Option<String> {
        let modules = self.modules.borrow();
        self.with_symbols(|s| s.name(addr, &modules))
            .or_else(|| modules.iter().find(|m| m.contains(addr)).map(|m| format!("{}+{:X}", m.name, addr - m.base)))
    }

    fn sync_freezer(&self) {
        self.freezer.set(self.frozen.borrow().iter().map(|(&a, b)| (a, b.clone())).collect());
    }
}

/// Reads as much as is readable, across region boundaries.
fn read_some(h: &dyn ProcessHandle, addr: u64, buf: &mut [u8]) -> usize {
    let mut done = 0;
    while done < buf.len() {
        match h.read(addr + done as u64, &mut buf[done..]) {
            Ok(n) if n > 0 => done += n,
            _ => break,
        }
    }
    done
}

pub(crate) struct State {
    env: Env,
    control: Arc<Control>,
    events: Sender<Event>,
    procs: RefCell<Vec<Rc<Proc>>>,
    /// Index of `env.current` in `procs`, once a script asked for it.
    current: RefCell<Option<usize>>,
    link: Arc<Link>,
    /// Shapes drawn in the current frame.
    shapes: RefCell<Vec<Shape>>,
    /// The prelude's per-frame function, once the script uses modules or the overlay.
    frame: RefCell<Option<Persistent<Function<'static>>>>,
    /// Frames per second of the frame loop.
    pub(crate) fps: std::cell::Cell<f64>,
}

impl State {
    fn proc(&self, ctx: &Ctx<'_>, id: usize) -> Result<Rc<Proc>> {
        match self.procs.borrow().get(id) {
            Some(p) => Ok(p.clone()),
            None => throw(ctx, "not a process"),
        }
    }

    fn add(&self, p: Proc) -> usize {
        let mut procs = self.procs.borrow_mut();
        procs.push(Rc::new(p));
        procs.len() - 1
    }

    fn send(&self, e: Event) {
        let _ = self.events.send(e);
    }
}

fn throw<T>(ctx: &Ctx<'_>, message: impl Display) -> Result<T> {
    Err(Exception::throw_message(ctx, &message.to_string()))
}

fn ty(ctx: &Ctx<'_>, name: &str) -> Result<ValueType> {
    match name {
        "ptr" | "pointer" => Ok(ValueType::U64),
        _ => match ValueType::from_name(name) {
            Some(t) => Ok(t),
            None => throw(
                ctx,
                format!("unknown type \"{name}\"; use i8, u8, i16, u16, i32, u32, i64, u64, f32, f64 or ptr"),
            ),
        },
    }
}

/// A number, BigInt or address expression (`"game.exe+10"`, `"[game.exe+10]+8"`).
fn address(ctx: &Ctx<'_>, p: &Proc, v: &Value<'_>) -> Result<u64> {
    if let Some(n) = v.as_int() {
        if n >= 0 {
            return Ok(n as u64);
        }
    } else if let Some(f) = v.as_number() {
        if f >= 0.0 && f.fract() == 0.0 && f < 18_446_744_073_709_551_616.0 {
            return Ok(f as u64);
        }
    } else if let Some(b) = v.as_big_int() {
        return Ok(b.clone().to_i64()? as u64);
    } else if let Some(s) = v.as_string() {
        let text = s.to_string()?;
        let expr = match Expr::parse(&text) {
            Ok(e) => e,
            Err(e) => return throw(ctx, format!("bad address \"{text}\": {e}")),
        };
        return match p.resolve(&expr) {
            Ok(a) => Ok(a),
            Err(e) => throw(ctx, e),
        };
    }
    throw(ctx, "expected an address: a non-negative integer, a BigInt or an address expression")
}

/// The protection filters of a scan: `writable` and `executable` are true
/// (must), false (must not) or null (either); the older `writableOnly: true`
/// means `writable: true`.
fn protection(ctx: &Ctx<'_>, opts: &Object<'_>, writable: Tri) -> Result<(Tri, Tri)> {
    let flag = |key: &str, default: Tri| -> Result<Tri> {
        let v: Value = opts.get(key)?;
        if v.is_undefined() {
            Ok(default)
        } else if v.is_null() {
            Ok(Tri::Any)
        } else if let Some(b) = v.as_bool() {
            Ok(Tri::from_option(Some(b)))
        } else {
            throw(ctx, format!("{key} must be true, false or null"))
        }
    };
    let legacy = match opts.get::<_, Option<bool>>("writableOnly")? {
        Some(true) => Tri::Yes,
        Some(false) => Tri::Any,
        None => writable,
    };
    Ok((flag("writable", legacy)?, flag("executable", Tri::Any)?))
}

/// A value to write, as text for [`ValueType::encode`].
fn value_text(ctx: &Ctx<'_>, v: &Value<'_>) -> Result<String> {
    if let Some(n) = v.as_int() {
        return Ok(n.to_string());
    }
    if let Some(f) = v.as_number() {
        return Ok(if f.fract() == 0.0 && f.abs() < 9.2e18 { (f as i64).to_string() } else { f.to_string() });
    }
    if let Some(b) = v.as_big_int() {
        return Ok(b.clone().to_i64()?.to_string());
    }
    if let Some(s) = v.as_string() {
        return s.to_string();
    }
    if let Some(b) = v.as_bool() {
        return Ok(u8::from(b).to_string());
    }
    throw(ctx, "expected a number, BigInt or string")
}

fn encode(ctx: &Ctx<'_>, ty: ValueType, v: &Value<'_>) -> Result<Vec<u8>> {
    let text = value_text(ctx, v)?;
    match ty.encode(&text) {
        Some(b) => Ok(b),
        None => throw(ctx, format!("{text} is not a valid {ty} value")),
    }
}

/// Bytes from a `Uint8Array` or an array of numbers.
fn bytes_of(ctx: &Ctx<'_>, v: &Value<'_>) -> Result<Vec<u8>> {
    if let Ok(t) = TypedArray::<u8>::from_value(v.clone())
        && let Some(b) = t.as_bytes()
    {
        return Ok(b.to_vec());
    }
    if let Some(a) = v.as_array() {
        return a
            .iter::<f64>()
            .map(|n| match n {
                Ok(n) if (0.0..256.0).contains(&n) && n.fract() == 0.0 => Ok(n as u8),
                Ok(n) => throw(ctx, format!("{n} is not a byte")),
                Err(e) => Err(e),
            })
            .collect();
    }
    throw(ctx, "expected a Uint8Array or an array of bytes")
}

/// `null` rather than `undefined` for missing values, as the type definitions say.
fn or_null<'js, T: rquickjs::IntoJs<'js>>(ctx: &Ctx<'js>, v: Option<T>) -> Result<Value<'js>> {
    match v {
        Some(v) => v.into_js(ctx),
        None => Ok(Value::new_null(ctx.clone())),
    }
}

fn process_info<'js>(ctx: &Ctx<'js>, id: Option<usize>, info: &ProcessInfo) -> Result<Object<'js>> {
    let o = Object::new(ctx.clone())?;
    if let Some(id) = id {
        o.set("id", id)?;
    }
    o.set("pid", info.pid)?;
    o.set("name", info.name.as_str())?;
    o.set("path", or_null(ctx, info.path.as_ref().map(|p| p.to_string_lossy().into_owned()))?)?;
    Ok(o)
}

fn set<'js, P, F>(ctx: &Ctx<'js>, obj: &Object<'js>, name: &str, f: F) -> Result<()>
where
    F: rquickjs::function::IntoJsFunc<'js, P> + 'js,
{
    obj.set(name, Function::new(ctx.clone(), f)?.with_name(name)?)
}

/// Puts the native functions on `globalThis.__zidro`.
pub(crate) fn install<'js>(
    ctx: &Ctx<'js>,
    env: Env,
    control: Arc<Control>,
    events: Sender<Event>,
    link: Arc<Link>,
) -> Result<Rc<State>> {
    let st = Rc::new(State {
        env,
        control,
        events,
        procs: RefCell::new(Vec::new()),
        current: RefCell::new(None),
        link,
        shapes: RefCell::new(Vec::new()),
        frame: RefCell::new(None),
        fps: std::cell::Cell::new(60.0),
    });
    let n = Object::new(ctx.clone())?;

    let s = st.clone();
    set(ctx, &n, "log", move |level: u32, text: String| {
        let level = match level {
            1 => Level::Warn,
            2 => Level::Error,
            _ => Level::Info,
        };
        s.send(Event::Log(level, text));
    })?;
    let s = st.clone();
    set(ctx, &n, "notify", move |text: String| s.send(Event::Notify(text)))?;
    let s = st.clone();
    set(
        ctx,
        &n,
        "addAddress",
        move |ctx: Ctx<'js>, address: String, t: String, description: String, freeze: Opt<Value<'js>>| -> Result<()> {
            let ty = ty(&ctx, &t)?;
            let freeze = match freeze.0.filter(|v| !v.is_null() && !v.is_undefined()) {
                Some(v) => {
                    encode(&ctx, ty, &v)?;
                    Some(value_text(&ctx, &v)?)
                }
                None => None,
            };
            s.send(Event::AddAddress { address, ty, description, freeze });
            Ok(())
        },
    )?;
    let s = st.clone();
    set(ctx, &n, "sleep", move |ctx: Ctx<'js>, ms: f64| -> Result<()> {
        let end = Instant::now() + Duration::from_secs_f64(ms.max(0.0) / 1000.0);
        while Instant::now() < end {
            if s.control.stopped() {
                return throw(&ctx, "stopped");
            }
            std::thread::sleep((end - Instant::now()).min(Duration::from_millis(10)));
        }
        Ok(())
    })?;

    let s = st.clone();
    set(ctx, &n, "processes", move |ctx: Ctx<'js>| -> Result<Vec<Object<'js>>> {
        let mut out = Vec::new();
        for a in &s.env.adapters {
            let name = a.info().name;
            for p in a.processes().unwrap_or_default() {
                let o = process_info(&ctx, None, &p)?;
                o.set("adapter", name.as_str())?;
                out.push(o);
            }
        }
        Ok(out)
    })?;
    let s = st.clone();
    set(ctx, &n, "attach", move |ctx: Ctx<'js>, target: Value<'js>| -> Result<Object<'js>> {
        let pid = target.as_number().map(|n| n as u32);
        let name = target.as_string().map(|s| s.to_string()).transpose()?;
        if pid.is_none() && name.is_none() {
            return throw(&ctx, "attach expects a process name or PID");
        }
        let mut last_error = None;
        for a in &s.env.adapters {
            let Ok(list) = a.processes() else { continue };
            let found = list.into_iter().find(|p| match (&name, pid) {
                (Some(n), _) => p.name.eq_ignore_ascii_case(n),
                (None, Some(pid)) => p.pid == pid,
                _ => false,
            });
            if let Some(info) = found {
                // The window's process: share its handle and analysis.
                if let Some(c) = s.env.current.as_ref().filter(|c| c.info.pid == info.pid) {
                    let id = *s
                        .current
                        .borrow_mut()
                        .get_or_insert_with(|| s.add(Proc::new(c.handle.clone(), c.caches.clone())));
                    s.link.set_target(info.pid);
                    return process_info(&ctx, Some(id), &info);
                }
                match a.open(info.pid) {
                    Ok(h) => {
                        let id = s.add(Proc::new(h.into(), Caches::default()));
                        s.link.set_target(info.pid);
                        return process_info(&ctx, Some(id), &info);
                    }
                    Err(e) => last_error = Some(e.to_string()),
                }
            }
        }
        let what = name.unwrap_or_else(|| format!("with PID {}", pid.unwrap_or(0)));
        match last_error {
            Some(e) => throw(&ctx, format!("cannot attach to {what}: {e}")),
            None => throw(&ctx, format!("no process {what} found")),
        }
    })?;
    let s = st.clone();
    set(ctx, &n, "current", move |ctx: Ctx<'js>| -> Result<Option<Object<'js>>> {
        let Some(c) = &s.env.current else { return Ok(None) };
        let id = *s.current.borrow_mut().get_or_insert_with(|| s.add(Proc::new(c.handle.clone(), c.caches.clone())));
        s.link.set_target(c.info.pid);
        process_info(&ctx, Some(id), &c.info).map(Some)
    })?;
    let s = st.clone();
    set(ctx, &n, "refresh", move |ctx: Ctx<'js>, id: usize| -> Result<()> {
        let p = s.proc(&ctx, id)?;
        *p.modules.borrow_mut() = p.handle.modules().unwrap_or_default();
        *p.symbols.borrow_mut() = None;
        Ok(())
    })?;
    let s = st.clone();
    set(ctx, &n, "modules", move |ctx: Ctx<'js>, id: usize| -> Result<Vec<Object<'js>>> {
        let p = s.proc(&ctx, id)?;
        let modules = p.modules.borrow();
        modules
            .iter()
            .map(|m| {
                let o = Object::new(ctx.clone())?;
                o.set("name", m.name.as_str())?;
                o.set("base", m.base as f64)?;
                o.set("size", m.size as f64)?;
                o.set("path", or_null(&ctx, m.path.as_ref().map(|p| p.to_string_lossy().into_owned()))?)?;
                Ok(o)
            })
            .collect()
    })?;
    let s = st.clone();
    set(ctx, &n, "regions", move |ctx: Ctx<'js>, id: usize| -> Result<Vec<Object<'js>>> {
        let p = s.proc(&ctx, id)?;
        let regions = match p.handle.regions() {
            Ok(r) => r,
            Err(e) => return throw(&ctx, e),
        };
        regions
            .iter()
            .map(|r| {
                let o = Object::new(ctx.clone())?;
                o.set("base", r.base as f64)?;
                o.set("size", r.size as f64)?;
                o.set("protection", r.protection.to_string())?;
                o.set(
                    "kind",
                    match r.kind {
                        RegionKind::Image => "image",
                        RegionKind::Mapped => "mapped",
                        RegionKind::Private => "private",
                    },
                )?;
                Ok(o)
            })
            .collect()
    })?;
    let s = st.clone();
    set(ctx, &n, "resolve", move |ctx: Ctx<'js>, id: usize, a: Value<'js>| -> Result<f64> {
        let p = s.proc(&ctx, id)?;
        Ok(address(&ctx, &p, &a)? as f64)
    })?;
    let s = st.clone();
    set(ctx, &n, "label", move |ctx: Ctx<'js>, id: usize, a: Value<'js>| -> Result<Value<'js>> {
        let p = s.proc(&ctx, id)?;
        let a = address(&ctx, &p, &a)?;
        or_null(&ctx, p.label(a))
    })?;
    let s = st.clone();
    set(ctx, &n, "read", move |ctx: Ctx<'js>, id: usize, a: Value<'js>, len: usize| -> Result<TypedArray<'js, u8>> {
        let p = s.proc(&ctx, id)?;
        let a = address(&ctx, &p, &a)?;
        let mut buf = vec![0u8; len];
        if let Err(e) = p.handle.read_exact(a, &mut buf) {
            return throw(&ctx, e);
        }
        TypedArray::new(ctx.clone(), buf)
    })?;
    let s = st.clone();
    set(ctx, &n, "write", move |ctx: Ctx<'js>, id: usize, a: Value<'js>, data: Value<'js>| -> Result<usize> {
        let p = s.proc(&ctx, id)?;
        let a = address(&ctx, &p, &a)?;
        let data = bytes_of(&ctx, &data)?;
        match p.handle.write(a, &data) {
            Ok(n) => Ok(n),
            Err(e) => throw(&ctx, e),
        }
    })?;
    let s = st.clone();
    set(ctx, &n, "readValue", move |ctx: Ctx<'js>, id: usize, a: Value<'js>, t: String| -> Result<Value<'js>> {
        let p = s.proc(&ctx, id)?;
        let a = address(&ctx, &p, &a)?;
        let ty = ty(&ctx, &t)?;
        let mut b = [0u8; 8];
        if let Err(e) = p.handle.read_exact(a, &mut b[..ty.size()]) {
            return throw(&ctx, e);
        }
        let n = u64::from_le_bytes(b);
        Ok(match (ty, t.as_str()) {
            (ValueType::U64, "ptr" | "pointer") => Value::new_number(ctx.clone(), n as f64),
            (ValueType::I64, _) => BigInt::from_i64(ctx.clone(), n as i64)?.into_value(),
            (ValueType::U64, _) => BigInt::from_u64(ctx.clone(), n)?.into_value(),
            (ValueType::I8, _) => Value::new_int(ctx.clone(), n as u8 as i8 as i32),
            (ValueType::U8, _) => Value::new_int(ctx.clone(), n as u8 as i32),
            (ValueType::I16, _) => Value::new_int(ctx.clone(), n as u16 as i16 as i32),
            (ValueType::U16, _) => Value::new_int(ctx.clone(), n as u16 as i32),
            (ValueType::I32, _) => Value::new_int(ctx.clone(), n as u32 as i32),
            (ValueType::U32, _) => Value::new_number(ctx.clone(), n as u32 as f64),
            (ValueType::F32, _) => Value::new_number(ctx.clone(), f32::from_bits(n as u32) as f64),
            (ValueType::F64, _) => Value::new_number(ctx.clone(), f64::from_bits(n)),
        })
    })?;
    let s = st.clone();
    set(
        ctx,
        &n,
        "writeValue",
        move |ctx: Ctx<'js>, id: usize, a: Value<'js>, t: String, v: Value<'js>| -> Result<()> {
            let p = s.proc(&ctx, id)?;
            let a = address(&ctx, &p, &a)?;
            let bytes = encode(&ctx, ty(&ctx, &t)?, &v)?;
            match p.handle.write(a, &bytes) {
                Ok(_) => Ok(()),
                Err(e) => throw(&ctx, e),
            }
        },
    )?;
    let s = st.clone();
    set(
        ctx,
        &n,
        "readString",
        move |ctx: Ctx<'js>, id: usize, a: Value<'js>, max: usize, encoding: String| -> Result<String> {
            let p = s.proc(&ctx, id)?;
            let a = address(&ctx, &p, &a)?;
            let wide = encoding == "utf16";
            let max = max.min(MAX_STRING);
            let mut buf = vec![0u8; if wide { max * 2 } else { max }];
            let n = read_some(&*p.handle, a, &mut buf);
            if n == 0 && max > 0 {
                return throw(&ctx, format!("cannot read memory at {a:#X}"));
            }
            buf.truncate(n);
            Ok(if wide {
                let units: Vec<u16> = buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
                String::from_utf16_lossy(&units[..end])
            } else {
                let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                String::from_utf8_lossy(&buf[..end]).into_owned()
            })
        },
    )?;
    let s = st.clone();
    set(
        ctx,
        &n,
        "writeString",
        move |ctx: Ctx<'js>,
              id: usize,
              a: Value<'js>,
              text: String,
              encoding: String,
              terminate: bool|
              -> Result<usize> {
            let p = s.proc(&ctx, id)?;
            let a = address(&ctx, &p, &a)?;
            let mut bytes: Vec<u8> = if encoding == "utf16" {
                text.encode_utf16().flat_map(u16::to_le_bytes).collect()
            } else {
                text.into_bytes()
            };
            if terminate {
                bytes.extend(if encoding == "utf16" { &[0u8, 0][..] } else { &[0u8][..] });
            }
            match p.handle.write(a, &bytes) {
                Ok(n) => Ok(n),
                Err(e) => throw(&ctx, e),
            }
        },
    )?;
    let s = st.clone();
    set(
        ctx,
        &n,
        "scanValue",
        move |ctx: Ctx<'js>, id: usize, t: String, value: Value<'js>, opts: Opt<Object<'js>>| -> Result<Vec<f64>> {
            let p = s.proc(&ctx, id)?;
            let ty = ty(&ctx, &t)?;
            let opts = match opts.0 {
                Some(o) => o,
                None => Object::new(ctx.clone())?,
            };
            let compare = match opts.get::<_, Option<String>>("compare")?.as_deref().unwrap_or("exact") {
                "exact" => Compare::Exact,
                "bigger" => Compare::Bigger,
                "smaller" => Compare::Smaller,
                "between" => Compare::Between,
                "unknown" => Compare::Unknown,
                "notEqual" => Compare::NotEqual,
                other => {
                    return throw(
                        &ctx,
                        format!(
                            "unknown comparison \"{other}\"; use exact, notEqual, bigger, smaller, between or unknown"
                        ),
                    );
                }
            };
            let range = match opts.get::<_, Option<String>>("module")? {
                Some(name) => match p.modules.borrow().iter().find(|m| m.name.eq_ignore_ascii_case(&name)) {
                    Some(m) => Some((m.base, m.base + m.size)),
                    None => return throw(&ctx, format!("module {name} is not loaded")),
                },
                None => None,
            };
            let value2 = match opts.get::<_, Option<Value<'js>>>("value2")? {
                Some(v) if !v.is_undefined() => value_text(&ctx, &v)?,
                _ => String::new(),
            };
            let (writable, executable) = protection(&ctx, &opts, Tri::Yes)?;
            let options = ScanOptions {
                ty: ty.into(),
                compare,
                value: if value.is_undefined() || value.is_null() { String::new() } else { value_text(&ctx, &value)? },
                value2,
                align: opts.get::<_, Option<usize>>("align")?.unwrap_or(ty.size()),
                filter: RegionFilter {
                    writable,
                    executable,
                    include_images: opts.get::<_, Option<bool>>("includeImages")?.unwrap_or(true),
                    range,
                },
                rounding: Default::default(),
            };
            let limit = opts.get::<_, Option<usize>>("limit")?.unwrap_or(DEFAULT_SCAN_LIMIT);
            let regions = match p.handle.regions() {
                Ok(r) => r,
                Err(e) => return throw(&ctx, e),
            };
            let progress = Arc::new(Progress::default());
            *s.control.scan.lock().unwrap() = Some(progress.clone());
            if s.control.stopped() {
                progress.cancel();
            }
            let result = zidro_scan::scan(&*p.handle, &regions, &options, None, &progress);
            *s.control.scan.lock().unwrap() = None;
            match result {
                Ok(r) => Ok(r.iter().take(limit).map(|h| h.address as f64).collect()),
                Err(ScanError::Cancelled) => throw(&ctx, "stopped"),
                Err(e) => throw(&ctx, e),
            }
        },
    )?;
    let s = st.clone();
    set(
        ctx,
        &n,
        "scanPattern",
        move |ctx: Ctx<'js>, id: usize, text: String, opts: Opt<Object<'js>>| -> Result<Vec<f64>> {
            let p = s.proc(&ctx, id)?;
            let opts = match opts.0 {
                Some(o) => o,
                None => Object::new(ctx.clone())?,
            };
            // scanString comes through here too, with the encoding set.
            let pattern = match opts.get::<_, Option<String>>("encoding")?.as_deref() {
                None => Pattern::parse(&text),
                Some(e @ ("utf8" | "utf16")) => {
                    let case = opts.get::<_, Option<bool>>("caseSensitive")?.unwrap_or(true);
                    Pattern::text(&text, e == "utf16", case)
                }
                Some(e) => return throw(&ctx, format!("unknown encoding \"{e}\"; use utf8 or utf16")),
            };
            let pattern = match pattern {
                Ok(p) => p,
                Err(e) => return throw(&ctx, e),
            };
            let range = match opts.get::<_, Option<String>>("module")? {
                Some(name) => match p.modules.borrow().iter().find(|m| m.name.eq_ignore_ascii_case(&name)) {
                    Some(m) => Some((m.base, m.base + m.size)),
                    None => return throw(&ctx, format!("module {name} is not loaded")),
                },
                None => None,
            };
            let (writable, executable) = protection(&ctx, &opts, Tri::Any)?;
            let filter = RegionFilter { writable, executable, include_images: true, range };
            let limit = opts.get::<_, Option<usize>>("limit")?.unwrap_or(DEFAULT_SCAN_LIMIT);
            let regions = match p.handle.regions() {
                Ok(r) => r,
                Err(e) => return throw(&ctx, e),
            };
            let progress = Arc::new(Progress::default());
            *s.control.scan.lock().unwrap() = Some(progress.clone());
            if s.control.stopped() {
                progress.cancel();
            }
            let result = zidro_scan::scan_pattern(&*p.handle, &regions, &pattern, &filter, limit, &progress);
            *s.control.scan.lock().unwrap() = None;
            match result {
                Ok(h) => Ok(h.addresses.into_iter().map(|a| a as f64).collect()),
                Err(ScanError::Cancelled) => throw(&ctx, "stopped"),
                Err(e) => throw(&ctx, e),
            }
        },
    )?;
    let s = st.clone();
    set(ctx, &n, "xrefs", move |ctx: Ctx<'js>, id: usize, a: Value<'js>| -> Result<Vec<Object<'js>>> {
        let p = s.proc(&ctx, id)?;
        let a = address(&ctx, &p, &a)?;
        let found = p.xrefs.for_address(&*p.handle, &p.modules.borrow(), a);
        let refs = match found {
            Ok((_, index)) => index.to(a),
            Err(e) => return throw(&ctx, e),
        };
        refs.into_iter()
            .map(|x| {
                let o = Object::new(ctx.clone())?;
                o.set("address", x.from as f64)?;
                o.set("kind", x.kind.name())?;
                let mut bytes = [0u8; 15];
                let n = read_some(&*p.handle, x.from, &mut bytes);
                let text = zidro_disasm::decode(&bytes[..n], x.from, 1).first().map(|i| i.text()).unwrap_or_default();
                o.set("text", text)?;
                Ok(o)
            })
            .collect()
    })?;
    let s = st.clone();
    set(
        ctx,
        &n,
        "watch",
        move |ctx: Ctx<'js>,
              id: usize,
              a: Value<'js>,
              writes: bool,
              opts: Opt<Object<'js>>|
              -> Result<Vec<Object<'js>>> {
            let p = s.proc(&ctx, id)?;
            let a = address(&ctx, &p, &a)?;
            let opts = opts.0.unwrap_or(Object::new(ctx.clone())?);
            let size = opts.get::<_, Option<u8>>("size")?.unwrap_or(4);
            let ms = opts.get::<_, Option<u64>>("ms")?.unwrap_or(1000);
            let kind = if writes { zidro_core::WatchKind::Write } else { zidro_core::WatchKind::Access };
            let mut watch = match p.handle.watch(a, size, kind) {
                Ok(w) => w,
                Err(e) => return throw(&ctx, e),
            };
            let mut found = zidro_disasm::Accesses::default();
            let end = Instant::now() + Duration::from_millis(ms);
            while Instant::now() < end && !s.control.stopped() {
                std::thread::sleep(Duration::from_millis(10));
                found.add(&*p.handle, watch.take_hits());
                if let Some(e) = watch.error() {
                    return throw(&ctx, e);
                }
            }
            found.add(&*p.handle, watch.take_hits());
            drop(watch);
            if s.control.stopped() {
                return throw(&ctx, "stopped");
            }
            found
                .list
                .iter()
                .map(|x| {
                    let o = Object::new(ctx.clone())?;
                    o.set("address", x.address as f64)?;
                    o.set("count", x.count as f64)?;
                    o.set("text", x.text.clone())?;
                    let regs = Object::new(ctx.clone())?;
                    for (name, v) in x.registers.list() {
                        regs.set(name, v as f64)?;
                    }
                    o.set("registers", regs)?;
                    Ok(o)
                })
                .collect()
        },
    )?;
    set(ctx, &n, "zigilAvailable", || zidro_zigil::AVAILABLE)?;
    let s = st.clone();
    set(
        ctx,
        &n,
        "zigil",
        move |ctx: Ctx<'js>,
              id: usize,
              text: String,
              module: String,
              opts: Opt<Object<'js>>|
              -> Result<Vec<Object<'js>>> {
            let p = s.proc(&ctx, id)?;
            if !zidro_zigil::AVAILABLE {
                return throw(&ctx, "zigil is not built into this Zidro (Windows only, feature \"zigil\")");
            }
            let pattern = match zidro_zigil::Pattern::compile(&text) {
                Ok(p) => p,
                Err(e) => return throw(&ctx, format!("pattern: {e}")),
            };
            let Some(m) = p.modules.borrow().iter().find(|m| m.name.eq_ignore_ascii_case(&module)).cloned() else {
                return throw(&ctx, format!("module {module} is not loaded"));
            };
            let opts = match opts.0 {
                Some(o) => o,
                None => Object::new(ctx.clone())?,
            };
            let limit = opts.get::<_, Option<usize>>("limit")?.unwrap_or(zidro_zigil::DEFAULT_LIMIT);
            // Bound values are addresses or immediates; addresses in the module become RVAs.
            let mut binds = Vec::new();
            if let Some(b) = opts.get::<_, Option<Object<'js>>>("bind")? {
                for key in b.keys::<String>() {
                    let key = key?;
                    let v: Value<'js> = b.get(&key)?;
                    let v = address(&ctx, &p, &v)?;
                    let v = if m.contains(v) { v - m.base } else { v };
                    binds.push((key, v));
                }
            }
            let image = match p.zigil.get(&*p.handle, &m) {
                Ok(i) => i,
                Err(e) => return throw(&ctx, e),
            };
            let binds: Vec<(&str, u64)> = binds.iter().map(|(k, v)| (k.as_str(), *v)).collect();
            let hits = match image.find(&pattern, limit, &binds) {
                Ok(h) => h,
                Err(e) => return throw(&ctx, e),
            };
            hits.into_iter()
                .map(|h| {
                    let o = Object::new(ctx.clone())?;
                    o.set("address", (m.base + h.rva) as f64)?;
                    o.set("end", (m.base + h.end_rva) as f64)?;
                    let caps = Object::new(ctx.clone())?;
                    for (name, c) in h.captures {
                        match c {
                            zidro_zigil::Capture::Address(rva) => caps.set(name, (m.base + rva) as f64)?,
                            zidro_zigil::Capture::Immediate { value, .. } => caps.set(name, value as f64)?,
                            other => caps.set(name, other.to_string())?,
                        }
                    }
                    o.set("captures", caps)?;
                    Ok(o)
                })
                .collect()
        },
    )?;
    let s = st.clone();
    set(ctx, &n, "disasm", move |ctx: Ctx<'js>, id: usize, a: Value<'js>, count: usize| -> Result<Vec<Object<'js>>> {
        let p = s.proc(&ctx, id)?;
        let a = address(&ctx, &p, &a)?;
        let count = count.min(100_000);
        let mut buf = vec![0u8; count * 15];
        let n = read_some(&*p.handle, a, &mut buf);
        if n == 0 && count > 0 {
            return throw(&ctx, format!("cannot read memory at {a:#X}"));
        }
        zidro_disasm::decode(&buf[..n], a, count)
            .into_iter()
            .map(|i| {
                let o = Object::new(ctx.clone())?;
                o.set("address", i.addr as f64)?;
                o.set("length", i.len())?;
                o.set("text", i.text())?;
                o.set("mnemonic", i.mnemonic.as_str())?;
                o.set("operands", i.operands.as_str())?;
                o.set("target", or_null(&ctx, i.target.map(|t| t as f64))?)?;
                o.set("bytes", TypedArray::<u8>::new(ctx.clone(), i.bytes)?)?;
                Ok(o)
            })
            .collect()
    })?;
    let s = st.clone();
    set(ctx, &n, "freeze", move |ctx: Ctx<'js>, id: usize, a: Value<'js>, t: String, v: Value<'js>| -> Result<()> {
        let p = s.proc(&ctx, id)?;
        let a = address(&ctx, &p, &a)?;
        let bytes = encode(&ctx, ty(&ctx, &t)?, &v)?;
        p.frozen.borrow_mut().insert(a, bytes);
        p.sync_freezer();
        Ok(())
    })?;
    let s = st.clone();
    set(
        ctx,
        &n,
        "call",
        move |ctx: Ctx<'js>, id: usize, a: Value<'js>, args: Vec<Value<'js>>, timeout_ms: f64| -> Result<Object<'js>> {
            let p = s.proc(&ctx, id)?;
            let a = address(&ctx, &p, &a)?;
            let mut words = Vec::with_capacity(args.len());
            for v in &args {
                let b = encode(&ctx, ValueType::U64, v)?;
                words.push(u64::from_le_bytes(b[..8].try_into().unwrap()));
            }
            let timeout = std::time::Duration::from_millis(timeout_ms.clamp(1.0, 600_000.0) as u64);
            let r = match zidro_inject::call_function(&*p.handle, a, &words, timeout) {
                Ok(r) => r,
                Err(e) => return throw(&ctx, e),
            };
            let o = Object::new(ctx.clone())?;
            o.set("value", r.rax as f64)?;
            o.set("raw", BigInt::from_u64(ctx.clone(), r.rax)?)?;
            o.set("f32", r.as_f32() as f64)?;
            o.set("f64", r.as_f64())?;
            Ok(o)
        },
    )?;
    let s = st.clone();
    set(ctx, &n, "alloc", move |ctx: Ctx<'js>, id: usize, size: f64, exec: bool| -> Result<f64> {
        let p = s.proc(&ctx, id)?;
        let prot = Protection { read: true, write: true, execute: exec };
        match p.handle.alloc(size.max(1.0) as usize, prot) {
            Ok(a) => Ok(a as f64),
            Err(e) => throw(&ctx, e),
        }
    })?;
    let s = st.clone();
    set(ctx, &n, "free", move |ctx: Ctx<'js>, id: usize, a: Value<'js>| -> Result<()> {
        let p = s.proc(&ctx, id)?;
        let a = address(&ctx, &p, &a)?;
        match p.handle.free(a, 0) {
            Ok(()) => Ok(()),
            Err(e) => throw(&ctx, e),
        }
    })?;
    let s = st.clone();
    set(ctx, &n, "speedhack", move |ctx: Ctx<'js>, id: usize, speed: Opt<f64>| -> Result<Value<'js>> {
        let p = s.proc(&ctx, id)?;
        let status = match speed.0 {
            Some(v) => zidro_inject::speed::set(&*p.handle, v).map(Some),
            None => zidro_inject::speed::status(&*p.handle),
        };
        match status {
            Ok(Some(st)) => {
                let o = Object::new(ctx.clone())?;
                o.set("speed", st.speed)?;
                o.set("cave", st.cave as f64)?;
                o.set("hooked", st.hooked)?;
                Ok(o.into_value())
            }
            Ok(None) => Ok(Value::new_null(ctx.clone())),
            Err(e) => throw(&ctx, e),
        }
    })?;
    let s = st.clone();
    set(ctx, &n, "speedhackRemove", move |ctx: Ctx<'js>, id: usize| -> Result<usize> {
        let p = s.proc(&ctx, id)?;
        match zidro_inject::speed::remove(&*p.handle) {
            Ok(n) => Ok(n),
            Err(e) => throw(&ctx, e),
        }
    })?;
    let s = st.clone();
    set(ctx, &n, "unfreeze", move |ctx: Ctx<'js>, id: usize, a: Opt<Value<'js>>| -> Result<()> {
        let p = s.proc(&ctx, id)?;
        match a.0 {
            Some(a) => {
                let a = address(&ctx, &p, &a)?;
                p.frozen.borrow_mut().remove(&a);
            }
            None => p.frozen.borrow_mut().clear(),
        }
        p.sync_freezer();
        Ok(())
    })?;

    install_overlay(ctx, &n, &st)?;
    ctx.globals().set("__zidro", n)?;
    Ok(st)
}

impl State {
    /// Lets go of the JS values the state holds; call before the runtime goes.
    pub(crate) fn release(&self) {
        self.frame.borrow_mut().take();
    }

    /// Runs one frame of a script that uses modules or the overlay: calls the
    /// prelude's frame function and publishes what it drew. False if the
    /// script doesn't use them.
    pub(crate) fn frame<'js>(&self, ctx: &Ctx<'js>, dt: f64) -> Result<bool> {
        let f = match &*self.frame.borrow() {
            Some(f) => f.clone().restore(ctx)?,
            None => return Ok(false),
        };
        f.call::<_, ()>((dt,))?;
        while ctx.execute_pending_job() {}
        self.link.publish_frame(Frame { shapes: self.shapes.take() });
        Ok(true)
    }
}

fn rgba(color: f64) -> [u8; 4] {
    (color as u32).to_be_bytes()
}

fn point(v: &[f64], i: usize) -> [f32; 2] {
    [v.get(i).copied().unwrap_or(0.0) as f32, v.get(i + 1).copied().unwrap_or(0.0) as f32]
}

/// Natives behind `zidro.module`, `overlay` and `input`.
fn install_overlay<'js>(ctx: &Ctx<'js>, n: &Object<'js>, st: &Rc<State>) -> Result<()> {
    let s = st.clone();
    set(ctx, n, "startFrames", move |ctx: Ctx<'js>, f: Function<'js>| -> Result<()> {
        *s.frame.borrow_mut() = Some(Persistent::save(&ctx, f));
        s.link.activate();
        Ok(())
    })?;
    let s = st.clone();
    set(ctx, n, "setFps", move |fps: f64| s.fps.set(fps.clamp(1.0, 500.0)))?;
    let s = st.clone();
    set(ctx, n, "publishModules", move |ctx: Ctx<'js>, json: String| -> Result<()> {
        match serde_json::from_str::<Modules>(&json) {
            Ok(m) => {
                s.link.publish_modules(m);
                Ok(())
            }
            Err(e) => throw(&ctx, format!("internal error, bad module snapshot: {e}")),
        }
    })?;
    let s = st.clone();
    set(ctx, n, "takeCommands", move |ctx: Ctx<'js>| -> Result<Vec<Object<'js>>> {
        let mut out = Vec::new();
        for c in s.link.take_commands() {
            let o = Object::new(ctx.clone())?;
            match c {
                Command::Enable { module, enabled } => {
                    o.set("type", "enable")?;
                    o.set("module", module)?;
                    o.set("value", enabled)?;
                }
                Command::Set { module, key, value } => {
                    o.set("type", "set")?;
                    o.set("module", module)?;
                    o.set("key", key)?;
                    use crate::overlay::Value as V;
                    match value {
                        V::Bool(b) => o.set("value", b)?,
                        V::Number(x) => o.set("value", x)?,
                        V::Range(a, b) => o.set("value", vec![a, b])?,
                        V::Text(t) => o.set("value", t)?,
                        V::Color(c) => o.set("value", crate::overlay::format_color(c))?,
                        V::Key(k) => o.set("value", or_null(&ctx, k)?)?,
                    }
                }
                Command::Press { module, key } => {
                    o.set("type", "press")?;
                    o.set("module", module)?;
                    o.set("key", key)?;
                }
                Command::Bind { module, key } => {
                    o.set("type", "bind")?;
                    o.set("module", module)?;
                    o.set("value", or_null(&ctx, key)?)?;
                }
            }
            out.push(o);
        }
        Ok(out)
    })?;
    let s = st.clone();
    set(ctx, n, "input", move |ctx: Ctx<'js>| -> Result<Object<'js>> {
        let i = s.link.input();
        let o = Object::new(ctx.clone())?;
        o.set("down", i.down.into_iter().collect::<Vec<_>>())?;
        match i.mouse {
            Some([x, y]) => {
                let m = Object::new(ctx.clone())?;
                m.set("x", x)?;
                m.set("y", y)?;
                o.set("mouse", m)?;
            }
            None => o.set("mouse", Value::new_null(ctx.clone()))?,
        }
        o.set("width", i.size[0])?;
        o.set("height", i.size[1])?;
        o.set("menuOpen", i.menu_open)?;
        o.set("capturing", i.capturing)?;
        Ok(o)
    })?;
    // One native for all shapes; the prelude checks the arguments.
    let s = st.clone();
    set(ctx, n, "draw", move |kind: u32, v: Vec<f64>, color: f64, text: Opt<String>| {
        let at = |i: usize| v.get(i).copied().unwrap_or(0.0) as f32;
        let flag = |i: usize| at(i) != 0.0;
        let color = rgba(color);
        let shape = match kind {
            0 => Shape::Line { from: point(&v, 0), to: point(&v, 2), color, thickness: at(4) },
            1 => Shape::Rect {
                min: point(&v, 0),
                max: [at(0) + at(2), at(1) + at(3)],
                color,
                thickness: at(4),
                rounding: at(5),
                filled: flag(6),
            },
            2 => Shape::Circle { center: point(&v, 0), radius: at(2), color, thickness: at(3), filled: flag(4) },
            3 => Shape::Text {
                pos: point(&v, 0),
                text: text.0.unwrap_or_default(),
                color,
                size: at(2),
                align: match at(3) as i32 {
                    1 => Align::Center,
                    2 => Align::Right,
                    _ => Align::Left,
                },
                outline: flag(4),
                mono: flag(5),
            },
            _ => Shape::Poly {
                points: (3..v.len().saturating_sub(1)).step_by(2).map(|i| point(&v, i)).collect(),
                color,
                thickness: at(0),
                closed: flag(1),
                filled: flag(2),
            },
        };
        s.shapes.borrow_mut().push(shape);
    })?;
    Ok(())
}

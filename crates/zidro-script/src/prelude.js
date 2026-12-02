// The script API, on top of the native functions in api.rs.
"use strict";
(() => {
  const n = globalThis.__zidro;
  delete globalThis.__zidro;

  const show = (v) => {
    if (typeof v === "string") return v;
    if (typeof v === "bigint") return v.toString() + "n";
    if (v instanceof Uint8Array) return Array.from(v, (b) => b.toString(16).toUpperCase().padStart(2, "0")).join(" ");
    if (v instanceof Error) return v.stack ? `${v}\n${v.stack}` : String(v);
    if (typeof v === "object" && v !== null) {
      try {
        return JSON.stringify(v, (_, x) => (typeof x === "bigint" ? x.toString() + "n" : x), 2);
      } catch {
        return String(v);
      }
    }
    return String(v);
  };
  const say = (level) => (...args) => n.log(level, args.map(show).join(" "));
  globalThis.console = { log: say(0), info: say(0), debug: say(0), warn: say(1), error: say(2) };

  globalThis.hex = (v, width = 0) => {
    const s = (typeof v === "bigint" ? v : BigInt(Math.trunc(Number(v)))).toString(16).toUpperCase();
    return s.startsWith("-") ? "-" + s.slice(1).padStart(width, "0") : s.padStart(width, "0");
  };
  globalThis.sleep = (ms) => n.sleep(ms);

  const types = ["i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "f32", "f64", "ptr"];
  const method = (t) => (t === "ptr" ? "Ptr" : t[0].toUpperCase() + t.slice(1));

  class Process {
    #id;
    constructor(info) {
      this.#id = info.id;
      this.pid = info.pid;
      this.name = info.name;
      this.path = info.path;
    }
    modules() { return n.modules(this.#id); }
    module(name) {
      const lower = String(name).toLowerCase();
      return this.modules().find((m) => m.name.toLowerCase() === lower) ?? null;
    }
    regions() { return n.regions(this.#id); }
    refresh() { n.refresh(this.#id); }
    resolve(address) { return n.resolve(this.#id, address); }
    symbol(address) { return n.label(this.#id, address); }
    read(address, length) { return n.read(this.#id, address, length); }
    write(address, bytes) { return n.write(this.#id, address, bytes); }
    readValue(address, type) { return n.readValue(this.#id, address, type); }
    writeValue(address, type, value) { n.writeValue(this.#id, address, type, value); }
    readString(address, { maxLength = 256, encoding = "utf8" } = {}) {
      return n.readString(this.#id, address, maxLength, encoding);
    }
    writeString(address, text, { encoding = "utf8", terminate = true } = {}) {
      return n.writeString(this.#id, address, String(text), encoding, terminate);
    }
    scanValue(type, value, options = {}) { return n.scanValue(this.#id, type, value, options); }
    scanPattern(pattern, options = {}) {
      const opts = typeof options === "string" ? { module: options } : options;
      return n.scanPattern(this.#id, String(pattern), opts);
    }
    scanString(text, options = {}) {
      const opts = typeof options === "string" ? { module: options } : { ...options };
      opts.encoding = opts.encoding ?? "utf8";
      return n.scanPattern(this.#id, String(text), opts);
    }
    xrefs(address) { return n.xrefs(this.#id, address); }
    whatWrites(address, options = {}) { return n.watch(this.#id, address, true, options); }
    whatAccesses(address, options = {}) { return n.watch(this.#id, address, false, options); }
    zigil(pattern, module, options = {}) {
      return n.zigil(this.#id, String(pattern), String(module), options);
    }
    disasm(address, count = 10) { return n.disasm(this.#id, address, count); }
    freeze(address, type, value) { n.freeze(this.#id, address, type, value); }
    call(address, args = [], options = {}) {
      const words = args.map((a) => {
        if (a !== null && typeof a === "object" && !(a instanceof Uint8Array)) {
          const v = new DataView(new ArrayBuffer(8));
          if ("f32" in a) { v.setFloat32(0, Number(a.f32), true); return BigInt(v.getUint32(0, true)); }
          if ("f64" in a) { v.setFloat64(0, Number(a.f64), true); return v.getBigUint64(0, true); }
          throw new TypeError("call: an object argument must be {f32: x} or {f64: x}");
        }
        if (typeof a === "boolean") return a ? 1n : 0n;
        if (typeof a === "string") return BigInt(this.resolve(a));
        if (typeof a === "number" && !Number.isInteger(a)) {
          throw new TypeError("call: pass floats as {f32: x} or {f64: x}");
        }
        return BigInt.asUintN(64, BigInt(a));
      });
      return n.call(this.#id, address, words, options.timeout ?? 5000);
    }
    alloc(size, options = {}) { return n.alloc(this.#id, size, options.executable ?? false); }
    free(address) { n.free(this.#id, address); }
    speedhack(speed) { return speed === undefined ? n.speedhack(this.#id) : n.speedhack(this.#id, Number(speed)); }
    removeSpeedhack() { return n.speedhackRemove(this.#id); }
    unfreeze(address) { address === undefined ? n.unfreeze(this.#id) : n.unfreeze(this.#id, address); }
    toString() { return `${this.name} (${this.pid})`; }
  }
  for (const t of types) {
    Process.prototype["read" + method(t)] = function (address) { return this.readValue(address, t); };
    Process.prototype["write" + method(t)] = function (address, value) { this.writeValue(address, t, value); };
  }

  // ---- Modules, overlay and input ----

  /** "#rgb", "#rgba", "#rrggbb", "#rrggbbaa", [r, g, b, a?] or {r, g, b, a?} to [r, g, b, a]. */
  const toRgba = (c, fallback = [255, 255, 255, 255]) => {
    if (c === undefined || c === null) return fallback;
    if (typeof c === "string") {
      const h = c.startsWith("#") ? c.slice(1) : c;
      if (/^[0-9a-f]+$/i.test(h)) {
        if (h.length === 3 || h.length === 4) {
          const v = [...h].map((d) => parseInt(d, 16) * 17);
          return v.length === 3 ? v.concat(255) : v;
        }
        if (h.length === 6 || h.length === 8) {
          const v = [0, 2, 4, 6].filter((i) => i < h.length).map((i) => parseInt(h.slice(i, i + 2), 16));
          return v.length === 3 ? v.concat(255) : v;
        }
      }
      throw new TypeError(`bad color "${c}"; use "#rgb", "#rrggbb" or "#rrggbbaa"`);
    }
    if (Array.isArray(c)) return [c[0], c[1], c[2], c[3] ?? 255].map((x) => Math.max(0, Math.min(255, Math.round(x))));
    if (typeof c === "object") return toRgba([c.r, c.g, c.b, c.a ?? 255]);
    throw new TypeError("a color is \"#rrggbb\", \"#rrggbbaa\" or [r, g, b, a]");
  };
  const hexColor = (c) => {
    const v = toRgba(c);
    const s = (v[3] === 255 ? v.slice(0, 3) : v).map((x) => x.toString(16).toUpperCase().padStart(2, "0")).join("");
    return "#" + s;
  };
  const pack = (c) => {
    const v = toRgba(c);
    return ((v[0] << 24) | (v[1] << 16) | (v[2] << 8) | v[3]) >>> 0;
  };
  const num = (x, name) => {
    const v = Number(x);
    if (!Number.isFinite(v)) throw new TypeError(`${name} must be a number`);
    return v;
  };

  let started = false;
  const start = () => {
    if (!started) {
      started = true;
      n.startFrames(frame);
    }
  };

  // Input as of this frame; `pressed` holds keys that went down since the last one.
  let input = { down: [], mouse: null, width: 0, height: 0, menuOpen: false, capturing: false };
  let down = new Set();
  let pressed = new Set();
  const keyName = (k) => String(k).toLowerCase();

  globalThis.input = Object.freeze({
    isDown: (key) => down.has(keyName(key)),
    wasPressed: (key) => pressed.has(keyName(key)),
    get mouse() { return input.mouse; },
    get menuOpen() { return input.menuOpen; },
  });

  const renderers = [];
  let defaultGui = true;
  const ALIGN = { left: 0, center: 1, right: 2 };

  const overlay = {
    get width() { return input.width; },
    get height() { return input.height; },
    get defaultGui() { return defaultGui; },
    set defaultGui(v) { defaultGui = !!v; dirty = true; start(); },
    set fps(v) { n.setFps(num(v, "fps")); },
    onRender(fn) {
      if (typeof fn !== "function") throw new TypeError("overlay.onRender expects a function");
      renderers.push(fn);
      start();
    },
    drawLine(x1, y1, x2, y2, color = "#ffffff", thickness = 1) {
      n.draw(0, [num(x1, "x1"), num(y1, "y1"), num(x2, "x2"), num(y2, "y2"), num(thickness, "thickness")], pack(color));
    },
    drawRect(x, y, w, h, color = "#ffffff", thickness = 1, rounding = 0) {
      n.draw(1, [num(x, "x"), num(y, "y"), num(w, "w"), num(h, "h"), num(thickness, "thickness"), num(rounding, "rounding"), 0], pack(color));
    },
    fillRect(x, y, w, h, color = "#ffffff", rounding = 0) {
      n.draw(1, [num(x, "x"), num(y, "y"), num(w, "w"), num(h, "h"), 0, num(rounding, "rounding"), 1], pack(color));
    },
    drawCircle(x, y, radius, color = "#ffffff", thickness = 1) {
      n.draw(2, [num(x, "x"), num(y, "y"), num(radius, "radius"), num(thickness, "thickness"), 0], pack(color));
    },
    fillCircle(x, y, radius, color = "#ffffff") {
      n.draw(2, [num(x, "x"), num(y, "y"), num(radius, "radius"), 0, 1], pack(color));
    },
    drawText(x, y, text, color = "#ffffff", { size = 14, align = "left", outline = true, mono = false } = {}) {
      const a = ALIGN[align];
      if (a === undefined) throw new TypeError('align is "left", "center" or "right"');
      n.draw(3, [num(x, "x"), num(y, "y"), num(size, "size"), a, outline ? 1 : 0, mono ? 1 : 0], pack(color), show(text));
    },
    drawPolyline(points, color = "#ffffff", thickness = 1, closed = false) {
      n.draw(4, [num(thickness, "thickness"), closed ? 1 : 0, 0, ...flat(points)], pack(color));
    },
    fillPolygon(points, color = "#ffffff") {
      n.draw(4, [0, 1, 1, ...flat(points)], pack(color));
    },
    /**
     * World to overlay pixels with a 4×4 view-projection matrix (16 numbers,
     * row by row, column vectors). `transpose: true` for row-vector matrices
     * (Direct3D style). Null when the point is behind the camera.
     */
    worldToScreen(pos, matrix, { transpose = false } = {}) {
      const [x, y, z] = Array.isArray(pos) ? pos : [pos.x, pos.y, pos.z];
      const m = Array.from(matrix, Number);
      if (m.length !== 16) throw new TypeError("worldToScreen expects 16 matrix values");
      const at = (r, c) => (transpose ? m[c * 4 + r] : m[r * 4 + c]);
      const row = (r) => at(r, 0) * x + at(r, 1) * y + at(r, 2) * z + at(r, 3);
      const w = row(3);
      if (w < 0.001) return null;
      return { x: (input.width / 2) * (1 + row(0) / w), y: (input.height / 2) * (1 - row(1) / w) };
    },
  };
  const flat = (points) => {
    const out = [];
    for (const p of points) {
      if (Array.isArray(p)) out.push(num(p[0], "x"), num(p[1], "y"));
      else out.push(num(p.x, "x"), num(p.y, "y"));
    }
    return out;
  };
  globalThis.overlay = Object.freeze(overlay);

  const modules = [];
  let dirty = false;

  const humanize = (key) => key.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/^./, (c) => c.toUpperCase());
  const TYPES = { toggle: "toggle", checkbox: "toggle", bool: "toggle", slider: "slider", number: "slider",
    range: "range", select: "select", dropdown: "select", color: "color", colour: "color",
    key: "key", keybind: "key", button: "button", text: "text" };

  /** A setting definition with its defaults filled in. */
  const setting = (key, raw) => {
    const spec = typeof raw === "boolean" ? { type: "toggle", default: raw } : { ...raw };
    const type = TYPES[spec.type];
    if (!type) throw new TypeError(`setting "${key}": unknown type "${spec.type}"; use toggle, slider, range, select, color, key, button or text`);
    const s = { key, type, label: spec.label ?? humanize(key), description: spec.description ?? "", visible: spec.visible, onClick: spec.onClick };
    const ints = (...v) => v.every((x) => Number.isInteger(x));
    switch (type) {
      case "toggle":
        s.value = !!spec.default;
        break;
      case "slider":
      case "range": {
        s.min = num(spec.min ?? 0, `${key}.min`);
        s.max = num(spec.max ?? 100, `${key}.max`);
        if (!(s.max > s.min)) throw new RangeError(`setting "${key}": max must be greater than min`);
        const d = spec.default ?? (type === "range" ? [s.min, s.max] : s.min);
        s.step = num(spec.step ?? (ints(s.min, s.max, ...[d].flat()) ? 1 : (s.max - s.min) / 100), `${key}.step`);
        s.unit = spec.unit ?? "";
        s.value = type === "range" ? [num(d[0], key), num(d[1], key)] : num(d, key);
        break;
      }
      case "select":
        if (!Array.isArray(spec.options) || spec.options.length === 0) throw new TypeError(`setting "${key}": select needs options`);
        s.options = spec.options.map(String);
        s.value = String(spec.default ?? s.options[0]);
        if (!s.options.includes(s.value)) throw new RangeError(`setting "${key}": default "${s.value}" is not an option`);
        break;
      case "color":
        s.value = hexColor(spec.default ?? "#ffffff");
        break;
      case "key":
        s.value = spec.default == null ? null : String(spec.default);
        break;
      case "button":
        s.value = undefined;
        break;
      case "text":
        s.value = String(spec.default ?? "");
        break;
    }
    if (s.visible !== undefined && typeof s.visible !== "function" && typeof s.visible !== "string") {
      throw new TypeError(`setting "${key}": visible is a function or the key of a toggle`);
    }
    return s;
  };

  /** A value as a setting accepts it; throws if it doesn't fit. */
  const coerce = (s, v) => {
    const clamp = (x) => Math.min(s.max, Math.max(s.min, num(x, s.key)));
    switch (s.type) {
      case "toggle": return !!v;
      case "slider": return clamp(v);
      case "range": {
        const [a, b] = [clamp(v[0]), clamp(v[1])];
        return a <= b ? [a, b] : [b, a];
      }
      case "select":
        if (!s.options.includes(String(v))) throw new RangeError(`"${v}" is not an option of ${s.key}`);
        return String(v);
      case "color": return hexColor(v);
      case "key": return v == null ? null : String(v);
      case "text": return String(v);
      default: throw new TypeError(`${s.key} is a button and has no value`);
    }
  };

  class ScriptModule {
    #def; #specs; #values = {}; #enabled = false; #key;
    constructor(def) {
      this.#def = def;
      const fixed = (key, value) => Object.defineProperty(this, key, { value, enumerable: true });
      fixed("name", String(def.name));
      fixed("category", String(def.category ?? "Script"));
      fixed("description", String(def.description ?? ""));
      fixed("hidden", !!def.hidden);
      this.#key = def.key == null ? null : String(def.key);
      this.#specs = Object.entries(def.settings ?? {}).map(([k, v]) => setting(k, v));
      const settings = {};
      for (const s of this.#specs) {
        this.#values[s.key] = s.value;
        if (s.type === "button") continue;
        Object.defineProperty(settings, s.key, {
          enumerable: true,
          get: () => this.#values[s.key],
          set: (v) => this.#set(s, v),
        });
      }
      // Scripts may keep their own state on the module (`this.count = 0`).
      fixed("settings", Object.seal(settings));
      if (def.enabled) this.enabled = true;
    }
    get enabled() { return this.#enabled; }
    set enabled(v) {
      v = !!v;
      if (v === this.#enabled) return;
      this.#enabled = v;
      dirty = true;
      this.call(v ? "onEnable" : "onDisable");
    }
    get key() { return this.#key; }
    set key(v) { this.#key = v == null ? null : String(v); dirty = true; }
    toggle() { this.enabled = !this.#enabled; return this.#enabled; }
    #set(s, v) {
      const value = coerce(s, v);
      const old = this.#values[s.key];
      if (JSON.stringify(old) === JSON.stringify(value)) return;
      this.#values[s.key] = value;
      dirty = true;
      this.call("onChange", s.key, value, old);
    }
    /** Calls a handler of the definition; an exception turns the module off. */
    call(name, ...args) {
      const f = this.#def[name];
      if (typeof f !== "function") return;
      try {
        return f.apply(this, args);
      } catch (e) {
        console.error(`${this.name}: ${name} failed: ${show(e)}`);
        if (this.#enabled) {
          this.#enabled = false;
          dirty = true;
          console.warn(`${this.name} was turned off`);
        }
      }
    }
    _apply(c) {
      const spec = this.#specs.find((s) => s.key === c.key);
      if (c.type === "enable") this.enabled = c.value;
      else if (c.type === "bind") this.key = c.value;
      else if (c.type === "press") {
        if (spec?.type === "button" && typeof spec.onClick === "function") {
          try { spec.onClick.call(this, this.settings); } catch (e) { console.error(`${this.name}: ${spec.label} failed: ${show(e)}`); }
        }
      } else if (c.type === "set" && spec) {
        try { this.#set(spec, c.value); } catch (e) { console.warn(show(e)); }
      }
    }
    _visibility() {
      for (const s of this.#specs) {
        const v = s.visible === undefined ? true
          : typeof s.visible === "string" ? !!this.#values[s.visible]
          : (() => { try { return !!s.visible(this.settings); } catch { return true; } })();
        if (v !== s.shown) { s.shown = v; dirty = true; }
      }
    }
    _snapshot() {
      return {
        name: this.name, category: this.category, description: this.description, enabled: this.#enabled,
        key: this.#key, hidden: this.hidden,
        settings: this.#specs.map((s) => {
          const o = { key: s.key, label: s.label, description: s.description, visible: s.shown !== false, type: s.type };
          const v = this.#values[s.key];
          if (s.type === "color") o.value = toRgba(v);
          else if (s.type !== "button") o.value = v;
          for (const k of ["min", "max", "step", "unit", "options"]) if (s[k] !== undefined) o[k] = s[k];
          return o;
        }),
      };
    }
    toString() { return `Module ${this.name}`; }
  }

  const defineModule = (def) => {
    if (!def || typeof def.name !== "string" || def.name === "") throw new TypeError("zidro.module needs a name");
    if (modules.some((m) => m.name === def.name)) throw new Error(`there already is a module "${def.name}"`);
    const m = new ScriptModule(def);
    modules.push(m);
    dirty = true;
    start();
    return m;
  };

  function frame(dt) {
    input = n.input();
    const now = new Set(input.down.map(keyName));
    pressed = new Set([...now].filter((k) => !down.has(k)));
    down = now;
    for (const c of n.takeCommands()) modules[c.module]?._apply(c);
    if (!input.capturing) {
      for (const m of modules) if (m.key && pressed.has(keyName(m.key))) m.toggle();
    }
    for (const m of modules) if (m.enabled) m.call("onTick", dt);
    for (const r of renderers) {
      try { r(overlay, dt); } catch (e) { console.error(`overlay.onRender failed: ${show(e)}`); }
    }
    for (const m of modules) if (m.enabled) m.call("onRender", overlay, m.settings);
    for (const m of modules) m._visibility();
    if (dirty) {
      dirty = false;
      n.publishModules(JSON.stringify({ defaultGui, modules: modules.map((m) => m._snapshot()) }));
    }
  }

  globalThis.zidro = Object.freeze({
    version: "0.1.0",
    processes: () => n.processes(),
    attach: (target) => new Process(n.attach(target)),
    zigil: n.zigilAvailable(),
    module: defineModule,
    modules: () => modules.slice(),
    get current() {
      const c = n.current();
      return c ? new Process(c) : null;
    },
  });

  globalThis.ui = Object.freeze({
    notify: (text) => n.notify(show(text)),
    addAddress: (address, type = "i32", description = "", { freeze } = {}) =>
      n.addAddress(typeof address === "string" ? address : hex(address), type, String(description), freeze),
  });
})();

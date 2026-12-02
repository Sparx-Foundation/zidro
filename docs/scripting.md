# Scripting reference

Zidro scripts are JavaScript, run by QuickJS (ES2023, no browser or Node.js
APIs). Each script runs as a module on its own thread with its own runtime,
and can always be stopped, even inside `while (true) {}`.

- [Getting started](#getting-started)
- [Editor support](#editor-support)
- [Addresses and values](#addresses-and-values)
- [Imports](#imports)
- [Globals](#globals): `zidro`, `ui`, `console`, `hex`, `sleep` (and `overlay`, `input` below)
- [Process](#process)
  - [Modules, regions and symbols](#modules-regions-and-symbols)
  - [Reading and writing](#reading-and-writing)
  - [Scanning](#scanning)
  - [Code](#code): disassembler, xrefs, zigil
  - [Calling functions](#calling-functions)
  - [Speedhack](#speedhack)
  - [Watching an address](#watching-an-address)
  - [Freezing](#freezing)
- [Modules and the overlay](#modules-and-the-overlay)
  - [Modules](#modules)
  - [Settings](#settings)
  - [Drawing](#drawing)
  - [Input](#input)
  - [The overlay window](#the-overlay-window)
- [Errors](#errors)
- [Examples](#examples)

## Getting started

Scripts live in the `scripts` folder next to the Zidro executable, or in the
folder named by the `ZIDRO_SCRIPT_DIR` environment variable. The Scripts tab
lists them, edits them and runs the open one (Run or Ctrl+Enter). Output goes
to the console below the editor.

Scripts also run without the window:

```
zidro run script.js --attach game.exe
```

With `--attach` (a name or a PID), `zidro.current` is that process.

## Editor support

When the Scripts tab opens, Zidro writes two files into the scripts folder:

- `zidro.d.ts`: types and documentation for the whole API, updated on every
  start;
- `jsconfig.json`: tells VS Code (and other editors that use TypeScript's
  language service) to read `zidro.d.ts` for every `.js` file in the folder.
  Zidro only writes it if it isn't there, so your changes stay.

Open the **scripts folder itself** in VS Code ("Open Folder…", or the "Open
scripts folder" button in the Scripts tab, then open it in your editor) and you
get autocomplete, parameter hints and hover docs for `zidro`, `Process` and the
rest. Without `jsconfig.json` VS Code treats each script as a loose file and
ignores `zidro.d.ts`.

For a script somewhere else, copy both files next to it, or put this line at
the top of the script:

```js
/// <reference path="C:/path/to/zidro/scripts/zidro.d.ts" />
```

To also have type errors underlined, set `"checkJs": true` in `jsconfig.json`
or add `// @ts-check` as the first line of a script.

## Addresses and values

Wherever the API takes an address (`Address` in `zidro.d.ts`), it accepts:

| Form | Example |
|---|---|
| a number | `0x7FF6A1B2C040` |
| a BigInt | `0x7FF6A1B2C040n` |
| an address expression | `"game.exe+1A20"`, `"kernel32.dll!CreateFileW"`, `"[game.exe+1F3A20]+38"` |

In an expression, `[x]` reads a pointer at `x`, `module+off` is relative to a
module, `module!name` is a symbol (an export or a symbol from the module file), and numbers are hex. This is
the same syntax as the address list.

Addresses come back as plain numbers. User-space addresses on x64 fit easily
into a JavaScript number (2^53), so arithmetic like `player + 0x38` is fine.

Value types (`ValueType`):

| Type | Size | Read as |
|---|---|---|
| `i8`, `u8` | 1 | number |
| `i16`, `u16` | 2 | number |
| `i32`, `u32` | 4 | number |
| `i64`, `u64` | 8 | **BigInt** |
| `f32`, `f64` | 4, 8 | number |
| `ptr` | 8 | number |

Values to write may be numbers, BigInts or strings (`"1.5"`, `"0x10"`).

## Imports

A script can split its code into several files and `import` them, relative to
its own folder:

```js
// mine-bed.js
import "./mine-bed/esp.js";
import { localPlayer } from "./mine-bed/game.js";
```

Names must start with `./` or `../`; `.js` is added when missing. Every file
runs once, however often it is imported, and all of them share the script's
thread, so a loader that imports ten features still costs one script. Imports
work for scripts run from a file (the Scripts tab, `zidro run`), not for code
sent without a file, such as over MCP.

## Globals

### `zidro`

| Member | Description |
|---|---|
| `zidro.version` | Zidro's version, e.g. `"0.1.0"`. |
| `zidro.current` | The process the Zidro window (or `zidro run --attach`) is attached to, or `null`. |
| `zidro.processes()` | All processes, from every memory adapter: `{ pid, name, path, adapter }[]`. |
| `zidro.attach(target)` | Attaches to a process by name (case-insensitive) or PID and returns a `Process`. Throws if none matches. |
| `zidro.zigil` | Whether zigil is built in, i.e. whether `Process.zigil` works. |
| `zidro.module(definition)` | Registers a module; see [Modules and the overlay](#modules-and-the-overlay). |
| `zidro.modules()` | The modules the script registered. |

```js
const p = zidro.current ?? zidro.attach("game.exe");
```

### `ui`

| Function | Description |
|---|---|
| `ui.notify(text)` | Shows a short notification in the window and a highlighted line in the console. |
| `ui.addAddress(address, type = "i32", description = "", { freeze })` | Adds a row to the address list. A string address is kept as an expression, so `"[game.exe+1F3A20]+38"` follows the pointer later. With `freeze`, the row is frozen at that value. |

### `console`

`console.log`, `info` and `debug` print normally, `warn` in yellow, `error` in
red. Objects are printed as JSON, `Uint8Array`s as hex bytes, BigInts with an
`n`.

### `hex(value, width = 0)`

Upper-case hex digits of a number or BigInt, padded with zeros to `width`:
`hex(255, 4)` is `"00FF"`.

### `sleep(ms)`

Waits. Stopping the script ends the wait.

## Process

`zidro.attach()` and `zidro.current` return a `Process`.

| Property | Description |
|---|---|
| `pid` | Process ID. |
| `name` | Executable name. |
| `path` | Full path of the executable, or `null`. |

### Modules, regions and symbols

| Method | Returns |
|---|---|
| `modules()` | `{ name, base, size, path }[]`, the main executable first. |
| `module(name)` | One module by name (case-insensitive), or `null`. |
| `regions()` | `{ base, size, protection, kind }[]`, where `protection` is like `"rw-"` and `kind` is `"image"`, `"mapped"` or `"private"`. |
| `refresh()` | Reads the module list again, e.g. after the process loaded a library. |
| `resolve(address)` | The address as a number; evaluates expressions. |
| `symbol(address)` | `"module!symbol+off"` or `"module+off"` for an address, or `null`. |

### Reading and writing

| Method | Description |
|---|---|
| `read(address, length)` | Raw bytes as a `Uint8Array`. |
| `write(address, bytes)` | Writes a `Uint8Array` or a number array; returns the bytes written. |
| `readValue(address, type)` | A value of any `ValueType`. |
| `writeValue(address, type, value)` | Writes a value of any `ValueType`. |
| `readI8` … `readF64`, `readPtr` | Shortcuts for `readValue`, one per type. `readI64`/`readU64` return BigInts. |
| `writeI8` … `writeF64`, `writePtr` | Shortcuts for `writeValue`. |
| `readString(address, { maxLength = 256, encoding = "utf8" })` | Text up to the first NUL or `maxLength` characters. `encoding` is `"utf8"` or `"utf16"`. |
| `writeString(address, text, { encoding = "utf8", terminate = true })` | Writes text, NUL-terminated unless `terminate` is false; returns the bytes written. |

```js
const player = p.readPtr("game.exe+1F3A20");
p.writeF32(player + 0x40, 100);
console.log(p.readString(player + 0x80, { encoding: "utf16" }));
```

### Scanning

All scans return addresses (`number[]`), at most `limit` of them (default
100000).

**`scanValue(type, value, options)`** finds a value, like a first scan in the
Scanner tab.

| Option | Default | Description |
|---|---|---|
| `compare` | `"exact"` | `"exact"`, `"notEqual"`, `"bigger"`, `"smaller"`, `"between"` (with `value2`) or `"unknown"` (every slot; `value` is ignored). |
| `value2` | | Upper bound for `"between"`. |
| `align` | size of `type` | Slot alignment: 1, 2, 4 or 8. |
| `writable` | `true` | `true`: only writable memory, `false`: only read-only memory, `null`: both. |
| `executable` | `null` | `true`: only executable memory, `false`: none, `null`: both. |
| `includeImages` | `true` | Whether to scan memory of modules (images). |
| `module` | | Only scan this module. |
| `limit` | 100000 | Most results returned. |

**`scanPattern(pattern, options)`** finds bytes. `??` (or `?`) matches any
byte: `"48 8B 05 ?? ?? ?? ?? 48 85 C0"`. Options: `module`, `writable`,
`executable` (both default `null`, so code is included) and `limit`. A string
instead of options is the module.

**`scanString(text, options)`** finds text. Takes the `scanPattern` options
plus `encoding` (`"utf8"` or `"utf16"`) and `caseSensitive` (default `true`).

```js
const [hit] = p.scanPattern("48 8B 0D ?? ?? ?? ?? BA 01", "game.exe");
const names = p.scanString("Player", { encoding: "utf16", caseSensitive: false });
const hp = p.scanValue("f32", 100, { compare: "between", value2: 101, module: "game.exe" });
```

### Code

**`disasm(address, count = 10)`** disassembles instructions:
`{ address, length, bytes, text, mnemonic, operands, target }[]`, where
`target` is the branch target or rip-relative address, if there is one.

**`xrefs(address)`** lists the instructions that call, jump to or address
`address`: `{ address, kind, text }[]` with `kind` one of `"call"`, `"jump"`,
`"data"` or `"address"`. The module containing `address` is indexed on the
first call, which takes a moment for a large one.

**`zigil(pattern, module, { limit, bind })`** finds a
[zigil](https://github.com/Sparx-Foundation/zigil) instruction pattern in a module.
Variables like `$reg:r64` must match the same thing wherever they are reused;
`<?>` skips instructions. Each match is `{ address, end, captures }`.
`bind` pre-sets variables to an address or immediate, which turns a pattern
into an xref search. Check `zidro.zigil` first: zigil isn't in every build.

The first `zigil` (or `xrefs`) call on a module reads and analyzes the whole
module, which takes seconds for a large game; the search itself is fast. For
the process the window is attached to, that analysis is kept: later calls,
later runs of any script and the Disassembler tab's zigil search all reuse it
until you detach or reload the module list. For other processes, it is kept
for the rest of the script run.

```js
for (const m of p.zigil("mov $reg:r64, [rip+$global]", "game.exe", { limit: 5 }))
  console.log(hex(m.address), m.captures.reg, hex(m.captures.global));
// Every load of one global:
p.zigil("mov ?:r64, [rip+$g]", "game.exe", { bind: { g: "game.exe+1F3A20" } });
```

### Calling functions

**`call(address, args = [], { timeout })`** calls the function at `address`
in the target and returns `{ value, raw, f32, f64 }`: `rax` as a number and as
an exact BigInt, and `xmm0` as a float and a double. Zidro allocates a small
stub in the target and runs it on a new thread, which follows the Windows x64
calling convention and passes up to 8 arguments. Integers, BigInts, booleans
and address expressions are passed as they are; floats as `{ f32: x }` or
`{ f64: x }`. `timeout` is in milliseconds (default 5000); a function that
hasn't returned by then is left running and the call throws.

The function runs outside the game's own threads. Code that depends on its
thread (thread-local state, locks held by the main loop) can crash the game;
prefer small, self-contained functions.

**`alloc(size, { executable })`** allocates read/write (optionally executable)
memory in the target and returns its address, for example to build a structure
a function takes by pointer; **`free(address)`** releases it.

```js
const pid = p.call("kernel32.dll!GetCurrentProcessId").value;
const buf = p.alloc(64);
p.writeString(buf, "hello");
p.call("kernel32.dll!OutputDebugStringA", [buf]);
p.free(buf);
```

### Speedhack

**`speedhack(speed)`** makes the target's clock run at `speed`: 1 is normal, 2
twice as fast, 0.5 half as fast, 0 stops it (up to 100). It returns
`{ speed, cave, hooked }`; without an argument it returns that for the current
state, or `null` if the speedhack was never set. **`removeSpeedhack()`** puts
the time functions back and returns how many imports it restored.

Zidro points the imports of `QueryPerformanceCounter`, `GetTickCount`,
`GetTickCount64` and `timeGetTime` in every loaded module at small hooks that
scale the time from the moment the speed changes, so the game sees no jump.
The window's speedhack (the "Tempo" chip), scripts and the MCP server share the
one in the process. Windows x64 targets only. A module loaded later, or a time
function looked up with `GetProcAddress` before, is only covered the next time
the speed is set. Removing it lets the game see the real time again, which
jumps by however far the fake time ran ahead; setting the speed to 1 doesn't.

```js
p.speedhack(2);          // twice as fast
sleep(10_000);
p.speedhack(1);          // back to normal, without a jump
```

### Watching an address

**`whatWrites(address, { size = 4, ms = 1000 })`** sets a hardware breakpoint
on `address` for `ms` milliseconds and returns each instruction that wrote
there: `{ address, count, text, registers }[]`. `registers` holds rax … r15,
rip and rflags of the latest hit. **`whatAccesses`** does the same for reads
and writes. `size` is 1, 2, 4 or 8, and the address must be aligned to it.

Zidro is attached as a debugger while it watches. This needs a built-in
adapter (Windows or Linux), not a plugin.

```js
for (const a of p.whatWrites(player + 0x38, { ms: 3000 }))
  console.log(a.count, hex(a.address), a.text);
```

### Freezing

| Method | Description |
|---|---|
| `freeze(address, type, value)` | Keeps writing `value` to `address` while the script runs. |
| `unfreeze(address?)` | Stops freezing `address`, or everything without an argument. |

To keep a value frozen after the script ends, add it to the address list
instead: `ui.addAddress(addr, "i32", "Ammo", { freeze: 999 })`.

## Modules and the overlay

A script can register **modules**: features with settings that the user turns
on and off, like "Crosshair" or "Boxes". Modules draw into the **overlay**, a
transparent window over the target process. Zidro shows the modules in its own
menu, so a script only describes its settings and draws.

A script that registers a module (or an `overlay.onRender` handler) does not
end after its last line: it keeps running, one frame at a time (60 per second
by default), until you stop it. Each frame, Zidro applies changes from the
menu, then calls `onTick` and `onRender` of every module that is on.

[`modules.js`](../crates/zidro-app/assets/modules.js) is a complete example;
Zidro puts it into an empty scripts folder.

![The module menu over the overlay](screenshots/modules/menu.png)

### Modules

```js
const boxes = zidro.module({
  name: "Boxes",
  category: "Visuals",          // groups modules in the menu
  description: "Boxes around players.",
  key: "F7",                    // turns it on and off; the user can rebind it
  enabled: false,               // on from the start?
  settings: {
    color: { type: "color", default: "#5fd38d" },
    maxDistance: { type: "slider", min: 0, max: 500, default: 150, unit: "m" },
    names: true,                // shorthand for a toggle
  },
  onEnable() { console.log("on"); },
  onDisable() { console.log("off"); },
  onTick(dt) { /* read memory, update state; dt in seconds */ },
  onRender(o, s) {
    for (const p of players) o.drawRect(p.x, p.y, p.w, p.h, s.color, 1.5);
  },
  onChange(key, value, old) { /* a setting changed */ },
});
```

| Member | Description |
|---|---|
| `name`, `category`, `description`, `hidden` | As defined; read only. `hidden: true` leaves the module out of the menu. |
| `enabled` | On or off. Assigning calls `onEnable` or `onDisable`. |
| `key` | The toggle key, or `null`. |
| `settings` | The current setting values. Assigning one (`boxes.settings.names = false`) updates the menu; numbers are clamped to their range. |
| `toggle()` | Flips `enabled` and returns the new state. |

Handlers run with `this` set to the module, which can hold the script's own
state (`this.count = 0`). An exception in a handler is printed to the console
and turns that module off; the others keep running. `zidro.modules()` lists
the script's modules.

### Settings

| `type` | Value | Options |
|---|---|---|
| `"toggle"` | `true` / `false` | `default` |
| `"slider"` | number | `min` (0), `max` (100), `step` (1 for whole numbers, else a hundredth of the range), `unit`, `default` (`min`) |
| `"range"` | `[low, high]` | like `"slider"`; `default` is `[min, max]` |
| `"select"` | one of `options` | `options` (required), `default` (the first) |
| `"color"` | `"#RRGGBB"` or `"#RRGGBBAA"` | `default` (`"#FFFFFF"`) |
| `"key"` | key name or `null` | `default` (`null`) |
| `"text"` | string | `default` (`""`) |
| `"button"` | none | `onClick(settings)` |

Every setting also takes `label` (defaults to the key: `maxDistance` shows as
"Max Distance"), `description` (shown on hover) and `visible`: the key of a
toggle, or a function of the settings, that decides whether the setting shows.

```js
style: { type: "select", options: ["Cross", "Dot"] },
gap: { type: "slider", min: 0, max: 20, visible: (s) => s.style === "Cross" },
```

### Drawing

`onRender(overlay, settings)` gets the overlay; it is also the global
`overlay`. Coordinates are pixels from the top left of the overlay. Colors are
`"#rgb"`, `"#rgba"`, `"#rrggbb"`, `"#rrggbbaa"`, `[r, g, b, a]` (0–255) or
`{ r, g, b, a }`, white by default.

| Function | Draws |
|---|---|
| `drawLine(x1, y1, x2, y2, color, thickness = 1)` | a line |
| `drawRect(x, y, w, h, color, thickness = 1, rounding = 0)` | a rectangle's outline |
| `fillRect(x, y, w, h, color, rounding = 0)` | a filled rectangle |
| `drawCircle(x, y, radius, color, thickness = 1)` | a circle's outline |
| `fillCircle(x, y, radius, color)` | a filled circle |
| `drawText(x, y, text, color, { size = 14, align = "left", outline = true, mono = false })` | text with its top at `y` |
| `drawPolyline(points, color, thickness = 1, closed = false)` | connected lines; points are `[x, y]` or `{ x, y }` |
| `fillPolygon(points, color)` | a filled convex polygon |

| Member | Description |
|---|---|
| `overlay.width`, `overlay.height` | Size of the overlay in pixels. |
| `overlay.worldToScreen(pos, matrix, { transpose })` | A world position (`[x, y, z]` or `{ x, y, z }`) to overlay pixels, through a 4×4 view-projection matrix of 16 numbers, row by row. `transpose: true` for row-vector (Direct3D style) matrices. `null` behind the camera. |
| `overlay.onRender(fn)` | Calls `fn(overlay, dt)` every frame, independent of modules. |
| `overlay.fps` | Frames per second (default 60). |
| `overlay.defaultGui` | `false` hides Zidro's menu and list of active modules, for scripts that draw their own. |

```js
const m = p.read("game.exe+1A2B3C0", 64); // a view matrix in the game
const matrix = Array.from(new Float32Array(m.buffer));
const at = overlay.worldToScreen([x, y, z], matrix);
if (at) overlay.drawText(at.x, at.y, "here", "#ff0", { align: "center" });
```

### Input

| Member | Description |
|---|---|
| `input.isDown(key)` | Whether a key or mouse button is held. |
| `input.wasPressed(key)` | Whether it went down since the last frame. |
| `input.mouse` | `{ x, y }` in overlay pixels, or `null`. |
| `input.menuOpen` | Whether Zidro's module menu is open. |

Keys are named `"A"`–`"Z"`, `"0"`–`"9"`, `"F1"`–`"F12"`, `"Insert"`,
`"Delete"`, `"Home"`, `"End"`, `"PageUp"`, `"PageDown"`, `"Up"`, `"Down"`,
`"Left"`, `"Right"`, `"Space"`, `"Enter"`, `"Escape"`, `"Tab"`,
`"Backspace"`, `"Shift"`, `"Ctrl"`, `"Alt"` (and `"LShift"`, `"RCtrl"` …),
`"CapsLock"`, `"Numpad0"`–`"Numpad9"` and `"Mouse1"`–`"Mouse5"`.

### The overlay window

The overlay appears while a script with modules or `overlay.onRender` runs.
On Windows it covers the window of the process the script attached to
(`zidro.current` or `zidro.attach`), follows it, and only shows while that
window has the focus; keys are read system-wide, so toggle keys work in the
game. Elsewhere it covers the screen, and keys only count while a Zidro window
has the focus.

**Insert** opens the module menu: modules by category on the left, the
settings of the chosen one on the right. While it is open the overlay takes
the mouse; Insert or Escape closes it. On Windows the game keeps the focus
the whole time, so fullscreen games don't minimize or go black; the menu then
has no search field, and `"text"` settings can't be typed into. Games that
capture the mouse need their own menu open (often Escape) to free it.
To bind a key, click the key box and press the key; Escape removes the
binding. Modules that are on are listed in the top right corner.

## Errors

API calls throw an `Error` when something fails: an address that can't be read,
an expression that doesn't resolve, an unknown module. An uncaught error ends
the script and shows the message and the line in the console. Catch it to keep
going:

```js
try {
  p.writeI32("game.exe+DEAD", 1);
} catch (e) {
  console.warn("skipped:", e.message);
}
```

## Examples

Infinite health by following a pointer chain every 100 ms:

```js
const p = zidro.current ?? zidro.attach("game.exe");
while (true) {
  try {
    p.writeI32("[[game.exe+1F3A20]+10]+38", 100);
  } catch {
    // Not in a level yet: the pointer chain doesn't resolve.
  }
  sleep(100);
}
```

Narrowing down a value like the Scanner tab does:

```js
const p = zidro.current;
let hits = p.scanValue("i32", 100);
ui.notify("Take some damage, then wait.");
sleep(5000);
hits = hits.filter((a) => p.readI32(a) < 100);
for (const a of hits.slice(0, 10)) ui.addAddress(a, "i32", "Health?");
```

The type definitions in [`crates/zidro-script/zidro.d.ts`](../crates/zidro-script/zidro.d.ts)
are the exact reference; this page explains them.

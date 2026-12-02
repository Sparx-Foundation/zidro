# Zidro

A memory tool in the spirit of Cheat Engine, written in Rust: a fast memory
scanner, a disassembler and JavaScript scripting, behind a simple, modern UI.

**Status:** early development, milestones M0 to M8 done: Windows, Linux and
macOS adapters, "find out what writes to this address", pointer scanning, a
structure dissector, text search and cross references, byte patterns,
signatures, zigil instruction patterns, JavaScript scripting, the
disassembler, memory adapter plugins, the value scanner, the address list and
the memory view.

## Building

Zidro runs on Windows x64, Linux x64 and macOS (Apple silicon and Intel). On Windows, zigil and Zydis come in as git
submodules and are compiled as part of the build, which needs a C++20 compiler
(MSVC, or MinGW-w64 g++ 13 with the posix thread model):

```
git clone --recursive https://github.com/Sparx-Foundation/zidro
cargo build --release
target\release\zidro.exe
```

In an existing clone, `git submodule update --init --recursive` fetches them.
`cargo build --release --no-default-features` builds without zigil.

The UI follows the system language (English or German). `ZIDRO_LANG=en` or
`ZIDRO_LANG=de` overrides it, and it can be switched in the settings.

On Linux, `cargo build --release` builds without zigil (it is Windows-only)
and needs the GTK 3 development files for file dialogs (`libgtk-3-dev` on
Debian and Ubuntu). The built-in Linux adapter reads memory with
`process_vm_readv` and writes through `/proc/<pid>/mem`. Both need ptrace
rights over the target: run Zidro as the same user with
`kernel.yama.ptrace_scope` at 0, or as root.

On macOS, `cargo build --release` builds without zigil as well. The built-in
adapter uses `task_for_pid`, which needs root (`sudo target/release/zidro`) or
a binary signed with the `com.apple.security.cs.debugger` entitlement. Apps
protected by System Integrity Protection or the hardened runtime can't be
opened either way. The macOS adapter is new and has only been compile-checked
so far.

The Windows build also runs under Wine, which is
handy for development on Linux. Wine ignores page protection in
`ReadProcessMemory`, so skip `short_read_at_region_end` there:

```
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine \
  cargo test -p zidro-adapter-winapi --target x86_64-pc-windows-gnu -- --skip short_read
```

## Scanner

Besides numbers (1, 2, 4 and 8 byte integers, floats and doubles), the type
list offers:

- **All types**: one number, tried as every type at once. Each result shows
  the type it was found as.
- **Text** in UTF-8 or UTF-16, with or without case.
- **Byte array**: hex bytes with `??` for any byte, like `48 8B ?? 05`.
- **Binary**: bits with `?` for any bit, the lowest bit last, like `1?01`.
- **Grouped**: several values next to each other, like
  `i32:100 f32:1.5 skip:4 u8:*` (`skip:n` leaves out n bytes, `*` is any value).
- **Custom types** for numbers a game stores transformed: byte order
  swapped, xor-ed with a key, or scaled (`value = (stored xor key) × scale +
  offset`). Make one with "New custom type …" in the type list; they are
  saved with the settings.

Text, byte arrays, bits and groups compare exactly, or by changed/unchanged
in a next scan.

Comparisons: exact, not equal, bigger, smaller, between, unknown (first scan
only), and in next scans changed, unchanged, increased, decreased, increased
by and decreased by. The last six compare with the previous scan unless
"Compare with" says otherwise: the first scan, or results kept earlier with
"Keep" in the history. "Undo" goes back one scan. For decimal numbers,
"Rounding" decides what matches `87.5`: rounded (87.45 to 87.55), generous
(87.4 to 87.6) or cut off (87.5 up to below 87.6).

## Addresses

Wherever an address is typed (go to, address list), these work:

- `7FF6A1B20000` or `0x7ff6a1b20000`: a plain address (always hex)
- `game.exe+1A20`: module base plus offset
- `kernel32.dll!CreateFileW`: a symbol (export, symbol from the module file, or your own label)
- `[game.exe+1F3A20]+38`: brackets read a pointer

### Symbols

Besides the exports in memory, Zidro reads the symbols of each module's file:
the symbol tables of ELF (Linux) and Mach-O (macOS) files, and for Windows
modules the matching PDB. A PDB is found next to the module, at the path the
module names, in the `symbols` folder of Zidro's config folder, or in the local
folders of `_NT_SYMBOL_PATH` (plain or laid out as a symbol store, like
`srv*C:\symbols*https://…`). Zidro doesn't download PDBs. Files are read in
the background after attaching; the symbol list fills in when they're done.

In the disassembler, right-click an instruction for "Set label …" (`N`) or
"Comment …" (`;`). A label names the address everywhere and works as
`game.exe!update_health`; a comment shows next to the instruction. Both are
saved in `labels.json` in the config folder, as module and offset, so they
still fit after a restart. An empty text removes them.

## Address list

Entries can sit in groups ("New group", or select rows and press Ctrl+G).
A group can have an address of its own. Entries in it may then use relative
addresses like `+38`, which count from the group's address, so one pointer
path covers a whole structure. Ticking a group's box freezes everything in it.
Click the arrow to fold a group.

The type picker also offers text (UTF-8 or UTF-16), byte arrays and saved
custom types. "Change length …" in the context menu sets how long a text or
byte array is. Integers can be shown and typed in hex.

"Hotkeys …" binds keys to an entry: freeze on/off, freeze, stop freezing,
set to a value, or increase/decrease by an amount. Combinations like
Ctrl+F1 work. On Windows hotkeys also work while the game has the focus.
Groups, hotkeys and types are saved in the `.zidro` file.

## Finding things

The Memory tab's Find panel searches all memory for text (UTF-8 or UTF-16,
ignoring the case of ASCII letters unless asked not to) or for bytes with
`??` wildcards. Clicking a hit shows it in the hex view.

In the disassembler, References lists the instructions that call, jump to or
address the selected instruction, or its target: `mov rcx, [rip+…]` leads to
every other instruction that uses the same global. The first lookup indexes the
module's code with one linear sweep; later ones are instant.

Right-click an instruction to add its address, or the address it reads, writes
or jumps to, to the address list as `module+offset` (for example
`game.exe+EF3F020`), which stays valid when the module loads elsewhere. The
value type follows the instruction: `ucomiss xmm2, [rip+…]` adds a float,
`cmp byte ptr […], 0` a byte. The same buttons are in the inspector on the right.

### Breakpoints

Press F2 on an instruction, or click left of its address, to set a breakpoint.
The first four use the CPU's debug registers (hardware breakpoints, the code
stays untouched); any number after that are software breakpoints (an `int3`
patched into the code, hidden from the listing). The breakpoint section in the
inspector switches a breakpoint between the two and takes a condition such as
`rcx == 1F && dword[rbx+10] < #50` (numbers are hex, `#` marks decimal); a hit
only counts when it holds.

Zidro counts how often each breakpoint runs and keeps the registers of the
latest hit. With "Pause on hit" the process stops at the breakpoint. The
debugger panel below the listing then shows the registers (edit a value or
flip a flag to change it), the stack, a call stack and the threads. F9
resumes, F7 steps into the next instruction, F8 steps over a call and
Shift+F8 runs to the return. On Linux only the thread that hit stops. Like the
watches below, breakpoints attach Zidro as a debugger, so they can't run while
"Find out what writes" is open, and removing the last one (or closing Zidro)
detaches again.

### Pointer scan

A heap address changes every run. Right-click an entry in the address list and
choose "Find pointers to this address" to search for paths like
`[[game.exe+1F3A20]+38]+10` that start in a module and lead to it.
Double-click a path to add it to the address list.

Options narrow the search before it runs:

- **Depth** and **max. offset** limit how many pointers a path reads and how
  far each offset reaches.
- **Negative offset** also finds pointers that point past the address they
  lead to, as `[game.exe+10]-8`.
- **Ends with** keeps only paths whose last offsets match, nearest the target
  last; `*` takes any offset: `* 38 10`.
- **Only modules** keeps paths that start in the modules listed, and
  **max. paths** stops the scan after that many.

After a restart, narrow the paths down: keep the ones that lead to the
value's new address, or the ones whose value is what the game shows now
(floats match to the digits typed). **Undo** goes back a step. A text filter
and a sort order (as found, shortest first, by module) help with long lists,
and **Save …** and **Open …** keep paths in a `.zptr` file across sessions.

**Save pointer map …** stores every pointer in memory together with the
target, in a `.zpmap` file. After the next restart, scan for the value's new
address and choose **Compare with map …**: Zidro searches the saved map for
paths to its own target with the same options and keeps only the paths found
in both runs. Several maps narrow the list further.

### What writes to an address

Right-click an entry in the address list and choose "Find out what writes to
this address" or "Find out what accesses this address". Zidro sets a hardware
breakpoint on it and lists each instruction that touches it, with a count and
the registers of the latest hit. Double-click an instruction to open it in the
disassembler. Scripts do the same with `p.whatWrites(address)` and
`p.whatAccesses(address)`.

While the window is open, Zidro is attached as a debugger (the Win32 debugging
API on Windows, ptrace on Linux) and the breakpoint covers 1, 2, 4 or 8 aligned
bytes. Closing the window or Zidro removes it. If Zidro is killed while a
breakpoint is set, the breakpoint stays in the target's threads and the next
hit ends the target, because no debugger is left to catch it. Plugins and the
macOS adapter don't support breakpoints yet.

### What addresses an instruction accesses

The other direction: right-click an instruction with a memory operand in the
disassembler and choose "Find out what addresses this instruction accesses".
A breakpoint on the instruction works out where its operand points each time
it runs, and the window lists every address with a count and its value now,
typed by the operand (`movss` reads a float, `mov eax, [rdi]` four bytes).
Code that updates every enemy's health shows each enemy once. Double-click
an address to add it to the address list. Operands relative to `fs` or `gs`
are skipped, since their base isn't known.

### Structures

The Memory tab's Structure view reads memory from the selected byte as
fields. Without a layout it guesses one: pointers, pairs of integers or
floats, and text. Double-click a field to add it to the address list as an
expression such as `[game.exe+2010]+8`.

Right-click a field to name it, change its type (1, 2, 4 or 8 byte integers,
floats, text, UTF-16, byte arrays with a length, custom types, or pointer),
insert 4 bytes before it or delete it. The first change turns the guess into
a layout of its own; type a name and click **Save** to keep it in
`structures.json`. Saved layouts appear under **Layout**, and a pointer
field can point to one, so it expands into named fields instead of a guess.

**Compare with** adds the addresses of other instances, such as a second
player: their values show in columns next to the first, values that differ
from it are marked, and any value that changes lights up for a moment.

### Mono (Unity games)

"Mono …" in the Memory tab (or "Open Mono dissector" in the command palette)
reads the Mono runtime of a Unity game from outside, without injecting
anything. It lists the loaded assemblies and classes; a class shows its fields
with offsets and types (inherited ones too), the values of its static fields,
and its methods. "Find instances" searches memory for objects of the class;
pick one to see its values, open it in the structure view with the class's
fields, or double-click a field to add it to the address list.

Mono's internal layout differs between versions and Unity's fork, so Zidro
works it out when it attaches instead of relying on fixed offsets. Games built
with IL2CPP have no Mono runtime and aren't supported.

### Memory tools

Right-click a region in the Memory tab to save it to a file or change its
protection (r--, rw-, r-x, rwx). The "Heaps" tab lists the blocks of the
process heaps with their size and whether they are in use: all heaps on
Windows, glibc's main heap on Linux; not on macOS yet. "Suspend" next to the
process (or "Suspend process" in the command palette) stops all its threads
until you press "Resume"; Zidro resumes it when it detaches or quits.

### Speedhack

The "Speed" chip next to the process makes time in the game run faster or
slower: switch it on and pick a factor (presets 0.25× to 5×, the slider goes
from 0×, which stops time, to 10×), or use "Turn speedhack on" in the command
palette. Zidro points the imports of `QueryPerformanceCounter`,
`GetTickCount`, `GetTickCount64` and `timeGetTime` in every loaded module at
small hooks that scale the time from the moment the speed changes, so the game
never sees a jump. Switching it off runs the clock at 1× again; "Remove hooks"
restores the functions, after which the game's time jumps back to the real
one. Zidro sets 1× when it detaches. Scripts (`p.speedhack(2)`) and the MCP
`speedhack` tool reach the same speedhack. 64-bit Windows processes only; a
time function looked up with `GetProcAddress` before the speedhack was set
isn't covered.

## Patterns and signatures

The disassembler's Pattern search tab finds byte patterns in all memory or in
one module: `48 8B 05 ?? ?? ?? ??`, where `??` matches any byte and `4?` any
byte from `40` to `4F`. Selecting instructions (Shift+click for more than one)
shows their signature: the bytes with addresses and jump offsets left open, so
it still matches after the game is rebuilt. "Count matches" checks that the
signature is unique in its module.

### Instruction patterns (zigil)

The Instructions tab of the pattern search matches decoded instructions with
[zigil](https://github.com/Sparx-Foundation/zigil) instead of bytes, so a pattern
survives a different register allocation:

```
mov $obj:r64, [rip+$global]
test $obj, $obj
call ?
```

`?` matches any operand, `$name` captures a register, value or address and
must match again wherever it is reused, and `<?>` skips instructions; the
zigil README has the whole language. Results list what each variable
captured. The module is analyzed on its first search, which takes a moment for
a large one. With instructions selected, "Search with zigil" turns them into a
pattern to start from. Ctrl+Enter searches.

## Scripts

Scripts are JavaScript (QuickJS) and live in the `scripts` folder next to the
executable, or in `ZIDRO_SCRIPT_DIR`. The Scripts tab edits and runs them
(Ctrl+Enter); a running script can always be stopped, even in an endless loop.
Zidro puts `zidro.d.ts` and a `jsconfig.json` into the folder: open the
folder in VS Code for autocomplete and docs. The whole API is described in
[docs/scripting.md](docs/scripting.md).

```js
const p = zidro.current ?? zidro.attach("game.exe");
const player = p.readPtr("game.exe+1F3A20");
console.log("health", p.readI32(player + 0x38));
p.freeze(player + 0x3C, "i32", 99);          // while the script runs
ui.addAddress(player + 0x38, "i32", "Health"); // into the address list
for (const ins of p.disasm("game.exe!Tick", 5)) console.log(hex(ins.address), ins.text);
const [hit] = p.scanPattern("48 8B 0D ?? ?? ?? ?? BA 01", "game.exe");
const names = p.scanString("Player", { encoding: "utf16", caseSensitive: false });
for (const x of p.xrefs("game.exe!Tick")) console.log(hex(x.address), x.kind, x.text);
for (const m of p.zigil("mov $reg:r64, [rip+$global]", "game.exe", { limit: 5 }))
  console.log(hex(m.address), m.captures.reg, hex(m.captures.global));
// bind turns a pattern into an xref search: every load of this global
p.zigil("mov ?:r64, [rip+$g]", "game.exe", { bind: { g: "game.exe+1F3A20" } });
```

Scripts also run without the window:

```
zidro run script.js --attach game.exe
```

Scripts can also register **modules** with settings (toggles, sliders, ranges,
dropdowns, colors, key bindings, buttons) and draw into an **overlay**, a
transparent window over the target process. Insert opens Zidro's menu for the
modules; each module can have a key that turns it on and off.

```js
zidro.module({
  name: "Crosshair",
  category: "Visuals",
  key: "F6",
  settings: {
    color: { type: "color", default: "#7ea6ff" },
    size: { type: "slider", min: 4, max: 40, default: 10 },
  },
  onRender(o, s) {
    const [x, y] = [o.width / 2, o.height / 2];
    o.drawLine(x - s.size, y, x + s.size, y, s.color, 2);
    o.drawLine(x, y - s.size, x, y + s.size, s.color, 2);
    o.drawCircle(x, y, s.size * 2, s.color);
  },
});
```

See [Modules and the overlay](docs/scripting.md#modules-and-the-overlay).

## AI assistants (MCP)

Zidro has a built-in [MCP](https://modelcontextprotocol.io) server, so AI
assistants such as Claude can use it: attach to a process, scan and narrow down
values, read and write memory, search patterns, disassemble, set breakpoints,
fill the address list and run scripts. It works in the window's own session:
whatever the assistant attaches to, adds to the address list or sets a
breakpoint on shows up in the window.

Turn it on in the settings (gear icon, "AI assistants (MCP)"). It listens on
`http://127.0.0.1:47823/mcp`, only for this computer. Then:

- **Claude Code:** `claude mcp add --transport http zidro http://127.0.0.1:47823/mcp`
  (the settings copy this command for you).
- **Claude Desktop** and other clients that start a local command: add
  `zidro mcp` to their config. It passes everything on to the running window.

  ```json
  { "mcpServers": { "zidro": { "command": "C:\\path\\to\\zidro.exe", "args": ["mcp"] } } }
  ```

See [docs/mcp.md](docs/mcp.md) for the tools.

## Plugins

Memory adapters can be added as plugins: shared libraries (`.dll`, `.so`,
`.dylib`) in the `plugins` folder next to the executable, or in the folder
named by `ZIDRO_PLUGIN_DIR`. The attach dialog lists them next to the built-in
adapter, and can open and reload the folder.

A plugin exports one C function, `zidro_plugin_entry`, that returns a table of
function pointers. The ABI is defined in
[`zidro_plugin.h`](crates/zidro-plugin-api/include/zidro_plugin.h), so plugins
can be written in any language that produces a C-compatible library; see
[`examples/c-plugin`](examples/c-plugin/minimal_adapter.c). In Rust,
`zidro-plugin-sdk` does the FFI: implement `zidro_core::MemoryAdapter` and call
`export_adapter!`.

`zidro-plugin-demo` is a plugin with a simulated game process: a module with a
bit of code, and a player struct on the heap whose health ticks down. It's the
quickest way to try Zidro on any platform:

```
cargo build -p zidro-plugin-demo
mkdir plugins && cp target/debug/libzidro_plugin_demo.so plugins/   # zidro_plugin_demo.dll on Windows
ZIDRO_PLUGIN_DIR=plugins cargo run
```

## Layout

```
crates/
  zidro-core/             types and traits shared by everything: memory adapters, process handles, regions, modules
  zidro-adapter-winapi/   the built-in Windows adapter (ReadProcessMemory, VirtualQueryEx, Toolhelp)
  zidro-adapter-linux/    the built-in Linux adapter (/proc, process_vm_readv)
  zidro-adapter-macos/    the built-in macOS adapter (task_for_pid, mach_vm_*)
  zidro-scan/             the memory scanner (first/next scans, freezing), independent of the UI
  zidro-disasm/           the disassembler (iced-x86), symbols from PE exports, ELF, Mach-O and PDB files
  zidro-mono/             reads the Mono runtime of Unity games from outside: classes, fields, statics
  zidro-script/           JavaScript scripting (QuickJS): the script API and zidro.d.ts
  zidro-zigil/            bindings to zigil's C API, built from third_party/ (Windows)
  zidro-plugin-api/       the plugin C ABI (Rust types and the matching C header)
  zidro-plugin-host/      loads plugins and wraps them as memory adapters
  zidro-plugin-sdk/       writes plugins in Rust (MIT or AGPL, so plugins can use any license)
  zidro-plugin-demo/      an example plugin with a simulated game process
  zidro-app/              the desktop application (egui), with the MCP server in src/mcp
third_party/              git submodules: zigil, Zydis
```

## License

Zidro is licensed under the [GNU AGPL v3](LICENSE). The bundled fonts, IBM Plex
Sans and JetBrains Mono, are licensed under the SIL Open Font License 1.1; see
[`crates/zidro-app/assets/fonts`](crates/zidro-app/assets/fonts).
zigil and Zydis, built in from `third_party`, are under the MIT license.

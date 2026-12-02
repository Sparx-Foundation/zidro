# AI assistants (MCP)

Zidro can be used by AI assistants through the
[Model Context Protocol](https://modelcontextprotocol.io). The server runs
inside the Zidro window and shares its session: the attached process, the
address list (including frozen values) and the disassembler's breakpoints are
the same for you and the assistant, so you can watch what it does and take
over at any point.

## Turning it on

Open the settings (gear icon or <kbd>Ctrl</kbd>+<kbd>,</kbd>) and turn on
**MCP server** under "AI assistants (MCP)". The setting and the port are saved
in `%APPDATA%\zidro\mcp.json` (Linux: `~/.config/zidro`, macOS:
`~/Library/Application Support/zidro`; `ZIDRO_CONFIG_DIR` overrides it), so the
server comes back with the next start. The status bar shows **MCP** while it
runs.

The server listens on `http://127.0.0.1:47823/mcp` (the port can be changed).
It only accepts connections from this computer, and refuses requests from web
pages (by their `Origin` header) and for other host names, so a website can't
reach it through your browser.

## Connecting

**Claude Code**

```
claude mcp add --transport http zidro http://127.0.0.1:47823/mcp
```

The settings have a button that copies this command.

**Claude Desktop** (or any client that starts a local command): edit
`claude_desktop_config.json` (Settings → Developer → Edit config):

```json
{
  "mcpServers": {
    "zidro": {
      "command": "C:\\Tools\\Zidro\\zidro.exe",
      "args": ["mcp"]
    }
  }
}
```

`zidro mcp` speaks MCP on stdin and stdout and passes every message on to the
running window. If Zidro isn't running or the server is off, it still connects,
and every tool answers with how to turn it on. `--port <port>` (or
`ZIDRO_MCP_PORT`) picks another port; by default it reads the one from the
settings.

## Tools

| Tool | What it does |
| --- | --- |
| `status` | Attached process, adapter, region and module counts, the last scan |
| `list_processes` | Processes the selected adapter can open |
| `attach`, `detach` | Attach by PID or name; detach |
| `list_modules`, `list_regions` | Loaded modules; memory regions with protection and kind |
| `refresh` | Re-read regions, modules and symbols |
| `resolve_address` | Evaluate an address expression and name the address |
| `read_memory` | Hex dump with ASCII |
| `read_value`, `write_value` | Typed values (`i8` … `u64`, `f32`, `f64`) |
| `write_bytes` | Patch raw bytes |
| `scan`, `scan_results`, `scan_undo` | Value scan: first scan, then narrow with `next: true` (exact, not_equal, bigger, smaller, between, unknown, changed, unchanged, increased, decreased, increased_by, decreased_by). `against: first` compares changes with the first scan, `rounding` sets how floats match, `scan_undo` goes back one scan |
| `pointer_scan`, `pointer_rescan`, `pointer_results` | Pointer scan to an address (`max_depth`, `max_offset`, `max_negative`, `ends_with: "* 38"`, `modules`, `limit`); `pointer_rescan` keeps the paths that lead to an `address`, or to a `value` of a `type`, a saved `map` (from `save_map`) keeps the paths found in both runs, and `undo: true` goes back a step |
| `instruction_addresses` | Breakpoint on an instruction for a few `seconds`: every address its memory operand reached, with count, type and value now |
| `pattern_search` | Byte patterns with `??` wildcards, or text (UTF-8/UTF-16) |
| `disassemble` | x86-64 disassembly with labels |
| `find_symbols` | Symbols of the modules: exports, ELF/Mach-O symbols, PDB symbols and user labels, with their `kind` |
| `mono_classes`, `mono_class`, `mono_instances` | Unity games built with Mono: loaded classes (`filter`, `assembly`), a class's fields with offsets, types and values (static ones, or of an `instance`) and methods, and the objects of a class |
| `set_label` | Give an address in a module a `label` or `comment` (empty removes it); saved like labels set in the window |
| `address_list`, `address_list_add`, `address_list_remove`, `address_list_freeze` | Zidro's address list, shared with the window. Types include `text[n]`, `utf16[n]`, `bytes[n]` and `custom:<name>`; groups are listed with `group: true` and each entry's `depth` |
| `breakpoints`, `breakpoint_set`, `breakpoint_remove`, `breakpoint_pause`, `breakpoint_resume` | Breakpoints on code (hardware, then software): hit counts, registers, holding a thread |
| `breakpoint_step`, `breakpoint_condition` | Step a held thread into, over or out of calls; only count hits where a condition holds |
| `suspend_process` | Stop all threads of the process (`suspend: true`) or let them run again; Zidro resumes a suspended process when it detaches or quits |
| `speedhack` | Make time in the process run faster or slower (`speed`: 1 normal, 2 double, 0.5 half, 0 stopped), read the state, or `remove: true` to restore the time functions; the same speedhack as the window's speed chip |
| `dump_memory` | Save a range to a file on this computer; unreadable pages become zeros |
| `protect_memory` | Set a range (whole pages) to `r`, `rw`, `rx` or `rwx`; returns what it was |
| `heap_list` | Blocks of the process heaps (all heaps on Windows, glibc's main heap on Linux) with size and whether they are in use; `used_only`, `min_size`, `limit` |
| `show` | Show an address in the memory view or the disassembler |
| `run_script`, `script_api` | Run JavaScript with the [script API](scripting.md) and get its output |

Addresses are the same expressions as everywhere in Zidro: `7FF6A1B20000`,
`game.exe+1F3A20`, `kernel32.dll!CreateFileW` (or any symbol or label), `[game.exe+1F3A20]+38`.

Tools that write memory are marked as destructive, so clients ask before they
run them unless you allow them.

## Example

> Attach to game.exe. My health is 100. Find it, I'll take some damage and tell
> you the new value.

The assistant attaches, runs `scan` for `100`, waits for your next value, runs
`scan` with `next: true`, and adds what is left to the address list, where you
can freeze or rename it.

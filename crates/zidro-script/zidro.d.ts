// Type definitions for Zidro scripts. Zidro puts this file and a
// jsconfig.json into its scripts folder; open that folder in VS Code (or
// another TypeScript-aware editor) for autocomplete and documentation. For a
// script elsewhere, copy both files next to it, or start it with
// /// <reference path="path/to/zidro.d.ts" />
// The full reference is docs/scripting.md in the Zidro repository.
//
// Addresses can be given as numbers, BigInts or address expressions:
// "game.exe+1A20", "kernel32.dll!CreateFileW", "[game.exe+1F3A20]+38".

type Address = number | bigint | string;
type ValueType = "i8" | "u8" | "i16" | "u16" | "i32" | "u32" | "i64" | "u64" | "f32" | "f64" | "ptr";

interface ProcessInfo {
  pid: number;
  name: string;
  path: string | null;
  /** The memory adapter that lists the process. */
  adapter: string;
}

interface ModuleInfo {
  name: string;
  base: number;
  size: number;
  path: string | null;
}

interface RegionInfo {
  base: number;
  size: number;
  /** "rwx", "r-x", "rw-" … */
  protection: string;
  kind: "image" | "mapped" | "private";
}

interface Instruction {
  address: number;
  length: number;
  bytes: Uint8Array;
  /** The whole instruction, e.g. "mov rcx, [0x140002010]". */
  text: string;
  mnemonic: string;
  operands: string;
  /** Branch target or rip-relative address, if any. */
  target: number | null;
}

interface ScanOptions {
  /** Default "exact". "between" also needs value2. */
  compare?: "exact" | "bigger" | "smaller" | "between" | "unknown";
  value2?: number | bigint | string;
  /** Default: the size of the type. */
  align?: 1 | 2 | 4 | 8;
  /** true: only writable memory (the default), false: only read-only, null: both. */
  writable?: boolean | null;
  /** true: only executable memory, false: no executable memory, null: both (the default). */
  executable?: boolean | null;
  /** Deprecated: use writable. */
  writableOnly?: boolean;
  /** Default true. */
  includeImages?: boolean;
  /** Only scan this module. */
  module?: string;
  /** Most results returned. Default 100000. */
  limit?: number;
}

interface PatternOptions {
  /** Only scan this module. */
  module?: string;
  /** true: only writable memory, false: only read-only, null: both (the default, so code is included). */
  writable?: boolean | null;
  /** true: only executable memory, false: no executable memory, null: both (the default). */
  executable?: boolean | null;
  /** Deprecated: use writable. */
  writableOnly?: boolean;
  /** Most results returned. Default 100000. */
  limit?: number;
}

declare class Process {
  readonly pid: number;
  readonly name: string;
  readonly path: string | null;

  modules(): ModuleInfo[];
  /** A module by name (case-insensitive), or null. */
  module(name: string): ModuleInfo | null;
  regions(): RegionInfo[];
  /** Reads the module list again, e.g. after the process loaded a library. */
  refresh(): void;
  /** Evaluates an address expression. */
  resolve(address: Address): number;
  /** "module!export+off" or "module+off" for an address, or null. */
  symbol(address: Address): string | null;

  read(address: Address, length: number): Uint8Array;
  write(address: Address, bytes: Uint8Array | number[]): number;
  readValue(address: Address, type: "i64" | "u64"): bigint;
  readValue(address: Address, type: ValueType): number;
  writeValue(address: Address, type: ValueType, value: number | bigint | string): void;

  readI8(address: Address): number;
  readU8(address: Address): number;
  readI16(address: Address): number;
  readU16(address: Address): number;
  readI32(address: Address): number;
  readU32(address: Address): number;
  readI64(address: Address): bigint;
  readU64(address: Address): bigint;
  readF32(address: Address): number;
  readF64(address: Address): number;
  /** A 64-bit pointer, as a number. */
  readPtr(address: Address): number;
  writeI8(address: Address, value: number): void;
  writeU8(address: Address, value: number): void;
  writeI16(address: Address, value: number): void;
  writeU16(address: Address, value: number): void;
  writeI32(address: Address, value: number): void;
  writeU32(address: Address, value: number): void;
  writeI64(address: Address, value: number | bigint): void;
  writeU64(address: Address, value: number | bigint): void;
  writeF32(address: Address, value: number): void;
  writeF64(address: Address, value: number): void;
  writePtr(address: Address, value: number | bigint): void;

  /** Reads up to maxLength characters (default 256) or to the first NUL. */
  readString(address: Address, options?: { maxLength?: number; encoding?: "utf8" | "utf16" }): string;
  /** Writes text, NUL-terminated unless terminate is false. Returns the bytes written. */
  writeString(address: Address, text: string, options?: { encoding?: "utf8" | "utf16"; terminate?: boolean }): number;

  /** Scans memory for a value and returns the addresses found. */
  scanValue(type: ValueType, value: number | bigint | string | null, options?: ScanOptions): number[];
  /**
   * Scans for a byte pattern such as "48 8B 05 ?? ?? ?? ?? 48 85 C0" and
   * returns the addresses found. A string as options is the module to search.
   */
  scanPattern(pattern: string, options?: PatternOptions | string): number[];
  /**
   * Finds text in memory and returns the addresses. A string as options is
   * the module to search.
   */
  scanString(text: string, options?: StringOptions | string): number[];
  /**
   * The instructions that call, jump to or address `address`, found by
   * sweeping the code of its module (indexed on first use).
   */
  xrefs(address: Address): Xref[];
  /**
   * Sets a hardware breakpoint on `address` for `ms` milliseconds (default
   * 1000) and returns each instruction that wrote there, with how often it
   * did. Attaches as a debugger meanwhile. Not available through plugins.
   */
  whatWrites(address: Address, options?: WatchOptions): Access[];
  /** Like whatWrites, but also lists the instructions that read the address. */
  whatAccesses(address: Address, options?: WatchOptions): Access[];
  /**
   * Finds a zigil pattern (decoded instructions, one per line) in a module:
   *
   *     p.zigil("mov $obj:r64, [rip+$global]\ntest $obj, $obj", "game.exe")
   *
   * The module is analyzed on first use, which takes a while for a large
   * one. For the process the window is attached to, the analysis is kept
   * across script runs. Windows only; see zidro.zigil.
   */
  zigil(pattern: string, module: string, options?: ZigilOptions): ZigilMatch[];
  /** Disassembles count instructions (default 10). */
  disasm(address: Address, count?: number): Instruction[];

  /**
   * Calls the function at `address` in the target on a new thread (Windows
   * x64 calling convention, up to 8 arguments) and waits for it to return.
   * Integers, BigInts, booleans and address expressions are passed as they
   * are; floats as `{ f32: x }` or `{ f64: x }`. The function runs outside the
   * game's own threads, which code that relies on its thread may not survive.
   * `timeout` is in milliseconds (default 5000).
   */
  call(address: Address, args?: CallArgument[], options?: { timeout?: number }): CallResult;
  /** Allocates memory in the target (read/write, optionally executable) and returns its address. */
  alloc(size: number, options?: { executable?: boolean }): number;
  /** Frees memory from alloc. */
  free(address: Address): void;

  /**
   * Makes the target's clock run at `speed` (1 normal, 2 twice as fast, 0.5
   * half as fast, 0 stopped; up to 100) by hooking QueryPerformanceCounter,
   * GetTickCount(64) and timeGetTime. Without an argument, returns the
   * current state, or null if the speedhack was never set. Windows x64 only.
   * The window, other scripts and the MCP server share the same speedhack.
   */
  speedhack(speed?: number): SpeedhackStatus | null;
  /** Puts the hooked time functions back; returns how many imports were restored. */
  removeSpeedhack(): number;

  /** Keeps writing value to address while the script runs. */
  freeze(address: Address, type: ValueType, value: number | bigint | string): void;
  /** Stops freezing address, or everything without an argument. */
  unfreeze(address?: Address): void;
}

interface SpeedhackStatus {
  /** The speed the clock runs at. */
  speed: number;
  /** Where the hooks live in the target. */
  cave: number;
  /** How many imports go through a hook. */
  hooked: number;
}

type CallArgument = number | bigint | boolean | string | { f32: number } | { f64: number };

interface CallResult {
  /** rax as a number (exact up to 2^53). */
  value: number;
  /** rax as an exact BigInt. */
  raw: bigint;
  /** xmm0 as a float and as a double, for functions that return one. */
  f32: number;
  f64: number;
}

interface StringOptions extends PatternOptions {
  /** "utf8" (default) or "utf16". */
  encoding?: "utf8" | "utf16";
  /** Whether ASCII letters must match in case (default true). */
  caseSensitive?: boolean;
}

interface WatchOptions {
  /** Bytes to watch: 1, 2, 4 (default) or 8, with the address aligned to it. */
  size?: 1 | 2 | 4 | 8;
  /** How long to watch, in milliseconds (default 1000). */
  ms?: number;
}

interface Access {
  /** The instruction. */
  address: number;
  count: number;
  text: string;
  /** Registers of the latest hit, right after the instruction ran. */
  registers: Record<"rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp" | "r8" | "r9" | "r10" | "r11" | "r12" | "r13" | "r14" | "r15" | "rip" | "rflags", number>;
}

interface Xref {
  /** The referring instruction. */
  address: number;
  kind: "call" | "jump" | "data" | "address";
  text: string;
}

interface ZigilOptions {
  /** Most matches to return (default 10000, 0 = all). */
  limit?: number;
  /**
   * Pre-bound variables, enforced instead of captured: an address (in the
   * module) or an immediate. { global: 0x7FF6A1B2C040 } turns
   * "mov $r:r64, [rip+$global]" into an xref search.
   */
  bind?: Record<string, Address>;
}

interface ZigilMatch {
  address: number;
  /** Just past the last matched instruction. */
  end: number;
  /**
   * Captured variables: addresses and immediates as numbers, registers by
   * name ("rcx"), memory operands as text ("[rbx+0x38]").
   */
  captures: Record<string, number | string>;
}

declare const zidro: {
  readonly version: string;
  /** Whether zigil is built in (Process.zigil). */
  readonly zigil: boolean;
  /** Processes of all memory adapters. */
  processes(): ProcessInfo[];
  /** Attaches to a process by name (case-insensitive) or PID. */
  attach(target: string | number): Process;
  /** The process the Zidro window is attached to, or null. */
  readonly current: Process | null;
  /**
   * Registers a module: a feature with settings that the user turns on and
   * off. A script with modules keeps running until it is stopped; Zidro calls
   * onTick and onRender of the modules that are on, every frame.
   */
  module<S extends Record<string, SettingSpec>>(definition: ModuleDefinition<S>): ScriptModule<S>;
  /** The modules this script registered. */
  modules(): ScriptModule<any>[];
};

/** "#rgb", "#rgba", "#rrggbb", "#rrggbbaa", [r, g, b, a?] (0–255) or {r, g, b, a?}. */
type Color = string | number[] | { r: number; g: number; b: number; a?: number };

/**
 * A key or mouse button by name: "A"…"Z", "0"…"9", "F1"…"F12", "Insert",
 * "Delete", "Home", "End", "PageUp", "PageDown", "Up", "Down", "Left",
 * "Right", "Space", "Enter", "Escape", "Tab", "Backspace", "Shift", "Ctrl",
 * "Alt", "LShift", "RShift", "LCtrl", "RCtrl", "LAlt", "RAlt", "CapsLock",
 * "Numpad0"…"Numpad9", "Mouse1"…"Mouse5". Case doesn't matter.
 */
type KeyName = string;

interface SettingBase {
  /** Shown in the menu; defaults to the key, "maxDistance" as "Max Distance". */
  label?: string;
  /** Shown when hovering the label. */
  description?: string;
  /** Shown only while this holds: a function of the settings, or the key of a toggle. */
  visible?: string | ((settings: any) => boolean);
}

type SettingSpec =
  | boolean
  | (SettingBase & { type: "toggle"; default?: boolean })
  | (SettingBase & { type: "slider"; min?: number; max?: number; step?: number; unit?: string; default?: number })
  | (SettingBase & { type: "range"; min?: number; max?: number; step?: number; unit?: string; default?: [number, number] })
  | (SettingBase & { type: "select"; options: string[]; default?: string })
  | (SettingBase & { type: "color"; default?: Color })
  | (SettingBase & { type: "key"; default?: KeyName | null })
  | (SettingBase & { type: "text"; default?: string })
  | (SettingBase & { type: "button"; onClick(this: ScriptModule<any>, settings: any): void });

/** The value type of a setting: what `module.settings.x` holds. */
type SettingValue<T> = T extends boolean
  ? boolean
  : T extends { type: "toggle" }
    ? boolean
    : T extends { type: "slider" }
      ? number
      : T extends { type: "range" }
        ? [number, number]
        : T extends { type: "key" }
          ? KeyName | null
          : T extends { type: "button" }
            ? never
            : string;

type Settings<S> = { -readonly [K in keyof S as S[K] extends { type: "button" } ? never : K]: SettingValue<S[K]> };

interface ModuleDefinition<S extends Record<string, SettingSpec>> {
  name: string;
  /** Groups modules in the menu (default "Script"). */
  category?: string;
  description?: string;
  /** On from the start. */
  enabled?: boolean;
  /** Key that turns the module on and off; the user can change it in the menu. */
  key?: KeyName | null;
  /** Left out of the menu and the list of active modules. */
  hidden?: boolean;
  settings?: S;
  onEnable?(this: ScriptModule<S>): void;
  onDisable?(this: ScriptModule<S>): void;
  /** Every frame while on; dt is the time since the last frame in seconds. */
  onTick?(this: ScriptModule<S>, dt: number): void;
  /** Every frame while on, after onTick: draw on the overlay here. */
  onRender?(this: ScriptModule<S>, overlay: Overlay, settings: Settings<S>): void;
  /** A setting changed, from the menu or the script. */
  onChange?(this: ScriptModule<S>, key: keyof Settings<S>, value: unknown, old: unknown): void;
}

/**
 * A registered module. An exception in one of its handlers is printed and
 * turns the module off. Scripts may keep their own state on it.
 */
interface ScriptModule<S> {
  readonly name: string;
  readonly category: string;
  readonly description: string;
  readonly hidden: boolean;
  /** Setting it calls onEnable or onDisable. */
  enabled: boolean;
  key: KeyName | null;
  /** Current values; assigning one updates the menu (values are clamped to their range). */
  readonly settings: Settings<S>;
  /** Turns the module on or off; returns whether it is on now. */
  toggle(): boolean;
  [state: string]: unknown;
}

interface TextOptions {
  /** Height in pixels (default 14). */
  size?: number;
  align?: "left" | "center" | "right";
  /** A dark outline, for text over bright scenes (default true). */
  outline?: boolean;
  /** Monospace font. */
  mono?: boolean;
}

type Point = [number, number] | { x: number; y: number };

/**
 * The transparent window over the target process. Coordinates are pixels
 * from its top left corner; draw calls only work inside onRender handlers.
 */
interface Overlay {
  readonly width: number;
  readonly height: number;
  /** Whether Zidro's menu shows the modules (default true); set false to draw your own. */
  defaultGui: boolean;
  /** Frames per second of onTick and onRender (default 60). */
  fps: number;
  /** Draws every frame, independent of modules. */
  onRender(fn: (overlay: Overlay, dt: number) => void): void;
  drawLine(x1: number, y1: number, x2: number, y2: number, color?: Color, thickness?: number): void;
  drawRect(x: number, y: number, w: number, h: number, color?: Color, thickness?: number, rounding?: number): void;
  fillRect(x: number, y: number, w: number, h: number, color?: Color, rounding?: number): void;
  drawCircle(x: number, y: number, radius: number, color?: Color, thickness?: number): void;
  fillCircle(x: number, y: number, radius: number, color?: Color): void;
  /** Text with its top at y; x is its left edge, center or right edge depending on align. */
  drawText(x: number, y: number, text: unknown, color?: Color, options?: TextOptions): void;
  drawPolyline(points: Point[], color?: Color, thickness?: number, closed?: boolean): void;
  /** A filled convex polygon. */
  fillPolygon(points: Point[], color?: Color): void;
  /**
   * World position to overlay pixels with a 4×4 view-projection matrix
   * (16 numbers, row by row, for column vectors). transpose: true for
   * row-vector (Direct3D style) matrices. Null behind the camera.
   */
  worldToScreen(
    pos: [number, number, number] | { x: number; y: number; z: number },
    matrix: ArrayLike<number>,
    options?: { transpose?: boolean },
  ): { x: number; y: number } | null;
}
declare const overlay: Overlay;

declare const input: {
  /** Whether a key or mouse button is held. On Windows also while the game has the focus. */
  isDown(key: KeyName): boolean;
  /** Whether it went down since the last frame. */
  wasPressed(key: KeyName): boolean;
  /** The mouse in overlay pixels, if known. */
  readonly mouse: { x: number; y: number } | null;
  /** Whether Zidro's module menu is open. */
  readonly menuOpen: boolean;
};

declare const ui: {
  /** Shows a message as a short notification in the window and, highlighted, in the console. */
  notify(text: unknown): void;
  /** Adds an address to the address list; freeze keeps it at that value. */
  addAddress(address: Address, type?: ValueType, description?: string, options?: { freeze?: number | bigint | string }): void;
};

interface Console {
  /** Prints to the console. Objects are shown as JSON. */
  log(...values: unknown[]): void;
  info(...values: unknown[]): void;
  debug(...values: unknown[]): void;
  /** Prints a warning, in yellow. */
  warn(...values: unknown[]): void;
  /** Prints an error, in red. */
  error(...values: unknown[]): void;
}
declare var console: Console;

/** Hex digits of a number, upper case, padded to width. */
declare function hex(value: number | bigint, width?: number): string;
/** Waits; a stopped script ends during the wait. */
declare function sleep(ms: number): void;

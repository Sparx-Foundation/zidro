// An example Zidro script. Run it with Ctrl+Enter.
//
// zidro.current is the process the window is attached to. Without one, the
// script attaches by name. zidro.d.ts in this folder describes the whole API;
// open this folder in VS Code for autocomplete (jsconfig.json sets it up).

const p = zidro.current ?? zidro.attach("demo-game.exe");
console.log(`Attached to ${p}`);

const main = p.modules()[0];
console.log(`${main.name} is loaded at ${hex(main.base)}, ${main.size} bytes`);

// The first instructions of the code, which usually starts 0x1000 into the module.
const start = p.resolve(`${main.name}+1000`);
for (const ins of p.disasm(start, 5)) {
  console.log(hex(ins.address, 12), ins.text);
}

// Scan for a value and put the first hit into the address list:
// const hits = p.scanValue("i32", 1337);
// if (hits.length > 0) ui.addAddress(hits[0], "i32", "Gold");

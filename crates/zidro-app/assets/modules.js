// Modules and the overlay. Run this script, then press Insert: the menu shows
// the modules below and their settings. F6, F7 and F8 turn them on and off.
//
// A script that registers a module keeps running until you stop it. Every
// frame, Zidro calls onTick and onRender of the modules that are on; what
// onRender draws appears in a transparent window over the target process
// (or the whole screen when there's none).

zidro.module({
  name: "Crosshair",
  category: "Visuals",
  description: "A crosshair in the middle of the overlay.",
  key: "F6",
  enabled: true,
  settings: {
    style: { type: "select", options: ["Cross", "Dot", "Circle"] },
    color: { type: "color", default: "#7ea6ff" },
    size: { type: "slider", min: 4, max: 40, default: 10, unit: "px" },
    gap: { type: "slider", min: 0, max: 20, default: 4, unit: "px", visible: (s) => s.style === "Cross" },
    thickness: { type: "slider", min: 1, max: 5, step: 0.5, default: 1.5 },
    outline: true,
  },
  onRender(o, s) {
    const [x, y] = [o.width / 2, o.height / 2];
    const draw = (color, extra) => {
      if (s.style === "Dot") return o.fillCircle(x, y, s.size / 4 + extra, color);
      if (s.style === "Circle") return o.drawCircle(x, y, s.size, color, s.thickness + 2 * extra);
      for (const [dx, dy] of [[1, 0], [-1, 0], [0, 1], [0, -1]]) {
        o.drawLine(x + dx * s.gap, y + dy * s.gap, x + dx * (s.gap + s.size), y + dy * (s.gap + s.size), color,
          s.thickness + 2 * extra);
      }
    };
    if (s.outline) draw("#000000aa", 1);
    draw(s.color, 0);
  },
});

// Pretend targets moving in circles, to show boxes, labels and bars.
const targets = Array.from({ length: 5 }, (_, i) => ({ name: `Target ${i + 1}`, phase: i * 1.3, health: 30 + i * 15 }));
let time = 0;

zidro.module({
  name: "Boxes",
  category: "Visuals",
  description: "Boxes around targets; here made-up ones.",
  key: "F7",
  settings: {
    style: { type: "select", options: ["2D", "Corners"] },
    color: { type: "color", default: "#5fd38d" },
    distance: { type: "range", min: 0, max: 200, default: [0, 150], unit: "m" },
    names: { type: "toggle", default: true, label: "Show names" },
    health: { type: "toggle", default: true, label: "Health bars" },
    holdKey: { type: "key", label: "Only while held" },
    reset: { type: "button", label: "Reset", onClick() { time = 0; } },
  },
  onTick(dt) {
    time += dt;
  },
  onRender(o, s) {
    if (s.holdKey && !input.isDown(s.holdKey)) return;
    for (const t of targets) {
      const a = time * 0.6 + t.phase;
      const distance = 20 + 80 * (1 + Math.sin(a * 0.7));
      if (distance < s.distance[0] || distance > s.distance[1]) continue;
      const h = 9000 / distance;
      const w = h * 0.45;
      const x = o.width / 2 + Math.cos(a) * o.width * 0.3 - w / 2;
      const y = o.height / 2 + Math.sin(a) * o.height * 0.15 - h / 2;
      if (s.style === "2D") {
        o.drawRect(x, y, w, h, s.color, 1.5);
      } else {
        const c = Math.min(w, h) / 4;
        o.drawPolyline([[x, y + c], [x, y], [x + c, y]], s.color, 1.5);
        o.drawPolyline([[x + w - c, y], [x + w, y], [x + w, y + c]], s.color, 1.5);
        o.drawPolyline([[x, y + h - c], [x, y + h], [x + c, y + h]], s.color, 1.5);
        o.drawPolyline([[x + w - c, y + h], [x + w, y + h], [x + w, y + h - c]], s.color, 1.5);
      }
      if (s.health) {
        o.fillRect(x - 6, y, 3, h, "#00000099");
        o.fillRect(x - 6, y + h * (1 - t.health / 100), 3, (h * t.health) / 100, t.health > 50 ? "#5fd38d" : "#f2a65a");
      }
      if (s.names) o.drawText(x + w / 2, y - 18, `${t.name} · ${distance.toFixed(0)} m`, "#ffffff", { size: 12, align: "center" });
    }
  },
});

zidro.module({
  name: "Info",
  category: "HUD",
  description: "Process and frame rate in a corner.",
  key: "F8",
  enabled: true,
  settings: {
    corner: { type: "select", options: ["Top left", "Bottom left", "Bottom right"] },
    size: { type: "slider", min: 10, max: 24, default: 13 },
  },
  onTick(dt) {
    this.fps = this.fps === undefined ? 1 / dt : this.fps * 0.95 + (1 / Math.max(dt, 1e-3)) * 0.05;
  },
  onRender(o, s) {
    const p = zidro.current;
    const text = `${p ? p.toString() : "no process"} · ${(this.fps ?? 0).toFixed(0)} fps`;
    const right = s.corner === "Bottom right";
    const x = right ? o.width - 16 : 16;
    const y = s.corner === "Top left" ? 16 : o.height - 16 - s.size * 1.4;
    o.drawText(x, y, text, "#e7e9ee", { size: s.size, align: right ? "right" : "left", mono: true });
  },
});

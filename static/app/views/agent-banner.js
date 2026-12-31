// static/app/views/agent-banner.js
// ---------- agent banner ----------
// Pixel-art status banner at the top of the Agent page. Every frame is a function of the time inside one
// LOOP-second cycle (no stored particles), so the animation repeats without a seam.
const AgentBanner = (() => {
  const LOOP = 8, H = 132, SCALE = 2, FLOOR = 122, TAU = Math.PI * 2, SLANT = 0.42;
  const STATES = {
    analyzing: { title: "Processing logs…", pill: "Analyzing", color: "#8dff6a", rgb: "90,255,120" },
    paused: { title: "Paused", pill: "Paused", color: "#ffc247", rgb: "255,190,70" },
    stopped: { title: "Stopped", pill: "Offline", color: "#a3acb6", rgb: "150,162,172" },
    ollama: { title: "Ollama error", pill: "Model offline", color: "#ff8a3d", rgb: "255,135,60" },
    logs: { title: "Log processing error", pill: "Log error", color: "#ff5d73", rgb: "255,80,105" },
    error: { title: "Something went wrong", pill: "Error", color: "#ff3d5a", rgb: "255,61,90" },
  };

  const mod = (a, n) => ((a % n) + n) % n;
  const hash = (a, b = 0, c = 0) => {
    let h = Math.imul(a + 374761, 668265263) ^ Math.imul(b + 1274126, 2246822519) ^ Math.imul(c + 98317, 3266489917);
    h = Math.imul(h ^ (h >>> 15), 2246822519);
    h ^= h >>> 13;
    return (h >>> 0) / 4294967296;
  };
  function box(g, x, y, w, h, color) { g.fillStyle = color; g.fillRect(Math.round(x), Math.round(y), w, h); }
  function line(g, x0, y0, x1, y1, size, color) {
    const n = Math.max(1, Math.ceil(Math.max(Math.abs(x1 - x0), Math.abs(y1 - y0))));
    g.fillStyle = color;
    for (let i = 0; i <= n; i++) {
      g.fillRect(Math.round(x0 + ((x1 - x0) * i) / n - size / 2), Math.round(y0 + ((y1 - y0) * i) / n - size / 2), size, size);
    }
  }
  function sprite(g, rows, x, y, palette) {
    rows.forEach((row, j) => [...row].forEach((ch, i) => { if (palette[ch]) box(g, x + i, y + j, 1, 1, palette[ch]); }));
  }

  // 3x5 pixel font, one row per three bits.
  const FONT = {
    A: "010101111101101", C: "011100100100011", D: "110101101101110", E: "111100110100111", F: "111100110100100",
    G: "011100101101011", H: "101101111101101", I: "111010010010111", L: "100100100100111", M: "101111111101101",
    N: "110101101101101", O: "010101101101010", P: "110101110100100", R: "110101110101101", S: "011100010001110",
    T: "111010010010010", U: "101101101101111", X: "101101010101101", 0: "111101101101111", 1: "010110010010111",
    3: "110001010001110", 4: "101101111001001", 7: "111001010010010", "/": "001001010100100",
    "<": "001010100010001", ">": "100010001010100", "?": "110001010000010", "!": "010010010000010",
  };
  function text(g, s, x, y, color, size = 1) {
    [...s].forEach((ch, i) => {
      const bits = FONT[ch];
      if (!bits) return;
      for (let b = 0; b < 15; b++) {
        if (bits[b] === "1") box(g, x + i * 4 * size + (b % 3) * size, y + Math.floor(b / 3) * size, size, size, color);
      }
    });
  }
  const textWidth = (s, size = 1) => s.length * 4 * size - size;

  function makeCanvas(w, h) {
    const c = document.createElement("canvas");
    c.width = w;
    c.height = h;
    return c;
  }

  // ----- falling files -----
  const KINDS = ["LOG", "GET", "UA", "CODE", "POST", "404", "IP", "LOG", "GET"];
  const IW = 19, IH = 23;
  const iconCache = new Map();
  function icon(kind, tone) {
    const key = `${kind}:${tone}`;
    if (iconCache.has(key)) return iconCache.get(key);
    const [edge, fill, ink] = {
      cool: ["#6f86a8", "#101a2c", "#cfe0ff"],
      hot: ["#d79bff", "#2b1650", "#ffffff"],
      bad: ["#ff4763", "#2a0a12", "#ffc2cb"],
      dim: ["#4a535e", "#10141a", "#8b95a1"],
    }[tone];
    const c = makeCanvas(IW, IH), g = c.getContext("2d");
    box(g, 1, 0, 13, 1, edge);
    box(g, 0, 1, 1, IH - 2, edge);
    box(g, 1, IH - 1, IW - 2, 1, edge);
    box(g, IW - 1, 5, 1, IH - 6, edge);
    box(g, 1, 1, 13, IH - 2, fill);
    box(g, 14, 5, 4, IH - 6, fill);
    for (let i = 0; i < 5; i++) box(g, 13 + i, i, 1, 1, edge);
    box(g, 13, 1, 1, 5, edge);
    box(g, 13, 5, 5, 1, edge);
    if (kind === "UA") {
      sprite(g, ["..###..", ".#####.", ".#####.", "..###..", ".......", ".#####.", "#######"], 6, 6, { "#": ink });
      text(g, "UA", 6, 15, ink);
    } else if (kind === "CODE") {
      text(g, "</>", 4, 9, ink);
      box(g, 4, 17, 11, 1, edge);
    } else {
      box(g, 3, 4, 7, 1, ink);
      box(g, 3, 7, 12, 1, edge);
      text(g, kind, Math.round((IW - textWidth(kind)) / 2), 11, ink);
      box(g, 3, 19, 9, 1, edge);
    }
    iconCache.set(key, c);
    return c;
  }

  function scene(w) {
    const hero = Math.round(Math.max(46, Math.min(110, w * 0.16)));
    const count = Math.max(8, Math.min(30, Math.round(w / 34)));
    const left = hero + 30, span = w + 50 - left;
    const items = Array.from({ length: count }, (_, i) => ({
      kind: KINDS[i % KINDS.length],
      x0: left + ((i + 0.2 + 0.6 * hash(i, 1)) / count) * span,
      k: hash(i, 2) < 0.65 ? 2 : 3,
      off: mod(i * 0.618 + 0.2 * hash(i, 3), 1),
    }));
    const place = (item, time) => {
      const u = mod((time / LOOP) * item.k + item.off, 1);
      const y = -IH - 4 + u * (H + IH + 8);
      return { x: item.x0 - SLANT * (y + IH), y, u };
    };
    // Lightning strikes: fixed times in the loop, each on a file that stays on screen while the bolt holds.
    const strikes = [], used = new Set();
    for (let j = 0; j < 12; j++) {
      const at = (j * LOOP) / 12 + 0.15;
      const open = items.map((item, i) => ({ item, i, p: place(item, at) })).filter(({ item, i, p }) => {
        const pass = `${i}:${mod(Math.floor((at / LOOP) * item.k + item.off), item.k)}`;
        const end = place(item, at + 0.55);
        return !used.has(pass) && p.y > 14 && end.y < FLOOR - IH && end.x > hero + 34 && p.x < w - IW;
      });
      if (!open.length) continue;
      const pick = open[Math.floor(hash(j, 7) * open.length)];
      used.add(`${pick.i}:${mod(Math.floor((at / LOOP) * pick.item.k + pick.item.off), pick.item.k)}`);
      strikes.push({ j, at, i: pick.i, flagged: j % 5 === 3 });
    }
    return { w, hero, items, place, strikes };
  }

  // The strike that marked the file's current fall, if any.
  function mark(s, t, i) {
    const item = s.items[i];
    return s.strikes.find((strike) => {
      if (strike.i !== i) return false;
      const left = (1 - s.place(item, strike.at).u) * (LOOP / item.k);
      return mod(t - strike.at, LOOP) < left;
    });
  }

  // ----- backdrop -----
  function backdrop(g, s, t, look, speed) {
    const sky = g.createLinearGradient(0, 0, 0, H);
    sky.addColorStop(0, `rgba(${look.rgb},0)`);
    sky.addColorStop(1, `rgba(${look.rgb},.13)`);
    box(g, 0, 0, s.w, H, "#020806");
    g.fillStyle = sky;
    g.fillRect(0, 0, s.w, H);
    for (let x = 0; x < s.w; x += 12) box(g, x, 0, 1, H, `rgba(${look.rgb},.05)`);
    for (let y = 8; y < H; y += 12) box(g, 0, y, s.w, 1, `rgba(${look.rgb},.05)`);
    // Code rain.
    for (let c = 0; c * 7 < s.w; c++) {
      const k = 1 + Math.floor(hash(c, 11) * 3);
      const head = mod((speed ? (t / LOOP) * k : 0) + hash(c, 12), 1) * (H + 60);
      for (let n = 0; n < 8; n++) {
        const y = head - n * 7;
        if (y < -6 || y > H) continue;
        const glyph = "01347ACEF"[Math.floor(hash(c, n, Math.floor(mod(t, LOOP) * 3) * speed) * 9)];
        text(g, glyph, c * 7 + 2, y, `rgba(${look.rgb},${(n ? 0.2 - n * 0.022 : 0.42).toFixed(3)})`);
      }
    }
  }

  function streaks(g, s, t, look) {
    for (let i = 0; i < s.w / 9; i++) {
      const k = 6 + Math.floor(hash(i, 21) * 6);
      const u = mod((t / LOOP) * k + hash(i, 22), 1);
      const y = u * (H + 40) - 20;
      const x = hash(i, 23) * (s.w + H * SLANT) - y * SLANT;
      const len = 5 + hash(i, 24) * 14;
      line(g, x, y, x + len * SLANT, y - len, 1, `rgba(${look.rgb},${(0.08 + hash(i, 25) * 0.2).toFixed(2)})`);
    }
  }

  function ground(g, s, t, look, moving) {
    box(g, 0, FLOOR, s.w, H - FLOOR, "#030c08");
    box(g, 0, FLOOR, s.w, 1, `rgba(${look.rgb},.55)`);
    const shift = moving ? mod((t / LOOP) * 40, 1) : 0;
    for (let row = 0; row < 3; row++) {
      const gap = 14 + row * 8, len = 5 + row * 4;
      for (let x = -gap; x < s.w + gap; x += gap) {
        box(g, x - shift * gap, FLOOR + 2 + row * 3, len, 1, `rgba(${look.rgb},${0.18 + row * 0.1})`);
      }
    }
    for (let r = 0; r < 3; r++) {
      const w = 30 - r * 6;
      box(g, s.hero - w / 2, FLOOR + 1 + r * 2, w, 1, `rgba(${look.rgb},${0.6 - r * 0.15})`);
    }
  }

  // ----- the agent -----
  const HOOD = [
    ".......kkkkk.....",
    ".....kkhhhhhkk...",
    "....khhhhhhhhhk..",
    "...khhhhhhhhhhhk.",
    "..khhhhfffffffhk.",
    "..khhhffffffffhk.",
    ".khhhfffffffffhk.",
    ".khhhffEEffEEfhk.",
    "khhhhffEEffEEfhk.",
    "khhhhfffffffffhk.",
    ".khhhhfmmmmmmhk..",
    "..khhhhmmmmmhk...",
    "...kkhhhhhhkk....",
  ];
  const actor = makeCanvas(76, 64), ag = actor.getContext("2d");
  const ghost = makeCanvas(76, 64), gg = ghost.getContext("2d");
  const AX = 34, AY = 58; // feet, inside the actor canvas

  // pose: "run", "cast" (running with the front arm out), "stand" or "sit". Returns the front hand.
  function paintAgent(t, pose, eyes, aim) {
    ag.clearRect(0, 0, actor.width, actor.height);
    const running = pose === "run" || pose === "cast";
    const th = TAU * mod(t * 2, 1); // two strides a second
    const breath = running ? 0 : Math.round(Math.sin(TAU * mod(t / 4, 1)) * 0.6 + 0.4);
    const bob = running ? Math.round(Math.abs(Math.cos(th)) * 2) : -breath;
    const hipY = pose === "sit" ? AY - 5 : AY - 16 - bob;
    const lean = running ? 5 : pose === "sit" ? -3 : 0;
    const hip = { x: AX, y: hipY }, neck = { x: AX + lean, y: hipY - 15 };

    const leg = (phase, color, boot) => {
      let a = 0, b = 0;
      if (running) {
        a = 0.85 * Math.sin(phase);
        b = a - (0.25 + 1.25 * Math.max(0, Math.cos(phase)));
      } else if (pose === "stand") {
        a = phase ? 0.16 : -0.16;
        b = a * 0.4;
      }
      let kx = hip.x + Math.sin(a) * 8, ky = hip.y + Math.cos(a) * 8;
      let fx = kx + Math.sin(b) * 8, fy = ky + Math.cos(b) * 8;
      if (pose === "sit") {
        kx = hip.x + 9 + (phase ? 2 : 0);
        ky = AY - 9 + (phase ? 1 : 0);
        fx = kx + 6;
        fy = AY - 2;
      }
      line(ag, hip.x, hip.y, kx, ky, 5, color);
      line(ag, kx, ky, fx, fy, 4, color);
      box(ag, fx - 2, fy - 1, 7, 3, boot);
      box(ag, fx - 2, fy + 1, 7, 1, "#3dff8f");
    };
    const arm = (angle, color) => {
      const sx = neck.x - 1, sy = neck.y + 3;
      const ex = sx + Math.sin(angle) * 7, ey = sy + Math.cos(angle) * 7;
      const bend = running ? angle + 1.3 : angle + 0.15;
      const hand = { x: ex + Math.sin(bend) * 6, y: ey + Math.cos(bend) * 6 };
      line(ag, sx, sy, ex, ey, 4, color);
      line(ag, ex, ey, hand.x, hand.y, 3, color);
      box(ag, hand.x - 1, hand.y - 1, 3, 3, "#2f7d55");
      return hand;
    };

    // Coat tails, streaming back when running.
    for (let tail = 0; tail < 3; tail++) {
      let x = hip.x - 2, y = hip.y - 6 + tail * 3;
      for (let seg = 1; seg <= 5; seg++) {
        const wave = running ? Math.sin(th * 2 - seg * 0.9 - tail) * seg * 0.5 : 0;
        const nx = x - (running ? 4 : 1.4), ny = y + (running ? 0.6 + tail * 0.4 : 2.4) + wave - (running ? 0 : 0.4);
        line(ag, x, y, nx, Math.min(ny, AY - 1), Math.max(2, 5 - seg), tail === 1 ? "#10231b" : "#0a1712");
        x = nx;
        y = Math.min(ny, AY - 1);
      }
    }
    arm(running ? -0.9 * Math.sin(th) : -0.25, "#0b1a13");
    leg(running ? th + Math.PI : 0, "#0b1a13", "#0b1a13");
    line(ag, hip.x, hip.y - 1, neck.x, neck.y + 3, 11, "#12271e");
    line(ag, hip.x + 3, hip.y - 2, neck.x + 3, neck.y + 4, 2, "#1d4a34");
    box(ag, hip.x - 5, hip.y - 3, 11, 2, "#2f7d55");
    leg(running ? th : 1, "#152e23", "#1c3a2c");
    const nod = pose === "sit" ? 2 : 0;
    sprite(ag, HOOD, neck.x - 8, neck.y - 11 + nod, {
      k: "#050b09", h: "#17352a", f: "#020403", m: "#0b1a13", E: eyes || "#020403",
    });
    if (!eyes) box(ag, neck.x - 1, neck.y - 3 + nod, 6, 1, "#4d5a55");

    let front = running ? 0.9 * Math.sin(th) : 0.3;
    if (pose === "cast") front = aim;
    else if (pose === "sit") front = 0.75;
    const hand = arm(front, "#1b3d2e");
    return { x: hand.x, y: hand.y };
  }

  function drawAgent(g, s, t, look, pose, eyes, target) {
    const sx = s.hero - AX, sy = FLOOR - AY + 1;
    let aim = 1.6;
    if (target) aim = Math.max(0.7, Math.min(2.7, Math.atan2(target.x - s.hero, -(target.y - (FLOOR - 28)))));
    const hand = paintAgent(t, pose, eyes, aim);
    gg.globalCompositeOperation = "source-over";
    gg.clearRect(0, 0, ghost.width, ghost.height);
    gg.drawImage(actor, 0, 0);
    gg.globalCompositeOperation = "source-in";
    box(gg, 0, 0, ghost.width, ghost.height, `rgb(${look.rgb})`);
    if (pose === "run" || pose === "cast") {
      for (let n = 3; n > 0; n--) {
        g.globalAlpha = 0.24 - n * 0.06;
        g.drawImage(ghost, sx - n * 8, sy);
      }
    }
    g.globalAlpha = pose === "sit" ? 0.3 : 0.75;
    for (const [dx, dy] of [[-1, 0], [1, 0], [0, -1]]) g.drawImage(ghost, sx + dx, sy + dy);
    g.globalAlpha = 1;
    g.drawImage(actor, sx, sy);
    return { x: sx + hand.x, y: sy + hand.y };
  }

  // ----- effects -----
  function bolt(g, from, to, seed, alpha, reach = 1) {
    const dx = (to.x - from.x) * reach, dy = (to.y - from.y) * reach;
    const len = Math.hypot(dx, dy) || 1, n = Math.max(3, Math.round(len / 13));
    const pts = Array.from({ length: n + 1 }, (_, i) => {
      const bend = i === 0 || (i === n && reach === 1) ? 0 : (hash(seed, i) - 0.5) * 13;
      return { x: from.x + (dx * i) / n - (dy / len) * bend, y: from.y + (dy * i) / n + (dx / len) * bend };
    });
    const stroke = (size, color) => {
      for (let i = 1; i <= n; i++) line(g, pts[i - 1].x, pts[i - 1].y, pts[i].x, pts[i].y, size, color);
    };
    g.globalAlpha = alpha;
    stroke(5, "rgba(150,60,255,.28)");
    stroke(3, "#9b4dff");
    stroke(1, "#f4e6ff");
    for (let i = 2; i < n; i += 3) {
      line(g, pts[i].x, pts[i].y, pts[i].x + (hash(seed, i, 2) - 0.5) * 18, pts[i].y + (hash(seed, i, 3) - 0.3) * 16, 1, "#b77bff");
    }
    g.globalAlpha = 1;
    return pts[n];
  }

  // Purple particles travelling from a to b along a slight arc.
  function stream(g, a, b, t, count, seed, alpha = 1) {
    for (let n = 0; n < count; n++) {
      const u = mod(n / count + t * 1.5, 1);
      const sag = Math.sin(u * Math.PI);
      const x = a.x + (b.x - a.x) * u + (hash(seed, n) - 0.5) * 4 * sag;
      const y = a.y + (b.y - a.y) * u + sag * 9 + (hash(seed, n, 1) - 0.5) * 4;
      const size = hash(seed, n, 2) < 0.25 ? 2 : 1;
      g.globalAlpha = alpha * (0.4 + 0.6 * sag);
      box(g, x, y, size, size, n % 4 ? "#a55cff" : "#e2c4ff");
    }
    g.globalAlpha = 1;
  }

  function sparks(g, x, y, t, seed, color, radius = 12) {
    for (let n = 0; n < 9; n++) {
      const u = mod(t * 3 + hash(seed, n), 1);
      const a = hash(seed, n, 1) * TAU;
      box(g, x + Math.cos(a) * radius * u, y + Math.sin(a) * radius * u + u * u * 4, u < 0.4 ? 2 : 1, u < 0.4 ? 2 : 1, color);
    }
  }

  function brackets(g, x, y, color) {
    const x1 = x - 3, y1 = y - 3, x2 = x + IW + 2, y2 = y + IH + 2;
    for (const [cx, cy, dx, dy] of [[x1, y1, 1, 1], [x2, y1, -1, 1], [x1, y2, 1, -1], [x2, y2, -1, -1]]) {
      box(g, dx > 0 ? cx : cx - 3, cy, 4, 1, color);
      box(g, cx, dy > 0 ? cy : cy - 3, 1, 4, color);
    }
  }

  function file(g, item, p, tone, trail) {
    const img = icon(item.kind, tone);
    for (let n = trail; n > 0; n--) {
      g.globalAlpha = 0.16 - n * 0.035;
      g.drawImage(img, Math.round(p.x + n * 3.4), Math.round(p.y - n * 8));
    }
    g.globalAlpha = 1;
    g.drawImage(img, Math.round(p.x), Math.round(p.y));
  }

  function fragments(g, s, t, color, moving) {
    for (let i = 0; i < s.w / 6; i++) {
      const k = 2 + Math.floor(hash(i, 31) * 4);
      const u = mod((moving ? (t / LOOP) * k : 0) + hash(i, 32), 1);
      const y = u * (H + 20) - 10;
      const x = hash(i, 33) * (s.w + H * SLANT) - y * SLANT;
      if (hash(i, 34) < 0.12) text(g, ["0F", "1A", "C3", "7E"][i % 4], x, y, color);
      else box(g, x, y, hash(i, 35) < 0.3 ? 3 : 2, 2, color);
    }
  }

  function warning(g, x, y, color, size) {
    for (let r = 0; r < size; r++) {
      box(g, x - r * 0.62, y + r, Math.max(1, Math.round(r * 1.24) + 1), 1, r > size - 3 || r < 2 ? color : "#1c0508");
      box(g, x - r * 0.62, y + r, 2, 1, color);
      box(g, x + r * 0.62 - 1, y + r, 2, 1, color);
    }
    box(g, x - 1, y + size * 0.35, 3, Math.round(size * 0.32), color);
    box(g, x - 1, y + size * 0.77, 3, 3, color);
  }

  // ----- states -----
  const SCENES = {
    analyzing(g, s, t, look) {
      backdrop(g, s, t, look, 1);
      streaks(g, s, t, look);
      ground(g, s, t, look, true);
      fragments(g, s, t, "rgba(165,92,255,.55)", true);
      const live = s.strikes.find((k) => mod(t - k.at, LOOP) < 0.55);
      const places = s.items.map((item) => s.place(item, t));
      const marks = s.items.map((_, i) => mark(s, t, i));
      const center = (i) => ({ x: places[i].x + IW / 2, y: places[i].y + IH / 2 });
      // Particle lines join the files already analysed, in the order they were hit.
      const chain = s.strikes.filter((k) => marks[k.i] === k && places[k.i].y < H - 10);
      for (let n = 1; n < chain.length; n++) {
        const a = center(chain[n - 1].i), b = center(chain[n].i);
        line(g, a.x, a.y, b.x, b.y, 1, "rgba(155,77,255,.3)");
        stream(g, a, b, t, Math.round(Math.hypot(b.x - a.x, b.y - a.y) / 6), n);
      }
      s.items.forEach((item, i) => {
        const p = places[i], hit = marks[i];
        file(g, item, p, hit ? (hit.flagged ? "bad" : "hot") : "cool", 2);
        if (!hit) return;
        const color = hit.flagged ? "#ff5d73" : "#c98bff";
        const age = mod(t - hit.at, LOOP);
        brackets(g, p.x, p.y, color);
        if (age < 0.5) box(g, p.x - 2, p.y + (age / 0.5) * IH, IW + 4, 1, "#8dff6a");
        else text(g, hit.flagged ? "!" : "01", p.x + IW + 5, p.y + 2, hit.flagged ? "#ff5d73" : "#8dff6a");
      });
      const target = live ? center(live.i) : null;
      const hand = drawAgent(g, s, t, look, "cast", "#5dff7a", target);
      box(g, hand.x - 2, hand.y - 2, 4, 4, "#c98bff");
      if (target) {
        const age = mod(t - live.at, LOOP);
        const seed = live.j * 97 + Math.floor(t * 20);
        bolt(g, hand, target, seed, age < 0.4 ? 1 : (0.55 - age) / 0.15, Math.min(1, age / 0.1));
        stream(g, hand, target, t, 22, live.j);
        if (age > 0.1) sparks(g, target.x, target.y, t, live.j, live.flagged ? "#ff8b9c" : "#e2c4ff", 17);
      } else {
        sparks(g, hand.x, hand.y, t, 3, "#a55cff", 7);
      }
    },

    paused(g, s, t, look) {
      const hold = 1.35; // the rain stops mid-fall
      backdrop(g, s, hold, look, 0);
      ground(g, s, t, look, false);
      g.globalAlpha = 0.6;
      fragments(g, s, hold, "rgba(255,190,70,.45)", true);
      s.items.forEach((item, i) => {
        const p = s.place(item, hold);
        const float = Math.sin(TAU * (t / 4 + hash(i, 41))) * 2;
        g.globalAlpha = 0.65;
        g.drawImage(icon(item.kind, "dim"), Math.round(p.x), Math.round(p.y + float));
      });
      g.globalAlpha = 1;
      drawAgent(g, s, t, look, "stand", mod(t, 4) < 0.15 ? "" : "#ffd36b");
      const pulse = 0.55 + 0.45 * Math.cos(TAU * (t / 2));
      g.globalAlpha = pulse;
      box(g, s.hero - 5, FLOOR - 62, 4, 13, look.color);
      box(g, s.hero + 3, FLOOR - 62, 4, 13, look.color);
      g.globalAlpha = 1;
    },

    stopped(g, s, t, look) {
      backdrop(g, s, 0, look, 0);
      box(g, 0, 0, s.w, H, "rgba(2,4,5,.55)");
      ground(g, s, t, look, false);
      // Files left where they dropped.
      for (let i = 0; i < s.w / 70; i++) {
        const x = s.hero + 46 + i * 62 + hash(i, 51) * 24;
        g.globalAlpha = 0.7;
        g.drawImage(icon(KINDS[i % KINDS.length], "dim"), Math.round(x), FLOOR - IH + 5 + Math.floor(hash(i, 52) * 5));
        g.globalAlpha = 1;
      }
      box(g, 0, FLOOR + 1, s.w, 2, "#030c08");
      drawAgent(g, s, t, look, "sit", "");
      for (let n = 0; n < 3; n++) {
        const u = mod(t / 4 + n / 3, 1);
        g.globalAlpha = Math.sin(u * Math.PI);
        const x = s.hero + 8 + u * 18 + Math.sin(u * TAU) * 3, y = FLOOR - 34 - u * 34;
        const size = 3 + Math.round(u * 4);
        box(g, x, y, size, 1, "#d5dde6");
        line(g, x + size - 1, y, x, y + size - 1, 1, "#d5dde6");
        box(g, x, y + size - 1, size, 1, "#d5dde6");
      }
      g.globalAlpha = 1;
    },

    ollama(g, s, t, look) {
      backdrop(g, s, t, look, 1);
      ground(g, s, t, look, false);
      // Logs keep arriving, but nothing can analyse them.
      for (let i = 0; i < s.items.length; i += 2) {
        g.globalAlpha = 0.55;
        file(g, s.items[i], s.place(s.items[i], t), "dim", 1);
      }
      g.globalAlpha = 1;
      const mx = Math.round(Math.max(s.hero + 96, Math.min(s.w - 54, s.w * 0.62))), my = FLOOR - 50;
      const blink = mod(t, 1) < 0.6;
      box(g, mx, my, 40, 50, "#140a05");
      for (const [x, y, w, h] of [[0, 0, 40, 1], [0, 49, 40, 1], [0, 0, 1, 50], [39, 0, 1, 50]]) box(g, mx + x, my + y, w, h, look.color);
      sprite(g, [
        "..##....##..", "..##....##..", "..########..", ".##########.", ".#..####..#.", ".##########.",
        "..###..###..", "..##.##.##..", "..###..###..", "...######...", "...######...", "..########..",
      ], mx + 8, my + 6, { "#": blink ? "#ffc9a3" : "#a86a45" });
      for (let r = 0; r < 3; r++) {
        box(g, mx + 6, my + 26 + r * 6, 22, 2, "#3a1d0e");
        box(g, mx + 31, my + 26 + r * 6, 3, 2, blink ? "#ff3d5a" : "#4a1018");
      }
      text(g, "OFFLINE", mx + 7, my + 43, blink ? "#ff5d73" : "#7a2b36");
      const target = { x: mx, y: my + 22 };
      const hand = drawAgent(g, s, t, look, "stand", "#ffb37a");
      const u = mod(t / 2, 1); // one failed call every two seconds
      if (u < 0.45) {
        const end = bolt(g, hand, target, Math.floor(t * 20), u < 0.3 ? 1 : (0.45 - u) / 0.15, Math.min(0.55, u * 2.4));
        stream(g, hand, end, t, 12, 5);
        if (u > 0.18) sparks(g, end.x, end.y, t, 9, "#ffb37a", 15);
      }
      const gap = hand.x + (target.x - hand.x) * 0.66, gy = hand.y + (target.y - hand.y) * 0.66;
      line(g, gap - 5, gy - 5, gap + 5, gy + 5, 2, "#ff3d5a");
      line(g, gap + 5, gy - 5, gap - 5, gy + 5, 2, "#ff3d5a");
      text(g, "?", s.hero + 1, FLOOR - 58 + Math.round(Math.sin(TAU * t / 2)), look.color, 2);
    },

    logs(g, s, t, look) {
      backdrop(g, s, t, look, 1);
      ground(g, s, t, look, false);
      fragments(g, s, t, "rgba(255,80,105,.5)", true);
      // Broken files: the two halves slide apart and jump.
      for (let i = 0; i < s.items.length; i += 2) {
        const p = s.place(s.items[i], t);
        const jump = Math.floor(mod(t, LOOP) * 8);
        const slip = hash(i, jump) < 0.35 ? Math.round((hash(i, jump, 1) - 0.5) * 10) : 2;
        const img = icon("LOG", "bad");
        g.drawImage(img, 0, 0, IW, 11, Math.round(p.x - slip), Math.round(p.y), IW, 11);
        g.drawImage(img, 0, 11, IW, IH - 11, Math.round(p.x + slip), Math.round(p.y + 14), IW, IH - 11);
        line(g, p.x - 2, p.y + 14, p.x + IW + 2, p.y + 10, 1, "#ff8b9c");
      }
      drawAgent(g, s, t, look, "stand", mod(t, 1) < 0.5 ? "#ff6a80" : "#8a2b39");
      const bx = Math.round(s.hero + 34), by = FLOOR - 30;
      g.drawImage(icon("LOG", "bad"), bx, by + 7);
      sparks(g, bx + IW / 2, by + 18, t, 13, "#ff8b9c", 20);
      warning(g, s.hero + 2, FLOOR - 66 + Math.round(Math.sin(TAU * t / 2) * 1.5), look.color, 18);
    },

    error(g, s, t, look) {
      backdrop(g, s, t, look, 0);
      ground(g, s, t, look, false);
      s.items.forEach((item, i) => {
        const p = s.place(item, 2.1);
        const shake = hash(i, Math.floor(mod(t, LOOP) * 12)) < 0.15 ? 3 : 0;
        g.globalAlpha = 0.45;
        g.drawImage(icon(item.kind, "dim"), Math.round(p.x + shake), Math.round(p.y));
      });
      g.globalAlpha = 1;
      drawAgent(g, s, t, look, "stand", "#ff3d5a");
      const mid = Math.round(Math.max(s.hero + 90, s.w / 2));
      g.globalAlpha = 0.7 + 0.3 * Math.cos(TAU * t);
      warning(g, mid, 44, look.color, 48);
      g.globalAlpha = 1;
      text(g, "ERROR", mid - Math.round(textWidth("ERROR", 2) / 2), 98, look.color, 2);
      // Screen glitch: a few strips jump sideways.
      const jump = Math.floor(mod(t, LOOP) * 10);
      if (hash(jump, 61) < 0.3) {
        for (let n = 0; n < 4; n++) {
          const y = Math.floor(hash(jump, n, 62) * (H - 8));
          g.drawImage(g.canvas, 0, y, s.w, 5, Math.round((hash(jump, n, 63) - 0.5) * 16), y, s.w, 5);
        }
      }
      box(g, 0, 0, s.w, H, `rgba(255,30,60,${(0.05 + 0.05 * Math.cos(TAU * t)).toFixed(3)})`);
    },
  };

  function draw(g, s, t, state) {
    g.imageSmoothingEnabled = false;
    g.globalAlpha = 1;
    SCENES[state](g, s, mod(t, LOOP), STATES[state]);
    for (let y = 0; y < H; y += 3) box(g, 0, y, s.w, 1, "rgba(0,0,0,.13)"); // scanlines
  }

  // Header icons: a ring of dots by the name and a waveform in the pill.
  function drawIcons(spin, wave, t, state) {
    const look = STATES[state], moving = state !== "stopped" && state !== "paused";
    const a = spin.getContext("2d"), b = wave.getContext("2d");
    a.clearRect(0, 0, 18, 18);
    for (let i = 0; i < 8; i++) {
      const lag = moving ? mod(i - Math.floor(t * 8), 8) / 8 : 0.5;
      a.globalAlpha = 0.2 + 0.8 * lag;
      box(a, 7.5 + Math.cos((i / 8) * TAU) * 6.5, 7.5 + Math.sin((i / 8) * TAU) * 6.5, 3, 3, look.color);
    }
    b.clearRect(0, 0, 14, 12);
    for (let i = 0; i < 5; i++) {
      const h = moving ? 3 + Math.round(8 * Math.abs(Math.sin(TAU * (t * (1 + (i % 3) * 0.5) + i * 0.17)))) : 3;
      box(b, i * 3, (12 - h) / 2, 2, h, look.color);
    }
  }

  // Which animation matches what the agent last told Watchpost.
  function stateFor(info, now = Date.now()) {
    if (!info) return "error";
    if (info.running === false) return "stopped";
    if (info.enabled === false) return "paused";
    const run = info.last_run;
    if (!run) return info.running === true ? "analyzing" : "stopped";
    const age = run.age_seconds ?? (now - Date.parse(run.finished_at)) / 1000;
    // The agent reports after every full cycle; a long model call can delay one.
    if (info.running !== true && age > (2 * (info.interval_minutes || 5) + 5) * 60) return "stopped";
    if (run.status === "ok") return "analyzing";
    if (/ollama|the answer/i.test(run.error || "")) return "ollama";
    if (run.status === "error" || /watchpost/i.test(run.error || "")) return "logs";
    return "error";
  }

  function node(tag, className, textContent) {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (textContent) n.textContent = textContent;
    return n;
  }

  function create(initial) {
    const root = node("div", "agent-banner");
    const canvas = node("canvas", "agent-banner-scene");
    canvas.setAttribute("aria-hidden", "true");
    const spin = makeCanvas(18, 18), wave = makeCanvas(14, 12);
    spin.className = "agent-banner-spin";
    wave.className = "agent-banner-wave";
    spin.setAttribute("aria-hidden", "true");
    wave.setAttribute("aria-hidden", "true");
    const title = node("span", "agent-banner-title");
    title.setAttribute("role", "status");
    const pillText = node("span");
    const head = node("div", "agent-banner-head");
    const pillBox = node("div", "agent-banner-pill");
    pillBox.append(wave, pillText);
    head.append(spin, node("strong", "", "Agent"), node("span", "agent-banner-bar", "|"), title, pillBox);
    root.append(canvas, head);

    let state = "analyzing", layout = null, last = 0, started = false;
    const g = canvas.getContext("2d");
    const set = (next) => {
      state = STATES[next] ? next : "error";
      root.dataset.state = state;
      // Only write on a change, so a screen reader does not repeat it.
      if (title.textContent !== STATES[state].title) title.textContent = STATES[state].title;
      pillText.textContent = STATES[state].pill;
    };
    const frame = (stamp) => {
      if (!root.isConnected) {
        if (!started) requestAnimationFrame(frame);
        return;
      }
      started = true;
      requestAnimationFrame(frame);
      if (stamp - last < 32) return;
      last = stamp;
      const w = Math.max(160, Math.ceil(canvas.clientWidth / SCALE));
      if (!layout || layout.w !== w) {
        canvas.width = w;
        canvas.height = H;
        layout = scene(w);
      }
      const t = (stamp / 1000) % LOOP;
      draw(g, layout, t, state);
      drawIcons(spin, wave, t, state);
    };
    set(initial);
    requestAnimationFrame(frame);
    return { root, set };
  }

  const label = (state) => STATES[state].pill;

  // The agent's head and shoulders, for the panel where it explains a finding.
  function portrait() {
    const c = makeCanvas(21, 19), g = c.getContext("2d");
    c.className = "agent-portrait";
    c.setAttribute("role", "img");
    c.setAttribute("aria-label", "The SOC agent");
    box(g, 2, 14, 17, 5, "#12271e");
    box(g, 1, 16, 19, 3, "#12271e");
    box(g, 10, 14, 2, 5, "#2f7d55");
    sprite(g, HOOD, 2, 1, { k: "#050b09", h: "#2a5c45", f: "#020403", m: "#0b1a13", E: "#5dff7a" });
    return c;
  }

  return { create, stateFor, label, portrait, states: Object.keys(STATES), LOOP, H, scene, draw };
})();

// ---------- agent status in the top bar ----------
// Shown on every page while signed in; it links to the Agent page.
const AgentStrip = (() => {
  let timer = 0, failures = 0;
  function show(state) {
    const pill = document.querySelector("#k-agent");
    const text = `Agent: ${AgentBanner.label(state)}`;
    pill.dataset.state = state;
    pill.title = text;
    pill.querySelector("#k-agent-text").textContent = text;
    pill.hidden = false;
  }
  async function refresh() {
    if (!document.body.classList.contains("authed")) return;
    try {
      show(AgentBanner.stateFor(await api("/api/agent/status")));
      failures = 0;
    } catch (e) {
      // One missed poll is not worth an alarm; an ended session is handled by api().
      if (e.message !== "Session expired" && ++failures > 1) show("error");
    }
    clearTimeout(timer);
    timer = setTimeout(refresh, 10000);
  }
  return { refresh };
})();

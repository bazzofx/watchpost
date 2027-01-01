// The investigation graph drawn as spider webs: one web per incident with its hub in the
// middle, evidence pinned to the silk and shared entities joined by glowing strands.
import { drawSpider } from "./graph-spider.js";

const TAU = Math.PI * 2;
const SEVERITY = { critical: "#ff8374", high: "#ffc57c", medium: "#52e9d4", low: "#4fe7d2", info: "#4fe7d2" };
const NODE = {
  alert: { color: "#ff8d7c", radius: 10, fill: "#6a2b27" },
  host: { color: "#b6ddda", radius: 11 },
  user: { color: "#81eede", radius: 9 },
  src_ip: { color: "#81eede", radius: 8 },
};
const RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const LOOSE_COLOR = "#8fb0ab";
const BASE = 183;            // web radius the silk and widths were drawn for
const CAPTURE_MS = 3300;
const SPIDERS = [{ phase: 14.1, level: .86, scale: .88 }, { phase: 6.05, level: .77, scale: .87 }, { phase: 1.95, level: .79, scale: .86 }];

const incident = g => g.root.type === "incident";
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const lerp = (a, b, t) => a + (b - a) * t;
const rand = n => { const x = Math.sin(n * 127.1 + 311.7) * 43758.5453123; return x - Math.floor(x); };
const clip = (text, size) => text.length > size ? text.slice(0, size - 1) + "…" : text;
const heading = n => n.type === "alert" ? `ALRT-${n.ref ?? n.id}` : n.type === "src_ip" ? "ip" : n.type;
const detailLine = n => clip(String(n.label ?? n.caption ?? ""), n.type === "alert" ? 24 : 22);
const overlap = (a, b) => a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1];

// A point on a web's silk: one of sixteen spokes, slightly irregular, at a fraction of the radius.
function webPoint(web, i, level, x = 0, y = 0, rx = web.rx, ry = web.ry) {
  const a = i * TAU / 16 - Math.PI / 2 + Math.sin(web.ref * 1.3 + i * 1.9) * .035;
  const r = .92 + .13 * rand(web.ref * 9 + i);
  return { x: x + Math.cos(a) * rx * level * r, y: y + Math.sin(a) * ry * level * r };
}

function line(c, a, b, color, width) {
  c.strokeStyle = color; c.lineWidth = width;
  c.beginPath(); c.moveTo(a.x, a.y); c.lineTo(b.x, b.y); c.stroke();
}

function curve(c, a, mid, b) {
  c.beginPath(); c.moveTo(a.x, a.y); c.quadraticCurveTo(mid.x, mid.y, b.x, b.y);
}

function dot(c, x, y, radius, color, glow, blur) {
  c.shadowColor = glow; c.shadowBlur = blur; c.fillStyle = color;
  c.beginPath(); c.arc(x, y, radius, 0, TAU); c.fill(); c.shadowBlur = 0;
}

// The silk itself, centred on the origin at radius BASE. shadow converts blur to device pixels.
function paintWeb(c, web, ry, shadow, boost) {
  const shape = { ref: web.ref, rx: BASE, ry };
  const at = (i, level) => webPoint(shape, i, level);
  const dark = c.createRadialGradient(0, 0, 36, 0, 0, BASE * 1.15);
  dark.addColorStop(0, "#000000b8"); dark.addColorStop(.65, "#0d202023"); dark.addColorStop(1, "#00000000");
  c.fillStyle = dark; c.beginPath(); c.ellipse(0, 0, BASE * 1.15, ry * 1.17, 0, 0, TAU); c.fill();
  const glow = c.createRadialGradient(0, 0, 33, 0, 0, 100);
  for (const [stop, alpha] of [[0, "00"], [.19, "38"], [.43, "1e"], [.76, "08"], [1, "00"]]) glow.addColorStop(stop, web.color + alpha);
  c.fillStyle = glow; c.beginPath(); c.arc(0, 0, 106, 0, TAU); c.fill();
  c.lineCap = "round"; c.lineJoin = "round";
  for (let i = 0; i < 16; i++) {
    const a = at(i, .25), b = at(i, 1.07);
    line(c, { x: a.x + 1, y: a.y + 3 }, { x: b.x + 1, y: b.y + 3 }, "#000b", 2.3 * boost);
    c.shadowColor = "#b9e8e07a"; c.shadowBlur = 2 * shadow;
    line(c, a, b, `rgba(190,223,221,${.49 + rand(i + web.ref) * .25})`, .94 * boost);
    c.shadowBlur = 0;
    line(c, b, at(i, 1.10 + rand(i * 5 + web.ref) * .08), "#b6d4d08c", .74 * boost);
    if (i % 2 === 0) line(c, at(i, .31), at(i, 1.01), "#ddf7ec42", .4 * boost);
  }
  const ring = (i, level) => {
    const p = at(i, level), q = at((i + 1) % 16, level), sag = .105 + rand(web.ref + i * 3) * .065;
    curve(c, p, { x: (p.x + q.x) / 2 * (1 - sag), y: (p.y + q.y) / 2 * (1 - sag) }, q);
  };
  const levels = [.28, .34, .41, .49, .58, .68, .79, .89, .99];
  levels.forEach((level, k) => {
    for (let i = 0; i < 16; i++) {
      ring(i, level);
      c.strokeStyle = "#0009"; c.lineWidth = 2.1 * boost; c.shadowColor = "#000"; c.shadowBlur = 3 * shadow; c.stroke(); c.shadowBlur = 0;
      ring(i, level);
      c.strokeStyle = `rgba(169,205,200,${.34 + rand(i * 7 + k * 11 + web.ref) * .31 + (k === 8 ? .10 : 0)})`;
      c.lineWidth = (k === 8 ? 1.08 : .85) * boost; c.stroke();
      if (k >= 7 && rand(i * 42 + web.ref) > .25) { ring(i, level - .035); c.strokeStyle = "#b1d4c650"; c.lineWidth = .6 * boost; c.stroke(); }
    }
  });
  for (let i = 0; i < 16; i += 2) {
    const p = at(i, .75 + rand(i + web.ref) * .25);
    dot(c, p.x, p.y, 1.9 * boost, "#c9fff0", "#9dfff4", 7 * shadow);
  }
}

function traceShape(c, type, x, y, r) {
  c.beginPath();
  if (type === "alert") {
    c.moveTo(x, y - r); c.lineTo(x + r, y); c.lineTo(x, y + r); c.lineTo(x - r, y); c.closePath();
  } else if (type === "src_ip") c.rect(x - r * .77, y - r * .77, r * 1.54, r * 1.54);
  else if (type === "host") {
    for (let i = 0; i < 6; i++) {
      const a = i * TAU / 6 + Math.PI / 6;
      c.lineTo(x + Math.cos(a) * r, y + Math.sin(a) * r);
    }
    c.closePath();
  } else c.arc(x, y, r, 0, TAU);
}

function hazard(c, x, y, color, r) {
  c.save(); c.translate(x, y); c.lineJoin = "round"; c.lineCap = "round";
  c.shadowColor = color; c.shadowBlur = 10; c.strokeStyle = color; c.lineWidth = 2.6;
  c.beginPath(); c.moveTo(0, -r); c.lineTo(r * .9, r * .65); c.lineTo(-r * .9, r * .65); c.closePath(); c.stroke();
  c.shadowBlur = 0;
  c.beginPath(); c.moveTo(0, -r * .37); c.lineTo(0, r * .05); c.stroke();
  c.fillStyle = color; c.beginPath(); c.arc(0, r * .36, 1.25, 0, TAU); c.fill();
  c.restore();
}

// The incident disc, drawn at radius 48 and scaled to its web.
function paintHub(c, web, x, y, k, selected) {
  const r = 48, color = web.color, root = web.group.root;
  c.save(); c.translate(x, y); c.scale(k, k);
  const halo = c.createRadialGradient(0, 0, r * .75, 0, 0, r * 1.75);
  for (const [stop, alpha] of [[0, "17"], [.29, "37"], [.55, "13"], [1, "00"]]) halo.addColorStop(stop, color + alpha);
  c.fillStyle = halo; c.beginPath(); c.arc(0, 0, r * 1.75, 0, TAU); c.fill();
  c.shadowColor = color; c.shadowBlur = 17; c.strokeStyle = color + "e0"; c.lineWidth = 1.4; c.fillStyle = "#101416";
  c.beginPath(); c.arc(0, 0, r, 0, TAU); c.fill(); c.stroke(); c.shadowBlur = 0;
  c.lineWidth = .6; c.strokeStyle = color + "55"; c.beginPath(); c.arc(0, 0, r + 10, 0, TAU); c.stroke();
  const inner = c.createRadialGradient(-12, -10, 2, 0, 0, r);
  inner.addColorStop(0, color + "11"); inner.addColorStop(1, "#050a0cd9");
  c.fillStyle = inner; c.beginPath(); c.arc(0, 0, r - 1, 0, TAU); c.fill();
  c.textAlign = "center"; c.textBaseline = "alphabetic"; c.fillStyle = "#fff";
  if (k >= .72) {
    // A long title ("Initial Access → Credential Access") takes two lines instead of being cut off.
    const fits = text => c.measureText(text).width <= 94;
    const clipped = text => { while (text.length > 4 && !fits(text)) text = text.slice(0, -2).trimEnd() + "…"; return text; };
    const title = String(root.label || "");
    c.font = "11px Arial";
    let lines = [title];
    if (c.measureText(title).width > 96) {
      const words = title.split(" ");
      let n = words.length;
      while (n > 1 && !fits(words.slice(0, n).join(" "))) n--;
      lines = [words.slice(0, n).join(" "), words.slice(n).join(" ")].filter(Boolean);
    }
    const lift = lines.length > 1 ? 5 : 0;
    hazard(c, 0, -22 - lift, color, 12);
    c.fillStyle = "#fff"; c.font = "bold 13.5px Arial"; c.fillText("INCIDENT " + root.ref, 0, 8 - lift);
    c.font = "11px Arial"; c.fillStyle = "#d3dedd";
    lines.forEach((line, i) => c.fillText(lines.length > 1 ? clipped(line) : line, 0, 24 - lift + i * 13));
  } else {
    // A small web keeps the number readable and drops the title.
    hazard(c, 0, -15, color, 14);
    c.fillStyle = "#fff"; c.font = "bold 24px Arial"; c.fillText("#" + root.ref, 0, 22);
  }
  if (selected) { c.strokeStyle = "#e7fff8"; c.lineWidth = 2; c.beginPath(); c.arc(0, 0, r + 4, 0, TAU); c.stroke(); }
  c.restore();
}

// Evidence is placed once per layout. Each node takes the free seat on its web that is
// farthest from its neighbours; those that matter most also reserve room for a label box.
function seat(web, members, owners, witnesses, width, height, taken) {
  const u = web.u, lu = web.lu;
  const weight = n => (owners.get(n)?.size > 1 ? 1000 : 0) + (n.type === "alert" ? 100 + (RANK[n.severity] || 0) * 10 : 0) +
    Math.min(99, (witnesses.get(n)?.length || 0));
  const order = [...members].sort((a, b) => weight(b) - weight(a) || a.id - b.id);
  const limit = Math.max(3, Math.round(8 * u * u));
  const angles = [-78, 36, 145, -32, -142, 100, 178, -6, 62, -112, 122, -55, 12, 160, -165, 80, -95, 22, 135, -20, -125, 50, 170, -45];
  const seats = [];
  for (const level of [.74, .96, .55, .86, 1.1, .64]) {
    angles.forEach((deg, i) => {
      const a = (deg + Math.sin(web.ref * 2.3 + i) * 5) * Math.PI / 180;
      seats.push({ dx: Math.cos(a) * web.rx * level, dy: Math.sin(a) * web.ry * level, level });
    });
  }
  const placed = [];
  let labels = 0;
  const left = web.cellX - 14, right = web.cellX + web.cellW + 14;
  for (const n of order) {
    const radius = (NODE[n.type]?.radius || 8) * u;
    const boxW = (Math.max(heading(n).length * 6.6, detailLine(n).length * 5.9) + 16) * lu, boxH = 36 * lu;
    let choice = null;
    const search = labelled => {
      let best = -Infinity;
      for (const s of seats) {
        const x = web.cx + s.dx, y = web.cy + s.dy, r = labelled ? radius : radius * .6;
        if (x < r + 2 || x > width - r - 2 || y < r + 2 || y > height - r - 2) continue;
        const icon = [x - r - 2, y - r - 2, x + r + 2, y + r + 2];
        if (Math.hypot(s.dx, s.dy) < web.hub + r + 4 || taken.some(b => overlap(icon, b))) continue;
        const spread = Math.min(120 * u, ...placed.map(p => Math.hypot(p.dx - s.dx, p.dy - s.dy)));
        const score = spread - Math.abs(s.level - .76) * 220 * u;
        if (score <= best) continue;
        if (!labelled) { best = score; choice = { ...s, icon }; continue; }
        for (const side of [1, -1]) {
          const bx = side > 0 ? x + r + 4 * lu : x - r - 5 * lu - boxW;
          const box = [bx, y - boxH / 2, bx + boxW, y + boxH / 2];
          if (box[0] < Math.max(3, left) || box[2] > Math.min(width - 3, right) || box[1] < 3 || box[3] > height - 26) continue;
          const hubX = clamp(web.cx, box[0], box[2]), hubY = clamp(web.cy, box[1], box[3]);
          if (Math.hypot(hubX - web.cx, hubY - web.cy) < web.hub + 3 || taken.some(b => overlap(box, b))) continue;
          best = score; choice = { ...s, icon, box, side };
          break;
        }
      }
    };
    if (labels < limit) search(true);
    if (!choice) search(false);
    // A crowded web still shows every node: fall back to a spiral of small seats.
    if (!choice) {
      const a = placed.length * 2.39996, level = .45 + .65 * ((placed.length * .618) % 1);
      choice = { dx: Math.cos(a) * web.rx * level, dy: Math.sin(a) * web.ry * level };
    }
    if (choice.box) { labels++; taken.push(choice.box); }
    if (choice.icon) taken.push(choice.icon);
    placed.push(choice);
    web.sites.set(n, { dx: choice.dx, dy: choice.dy, side: choice.side || 1, labelled: !!choice.box });
  }
}

export function createSpaceMap(groups, edges) {
  const owners = new Map(), witnesses = new Map();
  for (const { type, a, b } of edges) if (type === "evidence") {
    if (!witnesses.has(b)) witnesses.set(b, []);
    witnesses.get(b).push(a);
    if (incident(a.group)) {
      if (!owners.has(b)) owners.set(b, new Set());
      owners.get(b).add(a.group);
    }
  }
  // An entity linked to an incident and an unassigned alert still has an incident home.
  for (const [n, homes] of owners) if (!incident(n.group)) {
    n.group.members = n.group.members.filter(m => m !== n);
    n.group = homes.values().next().value; n.group.members.push(n);
  }
  const shared = [...owners].filter(([, homes]) => homes.size > 1);
  const sprites = new Map();
  let webs = [], sites = new Map(), angle = 0, unit = 1;

  function place(n, x, y, width, height) {
    n.x = n.pinned ? clamp(n.pinX * width, 0, width) : x;
    n.y = n.pinned ? clamp(n.pinY * height, 0, height) : y;
  }

  // A slow sway: each web and everything on it drifts by a few pixels.
  function turn(next, width, height) {
    angle = next % TAU;
    const sway = Math.min(width, height) * .007;
    for (const web of webs) {
      const near = .85 + .3 * rand(web.ref);
      web.sx = sway * near * Math.sin(angle * 2);
      web.sy = sway * .6 * near * Math.sin(angle * 3);
      if (web.hubbed) place(web.group.root, web.cx + web.sx, web.cy + web.sy, width, height);
      for (const [n, s] of web.sites) place(n, web.cx + s.dx + web.sx, web.cy + s.dy + web.sy, width, height);
    }
  }

  function layout(active, width, height) {
    if (!width || !height) return;
    webs = []; sites = new Map();
    const loose = [];
    for (const g of [...active].sort((a, b) => (a.root.ref ?? a.root.id) - (b.root.ref ?? b.root.id))) {
      if (!incident(g)) { loose.push(...g.shown); continue; }
      const hubbed = g.shown.includes(g.root);
      webs.push({ group: g, ref: g.root.ref ?? g.root.id, color: SEVERITY[g.root.severity] || SEVERITY.info,
        hubbed, members: g.shown.filter(n => n !== g.root), sites: new Map(), sx: 0, sy: 0 });
    }
    if (loose.length) webs.push({ group: null, ref: 0, color: LOOSE_COLOR, hubbed: false, members: loose, sites: new Map(), sx: 0, sy: 0 });
    const count = webs.length;
    if (!count) return;
    let cols = 1, size = 0;
    for (let c = 1; c <= count; c++) {
      const s = Math.min(width / c, height / Math.ceil(count / c) * 1.05);
      if (s > size) { size = s; cols = c; }
    }
    const rows = Math.ceil(count / cols), cellW = width / cols, cellH = height / rows;
    const taken = [];
    webs.forEach((web, i) => {
      const row = Math.floor(i / cols), inRow = row === rows - 1 ? count - row * cols : cols;
      web.cellX = (width - inRow * cellW) / 2 + (i % cols) * cellW; web.cellW = cellW;
      web.cx = web.cellX + cellW / 2; web.cy = row * cellH + cellH / 2;
      let ry = Math.min(cellH * .46, 330), rx = Math.min(cellW * .445, ry * 1.3);
      ry = Math.min(ry, rx * 1.25);
      web.rx = rx; web.ry = ry;
      web.u = clamp(Math.min(rx, ry) / 177, .5, 1.2);
      web.lu = clamp(web.u, .82, 1.1);
      web.hub = web.hubbed ? 48 * web.u : 0;
      if (web.hubbed) taken.push([web.cx - web.hub, web.cy - web.hub, web.cx + web.hub, web.cy + web.hub]);
    });
    unit = webs.reduce((sum, w) => sum + w.u, 0) / count;
    for (const web of webs) {
      seat(web, web.members, owners, witnesses, width, height, taken);
      for (const [n, s] of web.sites) sites.set(n, { ...s, web });
      if (web.hubbed) sites.set(web.group.root, { dx: 0, dy: 0, web, hub: true });
    }
    turn(angle, width, height);
  }

  // Webs are costly to stroke, so each is rendered once per size and then copied.
  function drawWeb(ctx, web, x, y, zoom, dpr) {
    const k = web.rx * zoom / BASE, ry = BASE * web.ry / web.rx;
    // A lone, large web keeps fine threads; a tiny one gets enough weight to stay visible.
    const base = web.rx / BASE, boost = base > 1.15 ? 1.15 / base : Math.max(1, .75 / k);
    if (typeof document === "undefined") {
      ctx.save(); ctx.translate(x, y); ctx.scale(k, k); paintWeb(ctx, web, ry, 1, boost); ctx.restore();
      return;
    }
    const cap = 2048 / (BASE * 2.6);
    // Supersampled like the silk it copies: fine threads stay crisp on 1x screens.
    const scale = Math.min(cap, 2 ** (Math.round(Math.log2(k * Math.max(2, dpr)) * 4) / 4));
    const halfW = BASE * 1.3, halfH = Math.max(ry * 1.3, 108);
    const key = [web.ref, web.color, ry.toFixed(1), scale, boost.toFixed(2)].join("/");
    let sprite = sprites.get(key);
    if (!sprite) {
      if (sprites.size >= 40) sprites.delete(sprites.keys().next().value);
      sprite = document.createElement("canvas");
      sprite.width = Math.ceil(halfW * 2 * scale); sprite.height = Math.ceil(halfH * 2 * scale);
      const g = sprite.getContext("2d");
      g.setTransform(scale, 0, 0, scale, halfW * scale, halfH * scale);
      paintWeb(g, web, ry, scale / 2, boost);
      sprites.set(key, sprite);
    }
    ctx.drawImage(sprite, x - halfW * k, y - halfH * k, sprite.width / scale * k, sprite.height / scale * k);
  }

  function draw(ctx, { active, visible, links = [], selected, neighborhood, width, height, zoom, cx, cy, focus = 1,
    time = 0, spiders = true, bridges = true, capture = null }) {
    const X = x => width / 2 + (x - cx) * zoom, Y = y => height / 2 + (y - cy) * zoom;
    const z = zoom <= 2 ? zoom : 2 * Math.sqrt(zoom / 2); // furniture grows more slowly than the map
    const dpr = ctx.getTransform?.().a || 1;
    const seen = new Set(visible);
    const age = capture ? time - capture.start : -1;
    const hauled = capture && age >= 0 && age < CAPTURE_MS && seen.has(capture.node) ? capture.node : null;
    const fade = (lit, low) => selected && !lit ? 1 - low * focus : 1;
    const webLit = web => [...(neighborhood || [])].some(n => n && sites.get(n)?.web === web);
    const webAlpha = new Map(webs.map(web => [web, fade(selected && webLit(web), .78)]));
    const webAt = web => ({ x: X(web.cx + web.sx), y: Y(web.cy + web.sy) });
    const onScreen = web => {
      const p = webAt(web), mx = web.rx * 1.3 * zoom, my = web.ry * 1.35 * zoom;
      return p.x + mx > 0 && p.x - mx < width && p.y + my > 0 && p.y - my < height;
    };

    for (const n of visible) {
      n.px = X(n.x); n.py = Y(n.y);
      const s = sites.get(n);
      n.r = !s ? 5 : s.hub ? s.web.hub * z : (NODE[n.type]?.radius || 8) * s.web.u * z * (s.labelled ? 1 : .6);
    }
    ctx.save();
    ctx.textBaseline = "alphabetic"; ctx.lineCap = "round"; ctx.lineJoin = "round";

    for (const web of webs) {
      if (!onScreen(web)) continue;
      const p = webAt(web);
      ctx.globalAlpha = webAlpha.get(web);
      drawWeb(ctx, web, p.x, p.y, zoom, dpr);
      if (!web.group) {
        ctx.fillStyle = "#9fbab6"; ctx.textAlign = "center"; ctx.font = `bold ${Math.max(9, 11 * web.lu * z)}px Arial`;
        ctx.fillText("UNASSIGNED", p.x, p.y + 4);
      }
    }

    const strands = [];
    if (bridges !== false) {
      // Alerts that happened close together are tied with a quiet thread.
      for (const { type, a, b } of links) {
        if (type !== "correlation" || !seen.has(a) || !seen.has(b)) continue;
        ctx.globalAlpha = fade(a === selected || b === selected, .75);
        curve(ctx, { x: a.px, y: a.py }, { x: (a.px + b.px) / 2 + (b.py - a.py) * .16, y: (a.py + b.py) / 2 - (b.px - a.px) * .16 }, { x: b.px, y: b.py });
        ctx.strokeStyle = "#94d2c885"; ctx.lineWidth = .95 * z; ctx.shadowColor = "#71e8dc"; ctx.shadowBlur = 3; ctx.stroke(); ctx.shadowBlur = 0;
      }
      for (const [n, homes] of shared) {
        const own = sites.get(n);
        if (!seen.has(n) || !own || n === hauled) continue;
        for (const web of webs) {
          if (web === own.web || !web.group || !homes.has(web.group)) continue;
          const centre = webAt(web), toward = Math.atan2(n.py - centre.y, n.px - centre.x);
          const anchor = { x: centre.x + Math.cos(toward) * web.rx * .72 * zoom, y: centre.y + Math.sin(toward) * web.ry * .72 * zoom };
          const from = { x: n.px, y: n.py };
          const bend = (rand(n.id + web.ref) - .5) * .42;
          const mid = { x: (from.x + anchor.x) / 2 + (anchor.y - from.y) * bend, y: (from.y + anchor.y) / 2 - (anchor.x - from.x) * bend };
          const high = selected === n;
          ctx.globalAlpha = fade(high || neighborhood?.has(n), .78);
          ctx.shadowColor = "#4dffde"; ctx.shadowBlur = high ? 12 : 7;
          curve(ctx, from, mid, anchor);
          ctx.strokeStyle = high ? "#d9fff5" : "#52d9ce"; ctx.lineWidth = (high ? 2.5 : 1.7) * z; ctx.stroke();
          ctx.shadowBlur = 0; ctx.strokeStyle = "#d9fff081"; ctx.lineWidth = .55 * z; ctx.stroke();
          // From the junction the strand runs on to the alerts that saw this entity there.
          for (const witness of (witnesses.get(n) || []).filter(a => a.group === web.group && seen.has(a)).slice(0, 3)) {
            curve(ctx, anchor, { x: (anchor.x + witness.px) / 2 + (rand(witness.id) - .5) * 30 * z, y: (anchor.y + witness.py) / 2 + 12 * z }, { x: witness.px, y: witness.py });
            ctx.strokeStyle = "#83ead5ab"; ctx.lineWidth = .95 * z; ctx.shadowBlur = 3; ctx.stroke(); ctx.shadowBlur = 0;
          }
          dot(ctx, from.x, from.y, 2.7 * z, "#d5fff3", "#6afff0", 12);
          dot(ctx, anchor.x, anchor.y, 2.7 * z, "#d5fff3", "#6afff0", 12);
          strands.push({ from, mid, anchor, alpha: ctx.globalAlpha });
        }
      }
    }

    // Each piece of evidence hangs from its hub; unassigned evidence hangs from its alert.
    for (const n of visible) {
      const s = sites.get(n);
      if (!s || s.hub || n === hauled || !s.web.hubbed) continue;
      ctx.globalAlpha = fade(neighborhood?.has(n), .85);
      line(ctx, { x: s.web.group.root.px, y: s.web.group.root.py }, { x: n.px, y: n.py },
        s.labelled ? "#daeceab0" : "#98d6c769", (s.labelled ? 1.1 : .65) * z);
    }
    for (const { type, a, b } of links) {
      if (type !== "evidence" || !seen.has(a) || !seen.has(b) || sites.get(a)?.web.group) continue;
      if (sites.get(b)?.web !== sites.get(a)?.web) continue;
      ctx.globalAlpha = fade(a === selected || b === selected, .8);
      line(ctx, { x: a.px, y: a.py }, { x: b.px, y: b.py }, "#98d6c769", .8 * z);
    }
    if (selected) {
      ctx.globalAlpha = focus; ctx.strokeStyle = "#d1e9f79c"; ctx.lineWidth = .95; ctx.beginPath();
      for (const { a, b } of links) if ((a === selected || b === selected) && seen.has(a) && seen.has(b)) {
        ctx.moveTo(a.px, a.py); ctx.lineTo(b.px, b.py);
      }
      ctx.stroke();
    }

    if (time && bridges !== false) strands.forEach(({ from, mid, anchor, alpha }, i) => {
      const t = (time * .00011 + i * .26) % 1, q = 1 - t;
      ctx.globalAlpha = alpha;
      dot(ctx, q * q * from.x + 2 * q * t * mid.x + t * t * anchor.x, q * q * from.y + 2 * q * t * mid.y + t * t * anchor.y,
        2.4 * z, "#c4fff4", "#79ffec", 12);
    });

    // Label boxes first claim their places, so that a late one never covers an early one.
    const boxes = [], rects = [];
    const evidence = visible.filter(n => sites.has(n) && !sites.get(n).hub && n !== hauled);
    const priority = n => n === selected ? 3 : neighborhood?.has(n) ? 2 : sites.get(n).labelled ? 1 : 0;
    const chosen = new Map();
    for (const n of [...evidence].sort((a, b) => priority(b) - priority(a))) {
      const s = sites.get(n), rank = priority(n);
      if (!rank && zoom < 1.6) continue;
      if (n.px < -8 || n.px > width + 8 || n.py < -8 || n.py > height + 8) continue;
      const f = s.web.lu * z;
      ctx.font = `bold ${11.5 * f}px Arial`;
      const first = ctx.measureText(heading(n)).width;
      ctx.font = `${11 * f}px Arial`;
      const w = Math.max(first, ctx.measureText(detailLine(n)).width) + 14 * f, h = 36 * f;
      const radius = (NODE[n.type]?.radius || 8) * s.web.u * z;
      for (const side of [s.side, -s.side]) {
        const x = side > 0 ? n.px + radius + 4 * f : n.px - radius - 5 * f - w;
        const rect = [x, n.py - h / 2, x + w, n.py + h / 2];
        const covered = rects.some(r => overlap(rect, r)) || webs.some(web => {
          if (!web.hubbed) return false;
          const hx = web.group.root.px, hy = web.group.root.py;
          return Math.hypot(clamp(hx, rect[0], rect[2]) - hx, clamp(hy, rect[1], rect[3]) - hy) < web.hub * z;
        });
        if (n !== selected && (covered || rect[0] < 1 || rect[2] > width - 1)) continue;
        rects.push(rect); chosen.set(n, { x, y: rect[1], w, h, f, radius });
        break;
      }
    }

    for (const n of [...evidence].sort((a, b) => chosen.has(a) - chosen.has(b) || (a === selected) - (b === selected))) {
      if (n.px < -200 || n.px > width + 200 || n.py < -40 || n.py > height + 40) continue;
      const box = chosen.get(n), style = NODE[n.type] || NODE.user;
      const color = sites.get(n).web.group ? style.color : LOOSE_COLOR;
      const active = n === selected;
      ctx.globalAlpha = fade(neighborhood?.has(n), .8);
      if (box) {
        const { x, y, w, h, f } = box;
        ctx.fillStyle = "#0b1415ee"; ctx.strokeStyle = active ? color + "a0" : "#263d3c91"; ctx.lineWidth = .8;
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(x, y, w, h, 4 * f); else ctx.rect(x, y, w, h);
        ctx.fill(); ctx.stroke();
        ctx.textAlign = "left"; ctx.fillStyle = "#f3f6f5"; ctx.font = `bold ${11.5 * f}px Arial`;
        ctx.fillText(heading(n), x + 7 * f, y + 13 * f);
        ctx.fillStyle = "#e5eae8"; ctx.font = `${11 * f}px Arial`;
        ctx.fillText(detailLine(n), x + 7 * f, y + 27 * f);
        boxes.push([x + w / 2, y + 13 * f, w], [x + w / 2, y + 27 * f, w]);
      }
      const radius = box ? box.radius : n.r;
      if (box) n.r = radius;
      ctx.shadowColor = color; ctx.shadowBlur = active ? 18 : box ? 7 : 4;
      ctx.fillStyle = style.fill || "#0d2223"; ctx.strokeStyle = color; ctx.lineWidth = (active ? 2.4 : box ? 1.8 : 1.3) * z;
      traceShape(ctx, n.type, n.px, n.py, radius); ctx.fill(); ctx.stroke(); ctx.shadowBlur = 0;
      if (active) { ctx.strokeStyle = "#f1fff4ad"; ctx.lineWidth = .65; traceShape(ctx, n.type, n.px, n.py, radius + 3 * z); ctx.stroke(); }
      if (n.pinned) { ctx.strokeStyle = "#d5fff3"; ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(n.px, n.py, radius + 5, 0, TAU); ctx.stroke(); }
    }

    for (const web of webs) {
      const root = web.group?.root;
      if (!web.hubbed || root === hauled) continue;
      const reach = web.hub * z * 1.8;
      if (root.px + reach < 0 || root.px - reach > width || root.py + reach < 0 || root.py - reach > height) continue;
      ctx.globalAlpha = fade(neighborhood?.has(root) || webLit(web), .75);
      paintHub(ctx, web, root.px, root.py, web.u * z, root === selected);
    }

    if (spiders !== false && webs.length) drawSpiders(ctx, { time, zoom, z, selected, seen, webAt, webAlpha });
    ctx.globalAlpha = 1;
    if (hauled) drawCapture(ctx, hauled, age, { time, zoom, z, width, height, webAt, spiders });
    ctx.canvas.dataset.labels = JSON.stringify(boxes);
    ctx.restore();
  }

  function drawSpiders(ctx, { time, zoom, z, selected, seen, webAt, webAlpha }) {
    const hubs = webs.filter(w => w.group), pool = hubs.length ? hubs : webs, n = pool.length;
    const picks = n >= 6 ? [0, 4, 5] : [0, Math.max(0, n - 2), n - 1];
    const walkers = SPIDERS.map((v, i) => {
      const web = pool[picks[i]], centre = webAt(web);
      const index = v.phase + Math.sin(time * .00021 + web.ref) * .65 + (time * .000045) % 16;
      const a = Math.floor(index) % 16, t = index - Math.floor(index);
      const at = j => webPoint(web, j, v.level, centre.x, centre.y, web.rx * zoom, web.ry * zoom);
      const p = at(a), q = at((a + 1) % 16);
      return { web, x: lerp(p.x, q.x, t), y: lerp(p.y, q.y, t), angle: Math.atan2(q.y - p.y, q.x - p.x) + Math.PI / 2,
        size: 134 * v.scale * clamp(web.u, .55, 1.15) * z };
    });
    // The warm thread: a nearby spider holds the chosen evidence, or the worst alert on its web.
    let prey = selected && seen.has(selected) && sites.get(selected) && !sites.get(selected).hub ? selected : null;
    let holder = prey && walkers.find(w => w.web === sites.get(prey).web);
    if (!prey) {
      holder = walkers[2];
      prey = [...holder.web.sites.keys()].find(m => seen.has(m) && m.type === "alert" && m.severity === "critical");
    }
    if (prey && holder) {
      const from = { x: holder.x, y: holder.y }, to = { x: prey.px, y: prey.py };
      ctx.globalAlpha = webAlpha.get(holder.web);
      curve(ctx, from, { x: (from.x + to.x) / 2, y: Math.max(from.y, to.y) + 40 * z }, to);
      ctx.shadowColor = "#ffa760"; ctx.shadowBlur = 10; ctx.strokeStyle = "#ffbf86"; ctx.lineWidth = 2 * z; ctx.stroke();
      ctx.shadowBlur = 0; ctx.strokeStyle = "#ffe0ad"; ctx.lineWidth = .7 * z; ctx.stroke();
    }
    for (const w of walkers) {
      ctx.globalAlpha = webAlpha.get(w.web);
      drawSpider(ctx, w.x, w.y, w.angle, time ? time * .005 + w.web.ref : null, w.size);
    }
  }

  // A spider goes out on a thread and hauls a newly seen node into its place.
  function drawCapture(ctx, node, age, { time, zoom, z, width, height, webAt, spiders }) {
    const web = sites.get(node)?.web;
    if (!web) return;
    const centre = webAt(web), i = (node.id * 5 + 3) % 16;
    const outside = webPoint(web, i, 1.46, centre.x, centre.y, web.rx * zoom, web.ry * zoom);
    const from = { x: clamp(outside.x, 12, width - 12), y: clamp(outside.y, 15, height - 15) };
    const t = clamp(age / 1700, 0, 1), ease = 1 - (1 - t) * (1 - t);
    const x = lerp(from.x, node.px, ease), y = lerp(from.y, node.py, ease);
    const start = { x: centre.x - web.rx * .23 * zoom, y: centre.y - web.ry * .45 * zoom };
    const f = clamp((age - 700) / 1800, 0, 1);
    const spider = { x: lerp(start.x, x, f * .86), y: lerp(start.y, y, f * .86) };
    ctx.save();
    curve(ctx, spider, { x: (spider.x + x) / 2, y: (spider.y + y) / 2 + 30 * z }, { x, y });
    ctx.strokeStyle = "#ffc48d"; ctx.lineWidth = 2.2 * z; ctx.shadowColor = "#ff995b"; ctx.shadowBlur = 12; ctx.stroke();
    ctx.shadowBlur = 0; ctx.strokeStyle = "#ffe5a5"; ctx.lineWidth = .6 * z; ctx.stroke();
    ctx.shadowColor = "#ff7767"; ctx.shadowBlur = 12; ctx.strokeStyle = "#ffab85"; ctx.fillStyle = "#702d26"; ctx.lineWidth = 2 * z;
    traceShape(ctx, node.type === "incident" ? "alert" : node.type, x, y, 10 * z); ctx.fill(); ctx.stroke(); ctx.shadowBlur = 0;
    const flip = x > width - 150;
    ctx.textAlign = flip ? "right" : "left"; ctx.fillStyle = "#fff2e4"; ctx.font = `bold ${12 * z}px Arial`;
    const kind = node.type === "src_ip" ? "IP" : node.type.toUpperCase();
    ctx.fillText(age < 1700 ? `INCOMING ${kind}` : "CAPTURING", x + (flip ? -14 : 14) * z, y - 8 * z);
    ctx.font = `${11 * z}px Arial`;
    ctx.fillText(clip(String(node.caption ?? node.label ?? ""), 28), x + (flip ? -14 : 14) * z, y + 7 * z);
    if (spiders !== false) drawSpider(ctx, spider.x, spider.y, Math.atan2(y - spider.y, x - spider.x) + Math.PI / 2,
      time * .008, 100 * clamp(unit, .55, 1.15) * z);
    ctx.restore();
  }

  return { shared, owners, layout, turn, draw, get angle() { return angle; } };
}

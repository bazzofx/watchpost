"use strict";

// RadialContextMenu: a right-click wheel of eight wedges around a reticle. A wedge is picked by direction.
// Slot 0 is north and they run clockwise. A direction means the same thing on every kind of row, so an action
// that does not apply is greyed out where it is, never moved. The action lists (RadialMenus, below) use the
// console helpers in app.js when they run; this file loads first and needs nothing from them until then.
var Radial = (() => {   // var: app.js reads globalThis.Radial, which a const would not set
  const SLOTS = 8, SIZE = 360 / SLOTS, START = -SIZE / 2, MARGIN = 8, FLICK = 12;
  const INNER = 40, OUTER = 160, HOUSING = 170;   // hub edge, wedge edge, outside of the titanium ring
  const SVG = "http://www.w3.org/2000/svg";
  const targets = new WeakMap();
  let open = null;

  // Where the wheel goes: on the mouse, pushed inside the screen near an edge, shrunk on a very small one.
  function place(x, y, width, height) {
    const scale = Math.min(1, (Math.min(width, height) / 2 - MARGIN) / HOUSING);
    const reach = HOUSING * scale + MARGIN;
    const inside = (value, size) => Math.min(Math.max(value, reach), size - reach);
    return { x: inside(x, width), y: inside(y, height), scale };
  }

  // The wedge at (dx, dy) from the centre, or -1 on the hub and outside the wheel.
  function sectorAt(dx, dy, scale = 1) {
    const distance = Math.hypot(dx, dy);
    if (distance < INNER * scale || distance > HOUSING * scale) return -1;
    const angle = Math.atan2(dx, -dy) * 180 / Math.PI;
    return Math.floor(((angle - START + 720) % 360) / SIZE);
  }

  const point = (cx, cy, deg, r) => {
    const rad = deg * Math.PI / 180;
    return [cx + r * Math.sin(rad), cy - r * Math.cos(rad)];
  };

  function svg(tag, attrs = {}, parent = null) {
    const node = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    if (parent) parent.append(node);
    return node;
  }

  const at = (cx, cy, deg, r) => point(cx, cy, deg, r).map((n) => n.toFixed(2)).join(" ");
  const arcPath = (cx, cy, a0, a1, r) => `M ${at(cx, cy, a0, r)} A ${r} ${r} 0 0 1 ${at(cx, cy, a1, r)}`;
  const wedgePath = (cx, cy, a0, a1, inner, outer) => `M ${at(cx, cy, a0, inner)} L ${at(cx, cy, a0, outer)}`
    + ` A ${outer} ${outer} 0 0 1 ${at(cx, cy, a1, outer)} L ${at(cx, cy, a1, inner)}`
    + ` A ${inner} ${inner} 0 0 0 ${at(cx, cy, a0, inner)} Z`;

  // Gradients and the carbon weave. They are referenced from attributes: url(#id) in a stylesheet would
  // resolve against the stylesheet's address, not this page.
  function paints(ring) {
    const defs = svg("defs", {}, ring);
    const gradient = (tag, id, attrs, stops) => {
      const node = svg(tag, { id, ...attrs }, defs);
      stops.forEach(([offset, color, opacity = 1]) => svg("stop", { offset, "stop-color": color, "stop-opacity": opacity }, node));
    };
    gradient("linearGradient", "radial-metal", { x1: "0", y1: "0", x2: "1", y2: "1" },
      [["0", "#8b929c"], ["0.22", "#3a3f46"], ["0.5", "#1b1e23"], ["0.78", "#4a5058"], ["1", "#23272d"]]);
    gradient("radialGradient", "radial-hub-face", { cx: "0.45", cy: "0.35", r: "0.75" },
      [["0", "#20242b"], ["0.7", "#0d1014"], ["1", "#05060a"]]);
    gradient("linearGradient", "radial-specular", { x1: "0", y1: "0", x2: "0", y2: "1" },
      [["0", "#ffffff", 0.16], ["0.45", "#ffffff", 0]]);
    const weave = svg("pattern", { id: "radial-weave", width: 6, height: 6, patternUnits: "userSpaceOnUse" }, defs);
    svg("path", { d: "M0 0h3v3H0zM3 3h3v3H3z", fill: "#ffffff", "fill-opacity": 0.035 }, weave);
    svg("path", { d: "M3 0h3v3H3zM0 3h3v3H0z", fill: "#000000", "fill-opacity": 0.25 }, weave);
  }

  function label(group, text, x, y) {
    const node = svg("text", { x, y, "text-anchor": "middle", "dominant-baseline": "middle" }, group);
    const words = text.split(" ");
    const lines = words.length > 1 && text.length > 9 ? [words[0], words.slice(1).join(" ")] : [text];
    lines.forEach((line, i) => {
      svg("tspan", { x, dy: i ? "1.2em" : `${-(lines.length - 1) * 0.6}em` }, node).textContent = line;
    });
  }

  function highlight(index) {
    if (!open || open.index === index) return;
    open.index = index;
    open.wedges.forEach((w, i) => w?.classList.toggle("on", i === index));
    const slot = open.slots[index];
    open.caption.replaceChildren();
    if (!slot) return;
    const name = document.createElement("strong");
    name.textContent = slot.label;
    const about = document.createElement("span");
    about.textContent = slot.disabled || slot.detail || "";
    open.caption.append(name, about);
  }

  function close() {
    if (!open) return;
    const { layer, back, stop } = open;
    open = null;
    stop();
    layer.remove();
    if (back?.isConnected) back.focus({ preventScroll: true });
  }

  function run(index) {
    const slot = open?.slots[index];
    if (!slot || slot.disabled) return;
    const context = open.slots.context || {};
    close();   // first, so a dialog the action opens returns focus to the row
    console.info("radial action", { action: slot.label, ...context });
    globalThis.toast?.(`${slot.label}${context.host ? ` · ${context.host}` : ""}`);
    slot.run(context);
  }

  function step(by) {
    const from = open.index < 0 ? (by > 0 ? -1 : 0) : open.index;
    for (let n = 1; n <= SLOTS; n++) {
      const i = (from + by * n + SLOTS * SLOTS) % SLOTS;
      if (open.slots[i] && !open.slots[i].disabled) { highlight(i); open.wedges[i].focus(); return; }
    }
  }

  function onKey(ev) {
    ev.preventDefault();
    ev.stopPropagation();   // Esc must not also leave the page behind
    if (ev.key === "Escape") return close();
    if (ev.key === "Tab") return step(ev.shiftKey ? -1 : 1);
    if (ev.key === "ArrowRight" || ev.key === "ArrowDown") return step(1);
    if (ev.key === "ArrowLeft" || ev.key === "ArrowUp") return step(-1);
    if (ev.key === "Enter" || ev.key === " ") return run(open.index);
    if (/^[1-8]$/.test(ev.key)) run(Number(ev.key) - 1);
  }

  function show(slots, px, py, row) {
    close();
    const width = document.documentElement.clientWidth, height = document.documentElement.clientHeight;
    const { x, y, scale } = place(px, py, width, height);
    const inner = INNER * scale, outer = OUTER * scale;
    const layer = document.createElement("div");
    layer.className = "radial-layer";
    const ring = svg("svg", { class: "radial-ring", width, height, role: "menu", "aria-label": "Row actions", tabindex: "-1" });
    paints(ring);
    const circle = (r, cls, attrs = {}) => svg("circle", { cx: x, cy: y, r, class: cls, ...attrs }, ring);
    circle((outer + HOUSING * scale) / 2, "radial-housing", { stroke: "url(#radial-metal)", "stroke-width": 8 * scale });

    const wedges = [];
    for (let i = 0; i < SLOTS; i++) {
      const slot = slots[i] || null;
      const a0 = START + i * SIZE, a1 = a0 + SIZE;
      const shape = wedgePath(x, y, a0, a1, inner, outer);
      const group = svg("g", { class: `radial-wedge${slot ? (slot.disabled ? " off" : "") : " empty"}` }, ring);
      svg("path", { d: shape, class: "radial-slice" }, group);
      svg("path", { d: shape, class: "radial-weave", fill: "url(#radial-weave)" }, group);
      svg("path", { d: shape, class: "radial-specular", fill: "url(#radial-specular)" }, group);
      for (const r of [outer - 1.5, inner + 4]) svg("path", { d: arcPath(x, y, a0 + 1.5, a1 - 1.5, r), class: "radial-rim" }, group);
      wedges.push(slot ? group : null);
      if (!slot) continue;
      group.setAttribute("role", "menuitem");
      group.setAttribute("tabindex", "-1");
      group.setAttribute("aria-label", slot.disabled ? `${slot.label}: ${slot.disabled}` : slot.label);
      if (slot.disabled) group.setAttribute("aria-disabled", "true");
      label(group, slot.label, ...point(x, y, a0 + SIZE / 2, (inner + outer) / 2 + 6 * scale));
    }
    // Dividers, the notches machined into the housing, and the bevel on both its edges.
    for (let i = 0; i < SLOTS; i++) {
      const [x1, y1] = point(x, y, START + i * SIZE, inner), [x2, y2] = point(x, y, START + i * SIZE, outer);
      svg("line", { x1, y1, x2, y2, class: "radial-bar" }, ring);
      svg("path", { d: arcPath(x, y, i * SIZE - 9, i * SIZE + 9, outer + 5 * scale), class: "radial-notch" }, ring);
    }
    circle(outer, "radial-bevel");
    circle(HOUSING * scale, "radial-bevel");

    // The hub: a recessed reticle.
    circle(36 * scale, "radial-hub", { fill: "url(#radial-hub-face)", stroke: "url(#radial-metal)", "stroke-width": 5 * scale });
    circle(24 * scale, "radial-sight");
    circle(14 * scale, "radial-sight");
    for (let deg = 0; deg < 360; deg += 45) {
      const [x1, y1] = point(x, y, deg, (deg % 90 ? 21 : 7) * scale), [x2, y2] = point(x, y, deg, (deg % 90 ? 27 : 28) * scale);
      svg("line", { x1, y1, x2, y2, class: "radial-sight" }, ring);
    }
    circle(2.6, "radial-dot");

    const caption = document.createElement("div");
    caption.className = "radial-caption";
    caption.setAttribute("aria-live", "polite");
    layer.append(ring, caption);

    const from = (ev) => sectorAt(ev.clientX - x, ev.clientY - y, scale);
    layer.addEventListener("pointermove", (ev) => highlight(from(ev)));
    layer.addEventListener("click", (ev) => { const i = from(ev); if (i < 0) close(); else run(i); });
    // Holding the right button, moving and letting go picks too, where the menu opens on press. It takes a
    // real move: near an edge the wheel is shifted, so the press itself can be over a wedge.
    let swallow = 0;
    layer.addEventListener("pointerup", (ev) => {
      if (ev.button !== 2 || from(ev) < 0 || Math.hypot(ev.clientX - px, ev.clientY - py) < FLICK) return;
      swallow = Date.now();
      run(from(ev));
    });
    layer.addEventListener("contextmenu", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      if (Date.now() - swallow > 100) close();
    });
    ring.addEventListener("keydown", onKey);

    const gone = () => close();
    const watch = new MutationObserver(() => { if (!row.isConnected) close(); });
    watch.observe(document.body, { childList: true, subtree: true });
    for (const name of ["resize", "blur", "hashchange"]) window.addEventListener(name, gone);
    window.addEventListener("scroll", gone, true);
    const stop = () => {
      watch.disconnect();
      for (const name of ["resize", "blur", "hashchange"]) window.removeEventListener(name, gone);
      window.removeEventListener("scroll", gone, true);
    };

    open = { layer, slots, wedges, caption, stop, back: document.activeElement, index: -1 };
    document.body.append(layer);
    const below = y + HOUSING * scale + 10;
    const above = y - HOUSING * scale - 54;
    caption.style.left = `${Math.min(Math.max(x, 130), width - 130)}px`;
    caption.style.top = `${below + 46 < height ? below : above > 0 ? above : height - 54}px`;
    ring.focus({ preventScroll: true });
  }

  const rowOf = (node) => {
    for (let n = node; n && n !== document; n = n.parentNode) if (targets.has(n)) return n;
    return null;
  };

  // build(row) returns the eight slots: null, or { label, detail, disabled: reason, run(context) }.
  // The array's `context` describes the row and is handed to the action that is run.
  function attach(row, build) {
    targets.set(row, build);
    if (!row.hasAttribute("tabindex")) row.setAttribute("tabindex", "0");   // reachable by keyboard
    row.setAttribute("aria-keyshortcuts", "Shift+F10");
  }

  function listen() {
    document.addEventListener("contextmenu", (ev) => {
      // The browser's own menu stays on links, fields, selected text and with Shift held.
      if (ev.defaultPrevented || ev.shiftKey || ev.target.closest?.("a, input, select, textarea, label")) return;
      const selection = window.getSelection();
      if (selection && !selection.isCollapsed && selection.containsNode(ev.target, true)) return;
      const row = rowOf(ev.target);
      if (!row) return;
      ev.preventDefault();
      show(targets.get(row)(row), ev.clientX, ev.clientY, row);
    });
    document.addEventListener("keydown", (ev) => {
      if (open || !(ev.key === "ContextMenu" || (ev.key === "F10" && ev.shiftKey))) return;
      const row = rowOf(ev.target);
      if (!row) return;
      ev.preventDefault();
      const box = row.getBoundingClientRect();
      show(targets.get(row)(row), box.left + Math.min(box.width / 2, 320), box.top + box.height / 2, row);
    });
  }

  if (typeof document !== "undefined") listen();
  return { attach, close, isOpen: () => open !== null, place, sectorAt };
})();

// What each direction does, per kind of row:
// 0 exception, 1 details, 2 hunt host, 3 hunt source IP, 4 hunt user, 5 copy, 6 endpoint, 7 status or decision.
const RadialMenus = (() => {
  const slot = (label, detail, run, disabled = null) => ({ label, detail, run, disabled });
  const notAdmin = () => (can("admin") ? null : "admin only");
  const notAnalyst = () => (can("analyst") ? null : "analyst only");
  const hunt = (field, value) => openHunt(`${field}:${huntValue(String(value))} last:7d`);
  const huntSlot = (label, field, value, none) => slot(label, value ?? "", () => hunt(field, value), value ? null : none);
  const endpointSlot = (host) => slot("Open endpoint", host ?? "", () => { location.hash = endpointHash(host); },
    host ? null : "no host on this log");

  async function copy(text) {
    try { await navigator.clipboard.writeText(text); }
    catch {
      // Over plain http there is no clipboard API.
      const box = el("textarea", { "aria-hidden": "true" });
      box.value = text;
      document.body.append(box);
      box.select();
      const done = document.execCommand("copy");
      box.remove();
      if (!done) return toast("The browser would not copy", true);
    }
    toast("Copied");
  }
  const copySlot = (label, text) => slot(label, text.length > 60 ? `${text.slice(0, 57)}…` : text, () => copy(text));

  // An endpoint exception filled from one log. `from` names the rule when the row belongs to an alert.
  const exceptionFromEvent = (summary, from) => guarded(async () => {
    const [full, endpoint] = await Promise.all([api(`/api/events/${summary.id}`),
      api(`/api/endpoints?host=${encodeURIComponent(summary.host)}`)]);
    if (!from && full.alerts.length === 1) {
      const alert = await api(`/api/alerts/${full.alerts[0].id}`);
      from = { rule_id: alert.rule_id, title: alert.title };
    }
    const seed = {};
    for (const key of ["dest_ip", "dest_port", "src_ip", "user"]) {
      if (full[key] !== null && full[key] !== undefined && full[key] !== "") seed[key] = full[key];
    }
    endpointExceptionDialog(endpoint, from, seed);
  });

  // The row an action was picked on, for the log line and for the callback.
  const on = (context, slots) => Object.assign(slots,
    { context: { event: null, host: null, user: null, sourceIp: null, ruleId: null, ...context } });

  // A log: in Hunt, in Events, on an alert's page or an endpoint's.
  const event = (e, row, from = null) => on({ event: e.id, host: e.host, user: e.user, sourceIp: e.src_ip, ruleId: from?.rule_id ?? null }, [
    slot("Add exception", e.host ?? "", () => exceptionFromEvent(e, from), notAdmin() || (e.host ? null : "no host on this log")),
    slot("Event details", `Event #${e.id}`, () => guarded(() => eventDialog(e.id, row))),
    huntSlot("Hunt host", "host", e.host, "no host on this log"),
    huntSlot("Hunt source IP", "src_ip", e.src_ip, "no source IP"),
    huntSlot("Hunt user", "user", e.user, "no user on this log"),
    copySlot("Copy message", eventMessage(e)),
    endpointSlot(e.host),
    null,
  ]);

  // An alert in the queue. A list row carries no evidence, so it is read when an action needs it.
  function alert(a) {
    const withAlert = (then) => () => guarded(async () => then(await api(`/api/alerts/${a.id}`)));
    const fromEvidence = (key, what, then) => withAlert((full) => {
      const values = [...new Set((full.evidence || []).map((x) => x[key]).filter(Boolean))];
      if (!values.length) return toast(`This alert's evidence names no ${what}`, true);
      if (values.length > 1) toast(`Using ${values[0]}, the first of ${values.length}`);
      return then(values[0]);
    });
    const status = a.status === "open" ? ["Investigate", () => setStatus(a.id, { status: "investigating" })]
      : a.status === "resolved" ? ["Reopen", () => setStatus(a.id, { status: "open" })]
        : ["Resolve", () => resolveDialog(a.id)];
    return on({ alert: a.id, ruleId: a.rule_id }, [
      slot("Add exception", `Alert #${a.id}`, withAlert((full) => alertExceptionDialog(full)), notAdmin()),
      slot("Open alert", `Alert #${a.id}`, () => go("alerts", a.id)),
      slot("Hunt host", "from the evidence", fromEvidence("host", "host", (v) => hunt("host", v))),
      slot("Hunt source IP", "from the evidence", fromEvidence("src_ip", "source IP", (v) => hunt("src_ip", v))),
      slot("Hunt user", "from the evidence", fromEvidence("user", "user", (v) => hunt("user", v))),
      copySlot("Copy title", a.title),
      slot("Open endpoint", "from the evidence", fromEvidence("host", "host", (v) => { location.hash = endpointHash(v); })),
      slot(status[0], `Alert #${a.id}`, status[1], notAnalyst()),
    ]);
  }

  // A would-be alert in an endpoint's learning pool.
  function finding(e, p) {
    const decided = p.status === "pending" ? null : "already decided";
    return on({ host: e.host, ruleId: p.rule_id }, [
      slot("Add exception", p.title, () => endpointExceptionDialog(e, p),
        notAdmin() || decided || (e.rules.some((r) => r.id === p.rule_id) ? null : "this rule takes no endpoint exception")),
      slot("Open alert", p.alert_id ? `Alert #${p.alert_id}` : "", () => go("alerts", p.alert_id), p.alert_id ? null : "not raised as an alert"),
      huntSlot("Hunt host", "host", e.host, "no host"),
      null,
      slot("Hunt user", "", () => {}, "a finding names no single user"),
      copySlot("Copy title", p.title),
      null,
      slot("Raise alert", p.title, () => endpointAction(e.host, `/api/endpoints/pool/${p.id}/alert`, {}, (r) => `Alert #${r.alert_id} raised`),
        notAnalyst() || decided),
    ]);
  }

  // A command an endpoint ran while its processes were being learned.
  function command(e, p, x, row) {
    const admin = notAdmin() || (p.stage === "learning" ? "finish learning first" : null);
    const text = commandText(x.args);
    return on({ host: e.host }, [
      slot("Exclude", "stop storing this command", () => approveProcessDialog(e, p, x),
        admin || (x.status === "approved" ? "already excluded" : null)),
      slot("Details", x.exe, () => { const d = row.querySelector("details"); d.open = !d.open; }),
      huntSlot("Hunt host", "host", e.host, "no host"),
      null,
      slot("Hunt user", "", () => {}, "only a user number is recorded"),
      copySlot("Copy command", text),
      null,
      slot("Reject", "keep storing this command", () => endpointAction(e.host, "/api/endpoints/process/reject",
        { host: e.host, pattern_ids: x.ids || [x.id] }, (r) => `${countText(r.rejected, "pattern")} rejected`),
      admin || (x.status === "pending" ? null : "already decided")),
    ]);
  }

  return { event, alert, finding, command };
})();

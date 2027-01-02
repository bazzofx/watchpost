// static/app/views/incidents.js
// The incident board, and the workbench for one incident (styles: the "incident workbench" block in views.css).
// Full Enterprise kill chain for one incident. `tactics` is [name, short] in kill-chain order
// (dashboard.js TACTICS). Fired stages come from the incident; technique ids come from the
// grouped rule metadata. A stage the catalog does not name is appended, not dropped.
function incidentKillChain(tactics, incident) {
  const names = tactics.map((pair) => pair[0]);
  const seen = new Set(names);
  for (const name of incident.stages || []) {
    if (name && !seen.has(name)) {
      seen.add(name);
      names.push(name);
    }
  }
  const byTactic = new Map();
  for (const group of incident.techniques_by_tactic || []) {
    const ids = [];
    for (const t of group.techniques || []) {
      const id = typeof t === "string" ? t : t && t.id;
      if (id && !ids.includes(id)) ids.push(id);
    }
    byTactic.set(group.tactic, ids);
  }
  const fired = new Set(incident.stages || []);
  return names.map((name) => ({ name, fired: fired.has(name), techniques: byTactic.get(name) || [] }));
}

function killChainList(incident) {
  const stages = incidentKillChain(TACTICS, incident);
  return el("div", { class: "killchain-wrap" },
    el("ol", { class: "killchain", "aria-label": "ATT&CK kill chain. Filled stages fired in this incident. Dim stages were not observed." },
      stages.map((s) => el("li", { class: s.fired ? "kc fired" : "kc quiet" },
        el("span", { class: "kc-name" }, s.name),
        el("span", { class: "sr-only" }, s.fired ? ", observed. " : ", not observed. "),
        el("span", { class: "kc-ids" }, s.techniques.length ? s.techniques.join(" ") : "—")))),
    el("p", { class: "muted kc-note" }, "Filled stages fired in this incident. Dim stages were not observed."));
}

// Plain correlation rule (correlate.rule_summary). The server sentence wins; the fallback matches
// the default 30-minute window so the entity list is never unlabeled.
function correlationRule(incident) {
  const text = incident && typeof incident.correlation_rule === "string" ? incident.correlation_rule.trim() : "";
  return text || "Alerts that share a source IP, account, or host within 30 minutes are grouped into this incident.";
}

// ---------- incidents ----------
// The standalone board owns its panel read. The live dashboard shares the board components.
async function incidentList() {
  const result = await readView("incidents", async () => {
    await Live.refreshIncidents();
    const inc = Live.incidents;
    const alerts = inc.state === "ok" ? [] : await api("/api/alerts?limit=200");
    return { inc, alerts };
  });
  if (!result) return;
  const { inc, alerts } = result;
  render(
    el("div", { class: "page-head" }, el("h1", {}, "Incidents"), inc.state === "ok" ? null : incidentFallbackChip(inc.state)),
    inc.state !== "ok" ? el("p", { class: "muted" }, inc.state === "error" ? inc.error
      : "Alerts become incidents once the correlation engine ships (GET /api/incidents). Until then this board groups alerts by status.") : null,
    el("div", { class: "board big", "data-kbd-list": "incidents" }, ...incidentBoard(inc, alerts, 50)));
  restoreSelection(`[data-kbd-list] a.bcard[href="#incidents/${state.restore}"]`);
}

// ---------- incident workbench ----------
// Linked alerts whose notes and playbooks are read for the drawer and popover.
const IW_ALERT_DETAILS = 20;
// Alerts drawn in the graph and flow, and timeline dots. The dock lists everything.
const IW_DRAWN = 6;
const IW_DOTS = 300;

const IW_ICONS = {
  pdf: "M4 1.5h5.5L12.5 4.5v10h-8.500zM9 1.5V5h3.500M6 8.500h4.500M6 11h4.500",
  md: "M4 1.5h5.500L12.500 4.500v10H4zM6.500 8 5 9.500 6.500 11M9.500 8 11 9.500 9.500 11",
  json: "M6 2.500C4.500 2.500 4.500 4 4.500 5.500S4 8 3 8c1 0 1.500 1 1.500 2.500s0 3 1.500 3M10 2.500c1.500 0 1.500 1.500 1.500 3S12 8 13 8c-1 0-1.500 1-1.500 2.500s0 3-1.500 3",
  sheet: "M3 2.500h10v11H3zM3 6h10M3 9.500h10M7 6v7.500",
  check: "m3 8.500 3.500 3.500L13 4.500",
  stop: "M8 1.500a6.500 6.500 0 1 0 0 13 6.500 6.500 0 0 0 0-13zM6 6l4 4M10 6l-4 4",
  reopen: "M3.500 8a4.500 4.500 0 1 0 1.500-3.400L3 6.500M3 2.500v4h4",
  note: "M2.500 2.500h11v7l-4 4h-7zM13.500 9.500h-4v4",
  list: "m2 4 1.500 1.500L6 3M2 11l1.500 1.500L6 10M8.500 4.500H14M8.500 11.500H14",
  shield: "M8 1.500 13.500 3.500v4c0 3.500-2.300 5.800-5.500 7-3.200-1.200-5.500-3.500-5.500-7v-4z",
  server: "M2.500 2.500h11v4.500h-11zM2.500 9h11v4.500h-11zM4.500 4.800h.01M4.500 11.300h.01",
  close: "m4 4 8 8M12 4l-8 8",
};

function iwSvg(tag, attrs = {}, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children.flat()) if (c !== null && c !== undefined && c !== false) node.append(c);
  return node;
}

const iwIcon = (name) => iwSvg("svg", { viewBox: "0 0 16 16", class: "iw-icon", "aria-hidden": "true" }, iwSvg("path", { d: IW_ICONS[name] }));
const iwClock = (ts) => (ts ? fmtTime(ts).slice(11) || fmtTime(ts) : "—");
const iwCut = (text, max) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);
const iwPrivateIp = (ip) => /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|f[cd]|fe80|::1)/i.test(ip || "");

// The picture of an incident, taken only from its own alerts and evidence: who acted, the system at
// the center, one step per alert, and what each step's evidence points at.
function iwModel(incident) {
  const entities = incident.entities || {};
  const events = incident.events || [];
  const hosts = entities.host || [];
  const ips = entities.src_ip || [];
  const users = entities.user || [];
  const host = hosts[0] || null;
  // A private address is the one host's own only when everything it sent is that host's traffic out to a
  // public address. An internal attacker hitting the host has a private destination and stays an actor.
  const egress = (e) => e.host === host && /^(fw_allow|fw_deny|network_connection)$/.test(e.event_type || "")
    && Boolean(e.dest_ip) && !iwPrivateIp(e.dest_ip);
  const own = hosts.length === 1 && ips.find((ip) => {
    const sent = events.filter((e) => e.src_ip === ip);
    return iwPrivateIp(ip) && sent.length > 0 && sent.every(egress);
  });
  const center = host
    ? { label: own ? `${host} (${own})` : host, kind: "host" }
    : ips[0] ? { label: ips[0], kind: "ip" } : { label: users[0] || incident.title || "incident", kind: users[0] ? "user" : "host" };

  const actors = [];
  const actor = (label, kind, note) => {
    if (label && label !== center.label && label !== own && !actors.some((a) => a.label === label)) actors.push({ label, kind, note });
  };
  users.forEach((u) => actor(u, "user", "Account on the incident"));
  ips.forEach((ip) => actor(ip, "ip", "Source IP on the incident"));
  if (!actors.length) {
    for (const e of events) {
      const found = /\bfor (?:user )?([a-z_][\w.-]*)\s*(?:\(|$)/i.exec(e.message || "");
      if (found) actor(found[1], "user", "Account named in an evidence message");
    }
  }

  const steps = (incident.alerts || []).slice(0, IW_DRAWN).map((a) => {
    const evidence = events.filter((e) => (e.alert_ids || []).includes(a.id));
    const source = evidence.find((e) => e.source)?.source;
    const dest = evidence.find((e) => e.dest_ip);
    const user = evidence.find((e) => e.user);
    const program = evidence.map((e) => /^([\w./-]+(?:\([\w.:-]+\))?)(?:\[\d+\])?:/.exec(e.message || "")?.[1]).find(Boolean);
    const lead = dest || user || evidence[0];
    const indicator = dest ? { label: dest.dest_ip, kind: "net", type: dest.event_type }
      : user ? { label: user.user, kind: "user", type: user.event_type }
        : program ? { label: program.replace(/:session\)/, ")"), kind: "proc", type: lead?.event_type }
          : lead ? { label: lead.event_type || "event", kind: "proc", type: lead.event_type } : null;
    const name = a.rule_name || a.rule_id || `alert ${a.id}`;
    return { id: a.id, label: source || name, time: iwClock(a.first_seen), title: a.title, rule: name, indicator };
  });
  return { center, actors: actors.slice(0, IW_DRAWN), steps,
    more: (incident.alerts || []).length - steps.length + (incident.alerts_omitted || 0),
    moreActors: Math.max(0, actors.length - IW_DRAWN) };
}

// Rows of one column, centred in the drawing.
const iwRows = (count, height, gap) => Array.from({ length: count }, (_, n) => height / 2 + (n - (count - 1) / 2) * gap);

// Anything tagged with data-alerts lights up together when one of its alerts is selected.
function iwPick(ids, onSelect, label) {
  if (!ids.length) return {};
  return { "data-alerts": ids.join(" "), tabindex: "0", role: "button", "aria-label": label,
    onclick: () => onSelect(ids[0], ids),
    onkeydown: (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); onSelect(ids[0], ids); } } };
}

function iwGlyph(kind) {
  const paths = {
    host: "M-10-11h20v8h-20zM-10 2h20v8h-20z",
    user: "M0-11.5a5.500 5.500 0 1 0 .01 0M-10 9c0-6 20-6 20 0",
    ip: "M0-9a9 9 0 1 0 .01 0M-9 0h18M0-9c-5 5-5 13 0 18M0-9c5 5 5 13 0 18",
    net: "M0-9a9 9 0 1 0 .01 0",
    log: "M-6-9h9l4 4V9H-6z",
    proc: "m-6-4 4 4-4 4M1 5h6",
  };
  return iwSvg("path", { d: paths[kind] || paths.proc, class: `iw-glyph ${kind === "net" ? "iw-net" : ""}` });
}

function iwGraph(model, onSelect) {
  // Extras are things seen nearby that no alert points at. Half go above the steps and half below.
  const extras = model.extras || [];
  const above = Math.floor(extras.length / 2);
  const slots = model.steps.length + extras.length;
  const height = Math.max(300, Math.max(slots, model.actors.length) * 108);
  const slotY = iwRows(slots, height, 108);
  const stepY = slotY.slice(above, above + model.steps.length);
  const extraY = [...slotY.slice(0, above), ...slotY.slice(above + model.steps.length)];
  const actorY = iwRows(model.actors.length, height, 90);
  const mid = height / 2;
  const centerX = model.actors.length ? 350 : 200;
  const edges = [], related = [], nodes = [];
  const all = model.steps.flatMap((s) => s.ids || [s.id]);
  const node = (x, y, r, kind, label, sub, ids, hint, extra) => iwSvg("g", { class: `iw-node ${extra || ""}`,
    transform: `translate(${x}, ${y})`, ...iwPick(ids, onSelect, `Highlight ${label}`) },
  iwSvg("title", {}, hint || label),
  iwSvg("circle", { r, class: "iw-circle" }), iwGlyph(kind),
  iwSvg("text", { y: r + 17, "text-anchor": "middle", class: "iw-label" }, iwCut(label, 26)),
  sub ? iwSvg("text", { y: r + 30, "text-anchor": "middle", class: "iw-sub" }, sub) : null);

  model.actors.forEach((a, n) => {
    edges.push(iwSvg("line", { x1: 145, y1: actorY[n], x2: centerX, y2: mid }));
    nodes.push(node(145, actorY[n], 24, a.kind, a.label, null, all, `${a.note}: ${a.label}`));
  });
  nodes.push(node(centerX, mid, 30, model.center.kind, `★ ${model.center.label}`, null, [], model.center.label, "iw-center"));
  model.steps.forEach((s, n) => {
    edges.push(iwSvg("line", { x1: centerX, y1: mid, x2: 585, y2: stepY[n] }));
    const ids = s.ids || [s.id];
    nodes.push(node(585, stepY[n], 24, "log", s.label, `(${s.time})`, ids, s.title));
    if (!s.indicator) return;
    related.push(iwSvg("line", { x1: 585, y1: stepY[n], x2: 780, y2: stepY[n] }),
      iwSvg("line", { x1: centerX, y1: mid, x2: 780, y2: stepY[n], class: "iw-dashed" }));
    nodes.push(node(780, stepY[n], 22, s.indicator.kind, s.indicator.label, s.indicator.threat ? "threat listed" : null, ids,
      `From this alert's evidence: ${s.indicator.label}`, `iw-related ${s.indicator.threat ? "iw-listed" : ""}`));
  });
  extras.forEach((x, n) => {
    related.push(iwSvg("line", { x1: centerX, y1: mid, x2: 780, y2: extraY[n], class: "iw-dashed" }));
    nodes.push(node(780, extraY[n], 20, x.kind, x.label, null, x.ids, `Seen nearby, not evidence: ${x.label}`, "iw-related iw-extra"));
  });
  const drawing = iwSvg("svg", { viewBox: `0 0 920 ${height + 20}`, class: "iw-graph", role: "group",
    "aria-label": "Root cause graph: actors, the affected system, each alert and what its evidence points at." },
  iwSvg("g", { class: "iw-edges" }, edges), iwSvg("g", { class: "iw-edges iw-related" }, related), nodes);
  // It shrinks to leave the flow in view, but never so far that the labels of a busy incident get unreadable.
  drawing.style.minHeight = `${Math.round(height * 0.72)}px`;
  return drawing;
}

// Left to right: actor, system, each alert, what it reached, and the ATT&CK techniques.
function iwFlow(model, incident, onSelect) {
  const rows = Math.max(1, model.steps.length);
  const height = Math.max(132, rows * 62);
  const ys = iwRows(rows, height, 62);
  const mid = height / 2;
  const boxes = [], links = [];
  const box = (x, y, w, text, cls, ids) => {
    boxes.push(iwSvg("g", { class: `iw-box ${cls}`, ...iwPick(ids, onSelect, `Highlight ${text}`) },
      iwSvg("title", {}, text),
      iwSvg("rect", { x, y: y - 19, width: w, height: 38, rx: 2 }),
      iwSvg("text", { x: x + w / 2, y: y + 4, "text-anchor": "middle" }, iwCut(text, Math.floor(w / 7.400)))));
    return { in: [x, y], out: [x + w, y] };
  };
  const link = (a, b) => {
    const half = (b.in[0] - a.out[0]) / 2;
    links.push(iwSvg("path", { class: "iw-link", "marker-end": "url(#iw-arrow)",
      d: `M${a.out[0]} ${a.out[1]}C${a.out[0] + half} ${a.out[1]} ${b.in[0] - half} ${b.in[1]} ${b.in[0] - 6} ${b.in[1]}` }));
  };
  const all = model.steps.flatMap((s) => s.ids || [s.id]);
  const actor = model.actors[0];
  const start = actor ? box(8, mid, 190, `${actor.label}${model.actors.length > 1 ? ` +${model.actors.length - 1}` : ""}`, "iw-host", all) : null;
  const center = box(248, mid, 190, model.center.label, "iw-host", all);
  if (start) link(start, center);
  const ends = model.steps.map((s, n) => {
    const ids = s.ids || [s.id];
    const step = box(488, ys[n], 250, `${s.label} · ${s.time}`, "iw-ev", ids);
    link(center, step);
    if (!s.indicator) return step;
    const reached = box(788, ys[n], 220, `${s.indicator.type || "event"} · ${s.indicator.label}`,
      s.indicator.threat ? "iw-ev iw-listed" : "iw-ev", ids);
    link(step, reached);
    return reached;
  });
  const ids = (incident.techniques || []).map((t) => t.id);
  const tactics = (incident.stages || []).join(", ");
  const text = ids.length ? `MITRE ${ids.join(" ")} ${tactics}` : tactics || "No mapped technique";
  const tech = box(1058, mid, 300, text, "iw-tech", all);
  ends.forEach((end) => link({ out: [Math.max(end.out[0], 1008), end.out[1]] }, tech));
  ends.filter((end) => end.out[0] < 1008).forEach((end) => links.push(iwSvg("path", { class: "iw-link", d: `M${end.out[0]} ${end.out[1]}H1008` })));
  return iwSvg("svg", { viewBox: `0 0 1366 ${height}`, class: "iw-flow", role: "group", "aria-label": "Root cause flow, left to right." },
    iwSvg("defs", {}, iwSvg("marker", { id: "iw-arrow", viewBox: "0 0 8 8", refX: 2, refY: 4, markerWidth: 8, markerHeight: 8, orient: "auto" },
      iwSvg("path", { d: "M0 0 8 4 0 8z", class: "iw-arrow" }))),
    links, boxes);
}

// One dot per evidence event, placed by time and stacked when several share a moment.
function iwChart(incident, onSelect) {
  const events = (incident.events || []).slice(0, IW_DOTS).filter((e) => !Number.isNaN(Date.parse(e.ts)));
  if (!events.length) return el("p", { class: "muted" }, "No evidence events to plot.");
  const first = Date.parse(events[0].ts), last = Date.parse(events[events.length - 1].ts);
  const span = last - first || 1;
  const x = (t) => (last === first ? 600 : 40 + ((t - first) / span) * 1120);
  const stack = new Map();
  const dots = events.map((e) => {
    const at = x(Date.parse(e.ts));
    const slot = Math.round(at / 14);
    const level = stack.get(slot) || 0;
    stack.set(slot, level + 1);
    return iwSvg("g", { class: "iw-dot", ...iwPick(e.alert_ids || [], onSelect, `Event at ${fmtTime(e.ts)}`) },
      iwSvg("title", {}, `${fmtTime(e.ts)} ${e.event_type}: ${eventMessage(e)}`),
      iwSvg("circle", { cx: at, cy: 100 - (level % 8) * 12, r: 6 }));
  });
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => new Date(first + span * f).toISOString());
  return iwSvg("svg", { viewBox: "0 0 1200 136", class: "iw-chart", role: "group", "aria-label": "Evidence events over time." },
    iwSvg("path", { class: "iw-grid", d: "M20 112H1180M20 64H1180M20 16H1180" }),
    last === first
      ? iwSvg("text", { x: 600, y: 130, "text-anchor": "middle" }, iwClock(events[0].ts))
      : ticks.map((t, n) => iwSvg("text", { x: 40 + n * 280, y: 130, "text-anchor": "middle" }, iwClock(t).replace(/\.\d+/, ""))),
    dots);
}

// Plain restatement of the stored alerts. Nothing here is generated or guessed.
function iwExplain(incident, trigger) {
  const events = incident.events || [];
  const steps = (incident.alerts || []).slice(0, IW_DRAWN).map((a, n) => {
    const evidence = events.find((e) => (e.alert_ids || []).includes(a.id));
    return el("p", {}, el("b", {}, `${n + 1}. ${a.title} (${iwClock(a.first_seen)}). `), a.explanation || "",
      evidence ? el("code", { class: "iw-raw" }, eventMessage(evidence)) : null);
  });
  const mapped = (incident.techniques || []).map((t) => `${t.id} ${t.name} (${t.tactic})`).join("; ");
  $("#modal-body").replaceChildren(el("div", { class: "iw-explain" },
    el("h2", {}, `Root cause summary: Incident #${incident.id}`),
    el("p", { class: "muted" }, "Built from this incident's alerts and evidence, in time order. It states what was recorded, not a verdict."),
    ...steps,
    mapped ? el("p", {}, el("b", {}, "MITRE ATT&CK: "), mapped) : null,
    el("p", {}, el("b", {}, "Why these are one incident: "), correlationRule(incident)),
    el("div", { class: "row" }, el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Close"))));
  openModal(trigger, { closeOutside: true });
}

function iwToolButton(label, icon, attrs = {}, ...extra) {
  return el("button", { type: "button", class: "iw-tool", "data-tip": label, "aria-label": label, ...attrs }, iwIcon(icon), ...extra);
}

// The report downloads every role had, drawn as icons; an incident adds its case timeline.
function iwDownloads(kind, id) {
  const links = [...reportLinks(kind, id).children, ...(kind === "incidents" ? [
    el("a", { href: `/api/incidents/${id}/case.json`, download: "" }, "Case timeline (JSON)"),
    el("a", { href: `/api/incidents/${id}/case.md`, download: "" }, "Case timeline (Markdown)")] : [])];
  const icons = ["pdf", "md", "json", "sheet"];
  links.forEach((a, n) => {
    a.className = "iw-tool";
    a.dataset.tip = a.textContent;
    a.setAttribute("aria-label", a.textContent);
    a.replaceChildren(iwIcon(icons[n]));
  });
  return el("span", { class: "iw-group incident-downloads" }, links);
}

// Highlighting: every element tagged with a selected key lights up. A second pick clears it.
function iwSelection(scope) {
  let chosen = [];
  const clear = el("button", { type: "button", class: "iw-link-btn iw-clear", hidden: true, onclick: () => select(null) }, "Clear highlight");
  function select(keys) {
    const next = keys === null || keys === undefined ? [] : [keys].flat().map(String);
    chosen = next.join(" ") === chosen.join(" ") ? [] : next;
    for (const node of scope().querySelectorAll("[data-alerts]")) {
      node.classList.toggle("iw-on", node.dataset.alerts.split(" ").some((key) => chosen.includes(key)));
    }
    clear.hidden = !chosen.length;
  }
  return { clear, select, chosen: () => chosen };
}

// The notes popover: a button with a count, and a panel holding the list and whatever adds to it.
function iwPopover(label, heading, list, ...foot) {
  const badge = el("span", { class: "iw-badge" }, "…");
  const button = iwToolButton("Notes", "note", { "aria-expanded": "false", onclick: () => toggle() }, badge);
  button.classList.add("iw-notes-btn");
  const popover = el("section", { class: "iw-popover", "aria-label": label, hidden: true },
    el("div", { class: "iw-panel-head" }, heading, iwToolButton("Close notes", "close", { onclick: () => toggle(false) })),
    list,
    el("div", { class: "iw-panel-foot" }, foot));
  function toggle(on = popover.hidden) {
    popover.hidden = !on;
    button.setAttribute("aria-expanded", String(on));
  }
  return { badge, button, popover, toggle };
}

// The playbook drawer, sliding in from the right.
function iwDrawer(title, subtitle, body) {
  const drawer = el("aside", { class: "iw-drawer", "aria-label": title, hidden: true },
    el("div", { class: "iw-panel-head" },
      el("div", {}, el("h2", {}, title), el("p", { class: "muted" }, subtitle)),
      iwToolButton("Close playbook", "close", { onclick: () => toggle(false) })),
    body);
  const backdrop = el("div", { class: "iw-backdrop", hidden: true, onclick: () => toggle(false) });
  function toggle(on) { drawer.hidden = backdrop.hidden = !on; }
  return { drawer, backdrop, toggle };
}

// Free zoom and pan: the wheel or a pinch zooms about the pointer, dragging moves, both only change the viewBox.
function iwPanZoom(svg) {
  const [, , width, height] = svg.getAttribute("viewBox").split(" ").map(Number);
  const within = (value, low, high) => Math.min(high, Math.max(low, value));
  let x = 0, y = 0, scale = 1;
  // The middle of the view stays on the drawing, so it cannot be lost off the edge.
  function show(left, top, next) {
    scale = next;
    const w = width / scale, h = height / scale;
    x = within(left + w / 2, 0, width) - w / 2;
    y = within(top + h / 2, 0, height) - h / 2;
    svg.setAttribute("viewBox", `${x} ${y} ${w} ${h}`);
  }
  // A screen point in drawing units.
  const toDrawing = (cx, cy) => new DOMPoint(cx, cy).matrixTransform(svg.getScreenCTM().inverse());
  function zoom(factor, at = { x: x + width / scale / 2, y: y + height / scale / 2 }) {
    const next = within(scale * factor, 0.5, 6);
    show(at.x - (at.x - x) * scale / next, at.y - (at.y - y) * scale / next, next);
  }
  // By screen pixels.
  function move(dx, dy) {
    const unit = svg.getScreenCTM().a;
    show(x - dx / unit, y - dy / unit, scale);
  }
  const reset = () => show(0, 0, 1);

  const pointers = new Map();
  let start = null, dragged = false;
  const release = (ev) => {
    pointers.delete(ev.pointerId);
    if (!pointers.size) svg.classList.remove("iw-panning");
  };
  svg.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    const speed = ev.deltaMode === 1 ? 0.05 : ev.ctrlKey ? 0.01 : 0.0015;
    zoom(Math.exp(-ev.deltaY * speed), toDrawing(ev.clientX, ev.clientY));
  }, { passive: false });
  svg.addEventListener("pointerdown", (ev) => {
    if (ev.pointerType === "mouse" && ev.button !== 0) return;
    pointers.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
    if (pointers.size === 1) { start = { x: ev.clientX, y: ev.clientY }; dragged = false; }
  });
  svg.addEventListener("pointermove", (ev) => {
    const last = pointers.get(ev.pointerId);
    if (!last) return;
    if (ev.pointerType === "mouse" && !(ev.buttons & 1)) return release(ev);
    // A few pixels of wobble is still a click on a node.
    if (!dragged && pointers.size === 1 && Math.hypot(ev.clientX - start.x, ev.clientY - start.y) < 4) return;
    dragged = true;
    svg.classList.add("iw-panning");
    svg.setPointerCapture(ev.pointerId);
    const now = { x: ev.clientX, y: ev.clientY };
    if (pointers.size === 1) move(now.x - last.x, now.y - last.y);
    else {
      const other = [...pointers].find(([id]) => id !== ev.pointerId)[1];
      const gap = (p) => Math.hypot(p.x - other.x, p.y - other.y) || 1;
      zoom(gap(now) / gap(last), toDrawing((now.x + other.x) / 2, (now.y + other.y) / 2));
      move((now.x - last.x) / 2, (now.y - last.y) / 2);
    }
    pointers.set(ev.pointerId, now);
  });
  svg.addEventListener("pointerup", release);
  svg.addEventListener("pointercancel", release);
  // The click that ends a drag must not also select what is under it.
  svg.addEventListener("click", (ev) => { if (dragged) { ev.stopPropagation(); dragged = false; } }, true);
  svg.addEventListener("keydown", (ev) => {
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    const act = { ArrowLeft: () => move(40, 0), ArrowRight: () => move(-40, 0), ArrowUp: () => move(0, 40), ArrowDown: () => move(0, -40),
      "+": () => zoom(1.25), "=": () => zoom(1.25), "-": () => zoom(0.8), 0: reset }[ev.key];
    if (act) { ev.preventDefault(); act(); }
  });
  svg.setAttribute("tabindex", "0");
  return { zoomIn: () => zoom(1.25), zoomOut: () => zoom(0.8), reset };
}

// The graph with its zoom buttons.
function iwGraphPanel(model, onSelect, omitted) {
  const graph = iwGraph(model, onSelect);
  const view = iwPanZoom(graph);
  return el("div", { class: "iw-graph-panel" },
    el("div", { class: "iw-graph-scroll" }, graph),
    omitted ? el("p", { class: "muted iw-more" }, omitted) : null,
    el("div", { class: "iw-zoom", role: "group", "aria-label": "Graph zoom" },
      el("button", { type: "button", class: "ghost", "aria-label": "Zoom in", title: "Zoom in (+ or scroll)", onclick: view.zoomIn }, "+"),
      el("button", { type: "button", class: "ghost", "aria-label": "Zoom out", title: "Zoom out (- or scroll)", onclick: view.zoomOut }, "−"),
      el("button", { type: "button", class: "ghost", "aria-label": "Reset view", title: "Reset view (0)", onclick: view.reset }, "⟲")));
}

const iwPanelHead = (title, note) => el("div", { class: "iw-head" }, el("h3", {}, title), el("span", { class: "muted" }, note));

// The two views above the dock: the graph and flow, or the event timeline.
function iwViews(graphPanels, chartPanel) {
  const views = [["graph", "Root Cause Graph"], ["timeline", "Timeline & Evidence"]];
  const buttons = views.map(([key, label]) => el("button", { type: "button", class: "iw-tab", "aria-pressed": String(key === "graph"),
    onclick: () => {
      views.forEach(([name], n) => buttons[n].setAttribute("aria-pressed", String(name === key)));
      chartPanel.hidden = key !== "timeline";
      graphPanels.forEach((panel) => { panel.hidden = key === "timeline"; });
    } }, label));
  return buttons;
}

const iwTagRows = (wrap, keys) => {
  wrap.querySelectorAll("tbody tr").forEach((tr, n) => { if (keys[n]?.length) tr.dataset.alerts = keys[n].join(" "); });
  return wrap;
};

// Evidence as a table or as raw log lines. `menu` builds a row's right-click menu.
function iwEvidence(events, onSelect, menu) {
  const pick = (e) => e.alert_ids?.length && onSelect(e.alert_ids);
  const view = iwTagRows(table(["Time", "Type", "User", "Source IP", "Host", "Message"],
    events.map((e) => ({ menu: (at) => menu(e, at),
      cells: [stamp(e.ts), e.event_type, entityLink("user", e.user),
        el("span", {}, el("code", {}, entityLink("src_ip", e.src_ip)), " ", threatMark(e.threat)), entityLink("host", e.host),
        el("button", { type: "button", class: "iw-msg", disabled: !e.alert_ids?.length, onclick: () => pick(e) }, eventMessage(e))] })),
    null, null, "No evidence events."), events.map((e) => e.alert_ids));
  const log = el("div", { class: "iw-log", hidden: true }, events.map((e) =>
    el("button", { type: "button", "data-alerts": (e.alert_ids || []).join(" "), onclick: () => pick(e) },
      el("span", { class: "muted" }, `${e.ts} `), [e.host, `[${e.event_type}]`, e.src_ip ? `src=${e.src_ip}` : null, eventMessage(e)].filter(Boolean).join(" "))));
  const modes = [["table", "Table"], ["log", "Raw Log"]];
  const buttons = modes.map(([key, label]) => el("button", { type: "button", class: "iw-tab", "aria-pressed": String(key === "table"),
    onclick: () => {
      modes.forEach(([name], n) => buttons[n].setAttribute("aria-pressed", String(name === key)));
      view.hidden = key !== "table";
      log.hidden = key !== "log";
    } }, label));
  return { content: [view, log], extra: el("div", { class: "iw-tabs", role: "group", "aria-label": "Evidence display" }, buttons) };
}

// The lower dock. `extra` controls show in the head only while their tab is open.
function iwDock(label, sections) {
  const panes = sections.map((s, n) => el("div", { hidden: n !== 0 }, [s.content].flat(2)));
  sections.forEach((s, n) => { if (s.extra) s.extra.hidden = n !== 0; });
  const buttons = sections.map((s, n) => el("button", { type: "button", class: "iw-tab", "aria-pressed": String(n === 0), onclick: () => {
    sections.forEach((other, m) => {
      panes[m].hidden = m !== n;
      buttons[m].setAttribute("aria-pressed", String(m === n));
      if (other.extra) other.extra.hidden = m !== n;
    });
  } }, s.label));
  return el("section", { class: "iw-dock", "aria-label": label },
    el("div", { class: "iw-dock-head" }, el("div", { class: "iw-tabs" }, buttons), sections.map((s) => s.extra || null)),
    el("div", { class: "iw-scroll" }, panes));
}

// Toolbar, sidebar, canvas over dock, then the floating panels.
function iwPage({ toolbar, sidebar, assetsTarget, clear, canvas, dock, notes, drawer }) {
  const related = el("input", { type: "checkbox", role: "switch", "aria-label": "Show related assets", checked: true,
    onchange: (ev) => assetsTarget.classList.toggle("iw-no-related", !ev.target.checked) });
  const root = el("div", { class: "iw" }, toolbar,
    el("div", { class: "iw-body" }, sidebar,
      el("div", { class: "iw-main" },
        el("div", { class: "iw-canvas-bar" },
          el("label", { class: "iw-switch" }, related, el("span", {}, "Show related assets")),
          el("span", { class: "muted" }, "Click any node or row to link it in soft yellow"), clear),
        el("div", { class: "iw-canvas" }, canvas),
        dock)),
    notes.popover, drawer.backdrop, drawer.drawer);
  // A click anywhere else on the page closes the notes, without a listener that outlives this view.
  root.addEventListener("click", (ev) => {
    if (!notes.popover.hidden && !notes.popover.contains(ev.target) && !notes.button.contains(ev.target)) notes.toggle(false);
  });
  return root;
}

// The status strip wraps to a second row on narrower screens, so the page is sized from where it starts.
function iwShow(root) {
  render(root);
  const fit = new ResizeObserver(() => {
    if (!root.isConnected) return fit.disconnect();
    root.style.setProperty("--iw-top", `${Math.round(root.getBoundingClientRect().top + window.scrollY)}px`);
  });
  fit.observe($("#strip"));
}

// Esc closes what is open before it leaves the page.
function iwEscape(drawer, notes, leave) {
  if (!drawer.drawer.hidden) drawer.toggle(false);
  else if (!notes.popover.hidden) notes.toggle(false);
  else leave();
}

async function incidentDetail(id) {
  if (Number(state.viewId) !== id) return;
  const i = await readView("incidents", () => api(`/api/incidents/${id}`));
  if (!i) return;
  const setIncident = (body) => guarded(async () => {
    await api(`/api/incidents/${id}/status`, { method: "POST", body });
    toast(`Incident #${id} is now ${body.status}.`);
    Live.statusChanged();
    incidentDetail(id);
  });
  const stillHere = () => state.view === "incidents" && Number(state.viewId) === id;
  const model = iwModel(i);
  const events = i.events || [];
  let details = [];  // linked alerts with their notes and playbooks, read after the page is drawn
  const selection = iwSelection(() => root);
  const select = selection.select;

  // ---- notes popover ----
  const noteList = el("div", { class: "iw-scroll" }, el("p", { class: "muted" }, "Loading notes…"));
  const noteTitle = el("h2", {}, "Notes");
  const target = el("select", { name: "alert", "aria-label": "Alert to attach the note to" },
    (i.alerts || []).map((a) => el("option", { value: a.id }, `#${a.id} ${a.title}`)));
  const noteForm = el("form", { class: "iw-note-form", hidden: true },
    target,
    el("textarea", { name: "body", rows: 3, maxlength: 5000, required: true, placeholder: "Write an investigation note…", "aria-label": "Investigation note" }),
    el("div", { class: "iw-end" },
      el("button", { type: "button", class: "ghost", onclick: () => showNoteForm(false) }, "Cancel"),
      el("button", { type: "submit" }, "Save note")));
  const addNote = can("analyst") && i.alerts?.length
    ? el("button", { type: "button", class: "ghost iw-wide", onclick: () => showNoteForm(true) }, "Add note") : null;
  function showNoteForm(on) {
    noteForm.hidden = !on;
    addNote.hidden = on;
    if (!on) return;
    // Evidence can point at an alert past the page's alert cap, which the list does not offer.
    const picked = selection.chosen()[0];
    if ((i.alerts || []).some((a) => String(a.id) === picked)) target.value = picked;
    noteForm.querySelector("textarea").focus();
  }
  noteForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    guarded(async () => {
      const alertId = target.value;  // read before reset() puts the list back on its first option
      await api(`/api/alerts/${alertId}/notes`, { method: "POST", body: { body: new FormData(noteForm).get("body") } });
      noteForm.reset();
      showNoteForm(false);
      toast(`Note added to alert #${alertId}.`);
      await loadDetails();
    });
  });
  const notes = iwPopover("Incident notes", noteTitle, noteList,
    el("p", { class: "muted" }, "Notes are saved on the incident's alerts and shown here together."), noteForm, addNote);

  // ---- playbook drawer ----
  const drawerBody = el("div", { class: "iw-scroll" }, el("p", { class: "muted" }, "Loading playbooks…"));
  const drawer = iwDrawer(`Response playbook: Incident #${i.id}`,
    [(i.stages || []).join(", "), model.center.label].filter(Boolean).join(" · "), drawerBody);

  let detailRead = 0;  // only the newest read draws: a slow earlier one must not undo a note or a step
  async function loadDetails() {
    const read = ++detailRead;
    const wanted = (i.alerts || []).slice(0, IW_ALERT_DETAILS);
    const results = await Promise.allSettled(wanted.map((a) => api(`/api/alerts/${a.id}`)));
    if (read !== detailRead || !stillHere() || !root.isConnected) return;
    details = results.filter((r) => r.status === "fulfilled").map((r) => r.value);
    const missed = results.length - details.length + Math.max(0, (i.alerts || []).length - wanted.length) + (i.alerts_omitted || 0);
    const rest = () => (missed ? el("p", { class: "muted" }, `${missed} more alerts are not read here. Open them from the alert timeline.`) : null);
    const found = details.flatMap((a) => (a.notes || []).map((n) => ({ ...n, alert: a.id })))
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
    notes.badge.textContent = String(found.length);
    noteTitle.textContent = `Notes (${found.length})`;
    noteList.replaceChildren(...[
      ...found.map((n) => el("div", { class: "iw-note" },
        el("div", { class: "iw-note-head" }, el("b", {}, n.author), el("span", { class: "mono muted" }, fmtTime(n.created_at))),
        el("p", {}, n.body), el("a", { href: `#alerts/${n.alert}`, class: "muted" }, `Alert #${n.alert}`))),
      found.length ? null : el("p", { class: "muted" }, "No notes yet."), rest()].filter(Boolean));
    const reload = () => guarded(loadDetails);
    drawerBody.replaceChildren(...[
      ...details.map((a) => el("div", { class: "iw-playbook" },
        el("a", { href: `#alerts/${a.id}` }, `Alert #${a.id}: ${a.title}`),
        playbookCard(a, reload))),
      details.length ? null : el("p", { class: "muted" }, "No alert playbooks to show."), rest()].filter(Boolean));
  }

  // ---- toolbar ----
  const viewButtons = el("span", { class: "iw-tabs" });
  const actions = [];
  if (can("analyst")) {
    if (i.status === "open") actions.push(["Start investigating", "check", "iw-primary", "investigating"]);
    if (i.status !== "resolved") actions.push(["Resolve", "stop", "", "resolved"]);
    else actions.push(["Reopen", "reopen", "", "open"]);
  }
  const toolbar = el("div", { class: "iw-bar" },
    el("div", { class: "iw-crumbs" },
      el("span", { class: "iw-brand" }, iwIcon("shield")),
      backLink("#incidents", "← Incidents"),
      el("h1", { title: i.title }, `Incident #${i.id}: ${i.title}`),
      el("nav", { class: "iw-tabs", "aria-label": "Workspace tabs" }, viewButtons,
        el("button", { type: "button", class: "iw-tab", onclick: () => { notes.toggle(false); drawer.toggle(true); } }, iwIcon("list"), "Playbook"))),
    el("div", { class: "iw-tools" },
      iwDownloads("incidents", id),
      actions.map(([label, icon, cls, next]) => {
        const button = iwToolButton(label, icon, { onclick: () => setIncident({ status: next }) });
        if (cls) button.classList.add(cls);
        return button;
      }),
      notes.button));

  // ---- left sidebar ----
  const row = (k, v) => [el("dt", {}, k), el("dd", {}, v)];
  const matrix = el("div", { class: "iw-matrix", hidden: true }, killChainList(i));
  const matrixToggle = el("button", { type: "button", class: "iw-link-btn", "aria-expanded": "false", onclick: () => {
    matrix.hidden = !matrix.hidden;
    matrixToggle.textContent = matrix.hidden ? `Show ${incidentKillChain(TACTICS, i).length} tactics` : "Hide matrix";
    matrixToggle.setAttribute("aria-expanded", String(!matrix.hidden));
  } }, `Show ${incidentKillChain(TACTICS, i).length} tactics`);
  const highlights = (i.alerts || []).map((a) => {
    const evidence = events.find((e) => (e.alert_ids || []).includes(a.id));
    return el("div", { class: "iw-hl", "data-alerts": a.id },
      el("button", { type: "button", class: "iw-hl-pick", onclick: () => select(a.id) },
        el("span", { class: "iw-hl-head" }, el("b", {}, iwClock(a.first_seen)),
          el("small", {}, [(a.techniques || []).map((t) => t.id).join(" "), a.severity, a.status].filter(Boolean).join(" · "))),
        el("span", { class: "iw-hl-title" }, a.title),
        evidence ? el("code", { class: "iw-raw" }, eventMessage(evidence)) : null),
      el("a", { href: `#alerts/${a.id}` }, "Open alert"));
  });
  const sidebar = el("aside", { class: "iw-side", "aria-label": "Incident summary" },
    el("section", {},
      el("div", { class: "iw-head" }, el("h2", {}, "Summary"),
        el("span", { class: "row" }, sev(i.severity), status(i.status), i.escalated ? pill("escalated: 3+ tactics", "sev-critical") : null)),
      el("dl", { class: "kv" },
        ...[["Incident", `#${i.id}`], ["First seen", fmtTime(i.first_seen)], ["Last seen", fmtTime(i.last_seen)]].flatMap(([k, v]) => row(k, v))),
      el("p", { class: "muted entity-rule", id: "correlation-rule" }, correlationRule(i)),
      el("dl", { class: "kv" },
        ...[["Source IPs", entityLinks("src_ip", i.entities.src_ip)], ["Accounts", entityLinks("user", i.entities.user)],
          ["Hosts", entityLinks("host", i.entities.host)], ["Assignee", i.assignee ?? "—"], ["Resolved", fmtTime(i.resolved_at)]]
          .flatMap(([k, v]) => row(k, v))),
      actions.length ? el("div", { class: "iw-buttons" }, actions.map(([label, , cls, next]) =>
        el("button", { type: "button", class: cls || "ghost", onclick: () => setIncident({ status: next }) }, label))) : null),
    el("section", {}, el("h3", {}, "Assets involved"),
      el("div", { title: "Inventoried systems reached by this incident. High or critical assets, and systems that process sensitive data, raise severity." },
        assetChips(i.assets))),
    el("section", { class: "iw-mitre" },
      el("div", { class: "iw-head" }, el("h3", {}, "MITRE ATT&CK"), matrixToggle),
      (i.techniques_by_tactic || []).map((g) => el("div", { class: "iw-tactic" }, el("span", {}, g.tactic),
        g.techniques.map((t) => el("b", {}, `${t.id} ${t.name}`)))),
      matrix),
    i.patterns?.length ? el("section", {}, el("h3", {}, "Correlation rules matched"),
      el("p", { class: "muted" }, "Shapes that matter more than their parts: the same source address or account across stages within 24 hours."),
      i.patterns.map((p) => el("div", { class: "note" }, el("div", { class: "row" }, sev(p.severity), el("strong", {}, p.name)),
        el("div", {}, p.description), el("div", { class: "muted" }, `Alerts ${p.alert_ids.map((a) => `#${a}`).join(", ")}`)))) : null,
    el("section", { class: "iw-highlights" },
      el("div", { class: "iw-head" }, el("h2", {}, "Highlights"),
        el("button", { type: "button", class: "ghost iw-small", onclick: (ev) => iwExplain(i, ev.currentTarget) }, "Explain root cause")),
      highlights));

  // ---- canvas ----
  const omittedDrawn = [model.more > 0 ? `${model.more} more alerts` : null, model.moreActors > 0 ? `${model.moreActors} more sources` : null]
    .filter(Boolean).join(" and ");
  const graphPanel = iwGraphPanel(model, select, omittedDrawn ? `${omittedDrawn} are not drawn.` : null);
  const flowPanel = el("section", { class: "iw-flow-panel" },
    iwPanelHead("Root-Cause Flow", "Full-width causal chain"),
    el("div", { class: "iw-flow-scroll" }, iwFlow(model, i, select)));
  const chartPanel = el("section", { class: "iw-chart-panel", hidden: true },
    iwPanelHead("Event Timeline", "Click a point to link its evidence"),
    iwChart(i, select),
    events.length > IW_DOTS ? el("p", { class: "muted iw-more" }, `The first ${IW_DOTS} of ${events.length} events are plotted.`) : null);
  viewButtons.append(...iwViews([graphPanel, flowPanel], chartPanel));

  // ---- lower dock ----
  const timeline = i.timeline || [];
  const alertTable = iwTagRows(table(["First seen", "Severity", "Alert", "Tactics", "Techniques", "Status"],
    timeline.map((t) => ({ id: t.alert_id, cells: [stamp(t.ts), sev(t.severity),
      el("a", { href: `#alerts/${t.alert_id}`, onclick: (ev) => ev.stopPropagation() }, t.title),
      t.tactics.join(", "), t.techniques.join(", "), status(t.status)] })),
    (r) => select(r.id), null, "No linked alerts."), timeline.map((t) => [t.alert_id]));
  const evidence = iwEvidence(events, (ids) => select(ids[0]), (e, at) => RadialMenus.event(e, at));
  const omitted = (n, what) => (n ? el("p", { class: "muted iw-more" }, `${n} more ${what} are not shown here. The case timeline downloads hold all of them.`) : null);
  const dock = iwDock("Alerts and evidence", [
    { label: `Alert timeline (${(i.alerts || []).length})`, content: [alertTable, omitted(i.alerts_omitted, "alerts")] },
    { label: `Evidence (${events.length} events)`, content: [evidence.content, omitted(i.events_omitted, "events")], extra: evidence.extra }]);

  const root = iwPage({ toolbar, sidebar, assetsTarget: graphPanel, clear: selection.clear,
    canvas: [graphPanel, flowPanel, chartPanel], dock, notes, drawer });

  state.keys = state.view === "incidents" ? { Escape: () => iwEscape(drawer, notes, () => { state.restore = id; go("incidents"); }) } : null;
  if (state.keys && can("analyst") && i.status === "open") state.keys.a = () => setIncident({ status: "investigating" });
  iwShow(root);
  guarded(loadDetails);
}

"use strict";
// SOC dashboard, status strip, and the live stream client.
// Live updates come from GET /api/stream (Server-Sent Events). If the stream fails, the
// client polls every 3 seconds and retries the stream every 30. Routes that other
// workstreams add (/api/incidents, /api/attack/coverage, /api/storyline/status) are
// optional: a 404 renders a "pending" panel and the rest keeps working.
// Uses el(), api(), can(), go(), render(), fmtTime(), entityLink() from app.js (loaded after this file,
// called only at runtime).

const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
const SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const TACTICS = [
  ["Reconnaissance", "Recon"], ["Resource Development", "Res Dev"], ["Initial Access", "Init Access"],
  ["Execution", "Execution"], ["Persistence", "Persist"], ["Privilege Escalation", "Priv Esc"],
  ["Stealth", "Stealth"], ["Defense Impairment", "Def Impair"],
  ["Credential Access", "Cred Access"], ["Discovery", "Discovery"],
  ["Lateral Movement", "Lateral"], ["Collection", "Collect"], ["Command and Control", "C2"],
  ["Exfiltration", "Exfil"], ["Impact", "Impact"],
];
const FEED_MAX = 140;
const DASH_PANELS = ["p-map", "p-feed", "p-timeline", "p-attackers", "p-attack", "p-board", "p-rules", "p-health", "p-entities"];
const DASH_LAYOUTS = {
  full: DASH_PANELS,
  triage: ["p-board", "p-timeline", "p-feed", "p-entities"],
  telemetry: ["p-map", "p-feed", "p-attackers", "p-health"],
};
const DASH_FILTERS = {
  all: ["critical", "high", "medium", "low"],
  elevated: ["critical", "high"],
  critical: ["critical"],
};

function mapSeverityVisible(severity, severities) {
  return severities.includes(severity === "info" ? "low" : severity);
}

// The Live event stream's own filter: the lowest severity of log event it lists. Alerts and incidents ignore it.
const FEED_FILTERS = [["info", "All severities"], ["low", "Low and up"], ["medium", "Medium and up"],
  ["high", "High and up"], ["critical", "Critical only"]];

// ---------- small helpers ----------
function svgNode(markup) {
  const doc = new DOMParser().parseFromString(markup, "image/svg+xml");
  const root = doc.documentElement;
  if (!root || root.nodeName !== "svg") return document.createTextNode("");
  return document.importNode(root, true);
}
function mountSvg(container, markup) { if (container) container.replaceChildren(svgNode(markup)); }
function setSvgChildren(group, inner) {
  if (!group) return;
  const wrap = svgNode(`<svg xmlns="http://www.w3.org/2000/svg">${inner}</svg>`);
  group.replaceChildren(...(wrap.childNodes ? [...wrap.childNodes] : []));
}
const clock = (ts) => (ts ? String(ts).slice(11, 19) : "--:--:--");
const shortTime = (ts) => (ts ? String(ts).slice(11, 16) : "");
function ago(ts) {
  if (!ts) return "—";
  const s = Math.max(0, (Date.now() - Date.parse(ts)) / 1000);
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
function parseMaybeJson(v) {
  if (typeof v !== "string") return v;
  try { return JSON.parse(v); } catch { return v; }
}
const asList = (v) => { const p = parseMaybeJson(v); return Array.isArray(p) ? p : p ? [p] : []; };
const fmtN = (v) => (v === null || v === undefined ? "—" : Number(v).toLocaleString());
// First paint of the status strip. Open alerts, critical, and stored events come from
// /api/dashboard; until that returns they are skeletons, not em dashes. Incidents use the
// same skeleton until /api/incidents returns. A later failure keeps the last number.
function stripDashboardTiles(summary) {
  if (!summary) {
    return {
      open: { loading: true },
      critical: { loading: true, hot: false },
      stored: { loading: true },
    };
  }
  return {
    open: { loading: false, text: fmtN(summary.alerts_open + summary.alerts_investigating) },
    critical: { loading: false, text: fmtN(summary.alerts_critical_open), hot: summary.alerts_critical_open > 0 },
    stored: { loading: false, text: fmtN(summary.events_total) },
  };
}
function stripIncidentTile(incidents) {
  const state = incidents && incidents.state;
  if (state === "ok") {
    const open = incidents.list.filter((i) => boardColumn(i.status) !== "resolved").length;
    return { loading: false, text: fmtN(open), dim: false, title: "" };
  }
  if (state === "pending") {
    return {
      loading: false,
      text: "pending",
      dim: true,
      title: "Incidents arrive with the correlation engine (/api/incidents)",
    };
  }
  if (state === "error") return { keep: true, dim: true };
  return { loading: true, dim: false, title: "" };
}
function applyStripTile(node, tile) {
  if (!node || !tile) return;
  if (tile.keep) {
    node.classList.toggle("dim", !!tile.dim);
    return;
  }
  node.classList.toggle("skel", tile.loading === true);
  node.classList.toggle("dim", !!tile.dim);
  if (Object.prototype.hasOwnProperty.call(tile, "title")) node.title = tile.title;
  if (tile.loading) {
    node.setAttribute("aria-busy", "true");
    if (!node.querySelector(".skel-bar")) {
      node.replaceChildren(
        el("span", { class: "skel-bar", "aria-hidden": "true" }),
        el("span", { class: "sr-only" }, "Loading"));
    }
    return;
  }
  node.removeAttribute("aria-busy");
  node.textContent = tile.text;
}
// Open alerts and incidents beside their menu buttons, one badge per colour. A colour with nothing open has none.
const NAV_BADGES = [
  { tone: "red", severities: ["critical", "high"], label: "critical or high" },
  { tone: "yellow", severities: ["medium"], label: "medium" },
  { tone: "blue", severities: ["low", "info"], label: "low or info" },
];
function navBadges(bySeverity) {
  return NAV_BADGES.map(({ tone, severities, label }) => ({
    tone, label, count: severities.reduce((sum, s) => sum + (bySeverity?.[s] || 0), 0),
  })).filter((badge) => badge.count > 0);
}
// CSS draws the number from data-n, so the button's text stays its name (the router and tab bar read it).
function applyNavBadges(button, name, bySeverity) {
  if (!button) return;
  const badges = navBadges(bySeverity);
  button.querySelector(".nav-counts")?.remove();
  if (!badges.length) { button.removeAttribute("aria-label"); return; }
  button.setAttribute("aria-label", `${name}, open: ${badges.map((b) => `${b.count} ${b.label}`).join(", ")}`);
  button.append(el("span", { class: "nav-counts", "aria-hidden": "true" }, ...badges.map((b) =>
    el("span", { class: `nav-count nav-count-${b.tone}`, "data-n": b.count > 999 ? "999+" : String(b.count),
      title: `${b.count} open, ${b.label}` }))));
}
const sevOf = (s) => (SEV_RANK[s] !== undefined ? s : "info");
const maxSev = (a, b) => (SEV_RANK[sevOf(a)] >= SEV_RANK[sevOf(b)] ? sevOf(a) : sevOf(b));
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

async function optional(path) {
  try { return { state: "ok", data: await api(path) }; }
  catch (e) {
    if (e.status === 404) return { state: "pending" };
    return { state: "error", error: e.message };
  }
}

function panel(id, title, meta, ...body) {
  return el("section", { class: "panel", id },
    el("header", { class: "ph" }, el("h2", {}, title), el("div", { class: "pm", id: `${id}-meta` }, ...(meta || []))),
    el("div", { class: "pb", id: `${id}-body` }, ...body));
}

// A store with zero events is one next action, not a map and not a saved-view form.
// Keep the admin demo shortcut. Analysts can upload, and viewers get a read-only explanation.
function emptyDashboard(eventsTotal, role) {
  if (typeof eventsTotal !== "number" || eventsTotal !== 0) return null;
  const title = "No events yet";
  if (role === "admin") {
    return { title, body: "No events are stored.", load: true, label: "Load demo data" };
  }
  if (role === "analyst") {
    return {
      title,
      body: "No events are stored.",
      href: "#ingest",
      label: "Upload a log",
      hint: "",
    };
  }
  return {
    title,
    body: "No events are stored. This account is read-only.",
    href: "",
    label: "",
    hint: "",
  };
}
function dashboardRole() {
  const role = state.user && state.user.role;
  return role === "admin" || role === "analyst" || role === "viewer" ? role : "viewer";
}
function ownerName(value) {
  return typeof value === "string" ? value.trim() : "";
}
// The public <title> stays the search title. Once signed in, the tab names the open critical count.
const PUBLIC_TITLE = "Watchpost: an open-source SIEM and SOC console in Python";
function consoleTitle(signedIn, criticalOpen) {
  if (signedIn !== true) return PUBLIC_TITLE;
  if (typeof criticalOpen !== "number" || !Number.isInteger(criticalOpen) || criticalOpen < 0) return PUBLIC_TITLE;
  return `Watchpost · ${criticalOpen} critical`;
}
// How often the feed polls after the event stream fails. The feed sentence uses this same interval.
const STREAM_POLL_MS = 3000;
function feedPollNote(mode) {
  if (mode !== "poll") return "";
  const seconds = STREAM_POLL_MS / 1000;
  if (!Number.isInteger(seconds) || seconds <= 0) return "";
  return `polling every ${seconds}s`;
}
const chip = (text, cls = "") => el("span", { class: `chip ${cls}` }, text);
const SEV_SHORT = { critical: "CRIT", high: "HIGH", medium: "MED", low: "LOW", info: "INFO" };
const sevTag = (s) => el("span", { class: `sevtag sev-${sevOf(s)}` }, SEV_SHORT[sevOf(s)]);

// ---------- tolerant readers for workstream A payloads ----------
function normIncidents(payload) {
  const list = Array.isArray(payload) ? payload : (payload && (payload.incidents || payload.items)) || [];
  return list.map((i) => {
    const alerts = asList(i.alerts);
    return {
      id: i.id, title: i.title || `Incident #${i.id}`, severity: sevOf(i.severity || "medium"),
      status: String(i.status || "open"), first_seen: i.first_seen, last_seen: i.last_seen || i.updated_at,
      alert_count: i.alert_count ?? i.alerts_count ?? (alerts.length || asList(i.alert_ids).length),
      assignee: ownerName(i.assignee),
      tactics: asList(i.kill_chain ?? i.stages ?? i.kill_chain_stages ?? i.tactics).map((t) => (typeof t === "string" ? t : t.name || t.tactic)).filter(Boolean),
      top_technique: techniqueRef(i.top_technique),
      entities: parseMaybeJson(i.entities ?? i.entity_summary) || {},
    };
  });
}
function normCoverage(payload) {
  const list = Array.isArray(payload) ? payload : (payload && (payload.techniques || payload.coverage || payload.items)) || [];
  return list.map((t) => ({
    id: t.id || t.technique_id || "?", name: t.name || "",
    tactics: asList(t.tactics ?? t.tactic).map((x) => (typeof x === "string" ? x : x.name)).filter(Boolean),
    rules: asList(t.rules ?? t.rule_ids).map((r) => (typeof r === "string" ? r : r.id || r.rule_id)).filter(Boolean),
    hits: Number(t.hits ?? t.hit_count ?? t.alerts ?? t.alert_count ?? 0) || 0,
    covered: t.covered,  // true only when the technique is validated on a labeled scenario; "mapped" is not covered
    level: t.level,
  }));
}
const tacticKey = (name) => String(name).toLowerCase().replace(/[^a-z]/g, "");

function techniqueRef(value) {
  if (!value) return null;
  if (typeof value === "string") return value ? { id: value, name: "", tactic: "" } : null;
  const id = value.id || value.technique_id;
  if (!id) return null;
  return { id: String(id), name: value.name || "", tactic: value.tactic || "" };
}

// Evidence counts for the one-line chip shown when a layout hides the matrix.
// A payload with no level still treats a covered technique as validated, matching the matrix.
function coverageLevel(technique) {
  const level = technique && technique.level;
  if (level === "validated" || level === "mapped" || level === "disabled" || level === "gap") return level;
  const rules = technique && technique.rules;
  const proven = technique && (technique.covered ?? (Array.isArray(rules) && rules.length > 0));
  return proven ? "validated" : "gap";
}
function coverageCounts(list) {
  const counts = { validated: 0, mapped: 0, disabled: 0, gap: 0 };
  for (const technique of list || []) counts[coverageLevel(technique)] += 1;
  return counts;
}
function coverageChipText(counts) {
  return `${counts.validated} validated · ${counts.mapped} mapped · ${counts.disabled} disabled · ${counts.gap} gap`;
}
function layoutHidesMatrix(layout) {
  return !(layout || []).includes("p-attack");
}
function coverageChipLabel(coverage) {
  if (!coverage || coverage.state === "loading") return "coverage loading";
  if (coverage.state !== "ok") return coverage.state === "error" ? "coverage unavailable" : "coverage pending";
  return coverageChipText(coverageCounts(coverage.list));
}

// The heat matrix is an SVG image, so its cells are not text. One row per cell, including
// cells the chart clips behind "+N", names the technique, the tactic, and the evidence level.
function matrixTextRows(columns) {
  const rows = [];
  for (const column of columns || []) {
    const tactic = (column && (column.name || column.short)) || "Unmapped";
    for (const cell of (column && column.cells) || []) {
      if (!cell || cell.id === undefined || cell.id === null || String(cell.id) === "") continue;
      rows.push({ id: String(cell.id), tactic: String(tactic), level: coverageLevel(cell) });
    }
  }
  return rows;
}
function matrixTextLine(row) {
  return `${row.id}, ${row.tactic}, ${row.level}`;
}
function mountMatrixText(box, columns) {
  if (!box) return;
  const items = matrixTextRows(columns).map((row) => el("li", {}, matrixTextLine(row)));
  box.append(el("ul", { class: "sr-only", id: "attack-text" }, ...items));
}

// Tactic tags (at most four) plus the earliest kill-chain technique, the same order as the matrix.
function boardTags(tactics, technique) {
  const tags = [];
  const tech = techniqueRef(technique);
  if (tech) tags.push({ kind: "tech", id: tech.id, name: tech.name, tactic: tech.tactic });
  for (const name of (Array.isArray(tactics) ? tactics : []).slice(0, 4)) {
    if (name) tags.push({ kind: "tactic", text: String(name) });
  }
  return tags;
}

function techniqueTagTitle(tag) {
  const name = tag.name ? ` ${tag.name}` : "";
  const tactic = tag.tactic ? ` (${tag.tactic})` : "";
  return `${tag.id}${name}${tactic}`;
}
function boardColumn(status) {
  const s = String(status).toLowerCase();
  if (["resolved", "closed", "false_positive", "benign"].includes(s)) return "resolved";
  if (["investigating", "contained", "in_progress", "triage", "acknowledged"].includes(s)) return "investigating";
  return "open";
}

// ---------- synthetic geo cache ----------
// Only the HQ fallback site comes from here now; the map's countries come from the server (alert_map.py).
const Geo = {
  cache: new Map(),  // ip -> location | null (null = no table entry: "unknown")
  get(ip) { return this.cache.get(ip); },
  async resolve(ips) {
    const missing = [...new Set(ips)].filter((ip) => ip && !this.cache.has(ip));
    for (let i = 0; i < missing.length; i += 200) {
      const chunk = missing.slice(i, i + 200);
      try {
        const r = await api(`/api/geo?ips=${encodeURIComponent(chunk.join(","))}`);
        for (const ip of chunk) this.cache.set(ip, r.ips[ip] ?? null);
      } catch { /* retried on the next update */ }
    }
    return missing.length > 0;
  },
};

// ---------- Live Feed UI ----------
// HQ's place and, while an admin has the feed on, recent log traffic per source country (/api/live-feed).
const LiveFeed = {
  data: null, missing: false, request: null, timer: null,
  hq() {
    const hq = this.data?.hq;
    return hq?.code ? { city: hq.name, lat: hq.lat, lon: hq.lon } : null;  // null: the demo site
  },
  rows() {
    return (this.data?.enabled ? this.data.countries : []).map(c => ({
      city: c.name, lat: c.lat, lon: c.lon, events: c.events, ips: c.ips, sev: sevOf(c.severity), lastId: c.last_id, live: true }));
  },
  // Many batches a second still make one request: the first starts the wait, the rest join it.
  schedule() {
    if (this.data?.enabled && !this.timer) this.timer = setTimeout(() => { this.timer = null; this.refresh(); }, 1500);
  },
  async refresh() {
    if (this.missing || this.request || !state.user) return;
    const user = state.user;
    try {
      this.request = api("/api/live-feed");
      const next = await this.request;
      if (user !== state.user) return;
      const seen = this.data?.enabled ? new Map(this.rows().map(r => [r.city, r.lastId])) : null;
      this.data = next;
      globalThis.WPSpin = next.spin_seconds;
      if (Dash.mounted) Dash.showLive(seen ? this.rows().filter(r => r.lastId > (seen.get(r.city) || 0)) : []);
    } catch (e) {
      if (e.status === 404) this.missing = true;  // the server was not restarted after an update
    } finally {
      this.request = null;
    }
  },
};

// ---------- live stream + status strip ----------
const Live = {
  es: null, mode: "off", timers: {}, errors: 0, opened: false, subscribers: 0,
  lastEventId: 0, epm: [], summary: null, incidents: { state: "loading" }, health: {}, healthStatus: null,
  incidentMark: Infinity, announced: new Set(),   // highest incident id at first load, and those listed since
  story: undefined,

  start() {
    if (this.timers.clock) return;
    this.timers.clock = setInterval(() => this.tick(), 1000);
    this.tick();
    this.refreshSummary();
    this.refreshIncidents();
    this.connect();
    this.pollStory();
    this.timers.summary = setInterval(() => this.refreshSummary(), 30000);
  },
  stop() {
    if (this.es) { this.es.close(); this.es = null; }
    for (const t of Object.values(this.timers)) { clearInterval(t); clearTimeout(t); }
    this.timers = {};
    this.summaryRequest = null;
    this.incidentMark = Infinity;
    this.announced.clear();
    this.setMode("off");
  },

  connect() {
    if (this.es) this.es.close();
    this.opened = false;
    let es;
    try { es = new EventSource("/api/stream"); } catch { return this.startPolling(); }
    this.es = es;
    const on = (kind, fn) => es.addEventListener(kind, (m) => { try { fn(JSON.parse(m.data)); } catch (e) { console.warn(kind, e); } });
    on("hello", () => { this.opened = true; this.errors = 0; this.stopPolling(); this.setMode("live"); });
    on("event", (d) => this.onEvents(d.events || [], d.count || 0));
    on("alert", (a) => this.onAlert(a));
    on("incident", (i) => this.onIncident(i));
    on("health", (h) => this.onHealth(h));
    on("heartbeat", (h) => { this.subscribers = h.subscribers; if (Dash.mounted) Dash.renderHealth(); });
    on("resync", () => { this.refreshSummary(); this.refreshIncidents(); });
    es.onerror = () => {
      this.errors += 1;
      if (es.readyState === EventSource.CLOSED || this.errors >= 3 || !this.opened) {
        es.close();
        if (this.es === es) this.es = null;
        this.startPolling();
      } else this.setMode("reconnecting");
    };
  },

  startPolling() {
    if (!state.user || this.timers.poll) return;
    this.setMode("poll");
    let ticks = 0;
    const poll = async () => {
      ticks += 1;
      try {
        const r = await api(`/api/events?limit=50&since_id=${this.lastEventId}`);
        if (this.lastEventId && r.events.length) this.onEvents(r.events, r.total);
        this.lastEventId = Math.max(0, this.lastEventId || 0, ...r.events.map((e) => e.id || 0));
        if (ticks % 5 === 0) this.refreshSummary();
      } catch { /* api() already handles 401 */ }
    };
    poll();
    this.timers.poll = setInterval(poll, STREAM_POLL_MS);
    this.timers.retry = setTimeout(() => { this.stopPolling(); this.connect(); }, 30000);
  },
  stopPolling() {
    clearInterval(this.timers.poll); clearTimeout(this.timers.retry);
    delete this.timers.poll; delete this.timers.retry;
  },
  setMode(mode) {
    this.mode = mode;
    const pill = $("#k-live");
    if (pill) {
      pill.dataset.mode = mode;
      $("#k-live-text").textContent = { live: "LIVE · SSE", poll: "POLLING 3s", reconnecting: "RECONNECTING", off: "OFFLINE" }[mode] || mode;
      if (Dash.mounted) Dash.renderHealth();
    }
    this.paintFeedPoll();
  },
  paintFeedPoll() {
    const note = $("#feed-poll");
    if (!note) return;
    const text = feedPollNote(this.mode);
    note.textContent = text;
    note.hidden = !text;
  },

  onEvents(events, count) {
    this.bumpEpm(count);
    if (this.summary) this.summary.events_total += count;
    for (const e of events) this.lastEventId = Math.max(this.lastEventId, e.id || 0);
    this.renderStrip();
    if (Dash.mounted) {
      // The first stored event replaces the empty-store card with the panels.
      if ($("#soc")?.hidden && this.summary && this.summary.events_total > 0) Dash.update(this.summary);
      Dash.enqueue(events);
      LiveFeed.schedule();
    }
  },
  onAlert(a) {
    if (Dash.mounted && a.change === "created") Dash.alertRow(a);
    this.scheduleRefresh();
  },
  // The stream repeats an incident each time it changes; only one opened since the page loaded gets a row.
  onIncident(i) {
    if (i.id > this.incidentMark && !this.announced.has(i.id)) {
      this.announced.add(i.id);
      if (Dash.mounted) Dash.incidentRow(i);
    }
    this.refreshIncidents();
  },
  onHealth(h) {
    Object.assign(this.health, h.checks || {});
    if (!h.partial && h.status) this.healthStatus = h.status;
    else {
      const worst = Object.values(this.health).reduce((w, s) => (s === "failing" ? "failing" : s === "degraded" && w !== "failing" ? "degraded" : w), "ok");
      this.healthStatus = worst;
    }
    this.renderStrip();
    if (Dash.mounted) Dash.loadHealthDetails();
    if (typeof refreshBanner === "function") refreshBanner();
  },

  // After this page changes a status: read the counts again now, not on the 30 s timer. A read that
  // started before the change is dropped.
  statusChanged() {
    this.summaryRequest = null;
    this.refreshSummary();
    this.refreshIncidents();
  },

  scheduleRefresh: debounce(() => {
    Live.refreshSummary(); Live.refreshIncidents();
    if (typeof refreshAlertAnalytics === "function") refreshAlertAnalytics();
  }, 1200),
  async refreshSummary() {
    if (!state.user) return;
    if (this.summaryRequest) return this.summaryRequest;
    const user = state.user;
    const request = this.summaryRequest = api("/api/dashboard").catch(() => null);
    try {
      const d = await request;
      if (!d || user !== state.user || this.summaryRequest !== request) return;
      this.summary = d;
      this.epm = d.events_per_minute.slice();
      if (!this.lastEventId) this.lastEventId = Math.max(0, ...(d.recent_events || []).map((e) => e.id || 0));
      this.renderStrip();
      if (Dash.mounted) Dash.update(d);
    } finally {
      if (this.summaryRequest === request) this.summaryRequest = null;
    }
  },
  async refreshIncidents() {
    if (!state.user) return;
    const r = await optional("/api/incidents");
    this.incidents = r.state === "ok" ? { state: "ok", list: normIncidents(r.data) } : r;
    if (r.state === "ok" && this.incidentMark === Infinity) {
      this.incidentMark = Math.max(0, ...this.incidents.list.map((i) => i.id));
    }
    this.renderStrip();
    if (Dash.mounted) Dash.renderBoard();
  },

  bumpEpm(count) {
    if (!count) return;
    const key = new Date().toISOString().slice(0, 16) + ":00Z";
    const last = this.epm[this.epm.length - 1];
    if (last && last.minute === key) last.count += count;
    else { this.epm.push({ minute: key, count }); if (this.epm.length > 60) this.epm.shift(); }
  },
  rollingEpm() {
    // Events in (roughly) the last 60 seconds: this minute plus the unexpired part of the last.
    const key = new Date().toISOString().slice(0, 16) + ":00Z";
    const n = this.epm.length;
    if (!n) return 0;
    const frac = new Date().getUTCSeconds() / 60;
    const cur = this.epm[n - 1].minute === key ? this.epm[n - 1].count : 0;
    const prevEntry = this.epm[n - 1].minute === key ? this.epm[n - 2] : this.epm[n - 1];
    const prevKey = new Date(Date.now() - 60000).toISOString().slice(0, 16) + ":00Z";
    const prev = prevEntry && prevEntry.minute === prevKey ? prevEntry.count : 0;
    return Math.round(cur + prev * (1 - frac));
  },

  tick() {
    const now = new Date();
    const c = $("#k-clock");
    if (c) c.replaceChildren(now.toISOString().slice(11, 19), el("small", {}, "UTC"));
    Dash.mapView?.tick(now, this.rollingEpm(), Dash.lastMapEvent);
    const epm = $("#k-epm");
    if (epm) epm.textContent = fmtN(this.rollingEpm());
    if (now.getUTCSeconds() === 0) this.bumpEpm(0);
    if (now.getUTCSeconds() % 5 === 0) this.renderSpark();
  },
  renderSpark() {
    const vals = this.epm.slice(-30).map((m) => m.count);
    const summary = vals.length ? `: latest ${vals[vals.length - 1]}, peak ${Math.max(...vals)}` : ": no data yet";
    mountSvg($("#k-epm-spark"), WPCharts.sparkline(vals, { w: 112, h: 28, cls: "accent", label: `events per minute, last 30 minutes${summary}` }));
  },
  renderStrip() {
    const d = this.summary;
    document.title = consoleTitle(!!state.user, d ? d.alerts_critical_open : undefined);
    const tiles = stripDashboardTiles(d);
    applyStripTile($("#k-open"), tiles.open);
    applyStripTile($("#k-crit"), tiles.critical);
    $("#k-crit").parentElement.classList.toggle("hot", !!tiles.critical.hot);
    applyStripTile($("#k-events"), tiles.stored);
    const open = d?.open_by_severity;
    applyNavBadges($('#nav button[data-view="incidents"]'), "Incidents", open?.incidents);
    applyNavBadges($('#nav button[data-view="alerts"]'), "Alerts", open?.alerts);
    applyStripTile($("#k-inc"), stripIncidentTile(this.incidents));
    $("#k-epm").textContent = fmtN(this.rollingEpm());
    this.renderSpark();
    // Before the first answer the checks every server has show without a state. An empty tile would grow when
    // they arrive, wrap the status strip and push the page down.
    const labels = { storage: "store", ingestion: "ingest", detection: "detect", dependencies: "deps" };
    const checks = Object.entries(this.health);
    $("#k-health").replaceChildren(...(checks.length ? checks : [...Object.keys(labels), "storyline", "retention"].map((name) => [name, ""])).map(([name, s]) =>
      el("span", { class: s ? `hc st-${s}` : "hc", title: s ? `${name}: ${s}` : `${name}: loading` }, el("i"), labels[name] || name,
        el("span", { class: "sr-only" }, ` ${s || "loading"}`))));
  },

  async pollStory() {
    const r = await optional("/api/storyline/status");
    const tile = $("#k-story");
    if (r.state === "pending" || !state.user) { if (tile) tile.hidden = true; return; }  // storyline not merged yet
    if (r.state === "ok" && tile) {
      const s = r.data || {};
      const running = s.running ?? s.state === "running";
      tile.hidden = !running && !s.stage;
      tile.classList.toggle("running", !!running);
      const pct = s.progress !== undefined ? ` ${Math.round((s.progress <= 1 ? s.progress * 100 : s.progress))}%` : "";
      $("#k-story-text").textContent = running ? `${s.stage || "running"}${pct}` : (s.stage ? `done · ${s.stage}` : "idle");
      this.timers.story = setTimeout(() => this.pollStory(), running ? 3000 : 15000);
    } else this.timers.story = setTimeout(() => this.pollStory(), 30000);
  },
};

// ---------- the dashboard view ----------
const Dash = {
  mounted: false, data: null, coverage: { state: "loading" }, details: null,
  queue: [], feedCount: 0, paused: false, mapView: null, lastMapEvent: null, mapSize: null, timers: {}, observer: null,
  views: [], viewsError: "", currentView: null, severities: DASH_FILTERS.all, layout: DASH_LAYOUTS.full,
  feedMin: "info",   // kept while the console is open

  mount() {
    this.unmount();
    this.mounted = true;
    this.mapSize = null;
    this.mapDims = null;
    this.lastMapEvent = null;
    this.mapView = new AttackMapView();
    this.feedCount = 0;
    const pause = el("button", { class: "mini ghost", id: "feed-pause", type: "button", "aria-pressed": "false", onclick: () => this.togglePause() }, "Pause");
    const playback = this.playback = globalThis.Playback?.mount();   // range and Replay beside Pause, progress above the stream
    const only = el("select", { id: "feed-sev", "aria-label": "Filter the stream by event severity",
      title: "Events below this severity are hidden. Alerts and incidents always show." },
      ...FEED_FILTERS.map(([value, label]) => el("option", { value }, label)));
    only.value = this.feedMin;
    only.addEventListener("change", () => { this.feedMin = only.value; this.applySeverity(); this.loadStored(); });
    render(el("div", { class: "view-bar", id: "dashboard-view-bar", hidden: true }),
      el("div", { id: "dash-empty", hidden: true }),
      el("div", { class: "soc", id: "soc", hidden: true },
      this.mapView.card,
      panel("p-feed", "Live event stream", [el("span", { class: "muted", id: "feed-poll", hidden: true }), el("span", { class: "muted", id: "feed-rate" }), only, ...(playback?.before || []), pause, ...(playback?.after || [])],
        playback?.bar,
        el("div", { class: "feed-head" }, el("span", {}, "Time"), el("span", {}, "Sev"), el("span", {}, "Event")),
        el("p", { class: "empty-note feed-filter-empty", role: "status" }, "No matching events."),
        el("div", { class: "feed", id: "feed", tabindex: "0", role: "region", "aria-label": "Live event stream",
          onmouseenter: () => this.hover(true), onmouseleave: () => this.hover(false),
          onfocusin: () => this.focusFeed(true), onfocusout: (ev) => { if (!ev.currentTarget.contains(ev.relatedTarget)) this.focusFeed(false); } })),
      panel("p-timeline", "Alerts over time", [el("span", { class: "muted", id: "tl-bucket" })], el("div", { class: "chartbox", id: "tl-chart" }),
        el("div", { class: "legend" }, ...["critical", "high", "medium", "low"].map((s) => el("span", {}, el("i", { class: `dot sev-${s}` }), s)),
          el("span", {}, el("i", { class: "dot volume" }), "event volume"))),
      panel("p-attackers", "Top attacker IPs", [el("span", { class: "muted" }, "by evidence events")], el("div", { class: "chartbox", id: "atk-chart" })),
      panel("p-attack", "MITRE ATT&CK coverage", [el("span", { class: "muted", id: "attack-meta" }), el("a", { href: "/api/attack/navigator.json", download: "watchpost-navigator-layer.json", title: "MITRE ATT&CK Navigator layer (JSON) colored by evidence level" }, "Export Navigator layer")], el("div", { class: "chartbox", id: "attack-chart", tabindex: "0", role: "region", "aria-label": "ATT&CK technique matrix", onkeydown: (ev) => this.scrollChart(ev) }), el("div", { class: "heat-legend", id: "attack-legend" })),
      panel("p-board", "Incident board", [el("span", { id: "board-meta" })], el("div", { class: "board", id: "board", "data-kbd-list": "board" })),
      panel("p-rules", "Top rules", [el("span", { class: "muted" }, "alerts all time")], el("div", { class: "chartbox", id: "rules-chart" })),
      panel("p-health", "Health", [el("a", { href: "#health", class: "muted" }, "details →")], el("div", { id: "health-body" })),
      panel("p-entities", "Riskiest entities", [el("span", { class: "muted" }, "alert weight, decayed by age")], el("div", { id: "ent-list" })),
    ));
    Live.paintFeedPoll();
    this.timers.drip = setInterval(() => this.drip(), 110);
    this.timers.details = setInterval(() => this.loadHealthDetails(), 30000);
    const soc = $("#soc");
    if (window.ResizeObserver && soc) {
      const onResize = debounce(() => this.redraw(), 150);
      this.observer = new ResizeObserver(onResize);
      this.observer.observe(soc);
    }
    this.loadViews();
  },
  unmount() {
    if (!this.mounted) return;
    globalThis.Playback?.unmount();
    this.replayRows = null;
    this.mounted = false;
    this.mapView.dispose();
    this.mapView = null;
    for (const t of Object.values(this.timers)) clearInterval(t);
    this.timers = {};
    if (this.observer) { this.observer.disconnect(); this.observer = null; }
    this.queue = [];
  },

  async load() {
    if (Live.summary) this.update(Live.summary);
    Live.refreshSummary();
    this.renderBoard();
    this.loadCoverage();
    this.loadHealthDetails();
  },
  async update(d) {
    this.data = d;
    if (this.renderEmpty()) { this.lastMapEvent = null; return; }
    this.mapView?.loadInvestigation();
    LiveFeed.refresh();
    if (!this.feedCount) this.fillFeed(d.recent_events);
    const recent = d.recent_events || [];
    this.noteMapTime(recent);
    const ips = [...(d.attackers || []).map((a) => a.ip), ...recent.map((e) => e.src_ip), ...recent.map((e) => e.dest_ip), "10.0.0.10"].filter(Boolean);
    this.redraw();
    if (await Geo.resolve(ips)) this.renderMarks();
    this.renderAttackers();
  },
  // Returns true when the store is empty: one card, and the panel grid stays hidden.
  renderEmpty() {
    const box = $("#dash-empty");
    const soc = $("#soc");
    const bar = $("#dashboard-view-bar");
    if (!box || !soc || !this.data) return false;
    const copy = emptyDashboard(this.data.events_total, dashboardRole());
    if (!copy) {
      const wasHidden = soc.hidden || !box.hidden;
      if (wasHidden) {
        box.hidden = true;
        box.replaceChildren();
        delete box.dataset.mode;
        soc.hidden = false;
        this.renderViewBar();
      }
      return false;
    }
    soc.hidden = true;
    if (bar) {
      bar.hidden = true;
      bar.replaceChildren();
    }
    const mode = copy.load ? "demo" : copy.href ? "ingest" : "read";
    if (box.hidden || box.dataset.mode !== mode) {
      box.dataset.mode = mode;
      box.hidden = false;
      box.replaceChildren(el("div", { class: "card dash-empty", role: "status" },
        el("h2", {}, copy.title),
        el("p", {}, copy.body),
        copy.load
          ? el("button", { type: "button", id: "dash-load-demo", onclick: () => guarded(() => this.loadDemo()) }, copy.label)
          : copy.href
          ? el("a", { class: "button", id: "dash-next", href: copy.href }, copy.label)
          : null));
    }
    return true;
  },
  async loadDemo() {
    const button = $("#dash-load-demo");
    if (button) button.disabled = true;
    try {
      let loaded;
      try { loaded = await api("/api/demo/load", { method: "POST", body: {} }); }
      catch (e) {
        if (e.status !== 409 || !confirm(`${e.message}. Load another copy?`)) throw e;
        loaded = await api("/api/demo/load", { method: "POST", body: { force: true } });
      }
      toast(`Demo loaded (${Object.keys(loaded).length} scenarios).`);
      await Live.refreshSummary();
      await Live.refreshIncidents();
      this.loadCoverage();
    } finally {
      if (button && button.isConnected) button.disabled = false;
    }
  },
  redraw() {
    if (!this.mounted || !this.data || emptyDashboard(this.data.events_total, false)) return;
    this.applyLayout();
    this.renderMap(); this.renderTimeline(); this.renderAttackers(); this.renderRules(); this.renderEntities(); this.renderMatrix(); this.renderBoard(); this.renderHealth();
    this.applyView();
  },
  async loadViews() {
    if (!this.mounted) return;
    try {
      this.views = await api("/api/dashboard/views");
      this.viewsError = "";
    } catch (e) {
      this.viewsError = e.message;
    }
    if (this.mounted) this.renderViewBar();
  },
  viewPayload(form) {
    const f = new FormData(form);
    return { name: f.get("name").trim(), visibility: f.get("visibility"),
      filters: { severities: DASH_FILTERS[f.get("filter")] }, layout: DASH_LAYOUTS[f.get("layout")] };
  },
  renderViewBar() {
    const bar = $("#dashboard-view-bar");
    if (!bar) return;
    // An empty store has one next action. Do not leave the saved-view form up.
    if (!this.data || emptyDashboard(this.data.events_total, "viewer")) {
      bar.hidden = true;
      bar.replaceChildren();
      return;
    }
    bar.hidden = false;
    const queue = el("a", { id: "dash-queue", href: "#alerts" }, "Open alert queue");
    if (this.viewsError) {
      bar.replaceChildren(queue, el("p", { class: "error", role: "alert" }, this.viewsError));
      return;
    }
    const picker = el("select", { name: "saved_view", "aria-label": "Saved dashboard view" },
      el("option", { value: "" }, "Default view"),
      ...this.views.map((v) => el("option", { value: v.id }, `${v.name} · ${v.visibility}${v.owner === state.user.username ? " · mine" : ""}`)));
    const apply = () => {
      const selected = this.views.find((v) => String(v.id) === picker.value);
      this.currentView = selected || null;
      this.severities = selected ? selected.filters.severities : DASH_FILTERS.all;
      this.layout = selected ? selected.layout : DASH_LAYOUTS.full;
      this.applyView(); this.redraw(); this.renderViewBar();
    };
    picker.value = this.currentView ? String(this.currentView.id) : "";
    const controls = [picker, el("button", { type: "button", class: "ghost", onclick: apply }, "Apply")];
    let save = null;
    if (can("analyst")) {
      if (this.currentView?.owner === state.user.username) controls.push(
        el("button", { type: "button", class: "danger", onclick: () => confirm(`Delete dashboard view "${this.currentView.name}"?`) && guarded(async () => {
          await api(`/api/dashboard/views/${this.currentView.id}/delete`, { method: "POST" });
          this.currentView = null; this.severities = DASH_FILTERS.all; this.layout = DASH_LAYOUTS.full;
          await this.loadViews(); this.applyView(); this.redraw();
        }) }, "Delete mine"));
      const form = el("form", { class: "view-save-form" },
        el("label", {}, "Name", el("input", { name: "name", required: true, maxlength: 80 })),
        el("label", {}, "Severity", el("select", { name: "filter" },
          el("option", { value: "all" }, "All severities"), el("option", { value: "elevated" }, "Critical + high"), el("option", { value: "critical" }, "Critical only"))),
        el("label", {}, "Panels", el("select", { name: "layout" },
          el("option", { value: "full" }, "Full dashboard"), el("option", { value: "triage" }, "Triage focus"), el("option", { value: "telemetry" }, "Telemetry focus"))),
        el("label", {}, "Visibility", el("select", { name: "visibility" },
          el("option", { value: "private" }, "Private"), el("option", { value: "shared" }, "Shared"))),
        el("button", { type: "submit" }, "Save new"));
      form.addEventListener("submit", (ev) => { ev.preventDefault(); guarded(async () => {
        this.currentView = await api("/api/dashboard/views", { method: "POST", body: this.viewPayload(form) });
        this.severities = this.currentView.filters.severities; this.layout = this.currentView.layout;
        await this.loadViews(); this.applyView(); this.redraw(); toast(`Saved dashboard view "${this.currentView.name}"`);
      }); });
      save = el("details", { class: "view-save" }, el("summary", {}, "Save a view"), form);
    }
    // A link, not a redirect, so an explicit dashboard URL and a saved layout stay put.
    const lead = [el("h1", { class: "view-name" }, this.currentView ? this.currentView.name : "Dashboard"), queue];
    if (layoutHidesMatrix(this.layout)) {
      lead.push(el("a", {
        class: "chip coverage-chip", id: "coverage-chip", href: "#matrix/coverage",
        title: "Open coverage for this layout",
      }, coverageChipLabel(this.coverage)));
    }
    bar.replaceChildren(...lead, el("div", { class: "view-controls" }, ...controls), ...(save ? [save] : []));
  },
  applyLayout() {
    const soc = $("#soc");
    if (!soc) return;
    for (const id of DASH_PANELS) {
      const panelNode = $(`#${id}`);
      if (!panelNode) continue;
      panelNode.hidden = !this.layout.includes(id);
    }
  },
  applySeverity() {
    const soc = $("#soc");
    if (!soc) return;
    for (const severity of SEV_ORDER) {
      // Info goes with low, as on the map: most server logs are info, so hiding it empties the stream.
      const shown = mapSeverityVisible(severity, this.severities);
      for (const node of soc.querySelectorAll(`.sev-${severity}`)) {
        if (!node.closest("#feed")) node.hidden = !shown;
        else if (node.classList.contains("fr")) {
          // Alert and incident rows override both the saved view's filter and the stream's own.
          node.hidden = !node.classList.contains("alert-row")
            && !(shown && SEV_RANK[severity] >= SEV_RANK[this.feedMin]);
        }
      }
    }
  },
  // Keeps the newest FEED_MAX event rows, plus older ones the filter still shows until there are FEED_MAX
  // of those. Alert and incident rows are counted apart, so events never push them out. Run after applySeverity.
  trimFeed(feed) {
    let events = 0, shown = 0, raised = 0;
    for (const row of [...feed.children]) {
      if (row.classList.contains("alert-row")) {
        if (++raised > FEED_MAX) row.remove();
        continue;
      }
      const wanted = !row.hidden && shown < FEED_MAX;
      if (wanted) shown++;
      if (!wanted && (events >= FEED_MAX || !row.hidden)) row.remove();
      events++;
    }
  },
  applyView() {
    this.applyLayout();
    this.applySeverity();
    this.mapView?.setSeverities(this.severities);
    this.showLive();
  },
  liveRows() {
    return (this.replayRows || LiveFeed.rows()).filter(r => mapSeverityVisible(r.sev, this.severities));
  },
  // Replayed traffic on the globe: rows so far, and those to flash. null goes back to the live picture.
  showReplay(rows, unknown = 0, fresh = []) {
    this.replayRows = rows;
    this.replayUnknown = unknown;
    if (this.mapView) this.mapView.replaying = !!rows;
    if (!rows) this.mapView?.setLive(!!LiveFeed.data?.enabled, this.liveRows(), []);
    else this.mapView?.setLive(true, this.liveRows(), fresh.filter(r => mapSeverityVisible(r.sev, this.severities)));
    this.renderMarks();
  },
  showLive(fresh = []) {
    if (!LiveFeed.data || this.replayRows) return;
    this.mapView?.setLive(LiveFeed.data.enabled, this.liveRows(), fresh.filter(r => mapSeverityVisible(r.sev, this.severities)));
    this.renderMarks();
  },
  // A hidden panel reports 0. Keep the fallback until it is on screen, and do not
  // inflate a narrow box to 120px (that clips the SVG inside overflow:hidden).
  width(id, fallback = 300) { const n = $(id); const w = n ? n.clientWidth : 0; return w >= 2 ? w : fallback; },
  scrollChart(ev) {
    const box = ev.currentTarget;
    if (!box) return;
    const step = Math.max(48, box.clientWidth * 0.8);
    let left = null;
    if (ev.key === "ArrowRight") left = box.scrollLeft + step;
    else if (ev.key === "ArrowLeft") left = box.scrollLeft - step;
    else if (ev.key === "Home") left = 0;
    else if (ev.key === "End") left = box.scrollWidth;
    if (left === null) return;
    box.scrollTo({ left });
    ev.preventDefault();
  },

  // --- map ---
  hq() {
    return LiveFeed.hq() || Geo.get("10.0.0.10");
  },
  renderMap() {
    const box = $("#map");
    if (!box) return;
    // Use the laid-out box. A 320px floor draws past a phone panel and overflow:hidden clips it.
    const w = box.clientWidth, h = box.clientHeight;
    if (w < 2 || h < 2) return;
    const size = `${w}x${h}`;
    if (this.mapSize !== size) {
      // Fit the 360x140-degree projection inside the box, centered.
      const mw = Math.min(w, h * (360 / 140)), mh = mw * (140 / 360);
      mountSvg(box, WPMap.baseMap(mw, mh, { step: 1.8 }));
      this.mapSize = size;
      this.mapDims = [mw, mh];
    }
    this.renderMarks();
  },
  sources() {
    // Evidence counts come from the server snapshot. Stream events can animate
    // immediately, including events that never become evidence for an alert.
    return (this.data?.attackers || []).map(a => ({ ip: a.ip, events: a.events, sev: sevOf(a.max_severity) }));
  },
  renderMarks() {
    const svg = $("#map svg");
    if (!svg || !this.mapDims || !this.mapView) return;
    const [w, h] = this.mapDims;
    const hq = this.hq();
    // A replay draws only what it has played, not the routes of all stored alerts.
    const routes = (!this.replayRows && this.data?.map) || { arcs: [], unmapped: 0 };
    let unknown = routes.unmapped;
    if (!hq) {
      this.mapView.update([], null, unknown);
      return;
    }
    const alerted = routes.arcs.map(c => ({ city: c.city, lat: c.lat, lon: c.lon, events: c.count, ips: c.ips,
      sev: sevOf(c.severity), outbound: c.outbound }));
    // A country with an alert route is not drawn a second time as a live stream.
    const named = new Set(alerted.map(c => c.city));
    const ranked = [...alerted.filter(c => mapSeverityVisible(c.sev, this.severities)),
      ...this.liveRows().filter(c => !named.has(c.city))].sort((a, b) => b.events - a.events);
    const esc = WPCharts.esc;
    const [hx, hy] = WPMap.project(hq.lon, hq.lat, w, h);
    const placed = [{ x: hx, y: hy }];
    let arcs = "", marks = "";
    for (const c of ranked) {
      const [x, y] = WPMap.project(c.lon, c.lat, w, h);
      const radius = 2.5 + Math.min(3, Math.log2(1 + c.events) * 0.4);
      const label = placed.every(p => Math.hypot(p.x - x, p.y - y) > 42);
      if (label) placed.push({ x, y });
      const ends = [[c.lon, c.lat], [hq.lon, hq.lat]];
      const d = WPMap.arcPath(...(c.outbound ? ends.reverse() : ends), w, h);
      arcs += `<path class="arc" stroke-width="${1.4 + Math.log2(1 + c.events) / 4}" d="${d}"/><path class="flow" pathLength="100" d="${d}"/>`;
      const end = x > w - 130, tx = x + (end ? -11 : 11), ty = Math.max(14, y - 8);
      const pill = WPMap.labelPill(tx, ty, `${c.city} ${c.events}`.length, end);
      marks += `<g class="mk ${c.live ? "live-mk" : `sev-${c.sev}`}" data-city="${esc(c.city)}"><title>${esc(c.city)} · ${c.events} events</title>` +
        `<circle class="halo" cx="${x}" cy="${y}" r="${radius * 2.4}"/><circle class="ripple" cx="${x}" cy="${y}" r="${radius + 1}"/>` +
        `<circle class="core" cx="${x}" cy="${y}" r="${radius}"/>` +
        (label ? `<rect class="pill" x="${pill.x}" y="${pill.y}" width="${pill.width}" height="${pill.height}" rx="8"/>` +
          `<text class="ml" x="${tx}" y="${ty}" text-anchor="${end ? "end" : "start"}">${esc(c.city)}<tspan class="mc" dx="6">${c.events}</tspan></text>` : "") + "</g>";
    }
    const site = WPMap.labelPill(hx + 12, hy + 16, 2);
    marks += `<g class="hq"><title>${esc(hq.city)}</title><circle class="ring" cx="${hx}" cy="${hy}" r="8"/>` +
      `<circle class="core" cx="${hx}" cy="${hy}" r="3"/><rect class="pill" x="${site.x}" y="${site.y}" width="${site.width}" height="${site.height}" rx="8"/>` +
      `<text class="ml" x="${hx + 12}" y="${hy + 16}">HQ</text></g>`;
    setSvgChildren(svg.querySelector("g.arcs"), arcs);
    setSvgChildren(svg.querySelector("g.marks"), marks);
    // With the feed on, a real address counts as unknown only when no country is known for it.
    if (LiveFeed.data?.enabled) unknown = LiveFeed.data.events_unknown;
    if (this.replayRows) unknown = this.replayUnknown;
    this.mapView.update(ranked, hq, unknown);
    this.mapView.tick(new Date(), Live.rollingEpm(), this.lastMapEvent);
  },
  noteMapTime(events) {
    for (const e of events) {
      if (e.ts && (!this.lastMapEvent || e.ts > this.lastMapEvent)) this.lastMapEvent = e.ts;
    }
  },
  pulse(e) {
    const view = this.mapView;
    const s = sevOf(e.severity);
    if (!view || view.motion.matches || !view.near || !this.severities.includes(s)) return;
    // Flash only from a country already on the map for this source address.
    const country = this.data?.attackers?.find(a => a.ip === e.src_ip)?.country;
    const loc = this.data?.map?.arcs.find(c => c.city === country && !c.outbound);
    if (!loc) return;
    const target = this.hq();
    if (!target) return;
    if (view.active) { view.orbit.pulse(loc, target, s); return; }
    const fx = $("#map g.fx");
    if (!fx || !this.mapDims || fx.childNodes.length > 40) return;
    const [w, h] = this.mapDims;
    const [x, y] = WPMap.project(loc.lon, loc.lat, w, h);
    const wrap = svgNode(`<svg xmlns="http://www.w3.org/2000/svg"><circle class="ping sev-${s}" cx="${x}" cy="${y}" r="3"/>` +
      `<path class="shot s-${s}" pathLength="100" d="${WPMap.arcPath([loc.lon, loc.lat], [target.lon, target.lat], w, h)}"/></svg>`);
    const nodes = [...wrap.childNodes];
    fx.append(...nodes);
    setTimeout(() => nodes.forEach(n => n.remove()), 1700);
  },

  // --- live feed ---
  fillFeed(events) {
    const feed = $("#feed");
    if (!feed) return;
    const list = events || [];
    feed.replaceChildren(...(list.length ? list.slice(0, FEED_MAX).map((e) => this.feedRow(e, false))
      : [el("p", { class: "empty-note" }, "No events received yet.")]));
    this.feedCount = list.length || 1;
    this.applySeverity();
    this.loadStored();
  },
  // The newest rows only reach back a few minutes, so the chosen period's alerts, incidents and events
  // matching the filter are read from the server and merged in by time.
  async loadStored() {
    if (!this.mounted || this.replayRows || !state.user) return;
    const request = this.stored = (this.stored || 0) + 1;
    const { start, end } = this.playback?.window() || { start: Date.now() - 24 * 3600000, end: null };
    const inPeriod = (at) => Date.parse(at) >= start && (!end || Date.parse(at) <= end);
    const query = new URLSearchParams({ limit: FEED_MAX, start: new Date(start).toISOString(),
      severity: SEV_ORDER.filter((s) => SEV_RANK[s] >= SEV_RANK[this.feedMin]).join(",") });
    if (end) query.set("end", new Date(end).toISOString());
    const [events, alerts, incidents] = await Promise.all([
      this.feedMin === "info" ? null : optional(`/api/events?${query}`),   // "All" already lists the newest
      optional("/api/alerts?limit=500"), optional("/api/incidents?limit=500")]);
    const feed = $("#feed");
    if (!feed || request !== this.stored || this.replayRows) return;
    const list = (r) => (r?.state === "ok" && Array.isArray(r.data) ? r.data : []).filter((x) => inPeriod(x.last_seen));
    this.mergeRows(feed, [
      ...((events?.state === "ok" && events.data.events) || []).map((e) => this.feedRow(e, false)),
      ...list(alerts).map((a) => this.alertElement(a)),
      ...list(incidents).map((i) => this.incidentElement(i))]);
  },
  // Adds the rows that are not listed yet and puts the stream in time order, newest first.
  mergeRows(feed, rows) {
    const byKey = new Map();
    for (const row of [...feed.querySelectorAll(".fr"), ...rows]) {
      if (!byKey.has(row.dataset.key)) byKey.set(row.dataset.key, row);
    }
    if (!byKey.size) return;
    feed.replaceChildren(...[...byKey.values()].sort((a, b) => Date.parse(b.dataset.at) - Date.parse(a.dataset.at)));
    this.applySeverity();
    this.trimFeed(feed);
  },
  enqueue(events) {
    if (this.replayRows) return;   // the stream is showing a replay; it is refilled on return
    // Batches arrive newest-first; drip them in oldest-first so the stream reads in order.
    for (const e of [...events].reverse()) this.queue.push(e);
    if (this.queue.length > 600) this.queue.splice(0, this.queue.length - 600);
    const ips = events.flatMap((e) => [e.src_ip, e.dest_ip]).filter(Boolean);
    this.noteMapTime(events);
    Geo.resolve(ips).then((changed) => { if (changed) this.renderMarks(); });
    this.scheduleMarks();
  },
  scheduleMarks: debounce(() => Dash.renderMarks(), 800),
  drip() {
    const rate = $("#feed-rate");
    if (rate) rate.textContent = this.queue.length ? `${this.queue.length} queued` : "";
    if (this.replayRows || this.paused || !this.queue.length) return;
    const feed = $("#feed");
    if (!feed) return;
    feed.querySelector(".empty-note")?.remove();
    const take = Math.min(this.queue.length, Math.max(1, Math.ceil(this.queue.length / 10)));
    for (const e of this.queue.splice(0, take)) {
      feed.prepend(this.feedRow(e, true));
      this.pulse(e);
    }
    this.feedCount += take;
    this.applySeverity();
    this.trimFeed(feed);
  },
  feedRow(e, fresh) {
    const s = sevOf(e.severity);
    const target = e.user || e.host || e.dest_ip || "";
    const msg = eventMessage(e);
    const route = (e.src_ip || target) ? el("span", { class: "route" },
      e.src_ip ? el("code", {}, e.src_ip) : null,
      e.src_ip && target ? el("span", { class: "arrow" }, "→") : null,
      target ? el("span", { class: "fu" }, target) : null) : null;
    return el("div", { class: `fr sev-${s}${fresh ? " new" : ""}`, title: msg, "data-key": `e${e.id}`, "data-at": e.ts },
      el("span", { class: "ft" }, clock(e.ts)),
      sevTag(s),
      el("span", { class: "fy" }, el("span", { class: "fn" }, e.event_type)),
      el("span", { class: "fd" }, route, msg ? el("span", { class: "fm" }, msg) : null));
  },
  alertElement(a) { return this.raisedElement(a, `a${a.id}`, `#alerts/${a.id}`, `Alert · ${a.rule_id}`); },
  incidentElement(i) { return this.raisedElement(i, `i${i.id}`, `#incidents/${i.id}`, `Incident #${i.id}`); },
  raisedElement(item, key, href, note) {
    return el("a", { class: `fr alert-row sev-${sevOf(item.severity)}`, href, title: `${item.title} · ${fmtTime(item.last_seen)}`,
      "data-key": key, "data-at": item.last_seen },
      el("span", { class: "ft" }, clock(item.last_seen)), sevTag(item.severity),
      el("span", { class: "fy" }, el("span", { class: "fn" }, item.title)),
      el("span", { class: "fd" }, el("span", { class: "fm" }, note)));
  },
  alertRow(a) { this.raisedRow(this.alertElement(a)); },
  incidentRow(i) { this.raisedRow(this.incidentElement(i)); },
  raisedRow(row) {
    const feed = $("#feed");
    if (!feed || this.replayRows) return;
    row.classList.add("new");
    feed.querySelector(`[data-key="${row.dataset.key}"]`)?.remove();
    feed.querySelector(".empty-note")?.remove();
    feed.prepend(row);
    this.applySeverity();
    this.trimFeed(feed);
    const p = $("#p-feed");
    if (p) { p.classList.remove("flash"); void p.offsetWidth; p.classList.add("flash"); }
  },
  hover(on) { this.hovering = on; this.syncPause(); },
  focusFeed(on) { this.feedFocused = on; this.syncPause(); },
  syncPause() { this.paused = !!(this.userPaused || this.hovering || this.feedFocused); },
  togglePause() {
    this.userPaused = !this.userPaused;
    this.syncPause();
    const btn = $("#feed-pause");
    if (!btn) return;
    btn.textContent = this.userPaused ? "Resume" : "Pause";
    btn.setAttribute("aria-pressed", this.userPaused ? "true" : "false");
  },

  // --- charts ---
  renderTimeline() {
    const t = this.data && this.data.alert_timeline;
    const box = $("#tl-chart");
    if (!box) return;
    const bucket = $("#tl-bucket");
    if (!t || !Array.isArray(t.bins)) {
      if (bucket) bucket.textContent = "";
      box.replaceChildren(el("p", { class: "empty-note" }, "No alerts yet. Load demo data or run the storyline."));
      return;
    }
    if (bucket) bucket.textContent = t.bins.length ? `${t.bucket_minutes === 60 ? "hourly" : `${t.bucket_minutes}-min`} · event time` : "";
    if (!t.bins.length) { box.replaceChildren(el("p", { class: "empty-note" }, "No alerts yet. Load demo data or run the storyline.")); return; }
    const w = this.width("#tl-chart"), h = box.clientHeight >= 2 ? box.clientHeight : 130;
    const keys = ["low", "medium", "high", "critical"];
    mountSvg(box, WPCharts.stackedBars(t.bins, keys, {
      w, h, overlay: t.bins.map((b) => b.events), labels: t.bins.map((b) => shortTime(b.start)),
      title: (b) => `${fmtTime(b.start)}\n${keys.slice().reverse().map((k) => `${k}: ${b[k]}`).join("  ")}\nevents: ${b.events}`,
      label: `alerts over time by severity, ${t.bins.length} buckets: ${keys.slice().reverse().map((k) => `${k} ${t.bins.reduce((n, b) => n + (b[k] || 0), 0)}`).join(", ")}`,
    }));
  },
  renderAttackers() {
    const box = $("#atk-chart");
    if (!box || !this.data) return;
    const rows = (this.data.attackers || []).slice(0, 6).map((a) => {
      const country = a.country || "no country";
      return { label: a.ip, value: a.events, cls: sevOf(a.max_severity), sub: country,
        subCls: country === "no country" ? "unknown" : "",
        title: `${a.ip}: ${a.events} evidence events in ${a.alerts} alerts (${a.open_alerts} open) · ${country}` };
    });
    if (!rows.length) { box.replaceChildren(el("p", { class: "empty-note" }, "No attacker IPs in alert evidence yet.")); return; }
    mountSvg(box, WPCharts.hbars(rows, { w: this.width("#atk-chart"), rowH: 26, labelW: 140, label: `top attacker IPs by evidence events: ${rows.map((r) => `${r.label} ${r.value}`).join(", ")}` }));
  },
  renderRules() {
    const box = $("#rules-chart");
    if (!box) return;
    const rows = (this.data.top_rules || []).map((r) => ({ label: r.name || r.rule_id, sub: `${r.rule_id} · ${r.open} open`, value: r.alerts, cls: sevOf(r.severity) }));
    if (!rows.length) { box.replaceChildren(el("p", { class: "empty-note" }, "No rule has fired yet.")); return; }
    // The rules column is a third of the board. A side label cannot hold these names, so the
    // name sits on its own line and the bar uses the full width under it.
    const shown = rows.slice(0, 7);
    const max = Math.max(1, ...shown.map((r) => r.value));
    box.replaceChildren(el("div", { class: "rules", role: "group", "aria-label": `alerts by rule: ${shown.map((r) => `${r.label} ${r.value}`).join(", ")}` },
      ...shown.map((r) => el("div", { class: `rrow sev-${r.cls || "info"}`, title: r.title || `${r.label}: ${r.value}` },
        el("div", { class: "rname" }, el("span", {}, r.label), el("b", {}, r.value)),
        r.sub ? el("div", { class: "rsub" }, r.sub) : null,
        el("div", { class: "rtrack", "aria-hidden": "true" },
          el("i", { style: { width: `${Math.max(4, Math.round((r.value / max) * 100))}%` } }))))));
  },
  renderEntities() {
    const box = $("#ent-list");
    if (!box) return;
    const rows = this.data.risky_entities || [];
    if (!rows.length) { box.replaceChildren(el("p", { class: "empty-note" }, "No entity has a counted alert yet.")); return; }
    box.replaceChildren(...rows.map((r) => el("div", { class: "erow", title: `${r.alerts} counted alert(s), ${r.open_alerts} open` },
      sevTag(r.max_severity), el("span", { class: "tag" }, ENTITY_KINDS[r.kind] || r.kind), entityLink(r.kind, r.value),
      el("b", {}, r.score))));
  },

  // --- ATT&CK matrix ---
  async loadCoverage() {
    const r = await optional("/api/attack/coverage");
    this.coverage = r.state === "ok" ? { state: "ok", list: normCoverage(r.data) } : r;
    this.renderMatrix();
  },
  renderMatrix() {
    const chipNode = $("#coverage-chip");
    if (chipNode) chipNode.textContent = coverageChipLabel(this.coverage);
    const box = $("#attack-chart");
    if (!box) return;
    const cov = this.coverage;
    const w = this.width("#attack-chart", 900);
    const byTactic = new Map(TACTICS.map(([name, short]) => [tacticKey(name), { name, short, cells: [] }]));
    // Rules behind critical alerts: a technique they map to and that was observed is drawn red.
    const critRules = new Set([...(this.data?.alerts || []), ...(this.data?.top_rules || [])]
      .filter((a) => sevOf(a.severity) === "critical").map((a) => a.rule_id));
    if (cov.state === "ok") {
      for (const t of cov.list) {
        for (const tac of t.tactics.length ? t.tactics : ["Unmapped"]) {
          const key = tacticKey(tac);
          if (!byTactic.has(key)) byTactic.set(key, { name: tac, short: tac, cells: [] });
          byTactic.get(key).cells.push({ id: t.id, name: t.name, value: t.hits, covered: t.covered ?? t.rules.length > 0, level: t.level, rules: t.rules,
            crit: t.hits > 0 && t.rules.some((id) => critRules.has(id)) });
        }
      }
      for (const col of byTactic.values()) col.cells.sort((a, b) => a.id.localeCompare(b.id));
    }
    // Empty tactics stay in the row so a gap in the kill chain is visible, not dropped.
    const columns = [...byTactic.values()];
    const meta = $("#attack-meta");
    const legend = $("#attack-legend");
    if (cov.state === "ok") {
      const validated = cov.list.filter((t) => (t.level ? t.level === "validated" : (t.covered ?? t.rules.length > 0))).length;
      const mapped = cov.list.filter((t) => t.level === "mapped").length;
      const hot = cov.list.filter((t) => t.hits > 0).length;
      const tallest = columns.reduce((n, c) => Math.max(n, c.cells.length), 0);
      const levelNote = cov.list.some((t) => t.level) ? ` · ${mapped} mapped only` : "";
      meta.textContent = `${validated}/${cov.list.length} validated${levelNote} · ${hot} observed · `;
      meta.append(el("a", { href: "#matrix/coverage" }, "details"));
      mountSvg(box, WPCharts.heatMatrix(columns.length ? columns : [{ name: "None", short: "—", cells: [] }], {
        w: Math.max(w, columns.length * 86), cellH: 22, maxRows: Math.max(tallest, 1),
        label: `ATT&CK coverage: ${validated} of ${cov.list.length} techniques validated on test scenarios, ${mapped} mapped only, ${hot} seen in alerts. Empty tactics have no catalog technique. Colors match Coverage + rules.`,
      }));
      mountMatrixText(box, columns);
      if (legend) legend.replaceChildren(
        ...[["heat", "Validated (heat = alert count)"], ["mapped", "Mapped only"], ["disabled", "Disabled"], ["gap", "Gap"], ["crit", "On a critical alert"]]
          .map(([cls, text]) => el("span", {}, el("i", { class: `swatch ${cls}`, "aria-hidden": "true" }), text)));
      box.parentElement.querySelector(".cov-quiet")?.remove();
      return;
    }
    if (legend) legend.replaceChildren();
    meta.textContent = cov.state === "pending" ? "" : cov.state === "error" ? cov.error : "loading…";
    const ghost = svgNode(WPCharts.heatMatrix(columns, { w, cellH: 21, maxRows: 3, label: "ATT&CK matrix (pending)" }));
    box.replaceChildren(el("div", { class: "pending-wrap" }, ghost,
      el("div", { class: "pending" }, el("b", {}, cov.state === "error" ? "Coverage unavailable" : "ATT&CK coverage pending"),
        el("span", {}, cov.state === "error" ? cov.error : "Technique mapping lands with the correlation engine (GET /api/attack/coverage). Everything else here is live."))));
  },

  // --- incident board ---
  renderBoard() {
    const box = $("#board");
    if (!box) return;
    const inc = Live.incidents;
    box.replaceChildren(...incidentBoard(inc, this.data ? this.data.alerts : [], 5));
    const meta = $("#board-meta");
    if (!meta) return;
    meta.replaceChildren(inc.state === "ok" ? el("a", { href: "#incidents", class: "muted" }, "all incidents →")
      : incidentFallbackChip(inc.state));
  },

  // --- health ---
  async loadHealthDetails() {
    if (!this.mounted) return;
    try { this.details = await api("/api/health/details", { allow: [503] }); } catch { /* keep last */ }
    this.renderHealth();
  },
  renderHealth() {
    const box = $("#health-body");
    if (!box) return;
    const d = this.details;
    const checks = d ? d.checks.map((c) => [c.name, c.status, c.message, c.latency_ms]) : Object.entries(Live.health).map(([n, s]) => [n, s, "", null]);
    const runs = d ? d.recent_detection_runs.slice().reverse() : [];
    box.replaceChildren(...[
      ...checks.map(([name, s, msg, ms]) => el("div", { class: "hrow2", title: msg || "" },
        el("span", { class: `hc st-${s}` }, el("i"), el("span", { class: "sr-only" }, `${s}: `)), el("b", {}, name), el("span", { class: "muted hmsg" }, msg), el("span", { class: "hms" }, ms === null ? "" : `${ms} ms`))),
      el("div", { class: "hrow2" }, el("span", { class: `hc st-${Live.mode === "live" ? "ok" : Live.mode === "poll" ? "degraded" : "failing"}` }, el("i")),
        el("b", {}, "stream"), el("span", { class: "muted hmsg" }, `${$("#k-live-text") ? $("#k-live-text").textContent : ""}${Live.subscribers ? ` · ${Live.subscribers} viewer(s)` : ""}`), el("span", { class: "hms" }, "")),
      runs.length ? el("div", { class: "runs" }, el("span", { class: "muted" }, "detection runs"),
        el("span", { class: "rundots", role: "img", "aria-label": `${runs.length} recent runs: ${runs.filter((r) => r.status === "ok").length} ok, ${runs.filter((r) => r.status === "failed").length} failed` }, ...runs.map((r) => el("i", { class: `st-${r.status === "ok" ? "ok" : r.status === "failed" ? "failing" : "degraded"}`, title: `#${r.id} ${r.trigger} · ${r.status} · ${r.events_scanned} scanned · +${r.alerts_created}` })))) : null].filter(Boolean));
  },
};

function incidentFallbackChip(state) {
  const label = state === "loading" ? "LOADING"
    : state === "error" ? "INCIDENTS UNAVAILABLE · SHOWING ALERTS"
    : "INCIDENTS PENDING · SHOWING ALERTS";
  return chip(label, "pendingchip");
}

// Board columns shared by the dashboard panel and the incidents page.
function incidentBoard(inc, alerts, perColumn) {
  const cols = { open: [], investigating: [], resolved: [] };
  if (inc.state === "ok") {
    for (const i of inc.list) cols[boardColumn(i.status)].push({
      href: `#incidents/${i.id}`, sev: i.severity, title: i.title, time: i.last_seen,
      meta: `${i.alert_count || 0} ${i.alert_count === 1 ? "alert" : "alerts"}`,
      owner: ownerName(i.assignee), tags: boardTags(i.tactics, i.top_technique),
    });
  } else {
    for (const a of alerts || []) cols[boardColumn(a.status)].push({
      href: `#alerts/${a.id}`, sev: a.severity, title: a.title, time: a.last_seen,
      meta: `${a.event_count} events · ${a.rule_id}`, owner: ownerName(a.assignee), tags: [],
    });
  }
  const order = (x, y) => SEV_RANK[sevOf(y.sev)] - SEV_RANK[sevOf(x.sev)] || String(y.time).localeCompare(String(x.time));
  return Object.entries(cols).map(([name, items]) => {
    items.sort(order);
    return el("div", { class: `bcol bc-${name}` },
      el("div", { class: "bh" }, el("span", {}, name[0].toUpperCase() + name.slice(1)), el("b", {}, items.length)),
      ...items.slice(0, perColumn).map((c) => el("a", { class: `bcard sev-${sevOf(c.sev)}`, href: c.href },
        el("div", { class: "bt" }, c.title),
        el("div", { class: "bm" }, sevTag(c.sev), el("span", {}, c.meta),
          c.owner ? el("span", {}, c.owner) : null,
          el("span", { class: "muted" }, ago(c.time))),
        c.tags.length ? el("div", { class: "btags" }, ...c.tags.map((t) => (t.kind === "tech"
          ? el("span", { class: "tag tech", title: techniqueTagTitle(t) }, t.id)
          : el("span", { class: "tag" }, t.text)))) : null)),
      items.length > perColumn ? el("div", { class: "muted bmore" }, `+${items.length - perColumn} more`) : null,
      !items.length ? el("div", { class: "muted bmore" }, "—") : null);
  });
}

async function socDashboard() {
  Dash.mount();
  await Dash.load();
}

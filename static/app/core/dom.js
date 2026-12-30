// static/app/core/dom.js
// ---------- helpers ----------
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k === "style") Object.assign(node.style, v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}
const $ = (sel) => document.querySelector(sel);
const fmtTime = (ts) => (ts ? ts.replace("T", " ").replace(/\.\d+Z$/, "Z") : "—");
// Clock over the date. A narrow time column then reads as a stamp instead of breaking in half.
function stamp(ts) {
  const s = fmtTime(ts);
  const i = s.indexOf(" ");
  if (i < 0) return s;
  return el("time", { class: "stamp", datetime: ts }, el("b", {}, s.slice(i + 1)), el("small", {}, s.slice(0, i)));
}
const pill = (text, cls) => el("span", { class: `pill ${cls}` }, text);
const sev = (s) => pill(s, `sev-${s}`);
// Same order as watchpost.normalize.SEVERITIES. Asset weight only moves up.
const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

// Title-row pair when asset weight lifts the rule severity. Null when the
// alert was not raised (same level, missing base, unknown label, or a drop).
function raisedSeverity(alert) {
  const base = alert && alert.base_severity;
  const raised = alert && alert.severity;
  if (!base || !raised) return null;
  const baseRank = SEVERITY_RANK[base];
  const raisedRank = SEVERITY_RANK[raised];
  if (baseRank === undefined || raisedRank === undefined || raisedRank <= baseRank) return null;
  return { base, raised };
}

function alertHeaderSevs(alert) {
  const lifted = raisedSeverity(alert);
  if (!lifted) return sev(alert.severity);
  return el("span", { class: "sev-raise", title: alert.severity_note || null },
    el("span", { class: "sr-only" }, "Rule severity "),
    sev(lifted.base),
    el("span", { class: "sev-raise-label" }, "raised to"),
    sev(lifted.raised));
}
const status = (s) => pill(s, `st-${s}`);
function eventMessage(event) {
  const message = event.message ?? "";
  if (!event.synthetic) return message;
  return message.replace(/^\[SYNTHETIC\]\s*/, "").replace(/\[SYNTHETIC (scanner probe|uptime monitor)\]$/, "[$1]");
}
const pct = (v) => (v === null || v === undefined ? "—" : `${Math.round(v * 100)}%`);
const technique = (t) => el("span", { class: "pill technique", title: `${t.name} (${t.tactic})` }, `${t.id} ${t.name}`);
// Entity pages (user, src_ip, host). Values can hold dots, colons, pipes, or slashes, so they are
// always percent-encoded on the way into the hash and the API path.
const ENTITY_KINDS = { user: "Account", src_ip: "Source IP", host: "Host" };
const entityLink = (kind, value) => (value === null || value === undefined || value === "" ? "—"
  : el("a", { href: `#entity/${kind}/${encodeURIComponent(value)}`, title: `${ENTITY_KINDS[kind]} risk and history` }, value));
const entityLinks = (kind, list) => (list && list.length ? el("span", {}, list.flatMap((v, n) => [n ? ", " : null, entityLink(kind, v)])) : "—");
const techniques = (list) => (list && list.length ? el("span", { class: "row" }, list.map(technique)) : "—");
const assetChip = (a) => el("span", { class: `pill asset crit-${a.criticality}`,
  title: `${a.kind || "asset"} · ${a.criticality} criticality${a.data_tags?.length ? ` · sensitive data: ${a.data_tags.join(", ")}` : ""}` },
  `${a.name} · ${a.criticality}${a.data_tags?.length ? ` · ${a.data_tags.join(" ")}` : ""}`);
const assetChips = (list) => (list && list.length ? el("span", { class: "row" }, list.map(assetChip)) : el("span", { class: "muted" }, "none inventoried"));

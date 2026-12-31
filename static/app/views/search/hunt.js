// static/app/views/search/hunt.js
// ---------- hunt ----------
// The query lives in the hash (#hunt/<percent-encoded query>), so a hunt is a shareable link.
// The server parses it (watchpost/hunt.py) and echoes how each term was read; nothing is parsed here.
const HUNT_PIVOTS = ["user", "src_ip", "dest_ip", "host", "event_type"];
const HUNT_SYNTAX = [
  ["field:value", "user:alice", "Exact match (user names ignore case)"],
  ["field:prefix*", "host:web*", "Starts with (unquoted values only)"],
  ['field:"quoted"', 'user:"svc backup"', "Literal value; * and spaces are not special"],
  ["word or \"phrase\"", '"invalid password"', "Message contains"],
  ["NOT term or -term", "NOT src_ip:10.0.0.5", "Excludes (events missing the field are kept)"],
  ["last:15m|24h|7d", "last:24h", "Time window up to now (at most 365d)"],
  ["since: / until:", "since:2026-10-01 until:2026-10-02T06:00Z", "ISO times, UTC unless stated"],
  ["| stats count[, dc(f)] [by f1[, f2]]", "event_type:auth_failure | stats count, dc(user) by src_ip", "Grouped counts, largest first (at most 1000 groups)"],
  ["| top [N] field", "event_type:auth_failure | top 10 src_ip", "Top N values (1–100, default 10), count and percent of matched events"],
  ["| timechart span=5m|15m|1h|6h|1d [count] [by f]", "last:24h | timechart span=1h by user", "Events per time bucket (at most 500 buckets); by keeps the top 5 plus other"],
];
const HUNT_FIELDS = "user host source outcome src_ip dest_ip ip batch_id event_type severity dest_port status_code method url user_agent referer http_version cf_ip xff synthetic message last since until";
// Each query matches one labeled scenario in the synthetic demo. That dataset is dated on the previous
// weekday, so last:7d still covers it. Clicking a link puts the query in the hash and runs it.
const HUNT_EXAMPLES = [
  ["Brute force", "event_type:auth_failure user:admin src_ip:203.0.113.45 synthetic:1 last:7d"],
  ["Impossible travel", "user:erin source:demo:impossible_travel synthetic:1 last:7d"],
  ["Large transfer", 'event_type:cloud_data_access user:svc-deploy-tmp "customer-exports" synthetic:1 last:7d'],
];
const huntHref = (q) => `#hunt/${encodeURIComponent(q)}`;
const huntValue = (v) => (/^[^\s"\\]+$/.test(v) && !v.endsWith("*") ? v : `"${v.replace(/[\\"]/g, "\\$&")}"`);
const huntLink = (field, value, label, onclick) => el("a", { href: huntHref(`${field}:${huntValue(String(value))} last:7d`),
  title: `Hunt events where ${field} is ${value} in the last 7 days`, onclick }, label);

function huntQueryFromHash(encoded) {
  try { return decodeURIComponent(encoded || ""); } catch { return ""; }
}

function openHunt(q) {
  if (location.hash === huntHref(q)) guarded(() => huntView(q));  // same hash: no hashchange fires
  else location.hash = huntHref(q);
}

async function huntView(query = "", offset = 0) {
  state.huntQuery = query;  // the switch comes back to this query
  const input = el("input", { name: "q", value: query, maxlength: 500, autocomplete: "off", spellcheck: "false",
    placeholder: 'user:alice NOT src_ip:10.0.0.5 "invalid password" last:24h', style: { width: "100%" }, "data-search": "" });
  const form = el("form", { class: "card" },
    el("div", { class: "row" },
      el("label", { style: { flex: "1 1 220px", minWidth: "0" } }, "Query", input),
      el("button", { type: "submit" }, "View logs"),
      can("analyst") ? el("button", { type: "button", class: "ghost", onclick: () => saveHuntDialog(input.value.trim()) }, "Save search") : null),
    el("div", { id: "hunt-examples" },
      el("p", { class: "muted" }, "Example hunts"),
      el("div", { class: "row" }, HUNT_EXAMPLES.map(([label, q]) => el("a", {
        class: `button ghost hunt-example${query === q ? " active" : ""}`, href: huntHref(q),
        title: q,
      }, label)))),
    el("details", { style: { marginTop: "10px" } }, el("summary", { class: "muted" }, "Syntax"),
      el("p", { class: "muted" }, "Terms are ANDed; there is no OR. Fields: ", el("code", {}, HUNT_FIELDS), ". ip matches source or destination."),
      el("p", { class: "muted" }, "One ", el("code", {}, "|"), " stage may follow the filter to aggregate it (a | inside quotes is part of the value). ",
        "Group by any field except message, ip and the time filters. Click a value in the result to add it to the filter."),
      table(["Form", "Example", "Meaning"], HUNT_SYNTAX.map(([f, x, m]) => ({ cells: [el("code", {}, f), el("code", {}, x), m] })))));
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    openHunt(input.value.trim());
  });
  const params = addViewParams(new URLSearchParams({ q: query, limit: "100", offset: String(offset) }));
  state.reloadResults = (at = offset) => huntView(query, at);
  const result = await readView("hunt", () => Promise.all([api("/api/hunt/saved"), api(`/api/hunt?${params}`).catch((e) => e)]));
  if (!result) return;
  const [saved, data] = result;
  const remove = (s) => confirm(`Delete saved search "${s.name}"?`) && guarded(async () => {
    await api(`/api/hunt/saved/${s.id}/delete`, { method: "POST" });
    toast("Saved search deleted");
    huntView(query);
  });
  const mayDelete = (s) => can("analyst") && (s.owner === state.user.username || can("admin"));
  const savedCard = el("div", { class: "card" }, el("h2", {}, `Saved searches (${saved.length})`),
    table(["Name", "Query", "Owner", ""], saved.map((s) => ({ cells: [
      el("span", {}, el("a", { href: huntHref(s.query) }, s.name), s.description ? el("div", { class: "muted" }, s.description) : null),
      el("code", {}, s.query), `${s.owner} · ${fmtTime(s.created_at)}`,
      el("span", { class: "row" },
        can("analyst") ? el("button", { class: "ghost", onclick: () => promoteDialog(s) }, "Promote to detection…") : null,
        mayDelete(s) ? el("button", { class: "danger", onclick: () => remove(s) }, "Delete") : null)] })), null, "saved-searches", "No saved searches."));
  function renderHunt(resultCard) {
    renderSearch(false, form, savedCard, resultCard);  // above the results: below 100 rows nobody finds it
    if (state.focusSearch) { state.focusSearch = false; input.focus(); }
  }
  if (data instanceof Error) {
    renderHunt(el("div", { class: "card" }, el("p", { class: "error", role: "alert" }, data.message)));
    return;
  }
  const parsed = data.terms.length ? el("div", { class: "row", style: { alignItems: "center" } }, el("span", { class: "muted" }, "Parsed as:"),
    data.terms.map((t) => pill(t.text, "technique"))) : null;
  if (data.kind) {
    renderHunt(el("div", { class: "card", id: "hunt-agg" }, parsed, huntAggregate(data)));
    return;
  }
  const pager = el("div", { class: "row" },
    el("span", { class: "muted" }, `${data.total ? `${offset + 1}–${offset + data.events.length} of ` : ""}${data.total.toLocaleString()} events`),
    el("button", { class: "ghost", disabled: offset === 0, onclick: () => guarded(() => huntView(query, Math.max(0, offset - 100))) }, "Newer"),
    el("button", { class: "ghost", disabled: offset + 100 >= data.total, onclick: () => guarded(() => huntView(query, offset + 100)) }, "Older"));
  renderHunt(el("div", { class: "card" }, parsed, pager, eventResults(data, Boolean(query.trim()))));
}

// Pipeline results (| stats, | top, | timechart). Value cells pivot: they add field:value to the filter
// (the part before the |) and show the matching events.
const HUNT_FIELD_NAMES = HUNT_FIELDS.split(" ");
const huntPivot = (filter, field, value) => el("a", { href: huntHref(`${filter} ${field}:${huntValue(String(value))}`.trim()),
  title: `Add ${field}:${value} to the filter and show the events` }, String(value));

function huntAggregate(data) {
  const note = data.truncated ? el("p", { class: "muted", role: "status" }, data.kind === "top"
    ? `More values exist than the ${data.rows.length} shown.` : `Showing the first ${data.rows.length} groups; narrow the filter to see the rest.`) : null;
  if (data.kind === "timechart") return [note, huntTimechart(data)].flat();
  const cell = (c, v) => (HUNT_FIELD_NAMES.includes(c) ? huntPivot(data.filter, c, v) : { num: c === "percent" ? `${v}%` : Number(v).toLocaleString() });
  return [note, el("p", { class: "muted" }, `${data.rows.length.toLocaleString()} ${data.kind === "top" ? "values" : "rows"}`),
    table(data.columns, data.rows.map((r) => ({ cells: r.map((v, i) => cell(data.columns[i], v)) })))];
}

const SVG_NS = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs = {}, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  // style is set through CSSOM like el(); the CSP (style-src 'self') blocks style attributes.
  for (const [k, v] of Object.entries(attrs)) if (k === "style") Object.assign(node.style, v); else node.setAttribute(k, v);
  for (const c of children.flat()) if (c !== null && c !== undefined) node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return node;
}

// A timechart with no events is a blank box of zero bars. Name the query and the span instead.
const HUNT_TIMECHART_SPANS = ["5m", "15m", "1h", "6h", "1d"];
function huntTimechartEmpty(data) {
  const rows = data && Array.isArray(data.rows) ? data.rows : [];
  const hit = rows.some((row) => Array.isArray(row) && row.slice(1).some((n) => Number(n) > 0));
  if (hit) return "";
  const span = data && data.span;
  const query = data && typeof data.query === "string" ? data.query.trim() : "";
  if (!HUNT_TIMECHART_SPANS.includes(span) || !query) return "No matching events.";
  return `No events match ${query} in ${span} buckets.`;
}

// Bars for one series, lines for several (by), and the same numbers as a table for screen readers and copying.
function huntTimechart(data) {
  const empty = huntTimechartEmpty(data);
  if (empty) return el("p", { class: "muted", id: "hunt-timechart-empty", role: "status" }, empty);
  const series = data.columns.slice(1);
  const colors = ["--accent", "--high", "--low", "--med", "--synthetic", "--info"];
  const W = 760, H = 200, L = 44, B = 22, T = 8, n = data.rows.length;
  const max = Math.max(1, ...data.rows.flatMap((r) => r.slice(1)));
  const x = (i) => L + ((W - L - 4) * i) / n, y = (v) => T + (H - T - B) * (1 - v / max), step = (W - L - 4) / n;
  const label = (t) => fmtTime(t).slice(0, 16);
  const marks = series.length === 1
    ? data.rows.map((r, i) => svgEl("rect", { x: x(i) + step * 0.1, y: y(r[1]), width: Math.max(0.5, step * 0.8), height: y(0) - y(r[1]), style: { fill: "var(--accent)" } },
      svgEl("title", {}, `${label(r[0])}: ${r[1]}`)))
    : series.map((s, k) => svgEl("polyline", { fill: "none", "stroke-width": 1.5, style: { stroke: `var(${colors[k % colors.length]})` },
      points: data.rows.map((r, i) => `${x(i) + step / 2},${y(r[k + 1])}`).join(" ") }, svgEl("title", {}, s)));
  const peak = Math.max(...data.rows.flatMap((r) => r.slice(1)));
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", style: { maxWidth: "100%", height: "auto" },
    "aria-label": `Events per bucket from ${label(data.rows[0][0])} to ${label(data.rows[n - 1][0])} (${n} buckets, peak ${peak}), series: ${series.join(", ")}` },
    svgEl("line", { x1: L, x2: W - 4, y1: y(0), y2: y(0), style: { stroke: "var(--line-2)" } }),
    svgEl("text", { x: L - 6, y: y(max) + 4, "text-anchor": "end", "font-size": 11, style: { fill: "var(--muted)" } }, String(max)),
    svgEl("text", { x: L - 6, y: y(0), "text-anchor": "end", "font-size": 11, style: { fill: "var(--muted)" } }, "0"),
    svgEl("text", { x: L, y: H - 4, "font-size": 11, style: { fill: "var(--muted)" } }, label(data.rows[0][0])),
    svgEl("text", { x: W - 4, y: H - 4, "text-anchor": "end", "font-size": 11, style: { fill: "var(--muted)" } }, label(data.rows[n - 1][0])),
    marks);
  const legend = series.length > 1 ? el("div", { class: "row", "aria-hidden": "true" }, series.map((s, k) =>
    el("span", { class: "muted" }, el("span", { style: { display: "inline-block", width: "10px", height: "10px", marginRight: "4px", background: `var(${colors[k % colors.length]})` } }), s))) : null;
  return [svg, legend, el("details", {}, el("summary", { class: "muted" }, "Data table"),
    table(["Time", ...series], data.rows.map((r) => ({ cells: [fmtTime(r[0]), ...r.slice(1).map((v) => ({ num: v.toLocaleString() }))] }))))];
}

function saveHuntDialog(query) {
  const form = el("form", {},
    el("h2", {}, "Save search"),
    el("label", {}, "Name", el("input", { name: "name", required: true, maxlength: 80 })),
    el("label", {}, "Query (checked on save)", el("input", { name: "query", required: true, maxlength: 500, value: query })),
    el("label", {}, "Description (optional)", el("input", { name: "description", maxlength: 300 })),
    el("p", { class: "error", role: "alert", id: "hunt-error" }),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Save"),
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    try {
      const s = await api("/api/hunt/saved", { method: "POST", body: { name: f.get("name"), query: f.get("query"), description: f.get("description") } });
      $("#modal").close();
      toast(`Saved "${s.name}"`);
      openHunt(s.query);
    } catch (e) { $("#hunt-error").textContent = e.message; }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

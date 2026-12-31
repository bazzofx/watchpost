// static/app/views/search/events.js
// ---------- hunt and events: one page, two ways to search ----------
// #hunt takes a query (the default); #events takes field filters. The switch moves between the two.
function renderSearch(filters, ...nodes) {
  const toggle = el("button", { type: "button", class: "ghost search-mode", "aria-pressed": String(filters),
    title: filters ? "Switch back to the query search" : "Search with one field per filter",
    onclick: () => { state.focusMode = true; location.hash = !filters ? "events" : state.huntQuery ? huntHref(state.huntQuery) : "hunt"; } },
  "Field filters");
  render(el("div", { class: "page-head search-head" }, el("h1", {}, "View logs"), toggle), ...nodes);
  if (state.focusMode) { state.focusMode = false; toggle.focus({ preventScroll: true }); }
}

async function events(offset = 0) {
  const saved = new URLSearchParams(sessionStorage.getItem("eventFilter") || "");
  const field = (name, label, attrs = {}) => el("label", {}, label, el("input", { name, value: saved.get(name) || "", ...attrs }));
  const form = el("form", { class: "card" },
    el("div", { class: "row" },
      field("start", "From (UTC)", { placeholder: "2026-09-15T00:00:00Z", size: 20 }),
      field("end", "To (UTC)", { placeholder: "2026-09-16T00:00:00Z", size: 20 }),
      field("source", "Source", { placeholder: "demo:*", size: 12 }),
      field("user", "User", { size: 10 }),
      field("ip", "IP (src or dest)", { size: 13 }),
      el("label", {}, "Event type", el("select", { name: "event_type" },
        ["", "auth_failure", "auth_success", "account_lockout", "user_created", "privilege_use", "process_start", "network_connection", "file_access", "syslog", "other"]
          .map((v) => el("option", { value: v, selected: saved.get("event_type") === v }, v || "Any")))),
      el("label", {}, "Min severity", el("select", { name: "severity" },
        ["", "low", "medium", "high", "critical"].map((v) => el("option", { value: v, selected: saved.get("severity") === v }, v || "Any")))),
      field("q", "Message contains", { size: 14, "data-search": "" }),
      el("label", {}, "Data", el("select", { name: "synthetic" },
        [["", "All"], ["0", "Real only"], ["1", "Synthetic only"]].map(([v, t]) => el("option", { value: v, selected: saved.get("synthetic") === v }, t)))),
      el("button", { type: "submit" }, "Search"),
      el("button", { type: "button", class: "ghost", onclick: () => { sessionStorage.removeItem("eventFilter"); guarded(() => events()); } }, "Clear")));
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const p = new URLSearchParams();
    for (const [k, v] of new FormData(form)) if (v.trim()) p.set(k, v.trim());
    try { sessionStorage.setItem("eventFilter", p.toString()); } catch { /* ignore */ }
    guarded(() => events(0));
  });
  const query = new URLSearchParams(saved);
  if (query.get("severity")) query.set("severity_mode", "min");
  query.set("limit", "100"); query.set("offset", String(offset));
  addViewParams(query);
  state.reloadResults = (at = offset) => events(at);
  const result = await readView("events", () => Promise.all([api(`/api/events?${query}`).catch((e) => e), api("/api/retention")]));
  if (!result) return;
  const [data, kept] = result;
  if (data instanceof Error) return renderSearch(true, form, el("p", { class: "error", role: "alert" }, data.message));
  const pager = el("div", { class: "row" },
    el("span", { class: "muted" }, `${data.total ? `${offset + 1}–${offset + data.events.length} of ` : ""}${data.total.toLocaleString()} events`),
    el("button", { class: "ghost", disabled: offset === 0, onclick: () => guarded(() => events(Math.max(0, offset - 100))) }, "Newer"),
    el("button", { class: "ghost", disabled: offset + 100 >= data.total, onclick: () => guarded(() => events(offset + 100)) }, "Older"));
  renderSearch(true, form, el("div", { class: "card" }, pager,
    eventResults(data, saved.size > 0)), archiveCard(kept));
}

// The search results table. Keys are event fields; the +/− buttons in the event dialog choose which show.
const DEFAULT_COLUMNS = ["ts", "severity", "event_type", "user", "src_ip", "host", "source", "message"];
const COLUMN_TITLES = { ts: "Time", severity: "Severity", event_type: "Type", user: "User", src_ip: "Source IP",
  host: "Host", source: "Source", message: "Message", dest_ip: "Dest IP", batch_id: "Batch ID", pid: "PID", ppid: "PPID", tty: "TTY",
  dest_port: "Dest port", url: "URL", status_code: "Status code", http_version: "HTTP version", user_agent: "User agent",
  cf_ip: "CF IP", xff: "XFF" };
// Host telemetry is not part of a list row unless the search asks for it (queries.TELEMETRY_COLUMNS).
const TELEMETRY_COLUMNS = ["operation", "category", "audit_key", "effective_user", "comm", "exe", "cmdline",
  "file_path", "related_paths", "cwd", "pid", "ppid", "tty", "session_id", "syscall", "exit_code", "protocol"];
// Web request fields, sent only when asked for, like host telemetry.
const WEB_COLUMNS = ["status_code", "method", "url", "user_agent", "referer", "http_version", "cf_ip", "xff"];
const OPTIONAL_COLUMNS = ["ingested_at", "outcome", "dest_ip", "dest_port", "bytes", "batch_id", ...WEB_COLUMNS,
  ...TELEMETRY_COLUMNS];
const WIDE_COLUMNS = ["exe", "cmdline", "file_path", "related_paths", "cwd", "url", "user_agent", "referer"];
const columnTitle = (key) => COLUMN_TITLES[key] || (key[0].toUpperCase() + key.slice(1)).replaceAll("_", " ");
const DEFAULT_SORT = { key: "ts", dir: "desc" };
let eventSort = DEFAULT_SORT;

// Time and Message are always shown: they order the log and hold the row's "View details" button.
function shownColumns() {
  let saved;
  try { saved = JSON.parse(localStorage.getItem("eventColumns")); } catch { /* use the defaults */ }
  const keys = Array.isArray(saved) ? saved.filter((k) => DEFAULT_COLUMNS.includes(k) || OPTIONAL_COLUMNS.includes(k)) : DEFAULT_COLUMNS;
  return ["ts", ...keys.filter((k) => k !== "ts" && k !== "message"), "message"];
}

function toggleColumn(key) {
  const keys = shownColumns();
  const next = keys.includes(key) ? keys.filter((k) => k !== key) : [...keys.slice(0, -1), key, "message"];
  try { localStorage.setItem("eventColumns", JSON.stringify(next)); } catch { toast("This browser does not allow saving columns", true); }
}

// What a search has to send for the chosen columns and order. Nothing extra for the default table.
function addViewParams(params) {
  const extra = shownColumns().filter((k) => TELEMETRY_COLUMNS.includes(k) || WEB_COLUMNS.includes(k));
  if (extra.length) params.set("columns", extra.join(","));
  if (eventSort.key !== DEFAULT_SORT.key || eventSort.dir !== DEFAULT_SORT.dir) {
    params.set("sort", eventSort.key);
    params.set("dir", eventSort.dir);
  }
  return params;
}

// Sorting runs on the server over every match, so it goes back to the first page.
async function sortEvents(key) {
  const flip = eventSort.dir === "asc" ? "desc" : "asc";
  eventSort = { key, dir: eventSort.key === key ? flip : key === "ts" || key === "severity" ? "desc" : "asc" };
  await state.reloadResults(0);
  document.querySelector(`#view .event-results th[data-col="${key}"] button`)?.focus({ preventScroll: true });
}

// Column widths and colours in views.css go by field name, so they survive columns being added or removed.
function tagColumns(wrap, keys) {
  for (const row of wrap.querySelectorAll("tr")) [...row.cells].forEach((cell, i) => { if (keys[i]) cell.dataset.col = keys[i]; });
  return wrap;
}

function eventCell(key, e) {
  if (key === "ts" || key === "ingested_at") return e[key] ? stamp(e[key]) : "—";
  if (key === "severity") return sev(e.severity);
  if (key === "event_type") return e.event_type;
  if (key === "src_ip") return el("span", {}, el("code", {}, e.src_ip ?? "—"), " ", threatMark(e.threat));
  if (key === "host") return el("span", { class: "event-host", title: e.host }, e.host ?? "—");
  if (key === "message") {
    return el("div", {}, el("span", {}, eventMessage(e)), el("button", { type: "button", class: "event-details ghost",
      "aria-haspopup": "dialog", "aria-label": `View details for event #${e.id}` }, "View details"));
  }
  const value = e[key] ?? "—";
  return OPTIONAL_COLUMNS.includes(key) ? el("span", { class: "event-value", title: String(value) }, String(value)) : value;
}

function eventResults(data, filtered) {
  const empty = data.total ? "No events on this page." : filtered ? "No events match this search." : "No events have been collected.";
  const keys = shownColumns();
  const headers = keys.map((key) => el("button", { type: "button", class: "sort", title: `Sort by ${columnTitle(key)}`,
    onclick: () => guarded(() => sortEvents(key)) }, columnTitle(key),
  eventSort.key === key ? el("span", { class: "sort-arrow", "aria-hidden": "true" }, eventSort.dir === "asc" ? "▲" : "▼") : null));
  const wrap = tagColumns(table(headers, data.events.map((e) => ({ id: e.id, cells: keys.map((key) => eventCell(key, e)),
    menu: (row) => RadialMenus.event(e, row) })),
    (r, row) => guarded(() => eventDialog(r.id, row)), "event-log event-results", empty), keys);
  for (const th of wrap.querySelectorAll("th")) {
    if (th.dataset.col === eventSort.key) th.setAttribute("aria-sort", eventSort.dir === "asc" ? "ascending" : "descending");
  }
  for (const cell of wrap.querySelectorAll("td[data-col]")) {
    if (!OPTIONAL_COLUMNS.includes(cell.dataset.col)) continue;
    cell.classList.add("extra");
    cell.dataset.label = columnTitle(cell.dataset.col);
  }
  const added = keys.filter((k) => OPTIONAL_COLUMNS.includes(k));
  const grid = wrap.querySelector("table");
  if (grid && added.length) {
    grid.classList.add("event-columns");
    grid.style.setProperty("--columns-width", `${added.reduce((w, k) => w + (WIDE_COLUMNS.includes(k) ? 220 : 140), 980)}px`);
  }
  // A server started before this page was updated ignores both parameters: say so instead of showing blanks.
  const stale = data.events.length && ((eventSort !== DEFAULT_SORT && (eventSort.key !== "ts" || eventSort.dir !== "desc") && !data.sort)
    || added.some((k) => (TELEMETRY_COLUMNS.includes(k) || WEB_COLUMNS.includes(k)) && !(k in data.events[0])));
  return stale ? el("div", {}, el("p", { class: "error", role: "alert" }, "Restart Watchpost to sort and to fill the added columns."), wrap) : wrap;
}

// A field name in the event dialog, with the button that puts it in the results table or takes it out.
function fieldName(key) {
  if (!DEFAULT_COLUMNS.includes(key) && !OPTIONAL_COLUMNS.includes(key)) return key;
  if (key === "ts" || key === "message") return key;
  const button = el("button", { type: "button", class: "col-toggle ghost", "data-field": key });
  const paint = () => {
    const on = shownColumns().includes(key);
    button.textContent = on ? "−" : "+";
    button.title = on ? `Remove the ${key} column from the table` : `Add ${key} as a table column`;
    button.setAttribute("aria-label", button.title);
  };
  button.paint = paint;
  paint();
  button.addEventListener("click", () => guarded(async () => {
    toggleColumn(key);
    for (const b of $("#modal").querySelectorAll(".col-toggle")) b.paint();  // "user" is listed twice
    if (state.view !== "events" && state.view !== "hunt") return toast("Saved. The column shows in the Hunt table.");
    const id = Number($("#modal").dataset.eventId);
    await state.reloadResults();
    modalReturn = document.querySelector(`#view .event-results tr[data-id="${id}"]`) || modalReturn;
  }));
  return [button, key];
}

let detailRevision = 0;
async function eventDialog(id, row) {
  const revision = ++detailRevision;
  const view = viewRevision;
  const current = () => revision === detailRevision && view === viewRevision && row.isConnected && !$("#modal").open;
  let e;
  try { e = await api(`/api/events/${id}`); }
  catch (error) {
    if (current()) throw error;
    return;
  }
  if (!current()) return;
  $("#modal").dataset.eventId = e.id;
  $("#modal-body").replaceChildren(
    el("h2", {}, `Event #${e.id}`),
    el("p", { class: "event-message" }, eventMessage(e)),
    el("dl", { class: "kv" }, ...["ts", "ingested_at", "source", "host", "event_type", "outcome", "severity", "user", "src_ip", "dest_ip", "batch_id"]
      .flatMap((k) => [el("dt", {}, fieldName(k)), el("dd", {}, e[k] ?? "—",
        HUNT_PIVOTS.includes(k) && e[k] !== null ? [" ", huntLink(k, e[k], "View logs", () => $("#modal").close())] : null)]), el("dt", {}, "synthetic"), el("dd", {}, e.synthetic ? "yes" : "no")),
    ...(WEB_COLUMNS.some((k) => e[k] !== null && e[k] !== undefined) ? [el("h3", {}, "Web request"), el("dl", { class: "kv" },
      ...[...WEB_COLUMNS, "bytes"].filter((k) => e[k] !== null && e[k] !== undefined)
        .flatMap((k) => [el("dt", {}, fieldName(k)), el("dd", {}, String(e[k]),
          k === "bytes" ? null : [" ", huntLink(k, e[k], "View logs", () => $("#modal").close())])]))] : []),
    ...(e.operation ? [el("h3", {}, "Host telemetry"), el("dl", { class: "kv" },
      ...["operation", "category", "audit_key", "user", "effective_user", "comm", "exe", "cmdline", "file_path", "related_paths", "cwd",
        "pid", "ppid", "tty", "session_id", "syscall", "exit_code", "protocol"]
        .filter((k) => e[k] !== null && e[k] !== undefined)
        .flatMap((k) => [el("dt", {}, fieldName(k)), el("dd", {}, String(e[k]))]))] : []),
    el("h3", {}, "Linked alerts"),
    e.alerts.length ? el("div", {}, e.alerts.map((a) => el("div", {}, el("a", { href: `#alerts/${a.id}`, onclick: () => $("#modal").close() }, `#${a.id} ${a.title}`), " ", status(a.status))))
      : el("p", { class: "muted" }, "None."),
    el("h3", {}, "Original record (secrets redacted)"), el("pre", {}, e.raw ?? ""),
    el("p", {}, el("button", { onclick: () => $("#modal").close() }, "Close")));
  openModal(row, { closeOutside: true });
}

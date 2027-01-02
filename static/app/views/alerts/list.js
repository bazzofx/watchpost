// static/app/views/alerts/list.js
async function alerts() {
  const params = alertQueueParams(alertQueueSaved());
  const label = alertQueueLabel(params);
  const filterToggle = el("button", { type: "button", class: "ghost alert-filter-toggle",
    "aria-expanded": "false", "aria-controls": "alert-filter-form" },
    "Filters", el("span", { class: "muted" }, label));
  filterToggle.addEventListener("click", () => {
    filterToggle.setAttribute("aria-expanded", String(filterToggle.getAttribute("aria-expanded") !== "true"));
  });
  const filterNote = el("p", { id: "alert-filter", class: "muted" }, el("i", { class: "queue-dot", "aria-hidden": "true" }), label);
  if (alertQueueCanReset(params)) {
    filterNote.append(el("button", { type: "button", id: "alert-filter-reset", class: "ghost" }, "Reset"));
  }
  const form = el("form", { id: "alert-filter-form", class: "row" },
    filterNote,
    el("label", {}, "Status", el("select", { name: "status" },
      [["open,investigating", "Active"], ["open", "Open"], ["investigating", "Investigating"], ["resolved", "Resolved"], ["", "All"]]
        .map(([v, t]) => el("option", { value: v, selected: params.get("status") === v || (!params.get("status") && v === "") }, t)))),
    el("label", {}, "Severity", el("select", { name: "severity" },
      [["critical,high", "Critical and high"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["", "Any"]]
        .map(([v, t]) => el("option", { value: v, selected: (params.get("severity") || "") === v }, t)))),
    el("button", { type: "submit" }, "Filter"));
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const p = new URLSearchParams();
    for (const [k, v] of new FormData(form)) if (v) p.set(k, v);
    storeAlertFilter(p.toString() || ALERT_QUEUE_ALL);
    guarded(alerts);
  });
  filterNote.querySelector("#alert-filter-reset")?.addEventListener("click", () => {
    storeAlertFilter(ALERT_QUEUE_ALL);
    guarded(alerts);
  });
  const result = await readView("alerts", () => Promise.all([api(`/api/alerts?${params}`), api("/api/incidents?status=open,investigating"),
    api(alertSummaryUrl()).catch((e) => e)]).catch((e) => e));
  if (!result) return;
  const heading = () => el("div", { class: "page-head alerts-head" },
    el("div", {}, el("h1", {}, "Alerts"), el("p", { class: "muted" }, "Monitor, investigate and manage security alerts")), alertRangePicker());
  if (result instanceof Error) return render(heading(), filterToggle, form, el("p", { class: "error", role: "alert" }, result.message));
  const [list, incidents, summary] = result;
  render(heading(),
    el("div", { id: "alert-analytics" }, alertAnalyticsNodes(summary)),
    el("div", { class: "card", "data-kbd-list": "alerts" },
      el("div", { class: "queue-bar" }, filterToggle, form, bulkAlertBar()),
      alertResultsTable(list, alertQueueCanReset(params) ? "No alerts match these filters. Change the status or severity to widen the queue." : "No alerts have been recorded.")),
    el("details", { class: "card active-incidents" }, el("summary", {}, `Active incidents (${incidents.length})`),
      el("p", { class: "muted" }, "Alerts sharing an IP, account or host within 30 minutes form an incident. Three or more tactics raise its severity."),
      table(["Severity", "Incident", "Kill chain", "Alerts", "Status", "Last seen"],
        incidents.map((i) => ({ id: i.id, cells: [sev(i.severity), i.title,
          i.stages.length ? el("span", { class: "stages" }, i.stages.map((t) => pill(t, "stage"))) : "—",
          { num: i.alert_count }, status(i.status), stamp(i.last_seen)] })),
        (r) => go("incidents", r.id), null, "No active incidents.")));
  restoreSelection(`[data-kbd-list] tr[data-id="${state.restore}"]`);
}

// Bulk actions from the alert queue: tick rows, then act on them together. Analysts and admins; exceptions admins.
const selectedAlerts = new Set();
const alertStatuses = new Map();   // id -> status, as last listed
const bulkAlertToggle = (a) => el("label", { class: "check-line bulk-check", "aria-label": `Select alert ${a.id}: ${a.title}` },
  el("input", { type: "checkbox", checked: selectedAlerts.has(a.id),
    onclick: (ev) => { ev.stopPropagation(); toggleBulkAlert(a.id, ev.currentTarget.checked); } }));
function toggleBulkAlert(id, on) {
  if (on) selectedAlerts.add(id); else selectedAlerts.delete(id);
  syncBulkAlerts();
}
function syncBulkAlerts() {
  const count = $("#bulk-alert-count");
  if (count) count.textContent = `${selectedAlerts.size.toLocaleString()} selected`;
  for (const b of $("#bulk-alert-bar")?.querySelectorAll("button") ?? []) b.disabled = selectedAlerts.size === 0;
  const all = $("#bulk-alert-all");
  if (!all) return;
  const boxes = [...document.querySelectorAll(".alert-results tbody .bulk-check input")];
  const ticked = boxes.filter((x) => x.checked).length;
  all.checked = ticked > 0 && ticked === boxes.length;
  all.indeterminate = ticked > 0 && ticked < boxes.length;
}
function toggleAllAlerts(on) {
  for (const box of document.querySelectorAll(".alert-results tbody .bulk-check input")) {
    box.checked = on;
    const id = Number(box.closest("tr").dataset.id);
    if (on) selectedAlerts.add(id); else selectedAlerts.delete(id);
  }
  syncBulkAlerts();
}
async function bulkAlertStatus(ids, body, done) {
  let changed = 0, failed = 0;
  for (const id of ids) {
    try { await api(`/api/alerts/${id}/status`, { method: "POST", body }); changed++; }
    catch { failed++; }
  }
  toast(`${countText(changed, "alert")} ${done}${failed ? `, ${failed} failed` : ""}`);
  selectedAlerts.clear();
  Live.statusChanged();
  guarded(alerts);
}
// Only the alerts the action applies to: starting an investigation must not reopen a resolved one.
function bulkAlertMove(from, to, done) {
  const ids = [...selectedAlerts].filter((id) => from.includes(alertStatuses.get(id))).sort((a, b) => a - b);
  if (!ids.length) return toast(`None of the selected alerts is ${from.join(" or ")}`);
  guarded(() => bulkAlertStatus(ids, { status: to }, done));
}
function bulkAlertBar() {
  const button = (label, onclick, attrs = {}) =>
    el("button", { type: "button", disabled: selectedAlerts.size === 0, onclick, ...attrs }, label);
  const bar = el("div", { id: "bulk-alert-bar", class: "bulk-bar" },
    el("span", { id: "bulk-alert-count", class: "muted" }, `${selectedAlerts.size.toLocaleString()} selected`),
    el("div", { class: "row" },
      can("analyst") ? button("Investigate", () => bulkAlertMove(["open"], "investigating", "now investigating")) : null,
      can("analyst") ? button("Resolve selected…", () => bulkResolveDialog(), { id: "bulk-alert-resolve" }) : null,
      can("analyst") ? button("Reopen", () => bulkAlertMove(["resolved"], "open", "reopened"), { class: "ghost" }) : null,
      can("admin") ? button("Add to exceptions…", () => bulkExceptionDialog([...selectedAlerts]), { class: "ghost" }) : null,
      can("analyst") ? button("Clear selection", () => { selectedAlerts.clear(); guarded(alerts); }, { class: "ghost" }) : null));
  if (!can("analyst")) bar.append(el("span", { class: "muted" }, "Select rows to bulk-resolve them. You are read-only."));
  return bar;
}
function alertResultsTable(list, emptyMessage) {
  const headings = ["Select", "Severity", "Alert", "Rule", "Status", "Events", "Last seen"];
  if (!list.length) return el("p", { class: "table-empty muted" }, emptyMessage);
  for (const a of list) alertStatuses.set(a.id, a.status);
  const all = el("input", { id: "bulk-alert-all", type: "checkbox", "aria-label": "Select all listed alerts",
    checked: list.every((a) => selectedAlerts.has(a.id)), onclick: (ev) => toggleAllAlerts(ev.currentTarget.checked) });
  return el("div", { class: "table-wrap alert-results" },
    el("table", {},
      el("thead", {}, el("tr", {}, headings.map((h) => el("th", { scope: "col" },
        h === "Select" ? el("label", { class: "check-line bulk-check" }, all) : h)))),
      el("tbody", {}, list.map((a) => {
        const row = el("tr", { class: "clickable", tabindex: "0", "data-id": a.id,
          onclick: () => go("alerts", a.id), onkeydown: (ev) => {
            if (ev.target !== ev.currentTarget || (ev.key !== "Enter" && ev.key !== " ")) return;
            ev.preventDefault(); go("alerts", a.id);
          } },
          el("td", {}, bulkAlertToggle(a)),
          el("td", {}, sev(a.severity)),
          el("td", {}, el("span", { class: "alert-title", title: a.title }, a.title)),
          el("td", {}, el("code", {}, a.rule_id)),
          el("td", {}, el("span", { class: "cell-stack" }, status(a.status),
            a.disposition ? el("span", { class: "disp" }, a.disposition.replace("_", " ")) : null, slaBadge(a.sla_breach))),
          el("td", { class: "num" }, a.event_count),
          el("td", {}, stamp(a.last_seen)));
        globalThis.Radial?.attach(row, () => RadialMenus.alert(a));
        return row;
      }))));
}
function bulkResolveDialog() {
  const ids = [...selectedAlerts].sort((a, b) => a - b);
  const form = el("form", {},
    el("h2", {}, "Resolve selected alerts"),
    el("p", {}, `Mark ${countText(ids.length, "alert")} as resolved.`),
    el("label", {}, "Verdict (feeds rule performance tracking)", el("select", { name: "disposition", required: true },
      el("option", { value: "true_positive" }, "True positive — real malicious activity"),
      el("option", { value: "false_positive" }, "False positive — rule fired on legitimate activity"),
      el("option", { value: "benign" }, "Benign — real but expected/authorized"))),
    el("label", {}, "Resolution note (applied to each)", el("textarea", { name: "note", maxlength: 5000 })),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Resolve"),
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    const disposition = f.get("disposition"), note = f.get("note") || null;
    $("#modal").close();
    await bulkAlertStatus(ids, { status: "resolved", disposition, note }, `resolved as ${disposition.replace("_", " ")}`);
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

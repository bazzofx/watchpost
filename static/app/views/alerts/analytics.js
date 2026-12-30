// static/app/views/alerts/analytics.js
// ---------- alerts ----------
// First visit shows the working queue. "all" is an explicit clear so a reset does not fall back to the default.
const ALERT_QUEUE_DEFAULT = "status=open&severity=critical,high";
const ALERT_QUEUE_ALL = "all";
const ALERT_STATUS_WORDS = {
  open: "open",
  investigating: "investigating",
  resolved: "resolved",
  "open,investigating": "active",
};

function alertQueueSaved() {
  try { return sessionStorage.getItem("alertFilter"); } catch { return null; }
}

function storeAlertFilter(value) {
  try { sessionStorage.setItem("alertFilter", value); } catch { /* ignore */ }
}

function alertQueueParams(saved) {
  if (saved == null || saved === "") return new URLSearchParams(ALERT_QUEUE_DEFAULT);
  if (saved === ALERT_QUEUE_ALL) return new URLSearchParams();
  return new URLSearchParams(saved);
}

function alertQueueLabel(params) {
  const status = params.get("status") || "";
  const severity = params.get("severity") || "";
  const rule = params.get("rule_id") || "";
  if (!status && !severity && !rule) return "Showing all alerts";
  if (status === "open" && severity === "critical,high" && !rule) return "Showing open critical and high";
  const statusWord = ALERT_STATUS_WORDS[status] || status.split(",").filter(Boolean).join(", ");
  const sevs = severity.split(",").map((part) => part.trim()).filter(Boolean);
  const bits = [];
  if (statusWord) bits.push(statusWord);
  if (sevs.length) bits.push(sevs.join(", "));
  if (rule) bits.push(`rule ${rule}`);
  return `Showing ${bits.join(" ")}`;
}

function alertQueueCanReset(params) {
  return Boolean(params.get("status") || params.get("severity") || params.get("rule_id"));
}

// Alerts page analytics: KPI cards and charts from /api/alerts/summary, for the chosen time range.
const ALERT_RANGES = ["1h", "24h", "7d", "30d"];
const ALERT_SEVERITY_CARDS = ["critical", "high", "medium", "low"];
const ALERT_SOURCES_SHOWN = 5;
let alertSourcesAll = false;
let alertSummaryRevision = 0;

// The saved value is a range name, or "since|until" for a custom window.
function alertRange() {
  try { return sessionStorage.getItem("alertRange") || "24h"; } catch { return "24h"; }
}
function alertSummaryUrl() {
  const range = alertRange();
  if (!range.includes("|")) return `/api/alerts/summary?range=${encodeURIComponent(range)}`;
  const [since, until] = range.split("|");
  return `/api/alerts/summary?${new URLSearchParams({ since, until })}`;
}
function setAlertRange(range) {
  try { sessionStorage.setItem("alertRange", range); } catch { /* ignore */ }
  document.querySelectorAll(".range-pick [data-range]").forEach((b) =>
    b.setAttribute("aria-pressed", String(b.dataset.range === (range.includes("|") ? "custom" : range))));
  refreshAlertAnalytics();
}
function alertRangePicker() {
  const range = alertRange();
  const custom = range.includes("|");
  const [since, until] = custom ? range.split("|") : [];
  // The inputs hold UTC, like every time on the console.
  const input = (name, value) => el("label", {}, `${name === "since" ? "From" : "To"} (UTC)`,
    el("input", { type: "datetime-local", name, required: true, value: value ? value.slice(0, 16) : null }));
  const form = el("form", { class: "range-custom row", hidden: true }, input("since", since), input("until", until),
    el("button", { type: "submit" }, "Apply"));
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    if (f.get("since") >= f.get("until")) return toast("The start of a range must be before its end", true);
    form.hidden = true;
    setAlertRange(`${f.get("since")}:00Z|${f.get("until")}:00Z`);
  });
  return el("div", { class: "range-box" },
    el("div", { class: "range-pick", role: "group", "aria-label": "Time range" },
      ALERT_RANGES.map((r) => el("button", { type: "button", "data-range": r, "aria-pressed": String(r === range), onclick: () => { form.hidden = true; setAlertRange(r); } }, r)),
      el("button", { type: "button", "data-range": "custom", "aria-pressed": String(custom), onclick: () => { form.hidden = !form.hidden; } }, "Custom")),
    form);
}

function alertIcon(path) {
  return svgEl("svg", { viewBox: "0 0 16 16", "aria-hidden": "true", class: "kpi-icon" }, svgEl("path", { d: path }));
}
const ALERT_ICONS = {
  total: "M8 1.5 13.500 3.500v4c0 3.500-2.500 6-5.500 7-3-1-5.500-3.500-5.500-7v-4zM8 5v3.500M8 10.500v.01",
  critical: "M8 2 14.500 13.500h-13zM8 6.500v3M8 11.500v.01",
  high: "M8 2 14.500 13.500h-13zM8 6.500v3M8 11.500v.01",
  medium: "M8 1.5a6.500 6.500 0 1 0 .01 0zM8 7v4.500M8 4.800v.01",
  low: "M8 1.5a6.500 6.500 0 1 0 .01 0zM8 7v4.500M8 4.800v.01",
  time: "M8 1.5a6.500 6.500 0 1 0 .01 0zM8 4.500V8l2.500 1.500",
};

// Change against the window of equal length before. More alerts (or slower triage) is the bad direction.
function alertDelta(now, before) {
  const note = (cls, text) => el("span", { class: `delta ${cls}`, title: "Compared with the previous period of the same length" }, text);
  if (now === null || before === null) return note("flat", "—");
  if (now === before) return note("flat", "— no change");
  if (!before) return note("up", "↑ from 0");
  const change = Math.round(((now - before) / before) * 100);
  return change ? note(change > 0 ? "up" : "down", `${change > 0 ? "↑" : "↓"} ${Math.abs(change)}%`) : note("flat", "— under 1%");
}

const alertDuration = (s) => (s === null ? "—" : s >= 3600 ? durationText(s) : s >= 60 ? `${Math.floor(s / 60)}m ${Math.round(s % 60)}s` : `${Math.round(s)}s`);
const sumCounts = (counts) => Object.values(counts).reduce((a, b) => a + b, 0);

function alertKpi(key, name, value, delta, spark) {
  return el("div", { class: `kpi alert-kpi k-${key}` }, alertIcon(ALERT_ICONS[key]),
    el("div", { class: "kpi-text" }, el("div", { class: "l" }, name), el("div", { class: "v" }, value), delta), spark);
}

function svgSlot(cls, markup) {
  const slot = el("div", { class: cls });
  mountSvg(slot, markup);
  return slot;
}

// UTC axis labels, five across the window: clock times within two days, dates beyond.
function alertAxisLabels(since, until) {
  const from = Date.parse(since), span = Date.parse(until) - from;
  return [0, 1, 2, 3, 4].map((i) => {
    const stamp = new Date(from + (span * i) / 4).toISOString();
    return span <= 2 * 86400000 ? stamp.slice(11, 16) : stamp.slice(5, 10);
  });
}

function alertPanel(cls, title, extra, ...body) {
  return el("section", { class: `card alert-panel ${cls}` }, el("div", { class: "alert-panel-head" }, el("h2", {}, title), extra), ...body);
}

function alertAnalytics(s) {
  const total = sumCounts(s.current), before = sumCounts(s.previous);
  const trend = (values, cls, name) => svgSlot("kpi-spark", WPCharts.sparkline(values, { w: 72, h: 30, cls, label: `${name} over the range` }));
  const kpis = el("div", { class: "alert-kpis" },
    alertKpi("total", "Total alerts", total, alertDelta(total, before), trend(s.buckets.map(sumCounts), "accent", "All alerts")),
    ALERT_SEVERITY_CARDS.map((k) => alertKpi(k, k[0].toUpperCase() + k.slice(1), s.current[k], alertDelta(s.current[k], s.previous[k]),
      trend(s.buckets.map((b) => b[k]), k, `${k} alerts`))),
    el("div", { class: "kpi alert-kpi k-time", title: "Mean time from an alert being raised to someone first taking it out of open" },
      alertIcon(ALERT_ICONS.time), el("div", { class: "kpi-text" }, el("div", { class: "l" }, "Avg. time to investigate"),
        el("div", { class: "v" }, alertDuration(s.investigate_seconds)),
        s.investigate_seconds === null ? el("span", { class: "delta flat" }, "no acknowledged alerts") : alertDelta(s.investigate_seconds, s.previous_investigate_seconds))));

  const legend = el("span", { class: "chart-legend" },
    el("span", {}, el("i", { class: "key-total" }), "Total"), el("span", {}, el("i", { class: "key-critical" }), "Critical"));
  const empty = () => el("p", { class: "table-empty muted" }, "No alerts were raised in this period.");
  const trendPanel = alertPanel("p-trend", "Alerts trend", legend, total ? svgSlot("trend-chart", WPCharts.line([
    { values: s.buckets.map(sumCounts), cls: "accent", label: "Total" },
    { values: s.buckets.map((b) => b.critical), cls: "critical", label: "Critical" },
  ], { w: 470, h: 160, pad: 30, labels: alertAxisLabels(s.since, s.until),
    label: `Alerts over time: ${total} in total, ${s.current.critical} critical, at most ${Math.max(0, ...s.buckets.map(sumCounts))} in one interval` })) : empty());

  // Info is listed only when a rule produced it, so the four levels and the total always add up.
  const levels = s.current.info ? [...ALERT_SEVERITY_CARDS, "info"] : ALERT_SEVERITY_CARDS;
  const severityPanel = alertPanel("p-severity", "By severity", null, el("div", { class: "donut-wrap" },
    svgSlot("donut-chart", WPCharts.donut(levels.map((k) => ({ value: s.current[k], cls: k, label: k })),
      { label: `Alerts by severity: ${levels.map((k) => `${s.current[k]} ${k}`).join(", ")}` })),
    el("table", { class: "donut-legend" }, el("tbody", {}, levels.map((k) => el("tr", {},
      el("th", { scope: "row" }, el("i", { class: `key-${k}` }), k[0].toUpperCase() + k.slice(1)),
      el("td", {}, s.current[k]), el("td", {}, total ? `${Math.round((s.current[k] / total) * 100)}%` : "0%")))))));

  const shown = alertSourcesAll ? s.sources : s.sources.slice(0, ALERT_SOURCES_SHOWN);
  const rest = total - shown.reduce((n, x) => n + x.count, 0);
  const rows = shown.map((x) => ({ label: x.name, value: x.count }));
  if (rows.length && rest) rows.push({ label: "Other", value: rest, cls: "low" });
  const more = s.sources.length > ALERT_SOURCES_SHOWN ? el("button", { type: "button", class: "ghost mini", "aria-pressed": String(alertSourcesAll),
    onclick: () => { alertSourcesAll = !alertSourcesAll; refreshAlertAnalytics(); } }, alertSourcesAll ? "Show top 5" : "View all") : null;
  const sourcePanel = alertPanel("p-sources", "Top alert sources", more, rows.length
    ? svgSlot("source-chart", WPCharts.hbars(rows, { w: 320, rowH: 26, labelW: 110, label: `Alert sources: ${rows.map((r) => `${r.label} ${r.value}`).join(", ")}` }))
    : el("p", { class: "table-empty muted" }, total ? "These alerts name no host or source IP." : "No alerts were raised in this period."));

  return [kpis, el("div", { class: "alert-panels" }, trendPanel, severityPanel, sourcePanel)];
}

function alertAnalyticsNodes(summary) {
  return summary instanceof Error
    ? [el("p", { class: "muted", role: "status" }, summary.status === 404 || summary.message === "not found"
      ? "Alert analytics need a server restart to load." : `Alert analytics are unavailable: ${summary.message}`)]
    : alertAnalytics(summary);
}

// Redraws the cards and charts only, so the queue, its selection and scroll position stay put.
async function refreshAlertAnalytics() {
  if (state.view !== "alerts" || !$("#alert-analytics")) return;
  const revision = ++alertSummaryRevision;
  const summary = await api(alertSummaryUrl()).catch((e) => e);
  const box = $("#alert-analytics");
  if (box && revision === alertSummaryRevision) box.replaceChildren(...alertAnalyticsNodes(summary));
}

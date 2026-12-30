// static/app/views/overview.js
// ---------- metrics overview (the 1.0 dashboard) ----------
async function overview() {
  const result = await readView("overview", () => Promise.all([api("/api/metrics"), api("/api/metrics/triage")]));
  if (!result) return;
  const [m, tri] = result;
  const kpi = (v, l) => el("div", { class: "kpi" }, el("div", { class: "v" }, v ?? "—"), el("div", { class: "l" }, l));
  const hist = m.activity_last_24h_of_data;
  const max = Math.max(1, ...hist.map((h) => h.events));
  const bars = el("div", { class: "bars", role: "img", "aria-label": `Events per hour over 24 hours: ${hist.reduce((n, h) => n + h.events, 0)} events, ${hist.reduce((n, h) => n + h.failures, 0)} failed logins, busiest hour ${Math.max(0, ...hist.map((h) => h.events))} events` }, hist.map((h) =>
    el("div", { class: "b", title: `${fmtTime(h.hour)} — ${h.events} events, ${h.failures} failed logins` },
      el("span", { class: "fail", style: { height: `${(h.failures / max) * 164}px` } }),
      el("span", { class: "all", style: { height: `${((h.events - h.failures) / max) * 164}px` } }))));
  const hbars = (rows, key, stacked = false) => {
    const top = Math.max(1, ...rows.map((r) => r.count));
    const tone = key === "severity" ? (name) => ` sev-${name}` : () => "";
    return rows.length ? rows.map((r) => el("div", { class: stacked ? "hbar named" : "hbar" }, el("span", { class: `mono${tone(r[key])}` }, r[key]),
      el("div", { class: "track" }, el("div", { class: `fill${tone(r[key])}`, style: { width: `${(r.count / top) * 100}%` } })),
      el("span", { class: "num" }, r.count))) : el("p", { class: "muted" }, "No data yet.");
  };
  const empty = m.events_total === 0 ? el("div", { class: "card" },
    el("h2", {}, "No events yet"),
    el("p", {}, "Upload a log in Ingest, POST to /api/ingest, or load demo data in Admin."),
    can("admin") ? el("button", { onclick: () => { adminTab = "system"; go("admin"); } }, "Go to demo data") : null) : null;

  render(
    el("h1", {}, "Metrics overview"),
    empty,
    el("div", { class: "kpis" },
      kpi(m.alerts_open, "Awaiting investigation"), kpi(m.alerts_investigating, "Investigating"),
      kpi(m.alerts_resolved, "Resolved"),
      kpi(m.mean_time_to_resolve_minutes === null ? "—" : `${m.mean_time_to_resolve_minutes}m`, "Mean time to resolve"),
      kpi(m.synthetic_events.toLocaleString(), "Synthetic events")),
    el("div", { class: "card" },
      el("div", { class: "row", style: { justifyContent: "space-between" } },
        el("h2", {}, "Activity — 24 hours ending at the newest event"),
        el("div", { class: "legend" }, el("span", {}, el("i", { class: "all" }), "other events"),
          el("span", {}, el("i", { class: "fail" }), "failed logins"))),
      bars,
      el("div", { class: "axis" }, el("span", {}, fmtTime(hist[0]?.hour)), el("span", {}, fmtTime(hist[hist.length - 1]?.hour)))),
    el("div", { class: "grid" },
      el("div", { class: "card" }, el("h2", {}, "Open alerts by severity"),
        hbars(["critical", "high", "medium", "low"].map((s) => ({ severity: s, count: (m.alerts_by_severity.find((x) => x.severity === s) || {}).count || 0 })), "severity")),
      el("div", { class: "card" }, el("h2", {}, "Alerts by rule (all time)"), hbars(m.alerts_by_rule, "rule_id", true)),
      el("div", { class: "card" }, el("h2", {}, "Top failed-login sources"), hbars(m.top_failure_ips, "src_ip")),
      el("div", { class: "card" }, el("h2", {}, "Most targeted accounts"), hbars(m.top_failure_users, "user")),
      el("div", { class: "card" }, el("h2", {}, "Analyst verdicts"), hbars(m.dispositions, "disposition")),
      el("div", { class: "card" }, el("h2", {}, "Events by type"), hbars(m.events_by_type, "event_type"))),
    el("h2", {}, "SOC metrics"),
    el("div", { class: "grid" },
      el("div", { class: "card" }, el("h2", {}, "Time to resolve by severity"),
        table(["Severity", "Resolved", "Mean", "Longest"], m.time_to_resolve_by_severity.map((r) => ({ cells: [sev(r.severity), { num: r.resolved }, { num: `${r.mean_minutes}m` }, { num: `${r.max_minutes}m` }] })))),
      el("div", { class: "card" }, el("h2", {}, "False-positive rate by rule"),
        table(["Rule", "Reviewed", "False positive", "Benign", "FP rate"], m.false_positive_rate_by_rule.map((r) => ({ cells: [el("code", {}, r.rule_id), { num: r.reviewed }, { num: r.false_positive }, { num: r.benign }, { num: pct(r.false_positive_rate) }] })))),
      el("div", { class: "card" }, el("h2", {}, "Open-alert aging"), hbars(m.open_alert_aging.buckets, "label"),
        el("p", { class: "muted" }, m.open_alert_aging.oldest_minutes === null ? "No open alerts." : `Oldest open alert has waited ${Math.round(m.open_alert_aging.oldest_minutes)} minutes.`))),
    triageCard(tri),
    el("div", { class: "card" }, el("h2", {}, "Unavailable metrics"),
      el("p", { class: "muted" }, "Resolution times use local alert timestamps. False-positive rates use analyst verdicts."),
      el("ul", { class: "muted" }, m.omitted_metrics.map((o) => el("li", {}, el("code", {}, o.metric), `: ${o.reason}`)))),
  );
}

// Triage metrics (/api/metrics/triage): created → acknowledged and created → resolved, per severity.
const minutes = (v) => (v === null || v === undefined ? "—" : `${v}m`);
const timeStats = (t) => (t.samples ? `${minutes(t.mean_minutes)} / ${minutes(t.median_minutes)} / ${minutes(t.p90_minutes)}` : "—");
function triageCard(t) {
  const rows = t.severities.filter((r) => r.count);
  const unknown = t.severities.reduce((n, r) => n + r.ack_unknown, 0);
  return el("div", { class: "card", id: "triage-metrics" },
    el("h2", { title: t.synthetic === "some" ? `${t.synthetic_alerts} synthetic alerts in this window` : null }, `Triage metrics — alerts created ${t.window === "all" ? "at any time" : `in the last ${t.window}`}`),
    table(["Severity", "Alerts", "Open", "MTTA mean / median / p90", "MTTR mean / median / p90", "SLA target (ack / resolve)", "Ack breaches", "Resolve breaches"],
      rows.map((r) => ({ cells: [sev(r.severity), { num: r.count }, { num: r.open }, { num: timeStats(r.mtta) }, { num: timeStats(r.mttr) },
        { num: `${minutes(r.sla.ack_target_minutes)} / ${minutes(r.sla.resolve_target_minutes)}` }, { num: r.sla.ack_breaches }, { num: r.sla.resolve_breaches }] }))),
    el("p", { class: "muted" }, "MTTA: alert created to first acknowledgement (leaving open). MTTR: created to resolved. p90 is nearest-rank. A breach is a step that took, or has been pending for, longer than its target.",
      unknown ? ` ${unknown} alert(s) left open before acknowledgements were recorded and are not counted for MTTA or ack breaches.` : ""));
}

// SLA badge for unresolved alerts past their ack or resolve target (sla_breach from /api/alerts).
const slaBadge = (list) => (list && list.length ? el("span", { class: "pill sev-critical sla-badge", title: `Past the ${list.join(" and ")} target for this severity` },
  el("span", {}, `SLA: ${list.join(" + ")} `), "overdue") : null);

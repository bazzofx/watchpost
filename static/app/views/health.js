// static/app/views/health.js
// ---------- health ----------
// The server owns the sentence. A blank or non-string value draws nothing.
function checkMeans(check) {
  const text = typeof check?.means === "string" ? check.means.trim() : "";
  return text;
}

// ---------- log source health ----------
// GET /api/sources/health: per (source, host) status computed from arrival times against the wall clock.
const SOURCE_STATUS = { healthy: "st-ok", late: "st-degraded", silent: "st-failing", learning: "st-pending" };
function agoText(ts) {
  if (!ts) return "—";
  const s = Math.max(0, (Date.now() - Date.parse(ts)) / 1000);
  return s < 60 ? `${Math.round(s)}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : s < 86400 ? `${Math.round(s / 3600)}h ago` : `${Math.round(s / 86400)}d ago`;
}
const durationText = (sec) => (sec === null || sec === undefined ? "—" : sec < 60 ? `${Math.round(sec)}s` : sec < 3600 ? `${Math.round(sec / 60)}m` : sec < 86400 ? `${(sec / 3600).toFixed(1)}h` : `${(sec / 86400).toFixed(1)}d`);
const sourceHunt = (r) => `source:${huntValue(r.source)}${r.host ? ` host:${huntValue(r.host)}` : ""} last:7d`;

function sourceHealthCard(s) {
  if (!s || s instanceof Error) return el("div", { class: "card", id: "source-health" }, el("h2", {}, "Log source health"),
    el("p", { class: "error", role: "alert" }, s?.status === 403 ? s.message : "Could not load source health."));
  const t = s.thresholds;
  const where = (r) => `${r.source}${r.host ? ` on ${r.host}` : ""}`;
  const rows = s.sources.map((r) => {
    const maint = Array.isArray(r.maintenance) ? r.maintenance[0] : r.maintenance;
    return { cells: [
    el("code", {}, r.source),
    r.host ?? el("span", { class: "muted" }, "(no host)"),
    el("span", { class: "row" }, el("span", { class: `pill ${SOURCE_STATUS[r.status]}` }, r.status),
      maint ? el("span", { class: "pill st-pending", title: maint.reason }, `maintenance until ${fmtTime(maint.effective_end)}`) : null),
    el("time", { datetime: r.last_seen, title: fmtTime(r.last_seen) }, agoText(r.last_seen)),
    durationText(r.cadence_seconds), { num: r.events_24h },
    el("span", {}, r.reasons.join("; "),
      r.status === "late" || r.status === "silent"
        ? [" ", el("a", { href: huntHref(sourceHunt(r)), "aria-label": `Hunt its events: ${where(r)}` }, "Hunt its events")] : null)] }; });
  const card = el("div", { class: "card", id: "source-health" },
    el("h2", {}, "Log source health"),
    el("p", { class: "muted" }, `Each source and host, by when its events arrived (not their timestamps) against the clock now. Cadence is the median gap between arrivals. `
      + `Late: quiet over ${t.late_multiplier}x cadence, ${durationText(t.late_floor_seconds)}, and its longest recent gap. Silent: over ${t.silent_multiplier}x cadence, ${durationText(t.silent_floor_seconds)}, and twice that gap (rule log_source_silent alerts). `
      + `Learning: under ${t.min_gaps} gaps or ${durationText(t.min_history_seconds)} of history.`),
    el("p", {}, ["silent", "late", "healthy", "learning"].flatMap((k) => [el("span", { class: `pill ${SOURCE_STATUS[k]}` }, `${k} ${s.summary[k]}`), " "])),
    table(["Source", "Host", "Status", "Last arrival", "Cadence", "Events 24h", "Why"], rows, null, null, "No log sources have reported events."),
    s.maintenance_windows.length ? el("div", {}, el("h3", {}, "Maintenance windows"),
      table(["#", "Source", "Host", "Window", "Reason", "Approved by", ""], s.maintenance_windows.map((w) => ({ cells: [
        `#${w.id}`, el("code", {}, w.source), w.host ?? "every host", `${fmtTime(w.starts_at)} – ${fmtTime(w.effective_end)}${w.active ? " (active)" : ""}`, w.reason, w.approved_by,
        can("admin") ? el("button", { class: "ghost", "aria-label": `End now: maintenance window ${w.id}`, onclick: () => guarded(async () => { await api(`/api/sources/maintenance/${w.id}/end`, { method: "POST" }); toast(`Maintenance window #${w.id} ended`); health(); }) }, "End now") : ""] })))) : null);
  if (can("admin")) {
    const form = el("form", { class: "row", "aria-label": "Propose a maintenance window" },
      el("label", {}, "Source", el("input", { name: "source", required: true, maxlength: 64 })),
      el("label", {}, "Host (blank: every host)", el("input", { name: "host", maxlength: 255 })),
      el("label", {}, "Start", el("input", { name: "start", type: "datetime-local", required: true })),
      el("label", {}, "End", el("input", { name: "end", type: "datetime-local", required: true })),
      el("label", {}, "Reason", el("input", { name: "reason", required: true, minlength: 5, maxlength: 2000 })),
      el("button", { type: "submit" }, "Propose window"));
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const f = new FormData(form);
      guarded(async () => {
        const c = await api("/api/sources/maintenance", { method: "POST", body: { source: f.get("source").trim(), host: f.get("host").trim() || null,
          start: new Date(f.get("start")).toISOString(), end: new Date(f.get("end")).toISOString(), reason: f.get("reason") } });
        toast(`Change request #${c.id} created: a second admin approves it on the Rules page`);
        form.reset();
      });
    });
    card.append(el("h3", {}, "Propose a maintenance window"), el("p", { class: "muted" }, "Silence inside an approved window does not alert. Times are your local time."), form);
  }
  return card;
}

async function health() {
  const result = await readView("health", () => Promise.all([api("/api/health/details"), api("/api/sources/health").catch((e) => e)]));
  if (!result) return;
  const [h, srcs] = result;
  render(
    el("h1", {}, "System health"),
    el("div", { class: "card" },
      el("div", { class: "row", style: { justifyContent: "space-between" } },
        el("h2", {}, "Overall: ", status(h.status)),
        el("div", { class: "row" },
          can("analyst") ? el("button", { onclick: () => guarded(async () => { const r = await api("/api/detection/run", { method: "POST" }); toast(`Detection ${r.status}: ${r.alerts_created} created, ${r.alerts_updated} updated${r.error ? ` — ${r.error}` : ""}`); health(); refreshBanner(); }) }, "Run detection (full scan)") : null,
          el("button", { class: "ghost", onclick: () => guarded(() => { refreshBanner(); return health(); }) }, "Re-check"))),
      el("p", { class: "muted" }, `Checked ${fmtTime(h.checked_at)}. Unauthenticated monitors can poll GET /api/health (statuses only; HTTP 503 when failing).`),
      h.checks.map((c) => {
        const means = checkMeans(c);
        return el("div", { class: "check" },
          el("div", {}, el("strong", {}, c.name), el("div", {}, status(c.status)), el("div", { class: "muted" }, `${c.latency_ms} ms`)),
          el("div", {}, el("div", {}, c.message),
            c.guidance ? el("div", { class: "guidance" }, el("strong", {}, "What to do: "), c.guidance) : null,
            el("details", {}, el("summary", { class: "muted" }, "details"), el("pre", {}, JSON.stringify(c.details, null, 2)))),
          means ? el("p", { class: "check-means" }, means) : null);
      })),
    sourceHealthCard(srcs),
    el("div", { class: "card" }, el("h2", {}, "Recent errors (redacted)"),
      table(["When", "Component", "Error", "Guidance"], h.recent_errors.map((e) => ({ cells: [fmtTime(e.created_at), e.component, el("code", {}, e.message), e.guidance ?? ""] })), null, null, "No recent errors were recorded.")),
    el("div", { class: "card" }, el("h2", {}, "Recent detection runs"),
      table(["#", "Started", "Trigger", "Status", "Scanned", "Created", "Updated", "Suppressed", "Error"], h.recent_detection_runs.map((r) => ({ cells: [
        r.id, fmtTime(r.started_at), r.trigger, pill(r.status, r.status === "ok" ? "st-ok" : r.status === "failed" ? "st-failing" : "st-degraded"),
        { num: r.events_scanned }, { num: r.alerts_created }, { num: r.alerts_updated }, { num: r.alerts_suppressed ?? 0 }, r.error ?? ""] })), null, null, "No recent detection runs were recorded.")),
  );
}

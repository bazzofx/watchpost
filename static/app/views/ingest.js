// static/app/views/ingest.js
// ---------- ingest ----------
async function ingest() {
  const resultData = await readView("ingest", () => Promise.all([api("/api/ingest/batches"), api("/api/demo/scenarios")]));
  if (!resultData) return;
  const [batches, scenarios] = resultData;
  const result = el("div");
  const upload = el("form", { class: "card" },
    el("h2", {}, "Upload a log file"),
    el("div", { class: "row" },
      el("label", {}, "File", el("input", { type: "file", name: "file", required: true, accept: ".log,.txt,.json,.jsonl,.csv" })),
      el("label", {}, "Format", el("select", { name: "format" }, ["auto", "authlog", "json", "jsonl", "csv"].map((f) => el("option", { value: f }, f)))),
      el("label", {}, "Source name", el("input", { name: "source", value: "upload", pattern: "[A-Za-z0-9_.:\\-]{1,64}", required: true })),
      el("label", {}, "Year (BSD syslog)", el("input", { name: "year", type: "number", min: 2000, max: 2100, placeholder: "auto" })),
      el("label", { style: { flexDirection: "row", alignItems: "center" } }, el("input", { type: "checkbox", name: "synthetic", value: "1" }), "Mark as synthetic"),
      el("button", { type: "submit", disabled: !can("analyst") }, "Ingest")),
    el("p", { class: "muted" }, "Sample files are in samples/. Upload limit is 5 MB."),
    result);
  upload.addEventListener("submit", (ev) => {
    ev.preventDefault();
    guarded(async () => {
      const f = new FormData(upload);
      const file = f.get("file");
      const q = new URLSearchParams({ format: f.get("format"), source: f.get("source") });
      if (f.get("year")) q.set("year", f.get("year"));
      if (f.get("synthetic")) q.set("synthetic", "1");
      let r;
      try { r = await api(`/api/ingest/upload?${q}`, { method: "POST", raw: await file.text(), contentType: "text/plain" }); }
      catch (e) { r = e.data; if (!r || r.accepted === undefined) throw e; }
      result.replaceChildren(ingestSummary(r));
      refreshBanner();
    });
  });

  const sim = el("form", { class: "card" },
    el("h2", {}, "Replay an attack simulation"),
    el("p", { class: "muted" }, "Replay writes events to this instance using RFC 5737 test addresses."),
    el("div", { class: "row" },
      el("label", {}, "Scenario", el("select", { name: "scenario" }, scenarios.map((s) => el("option", { value: s.name }, `${s.name} — ${s.malicious ? "malicious" : "benign"}`)))),
      el("button", { type: "submit", disabled: !can("analyst") }, "Replay")),
    el("ul", { class: "muted" }, scenarios.map((s) => el("li", {}, el("code", {}, s.name), `: ${s.description}`, s.expected_rules.length ? ` Expected: ${s.expected_rules.join(", ")}.` : " Expected: no alerts."))));
  const simResult = el("div");
  sim.append(simResult);
  sim.addEventListener("submit", (ev) => {
    ev.preventDefault();
    guarded(async () => {
      const r = await api("/api/demo/simulate", { method: "POST", body: { scenario: new FormData(sim).get("scenario") } });
      simResult.replaceChildren(ingestSummary(r));
      refreshBanner();
    });
  });

  render(
    el("h1", {}, "Ingest"),
    el("div", { class: "grid" }, upload, sim),
    el("div", { class: "card" }, el("h2", {}, "Ingest API"),
      el("p", {}, "Create a token under Admin → API tokens, then:"),
      el("pre", {}, `curl -X POST http://127.0.0.1:8080/api/ingest \\
  -H "Authorization: Bearer $SIEM_INGEST_TOKEN" -H "Content-Type: application/json" \\
  -d '{"source":"vpn01","events":[{"timestamp":"2026-09-15T14:00:00Z","type":"login_failed","user":"alice","src_ip":"203.0.113.7"}]}'`),
      el("p", { class: "muted" }, "Responses: 201 all accepted · 207 partially accepted (see rejections) · 422 none accepted · 400 malformed · 401/403 auth. Full schema in docs/API.md.")),
    el("div", { class: "card" }, el("h2", {}, "Recent batches"),
      table(["Received", "Source", "Format", "Accepted", "Rejected", "Detection", "By", "Rejection reasons"],
        batches.map((b) => ({ cells: [fmtTime(b.created_at), b.source, b.format, { num: b.accepted }, { num: b.rejected },
          pill(b.detection_status, { ok: "st-ok", recovered: "st-ok", failed: "st-failing" }[b.detection_status] || "st-degraded"),
          b.submitted_by, b.errors.slice(0, 3).map((e) => `#${e.index}: ${e.reason}`).join("; ") + (b.errors.length > 3 ? ` (+${b.errors.length - 3} more)` : "")] })), null, null, "No ingestion batches have been recorded.")),
  );
}

function ingestSummary(r) {
  const d = r.detection || {};
  return el("div", { class: "explain" },
    el("div", {}, `Accepted ${r.accepted}, rejected ${r.rejected}. Detection: ${d.status}${d.error ? ` — ${d.error}` : ""}. Alerts created ${d.alerts_created ?? 0}, updated ${d.alerts_updated ?? 0}.`),
    r.rejections?.length ? el("ul", {}, r.rejections.slice(0, 10).map((x) => el("li", {}, `Record ${x.index}: ${x.reason}`))) : null);
}

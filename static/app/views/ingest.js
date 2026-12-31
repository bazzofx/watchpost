// static/app/views/ingest.js
// ---------- ingest ----------
const tacticClass = (tactic) => `tactic-${tactic.toLowerCase().replace(/[^a-z]+/g, "-")}`;

// The techniques a scenario proves, as listed under Coverage + rules. An attack that proves none
// (its rule is disabled or missed it) falls back to what its expected rules map.
function scenarioTechniques(s, cov) {
  if (!cov || !s.malicious) return [];
  const proven = cov.techniques.filter((t) => t.scenarios.includes(s.name));
  if (proven.length) return proven.map((t) => ({ ...t, proven: true }));
  return cov.techniques.filter((t) => t.rules.some((r) => s.expected_rules.includes(r.id)));
}

function scenarioCard(s, cov, severities, pick) {
  const techs = scenarioTechniques(s, cov);
  return el("li", { class: `scn ${s.malicious ? "scn-bad" : "scn-ok"}`, "data-scenario": s.name },
    el("p", {},
      el("button", { type: "button", class: "scn-name", title: "Select this scenario", onclick: () => pick(s.name) }, s.name),
      `: ${s.description}`),
    el("div", { class: "scn-tags" }, el("span", { class: "scn-label" }, "Expected"),
      s.expected_rules.length
        ? s.expected_rules.map((id) => el("a", { class: `scn-tag scn-rule sev-${severities.get(id) || "info"}`,
          href: `#rules/${encodeURIComponent(id)}`, title: `Open the ${id} rule` }, id))
        : el("span", { class: "scn-tag scn-quiet" }, "no alerts")),
    techs.length ? el("div", { class: "scn-tags" }, el("span", { class: "scn-label" }, "ATT&CK"),
      techs.map((t) => el("a", { class: `scn-tag scn-ttp ${tacticClass(t.tactic)}`, href: `#matrix/${t.id}`,
        title: `${t.tactic}: ${t.name}${t.proven ? "" : " (mapped by the rule, not proven)"}. Open in Coverage + rules.` },
        el("b", {}, t.id), " ", t.name.split(": ").pop()))) : null);
}

async function ingest() {
  // Coverage and rules only colour and link the tags, so the page still works without them.
  const resultData = await readView("ingest", () => Promise.all([api("/api/ingest/batches"), api("/api/demo/scenarios"),
    api("/api/attack/coverage").catch(() => null), api("/api/rules").catch(() => [])]));
  if (!resultData) return;
  const [batches, scenarios, cov, ruleList] = resultData;
  const severities = new Map(ruleList.map((r) => [r.id, r.severity]));
  const result = el("div");
  const upload = el("form", { class: "card upload-card" },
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

  const picker = el("select", { name: "scenario" }, scenarios.map((s) => el("option", { value: s.name }, `${s.name} — ${s.malicious ? "malicious" : "benign"}`)));
  const simResult = el("div", { "aria-live": "polite" });
  const list = el("ul", { class: "scn-list" });
  const mark = () => list.querySelectorAll(".scn").forEach((li) => li.classList.toggle("selected", li.dataset.scenario === picker.value));
  const pick = (name) => { picker.value = name; mark(); picker.focus(); };
  picker.addEventListener("change", mark);
  list.append(...scenarios.map((s) => scenarioCard(s, cov, severities, pick)));
  // Two columns read top to bottom, so the grid needs to know how many rows one column holds.
  list.style.setProperty("--scn-rows", String(Math.ceil(scenarios.length / 2)));
  const sim = el("form", { class: "card scn-card" },
    el("h2", {}, "Replay an attack simulation"),
    el("p", { class: "muted" }, "Replay writes events to this instance using RFC 5737 test addresses."),
    el("div", { class: "row scn-pick" },
      el("label", {}, "Scenario", picker),
      el("button", { type: "submit", disabled: !can("analyst") }, "Replay")),
    simResult,
    list);
  mark();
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
    sim,
    upload,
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

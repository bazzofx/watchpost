// static/app/views/rules/sigma.js
// Imported Sigma rules and promoted saved searches: sigma_add / search_add and their *_sample change requests
// (evidence: improve._evidence) and the rule card. Both are added disabled and enabled only on a passing sample.
const isSigmaChange = (c) => c.kind.startsWith("sigma_") || c.kind.startsWith("search_");
const sampleLine = (s) => (s ? el("div", {}, pill(s.passes ? "sample passes" : "sample fails", s.passes ? "st-ok" : "st-rejected"), ` ${s.summary} (${s.malicious} malicious, ${s.benign} benign)`)
  : el("div", { class: "muted" }, "No labeled sample: the rule cannot be enabled and its ATT&CK mapping is not validated."));
const sigmaPreview = (bt) => (bt && bt.window
  ? el("div", { class: "muted", title: bt.synthetic_events > 0 && bt.synthetic_events < bt.events_scanned ? `${bt.synthetic_events} synthetic events scanned` : null }, `On stored events ${fmtTime(bt.window.start)} → ${fmtTime(bt.window.end)}: ${bt.matched_events} of ${bt.events_scanned} event(s) match, ${bt.findings} finding(s)${bt.group_keys.length ? ` (${bt.group_keys.join(", ")})` : ""}.`)
  : el("div", { class: "muted" }, "No stored events to preview against."));

function sigmaEvidence(c) {
  const ev = c.evaluation || {};
  if (c.kind.endsWith("_sample")) {
    return el("span", {}, ev.before ? el("div", { class: "muted" }, `Before: ${ev.before.summary}`) : null, sampleLine(ev.sample),
      ev.enabled && ev.sample && !ev.sample.passes ? el("div", {}, el("strong", {}, "The rule is enabled: a failing sample drops its ATT&CK coverage to mapped.")) : null);
  }
  if (c.kind === "search_add") {
    return el("span", {}, el("div", {}, `Added disabled. Severity ${ev.severity}; ATT&CK ${(ev.techniques || []).join(", ") || "none"}; query `, el("code", {}, ev.query ?? "—")),
      sampleLine(ev.sample), sigmaPreview(ev.backtest));
  }
  return el("span", {}, el("div", {}, `Added disabled. Severity ${ev.severity}; ATT&CK ${(ev.techniques || []).join(", ") || "none"}; sha256 ${(ev.sha256 || "").slice(0, 12)}…`),
    sampleLine(ev.sample), sigmaPreview(ev.backtest), (ev.warnings || []).map((w) => el("div", { class: "muted" }, w)));
}

function sigmaDetail(r) {
  const s = r.sigma;
  return el("div", {}, el("h3", {}, `Imported Sigma rule (v${r.version})`),
    el("p", {}, el("strong", {}, "Compiled: "), el("code", {}, s.conditions)),
    sampleLine(s.sample_result),
    el("p", { class: "muted" }, `sha256 ${s.sha256}. Imported by ${s.imported_by}, approved by ${s.approved_by}${s.change_request_id ? ` (change #${s.change_request_id})` : ""}. Not tunable: change the YAML and import it again.`),
    el("details", {}, el("summary", {}, "Source YAML (read-only)"), el("pre", { class: "mono" }, s.source)));
}

// POST /api/rules/sigma: a dry run shows the compiled conditions or the refusal, then a confirm sends the same body.
function sigmaDialog() {
  let checked = null;
  const confirmBtn = el("button", { type: "button", disabled: true }, "Submit for review");
  const reset = () => { checked = null; confirmBtn.disabled = true; $("#sigma-preview")?.replaceChildren(); };
  const form = el("form", {},
    el("h2", {}, "Import Sigma rule"),
    el("p", { class: "muted" }, "Only a documented subset of Sigma is supported; anything else is refused with a reason. The dry run compiles the rule and previews it on stored events (one backtest from your quota). Submitting creates a change request: an admin approves it, and the rule is added disabled. It can be enabled only once its labeled sample passes."),
    el("label", {}, "Sigma file (.yml)", el("input", { type: "file", name: "file", accept: ".yml,.yaml", onchange: async (ev) => { const file = ev.target.files[0]; if (file) form.elements.source.value = await file.text(); reset(); } })),
    el("label", {}, "Sigma rule (YAML)", el("textarea", { name: "source", class: "mono", required: true, rows: 12, oninput: reset })),
    el("label", {}, "Labeled sample (JSON, optional): {\"malicious\": [events], \"benign\": [events]} with Watchpost field names", el("textarea", { name: "sample", class: "mono", rows: 5, oninput: reset })),
    el("label", {}, "Reason (optional)", el("input", { name: "reason", maxlength: 2000 })),
    el("p", { class: "error", role: "alert", id: "sigma-error" }),
    el("p", { class: "muted", role: "status", id: "sigma-status" }),
    el("div", { id: "sigma-preview" }),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Dry run"), confirmBtn,
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  const body = () => {
    const f = new FormData(form);
    const b = { source: f.get("source") };
    const sample = (f.get("sample") || "").trim(), reason = (f.get("reason") || "").trim();
    if (sample) b.sample = JSON.parse(sample);
    if (reason) b.reason = reason;
    return b;
  };
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    $("#sigma-error").textContent = "";
    reset();
    let b;
    try { b = body(); } catch { $("#sigma-error").textContent = "The sample must be valid JSON"; return; }
    $("#sigma-status").textContent = "Compiling…";
    try {
      const r = await api("/api/rules/sigma?dry_run=1", { method: "POST", body: b });
      const c = r.compiled;
      $("#sigma-status").textContent = r.ok ? "Dry run done. Nothing has been created." : "Refused. Nothing has been created.";
      $("#sigma-preview").replaceChildren(
        r.refused ? el("p", { class: "error" }, `Refused: ${r.refused}`) : null,
        c ? el("div", {},
          el("p", {}, el("strong", {}, "Rule id: "), el("code", {}, c.rule_id), ` · severity ${c.severity} · ATT&CK ${c.techniques.map((t) => t.id).join(", ") || "none"}`),
          el("p", {}, el("strong", {}, "Compiled conditions: "), el("code", {}, c.conditions)),
          c.warnings.map((w) => el("p", { class: "muted" }, w)),
          sampleLine(r.sample), sigmaPreview(r.backtest)) : null);
      if (r.ok) { checked = b; confirmBtn.disabled = false; }
    } catch (e) { $("#sigma-status").textContent = ""; $("#sigma-error").textContent = e.message; }
  });
  confirmBtn.addEventListener("click", async () => {
    confirmBtn.disabled = true;
    try {
      const change = await api("/api/rules/sigma", { method: "POST", body: checked });
      $("#modal").close();
      toast(`Change request #${change.id} submitted for review`);
      rules();
    } catch (e) { $("#sigma-error").textContent = e.message; }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

// The rule's labeled sample: malicious events that must match, benign look-alikes that must not. A promoted
// search counts: its malicious events together must raise a finding, its benign ones none.
function sigmaSampleDialog(rule) {
  const current = (rule.sigma || rule.search)?.sample ?? { malicious: [{ event_type: "" }], benign: [{ event_type: "" }] };
  const form = el("form", {},
    el("h2", {}, `Labeled sample: ${rule.id}`),
    el("p", { class: "muted" }, rule.search
      ? "The malicious events must raise a finding (reach the threshold within the window) and the benign look-alikes must raise none. Events without a ts are one second apart. Until the sample passes, the rule cannot be enabled and its ATT&CK techniques count as mapped, not validated. An admin approves the change."
      : "Every malicious event must match and no benign look-alike may. Until the sample passes, the rule cannot be enabled and its ATT&CK techniques count as mapped, not validated. An admin approves the change."),
    el("label", {}, "Sample (JSON)", el("textarea", { name: "sample", class: "mono", rows: 10 }, JSON.stringify(current, null, 2))),
    el("label", {}, "Reason (required)", el("textarea", { name: "reason", required: true, minlength: 5, maxlength: 2000 })),
    el("p", { class: "error", role: "alert", id: "sample-error" }),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Submit for review"),
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    let sample;
    try { sample = JSON.parse(f.get("sample")); } catch { $("#sample-error").textContent = "The sample must be valid JSON"; return; }
    try {
      await api(`/api/rules/${encodeURIComponent(rule.id)}/${rule.search ? "search" : "sigma"}-sample`, { method: "POST", body: { sample, reason: f.get("reason") } });
      $("#modal").close();
      toast("Sample submitted for review");
      rules();
    } catch (e) { $("#sample-error").textContent = e.message; }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

// A promoted saved search on its rule card: the query is read-only; threshold and window tune via "Propose change…".
function searchDetail(r) {
  const s = r.search;
  return el("div", {}, el("h3", {}, `Promoted saved search (v${r.version})`),
    el("p", {}, el("strong", {}, "Query (read-only): "), el("code", {}, s.query)),
    el("p", {}, el("strong", {}, "Fires on: "), s.conditions),
    sampleLine(s.sample_result),
    el("p", { class: "muted" }, `Proposed by ${s.proposed_by}, approved by ${s.approved_by}${s.change_request_id ? ` (change #${s.change_request_id})` : ""}. Tunable: threshold and window_seconds. A different query means promoting a new saved search.`),
    el("details", {}, el("summary", {}, "Parameters"), el("pre", {}, JSON.stringify({ group_by: r.params.group_by, threshold: r.params.threshold, window_seconds: r.params.window_seconds }, null, 2))));
}

// POST /api/hunt/saved/{id}/promote: a dry run previews the rule's findings on stored events, then a confirm sends
// the same body as a search_add change request. Both spend one backtest from the rule-proposal quota.
const PROMOTE_GROUP_BY = ["src_ip", "user", "host", "dest_ip", "source", "event_type", "dest_port"];
function promoteDialog(saved) {
  let checked = null;
  const confirmBtn = el("button", { type: "button", disabled: true }, "Submit for review");
  const reset = () => { checked = null; confirmBtn.disabled = true; $("#promote-preview")?.replaceChildren(); };
  const form = el("form", { oninput: reset },
    el("h2", {}, "Promote to detection"),
    el("p", { class: "muted" }, "The saved search's filter becomes a threshold rule: it fires when at least N matching events share one group-by value within a sliding window of W minutes. Time terms and | stages are refused; the window replaces them. The query is copied now and cannot be tuned later. The dry run previews findings on stored events; submitting creates a change request that an admin approves. The rule is added disabled and can be enabled only once its labeled sample passes."),
    el("p", {}, el("strong", {}, "Query: "), el("code", {}, saved.query)),
    el("label", {}, "Rule name", el("input", { name: "name", required: true, maxlength: 80, value: saved.name })),
    el("div", { class: "row" },
      el("label", {}, "Group by", el("select", { name: "group_by" }, PROMOTE_GROUP_BY.map((f) => el("option", { value: f }, f)))),
      el("label", {}, "Threshold (events)", el("input", { name: "threshold", type: "number", min: 1, max: 100000, value: 5, required: true })),
      el("label", {}, "Window (minutes)", el("input", { name: "window_minutes", type: "number", min: 1, max: 1440, value: 10, required: true })),
      el("label", {}, "Severity", el("select", { name: "severity" }, ["low", "medium", "high", "critical"].map((v) => el("option", { value: v, selected: v === "medium" }, v))))),
    el("label", {}, "ATT&CK technique ids (optional, comma separated)", el("input", { name: "techniques", placeholder: "T1110, T1190" })),
    el("label", {}, "Labeled sample (JSON, optional): {\"malicious\": [events], \"benign\": [events]}", el("textarea", { name: "sample", class: "mono", rows: 4 })),
    el("label", {}, "Reason (optional)", el("input", { name: "reason", maxlength: 2000 })),
    el("p", { class: "error", role: "alert", id: "promote-error" }),
    el("p", { class: "muted", role: "status", id: "promote-status" }),
    el("div", { id: "promote-preview" }),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Dry run"), confirmBtn,
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  const body = () => {
    const f = new FormData(form);
    const b = { name: f.get("name"), group_by: f.get("group_by"), threshold: Number(f.get("threshold")),
      window_minutes: Number(f.get("window_minutes")), severity: f.get("severity"),
      techniques: (f.get("techniques") || "").split(",").map((t) => t.trim()).filter(Boolean) };
    const sample = (f.get("sample") || "").trim(), reason = (f.get("reason") || "").trim();
    if (sample) b.sample = JSON.parse(sample);
    if (reason) b.reason = reason;
    return b;
  };
  const url = `/api/hunt/saved/${saved.id}/promote`;
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    $("#promote-error").textContent = "";
    reset();
    let b;
    try { b = body(); } catch { $("#promote-error").textContent = "The sample must be valid JSON"; return; }
    $("#promote-status").textContent = "Compiling and previewing on stored events…";
    try {
      const r = await api(`${url}?dry_run=1`, { method: "POST", body: b });
      const c = r.compiled, bt = r.backtest;
      $("#promote-status").textContent = r.ok ? "Dry run done. Nothing has been created." : "Refused. Nothing has been created.";
      $("#promote-preview").replaceChildren(
        r.refused ? el("p", { class: "error" }, `Refused: ${r.refused}`) : null,
        c ? el("div", {},
          el("p", {}, el("strong", {}, "Rule id: "), el("code", {}, c.rule_id), ` · severity ${c.severity} · ATT&CK ${c.techniques.map((t) => t.id).join(", ") || "none"}`),
          el("p", {}, el("strong", {}, "Fires on: "), c.conditions),
          sampleLine(r.sample), sigmaPreview(bt),
          bt && bt.sample_findings.length ? table(["Group", "Events", "First seen", "Last seen"], bt.sample_findings.map((x) => ({ cells: [
            el("code", {}, x.group_key), { num: x.event_count }, fmtTime(x.first_seen), fmtTime(x.last_seen)] }))) : null) : null);
      if (r.ok) { checked = b; confirmBtn.disabled = false; }
    } catch (e) { $("#promote-status").textContent = ""; $("#promote-error").textContent = e.message; }
  });
  confirmBtn.addEventListener("click", async () => {
    confirmBtn.disabled = true;
    try {
      const change = await api(url, { method: "POST", body: checked });
      $("#modal").close();
      toast(`Change request #${change.id} submitted for review`);
    } catch (e) { $("#promote-error").textContent = e.message; }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

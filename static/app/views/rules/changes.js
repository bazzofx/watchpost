// static/app/views/rules/changes.js
// Asset inventory change requests (asset_add / asset_update / asset_delete). Evidence: assets.change_evidence.
const isAssetChange = (c) => c.kind.startsWith("asset_");
const fmtField = (v) => (Array.isArray(v) ? v.join(", ") || "none" : v ?? "—");

// One line for the inventory card, e.g. "lower db01 to low".
function assetChangeText(c) {
  const ev = c.evaluation || {};
  if (c.kind === "asset_delete") return `delete ${ev.asset}`;
  if (c.kind === "asset_add") return `add ${ev.asset} (${ev.after?.criticality})`;
  const crit = ["low", "medium", "high", "critical"];
  return (ev.changes || []).map((x) => {
    if (x.field === "criticality") return `${crit.indexOf(x.after) < crit.indexOf(x.before) ? "lower" : "raise"} ${ev.before.name} to ${x.after}`;
    if (x.field === "name") return `rename ${x.before} to ${x.after}`;
    if (Array.isArray(x.before)) {
      const gone = x.before.filter((v) => !x.after.includes(v)), added = x.after.filter((v) => !x.before.includes(v));
      return [gone.length ? `remove ${gone.join(", ")}` : "", added.length ? `add ${added.join(", ")}` : ""].filter(Boolean).join(", ") + ` (${x.field === "data_tags" ? "tags" : "addresses"})`;
    }
    return `${x.field}: ${fmtField(x.after)}`;
  }).join("; ");
}

// Before → after for each field the change touches; delete and add show the whole asset on one side.
function assetDiff(c) {
  const ev = c.evaluation || {};
  return el("div", { class: "diff" },
    c.kind === "asset_delete" ? el("div", {}, el("strong", {}, `Delete ${ev.asset}`)) : null,
    (ev.changes || []).map((x) => el("div", {}, el("code", {}, x.field), ": ",
      el("span", { class: "before" }, fmtField(x.before)), " → ", el("span", { class: "after" }, fmtField(x.after)))));
}

function assetImpact(c) {
  const ev = c.evaluation || {}, sc = ev.severity_changes || { alerts: 0, recent: [] };
  return el("div", {},
    ev.needs_review?.length ? el("div", {}, el("strong", {}, "Could lower severity: "), ev.needs_review.join("; "), ".")
      : el("div", { class: "muted" }, "Cannot lower severity (sent for review by choice)."),
    el("div", { class: "muted" }, `${sc.alerts} open alert(s) would change severity`, sc.alerts ? ":" : "."),
    sc.recent.map((a) => el("div", { class: "muted" }, `#${a.id} ${a.title}: ${a.from} → ${a.to}`)));
}

// Labeled attacks a rule change stops detecting, from the evidence on the change request.
const detectionLoss = (c) => (c.evaluation ? c.evaluation.before.detected.filter((n) => c.evaluation.after.missed.includes(n)) : []);
// Open alerts the backtest reproduces today and not with the change (backtest.py). Same acknowledgement.
const openAlertsLost = (c) => c.evaluation?.backtest?.counts.open_alerts_lost || 0;
const alertLinks = (list) => list.flatMap((a, n) => [n ? ", " : null, el("a", { href: `#alerts/${a.id}`, title: a.title }, `#${a.id}`)]);

// A rule change replayed over stored events: kept, new and lost findings by group key (backtest.py).
function backtestBlock(bt) {
  if (!bt) return null;
  const c = bt.counts;
  const entities = (x) => Object.keys(ENTITY_KINDS).filter((k) => x.entities[k].length)
    .flatMap((k) => [" · ", `${ENTITY_KINDS[k]}: `, entityLinks(k, x.entities[k])]);
  const finding = (x) => el("li", {}, el("code", {}, x.group_key), entities(x),
    el("div", { class: "muted" }, `${x.event_count} event(s)${x.event_count_today !== undefined && x.event_count_today !== x.event_count ? ` (today ${x.event_count_today})` : ""}, ${fmtTime(x.first_seen)} → ${fmtTime(x.last_seen)}; events #${x.evidence_event_ids.join(", #")}${x.event_count > x.evidence_event_ids.length ? " …" : ""}`),
    x.open_alert_ids.length ? el("div", { class: "bt-warn" }, "Open alert(s) lost: ", alertLinks(x.open_alert_ids.map((id) => ({ id })))) : null);
  const list = (label, items, n) => (n ? el("details", {}, el("summary", {}, `${label}: ${n}${items.length < n ? ` (first ${items.length} shown)` : ""}`),
    el("ul", { class: "bt-list" }, items.map(finding))) : null);
  return el("div", { class: "backtest" },
    el("h3", {}, "Backtest on stored events"),
    bt.window ? el("p", { class: "muted", title: bt.synthetic_events > 0 && bt.synthetic_events < bt.events_scanned ? `${bt.synthetic_events} synthetic events scanned` : null }, `${fmtTime(bt.window.start)} → ${fmtTime(bt.window.end)} (last ${bt.window_days} day(s) of stored event time), ${bt.events_scanned} events scanned`,
      bt.capped ? el("strong", {}, `; capped at ${bt.max_events} events, so the window starts later`) : null,
      ". Replays stored events only; it cannot predict traffic that has not arrived.")
      : el("p", { class: "muted" }, "No stored events to replay."),
    !bt.running.proposed ? el("p", {}, el("strong", {}, "The change disables the rule: every finding is lost.")) : null,
    el("p", {}, el("strong", {}, `Kept ${c.kept} · New ${c.new} · Lost ${c.lost}`)),
    c.open_alerts_lost ? el("p", { class: "bt-warn" }, el("strong", {}, `Warning: loses ${c.open_alerts_lost} open alert(s) `), alertLinks(bt.open_alerts_lost),
      ". The change would not have raised them. Approving requires an explicit acknowledgement.") : null,
    list("Lost (fire today only)", bt.lost, c.lost), list("New (fire only with the change)", bt.new, c.new), list("Kept", bt.kept, c.kept));
}

// An approval names the evidence this page rendered by its digest; the server applies nothing if it differs.
async function sendReview(c, decision, note, acknowledged) {
  const body = { decision, note };
  if (decision === "approve") { body.evidence_digest = c.evidence_digest; if (acknowledged) body.acknowledge_detection_loss = true; }
  try { await api(`/api/changes/${c.id}/review`, { method: "POST", body }); }
  catch (e) { if (e.status === 409) rules(); throw e; }  // evidence was refreshed: show it, then report why
  toast(`Change #${c.id} ${decision}d`); rules();
}

function review(c, decision) {
  if (decision === "approve" && ["rule_update", "rule_suppression_add"].includes(c.kind) && (detectionLoss(c).length || openAlertsLost(c))) return lossDialog(c);
  reviewNoteDialog(c, decision);
}

// The embedded console webview does not support window.prompt(), so the review note is collected in a
// modal (like lossDialog) rather than a browser prompt. This is what applies a pending change on approval.
function reviewNoteDialog(c, decision) {
  const verb = decision === "approve" ? "Approve" : "Reject";
  const form = el("form", {},
    el("h2", {}, `${verb} change #${c.id}: ${c.target}`),
    el("label", {}, "Review note", el("textarea", { name: "note", maxlength: 2000, placeholder: "Optional note" })),
    el("p", { class: "error", role: "alert", id: "review-error" }),
    el("div", { class: "row" }, el("button", { type: "submit" }, verb),
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try { await sendReview(c, decision, new FormData(form).get("note")); $("#modal").close(); }
    catch (e) { if (e.status === 409) { $("#modal").close(); toast(e.message); } else $("#review-error").textContent = e.message; }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

function lossDialog(c) {
  const form = el("form", {},
    el("h2", {}, `Approve change #${c.id}: ${c.target}`),
    detectionLoss(c).length ? el("p", {}, "After this change the rule no longer detects these labeled attacks, which it detects today: ", el("strong", {}, detectionLoss(c).join(", ")), ".") : null,
    openAlertsLost(c) ? el("p", {}, `Replayed over stored events, the changed rule would not have raised ${openAlertsLost(c)} alert(s) that are open now: `, alertLinks(c.evaluation.backtest.open_alerts_lost), ".") : null,
    el("label", { class: "check" }, el("input", { type: "checkbox", name: "ack", required: true }), " I accept that this activity will go undetected by this rule"),
    el("label", {}, "Review note", el("textarea", { name: "note", maxlength: 2000 })),
    el("p", { class: "error", role: "alert", id: "loss-error" }),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Approve"), el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    try { await sendReview(c, "approve", f.get("note"), f.get("ack") === "on"); $("#modal").close(); }
    catch (e) { if (e.status === 409) { $("#modal").close(); toast(e.message); } else $("#loss-error").textContent = e.message; }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

function proposeDialog(rule) {
  const form = el("form", {},
    el("h2", {}, `Propose change: ${rule.id}`),
    el("label", {}, "Parameter changes (JSON; only the keys you want to change)", el("textarea", { name: "params", class: "mono" }, JSON.stringify(rule.params, null, 2))),
    el("label", {}, "Alert grouping fields (comma-separated; blank uses the rule default)", el("input", { name: "grouping", value: rule.grouping.join(", "), maxlength: 100 })),
    el("label", {}, "Enabled", el("select", { name: "enabled" }, el("option", { value: "true", selected: !!rule.enabled }, "enabled"), el("option", { value: "false", selected: !rule.enabled }, "disabled"))),
    el("label", {}, "Reason (required)", el("textarea", { name: "reason", required: true, minlength: 5, maxlength: 2000 })),
    el("p", { class: "error", role: "alert", id: "propose-error" }),
    el("p", { class: "muted", role: "status", id: "backtest-status" }),
    el("div", { id: "backtest-preview" }),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Submit for review"),
      el("button", { type: "button", class: "ghost", id: "backtest-run", onclick: () => previewBacktest(form, rule) }, "Preview backtest"),
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    const body = { reason: f.get("reason") };
    try {
      const changed = changedParams(f, rule);
      if (Object.keys(changed).length) body.params = changed;
      if ((f.get("enabled") === "true") !== !!rule.enabled) body.enabled = f.get("enabled") === "true";
      const grouping = f.get("grouping").split(",").map((x) => x.trim()).filter(Boolean);
      if (JSON.stringify(grouping) !== JSON.stringify(rule.grouping)) body.grouping = grouping;
      await api(`/api/rules/${rule.id}/proposals`, { method: "POST", body });
      $("#modal").close();
      toast("Proposal submitted for review");
      rules();
    } catch (e) { $("#propose-error").textContent = e instanceof SyntaxError ? "Parameters must be valid JSON" : e.message; }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

// Only the keys that differ from the rule's current params, as a proposal sends them. Throws SyntaxError.
function changedParams(f, rule) {
  const params = JSON.parse(f.get("params"));
  return Object.fromEntries(Object.entries(params).filter(([k, v]) => JSON.stringify(v) !== JSON.stringify(rule.params[k])));
}

// Replays the draft params over stored events (GET /api/rules/{id}/backtest). Changes nothing.
async function previewBacktest(form, rule) {
  const statusLine = $("#backtest-status"), out = $("#backtest-preview");
  $("#propose-error").textContent = "";
  let changed;
  try { changed = changedParams(new FormData(form), rule); } catch { $("#propose-error").textContent = "Parameters must be valid JSON"; return; }
  statusLine.textContent = "Running backtest on stored events…";
  out.replaceChildren();
  try {
    const bt = await api(`/api/rules/${encodeURIComponent(rule.id)}/backtest?params=${encodeURIComponent(JSON.stringify(changed))}`);
    out.replaceChildren(backtestBlock(bt));
    const c = bt.counts;
    statusLine.textContent = `Backtest done: kept ${c.kept}, new ${c.new}, lost ${c.lost}${c.open_alerts_lost ? `, including ${c.open_alerts_lost} open alert(s)` : ""}.`;
  } catch (e) { statusLine.textContent = ""; $("#propose-error").textContent = e.message; }
}

// POST /api/rules/import: a dry run first shows each rule's outcome, then a confirm creates the proposals.
const IMPORT_OUTCOMES = { would_propose: ["would propose", "st-pending"], proposed: ["proposed", "st-pending"], unchanged: ["unchanged", "st-ok"], refused: ["refused", "st-rejected"] };
function importOutcomes(r) {
  const s = r.summary;
  return el("div", {},
    el("p", {}, r.dry_run ? `Dry run: ${s.would_propose} would be proposed, ${s.unchanged} unchanged, ${s.refused} refused. Nothing has been created.`
      : `${s.proposed} proposed for review, ${s.unchanged} unchanged, ${s.refused} refused.`),
    table(["Rule", "Outcome", "Detail"], r.rules.map((x) => ({ cells: [el("code", {}, x.id ?? "—"), pill(...(IMPORT_OUTCOMES[x.outcome] || [x.outcome, ""])),
      x.reason ?? (x.change_id ? `Change request #${x.change_id}` : x.changes ? el("pre", {}, JSON.stringify(x.changes)) : "Same as this instance")] }))));
}

function importDialog() {
  let text = null, label = "";
  const confirmBtn = el("button", { type: "button", id: "import-confirm", disabled: true }, "Create proposals");
  const form = el("form", {},
    el("h2", {}, "Import rules"),
    el("p", { class: "muted" }, "Choose a file from Export rules (JSON). The preview changes nothing. Creating proposals spends one backtest per changed rule from your quota, and an admin still has to approve each one."),
    el("label", {}, "Rules file (JSON)", el("input", { type: "file", name: "file", required: true, accept: ".json,application/json", onchange: () => { text = null; confirmBtn.disabled = true; $("#import-preview").replaceChildren(); } })),
    el("p", { class: "error", role: "alert", id: "import-error" }),
    el("p", { class: "muted", role: "status", id: "import-status" }),
    el("div", { id: "import-preview" }),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Preview (dry run)"), confirmBtn,
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  const send = async (dryRun) => {
    $("#import-error").textContent = "";
    $("#import-status").textContent = dryRun ? "Checking the file…" : "Creating proposals…";
    try {
      const q = new URLSearchParams({ label });
      if (dryRun) q.set("dry_run", "1");
      const r = await api(`/api/rules/import?${q}`, { method: "POST", raw: text, contentType: "application/json" });
      $("#import-preview").replaceChildren(importOutcomes(r));
      $("#import-status").textContent = dryRun ? "Preview ready." : "Proposals created.";
      confirmBtn.disabled = !dryRun || !r.summary.would_propose;
      if (!dryRun) { toast(`${r.summary.proposed} proposal(s) submitted for review`); rules(); }
    } catch (e) { $("#import-status").textContent = ""; $("#import-error").textContent = e.message; }
  };
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const file = new FormData(form).get("file");
    label = file.name;
    text = await file.text();
    await send(true);
  });
  confirmBtn.addEventListener("click", () => { confirmBtn.disabled = true; send(false); });
  $("#modal-body").replaceChildren(form);
  openModal();
}

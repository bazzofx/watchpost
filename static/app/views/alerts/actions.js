// static/app/views/alerts/actions.js
async function setStatus(id, body) {
  await guarded(async () => { await api(`/api/alerts/${id}/status`, { method: "POST", body }); await (state.view === "alerts" && !state.viewId ? alerts() : alertDetail(id)); });
}

function resolveDialog(id) {
  const form = el("form", {},
    el("h2", {}, "Resolve alert"),
    el("label", {}, "Verdict (feeds rule performance tracking)", el("select", { name: "disposition", required: true },
      el("option", { value: "true_positive" }, "True positive — real malicious activity"),
      el("option", { value: "false_positive" }, "False positive — rule fired on legitimate activity"),
      el("option", { value: "benign" }, "Benign — real but expected/authorized"))),
    el("label", {}, "Resolution note", el("textarea", { name: "note", maxlength: 5000 })),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Resolve"),
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    $("#modal").close();
    setStatus(id, { status: "resolved", disposition: f.get("disposition"), note: f.get("note") || null });
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

// Admin: add an endpoint exception for the rule that fired, seeded from the alert's IoC and
// targeted at the endpoint that generated it. Reuses the Endpoints page's exception contract
// (watchpost/endpoints.add_exceptions via POST /api/endpoints/exceptions). An investigation note
// is added to the alert so the exception stays visible here too.
async function alertExceptionDialog(alert) {
  const hosts = [...new Set((alert.evidence || []).map((x) => x.host).filter(Boolean))];
  const seed = (alert.evidence && alert.evidence[0]) || {};
  const confirmBox = confirmTruePositive();
  const error = el("p", { class: "error", role: "alert" });
  const form = el("form", {}, el("h2", {}, "Add exception to endpoint"));
  if (!hosts.length) {
    form.append(
      el("p", { class: "error" }, "This alert's evidence names no endpoint host, so no endpoint exception can be targeted."),
      el("div", { class: "row" }, el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Close")));
    $("#modal-body").replaceChildren(form);
    openModal();
    return;
  }
  let host = hosts[0];
  const renderExceptionForm = (e) => {
    if (!e) {
      form.replaceChildren(el("h2", {}, "Add exception to endpoint"),
        el("p", { class: "error" }, "Could not load this endpoint's exception options. Restart Watchpost if the Endpoints page is newer than this running server."),
        el("div", { class: "row" }, el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Close")));
      return;
    }
    const rule = el("select", { name: "rule_id", required: true }, e.rules.map((r) => el("option", { value: r.id }, r.name)));
    const ruleKnown = e.rules.some((r) => r.id === alert.rule_id);
    if (ruleKnown) rule.value = alert.rule_id;
    const field = (name, label, attrs = {}) => el("label", {}, label,
      el("input", { name, ...attrs, value: seed[name] ?? "" }));
    // A host select only when the alert spans several endpoints; otherwise it is fixed.
    const hostRow = hosts.length > 1
      ? el("label", {}, "Endpoint (the server that generated this alert)",
          el("select", { name: "host", required: true }, hosts.map((h) => el("option", { value: h }, h))))
      : el("input", { type: "hidden", name: "host", value: host });
    form.replaceChildren(
      el("h2", {}, "Add exception to endpoint"),
      el("p", { class: "muted" }, `${EXCEPTION_NOTE} The fields are filled from this alert's indications of compromise; you can edit them. All filled conditions must match.`),
      hostRow,
      el("label", {}, "Rule", rule,
        ruleKnown ? null : el("span", { class: "muted" }, " The rule that fired here cannot take an endpoint exception (it is disabled or uses tuning exceptions on the Rules page); pick another or close.")),
      field("dest_ip", "Destination address or network", { class: "mono", maxlength: 64, placeholder: "e.g. 91.189.91.0/24" }),
      field("dest_port", "Destination port", { type: "number", min: 1, max: 65535 }),
      field("src_ip", "Source address or network", { class: "mono", maxlength: 64 }),
      field("user", "Account", { maxlength: 256 }),
      ...exceptionTail(e), confirmBox, error,
      el("div", { class: "row" }, el("button", { type: "submit" }, "Add to exception"),
        el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
    const hostSelect = form.querySelector("select[name='host']");
    if (hostSelect) {
      hostSelect.addEventListener("change", () => {
        host = hostSelect.value;
        guarded(load);
      });
    }
  };
  const load = async () => {
    let e;
    try { e = await api(`/api/endpoints?host=${encodeURIComponent(host)}`); }
    catch { e = null; }
    // Always allow the alert's own rule so the exception is meaningful, but the server still
    // refuses rules that truly cannot take an endpoint exception.
    if (e && !e.rules.some((r) => r.id === alert.rule_id)) e.rules = [{ id: alert.rule_id, name: alert.rule?.name ?? alert.rule_id }, ...e.rules];
    renderExceptionForm(e);
  };
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    const conditions = {};
    for (const k of ["dest_ip", "src_ip", "user"]) if (String(f.get(k) ?? "").trim()) conditions[k] = String(f.get(k)).trim();
    if (f.get("dest_port")) conditions.dest_port = Number(f.get("dest_port"));
    const chosenHost = (f.get("host") || host);
    let out;
    try {
      out = await api("/api/endpoints/exceptions", { method: "POST", body: { host: chosenHost, origin: "manual",
        reason: f.get("reason"), days: Number(f.get("days")), acknowledge_true_positive: confirmBox.firstChild.checked,
        exceptions: [{ rule_id: f.get("rule_id"), conditions }] } });
    } catch (err) {
      error.textContent = err.message;
      if (err.status === 409 && /true positive/.test(err.message)) confirmBox.hidden = false;
      return;
    }
    $("#modal").close();
    toast(`${countText(out.created.length, "exception")} added to ${chosenHost}`);
    const note = `Added an endpoint exception to ${chosenHost} for rule ${f.get("rule_id")} matching ${conditionText(conditions)}: ${f.get("reason")}`;
    guarded(async () => {
      try { await api(`/api/alerts/${alert.id}/notes`, { method: "POST", body: { body: note } }); } catch { /* note is best effort */ }
      alertDetail(alert.id);
    });
  });
  $("#modal-body").replaceChildren(form);
  openModal();
  load();
}

// Admin: exceptions for every selected alert in one go. The server derives them from each alert's evidence
// (watchpost/endpoints.add_exceptions_from_alerts), so what is previewed here is what gets added.
const BULK_FIELDS = [["dest_ip", "Destination address"], ["dest_port", "Destination port"], ["src_ip", "Source address"], ["user", "Account"]];
// `pool` ({ host, done }) does the same for an endpoint's learning pool entries (add_exceptions_from_findings).
function bulkExceptionDialog(selected, pool = null) {
  const ids = [...selected].sort((a, b) => a - b);
  const noun = pool ? "finding" : "alert";
  const path = pool ? "/api/endpoints/pool/approve" : "/api/alerts/exceptions";
  const target = pool ? { host: pool.host, finding_ids: ids } : { alert_ids: ids };
  const boxes = BULK_FIELDS.map(([name, label]) => el("input", { type: "checkbox", name, checked: true, "aria-label": `Match on ${label}` }));
  const preview = el("div", { "aria-live": "polite" });
  const error = el("p", { class: "error", role: "alert" });
  const confirmBox = confirmTruePositive();
  const submit = el("button", { type: "submit", disabled: true }, "Add exceptions");
  const days = el("input", { name: "days", type: "number", min: 1, max: 90, value: 90, required: true });
  const form = el("form", {},
    el("h2", {}, pool ? `Approve ${countText(ids.length, "finding")}` : `Add exceptions for ${countText(ids.length, "alert")}`),
    el("p", { class: "muted" }, pool ? EXCEPTION_NOTE
      : "Each exception hides matching findings of that alert's rule on its endpoint only. Addresses on a threat list still alert. The alerts themselves stay as they are: resolve them afterwards."),
    el("fieldset", { class: "bulk-match" }, el("legend", {}, `Match on (from each ${noun}'s evidence)`),
      BULK_FIELDS.map(([, label], i) => el("label", { class: "check-line" }, boxes[i], label))),
    preview,
    el("label", {}, "Reason (kept in the audit log)", el("input", { name: "reason", required: true, minlength: 5, maxlength: 2000 })),
    el("label", {}, "Expires after (days, 1–90)", days),
    confirmBox, error,
    el("div", { class: "row" }, submit,
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  const fields = () => boxes.filter((b) => b.checked).map((b) => b.name);
  const failed = (err) => (err.status === 404 ? "Restart Watchpost to use this: the running server is older than this page." : err.message);
  let asked = 0;
  const load = async () => {
    const turn = ++asked;
    submit.disabled = true;
    error.textContent = "";
    confirmBox.hidden = true;
    confirmBox.firstChild.checked = false;
    if (!fields().length) { preview.replaceChildren(el("p", { class: "muted" }, "Tick at least one field to match.")); return; }
    let plan;
    try { plan = await api(path, { method: "POST", body: { ...target, fields: fields(), preview: true } }); }
    catch (err) { if (turn === asked) { preview.replaceChildren(); error.textContent = failed(err); } return; }
    if (turn !== asked) return;
    const n = plan.exceptions.length;
    preview.replaceChildren(...[
      el("p", {}, el("strong", {}, `${countText(n, "exception")} to add`),
        plan.existing ? `, ${plan.existing} already in place` : "", plan.skipped.length ? `, ${countText(plan.skipped.length, noun)} skipped` : ""),
      n ? el("ul", { class: "bulk-exceptions" }, plan.exceptions.map((x) => el("li", {},
        el("strong", {}, x.host), ` · ${x.rule_name} · `, el("code", {}, conditionText(x.conditions)),
        pool ? null : el("span", { class: "muted" }, ` (${x.alert_ids.map((i) => `#${i}`).join(", ")})`)))) : null,
      plan.skipped.length ? el("ul", { class: "bulk-exceptions muted" }, plan.skipped.map((x) => el("li", {}, `${pool ? x.title || "A finding" : `#${x.alert_id}`} skipped: ${x.why}`))) : null].filter(Boolean));
    confirmBox.hidden = !plan.true_positives.length;
    if (n > plan.limit) error.textContent = `${plan.limit} exceptions is the most at once: select fewer ${noun}s or match fewer fields.`;
    submit.disabled = !n || n > plan.limit;
  };
  for (const b of boxes) b.addEventListener("change", load);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    submit.disabled = true;
    let out;
    try {
      out = await api(path, { method: "POST", body: { ...target, fields: fields(),
        reason: f.get("reason"), days: Number(f.get("days")), acknowledge_true_positive: confirmBox.firstChild.checked } });
    } catch (err) {
      submit.disabled = false;
      error.textContent = failed(err);
      if (err.status === 409 && /true positive/.test(err.message)) confirmBox.hidden = false;
      return;
    }
    $("#modal").close();
    toast(`${countText(out.created.length, "exception")} added for ${countText(pool ? out.findings : out.alerts, noun)}${out.skipped.length ? `, ${out.skipped.length} skipped` : ""}`);
    pool?.done();
  });
  $("#modal-body").replaceChildren(form);
  openModal();
  guarded(load);
}

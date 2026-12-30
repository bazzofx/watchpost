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

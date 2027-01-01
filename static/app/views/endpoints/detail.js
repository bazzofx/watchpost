// static/app/views/endpoints/detail.js
function startLearningDialog(e) {
  const form = el("form", {},
    el("h2", {}, `Start learning: ${e.host}`),
    el("p", {}, "Logs are still collected. Anything a rule finds goes to the learning pool instead of creating an alert."),
    el("p", { class: "guidance" }, "A real attack in this period will not alert either, so check the pool while it runs. A log source that goes silent still alerts, unless you turn that off with the bell button."),
    el("label", {}, `Stop by itself after (days, 1–${e.limits.learning_days})`,
      el("input", { name: "days", type: "number", min: 1, max: e.limits.learning_days, value: e.limits.learning_default, required: true })),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Start learning"),
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const days = Number(new FormData(form).get("days"));
    $("#modal").close();
    endpointAction(e.host, "/api/endpoints/learning", { host: e.host, days }, `${e.host} is learning`);
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

const LEARNING_STAGES = [{ id: "not_started", label: "Start Learning" }, { id: "learning", label: "Learning" },
  { id: "completed", label: "Mark as Completed" }, { id: "ready", label: "Ready" }];
// The server's stage names, as the stepper knows them.
const STEPPER_STAGE = { monitoring: "not_started", learning: "learning", review: "completed", ready: "ready" };

// Where the endpoint is in learning. A stage with `onSelect` is a button that moves it on.
function learningStepper({ stages, currentStage, onReset }) {
  const current = stages.findIndex((s) => s.id === currentStage);
  const last = stages.length - 1;
  return el("div", { class: "stepper" },
    el("ol", { "aria-label": "Learning stage" }, stages.map((s, i) => {
      const done = i < current || (i === current && i === last);
      const state = `${done ? "is-done" : ""}${i === current ? " is-current" : i > current ? " is-next" : ""}`;
      const body = [el("span", { class: "step-mark", "aria-hidden": "true" }, done ? "✓" : String(i + 1)),
        el("span", { class: "step-text" }, el("span", {}, s.label), i === current ? el("small", {}, "Current stage") : null)];
      return el("li", { class: state.trim(), "aria-current": i === current ? "step" : null },
        s.onSelect ? el("button", { type: "button", class: "step", title: s.hint, onclick: s.onSelect }, body)
          : el("span", { class: "step" }, body));
    })),
    onReset ? el("button", { type: "button", class: "ghost stepper-reset", onclick: onReset }, "+ Learn again") : null);
}

function endpointStepper(e) {
  const admin = can("admin");
  const pending = e.pool_counts.pending;
  // Each stage click asks first: the start dialog, or a confirmation.
  const begin = () => startLearningDialog(e);
  const moves = {
    monitoring: { not_started: ["Start learning", begin], learning: ["Start learning", begin] },
    learning: { completed: ["Finish learning", () => confirm(`Finish learning for ${e.host}? New findings create alerts again.`)
      && endpointAction(e.host, `/api/endpoints/learning/${e.learning?.id}/finish`, {}, "Learning finished")] },
    review: { ready: ["Mark as ready", () => confirm(`Mark ${e.host} as ready? ${pending ? `${countText(pending, "finding")} without a decision will be cleared from the pool.` : "Every finding has a decision."}`)
      && endpointAction(e.host, `/api/endpoints/learning/${e.learning.id}/ready`, {}, `${e.host} is ready`)] },
    ready: {},
  }[e.stage];
  return learningStepper({
    stages: LEARNING_STAGES.map((s) => (admin && moves[s.id] ? { ...s, hint: moves[s.id][0], onSelect: moves[s.id][1] } : s)),
    currentStage: STEPPER_STAGE[e.stage],
    onReset: admin && (e.stage === "review" || e.stage === "ready") ? begin : null,
  });
}

// One titled box holding a learning pool beside what was approved from it.
function exceptionSectionCard({ id, title, icon, about, actions, leftPanel, rightPanel }) {
  return el("section", { class: "card exc-section", id, "aria-label": title },
    el("div", { class: "row card-head" }, el("h2", { class: "exc-title" }, lineIcon(icon), title), actions),
    about ? el("p", { class: "muted" }, about) : null,
    el("div", { class: "exc-pair" }, leftPanel, rightPanel));
}

// Title, stage and what to do next, above the pool.
function learningHeader(e) {
  const admin = can("admin");
  const about = {
    monitoring: "Every finding creates an alert. Start learning to collect this endpoint's normal activity first.",
    learning: `Findings go to the learning pool until ${fmtTime(e.learning?.end)}. Logs are still collected.`,
    review: "Learning has ended and new findings create alerts again. Accept what is normal and remove what is not. You can mark the endpoint ready at any time: findings without a decision are cleared, and alert if seen again.",
    ready: `Learning is complete. Marked ready ${fmtTime(e.learning?.ready_at)} by ${e.learning?.ready_by}.`,
  }[e.stage];
  // Learning again is on the stepper below the header.
  const buttons = {
    monitoring: () => [el("button", { type: "button", onclick: () => startLearningDialog(e) }, "Start learning")],
    learning: () => [el("button", { type: "button", onclick: () => endpointAction(e.host, `/api/endpoints/learning/${e.learning.id}/finish`, {}, "Learning finished") }, "Finish learning")],
    review: () => [readyButton(e)],
    ready: () => [],
  }[e.stage];
  return el("header", { class: "learn-head", id: "endpoint-learning" },
    el("div", {},
      el("div", { class: "learn-title" }, el("h1", {}, `Learning / Endpoint: ${e.host}`),
        pill(`Status: ${STAGE_TEXT[e.stage]}`, STAGE_PILL[e.stage]), e.learned ? learnedBadge() : null),
      el("p", { class: "learn-help" }, about, admin ? null : " An admin starts and finishes learning."),
      el("p", { class: "learn-meta" }, pill(e.state, ENDPOINT_STATE[e.state]), e.synthetic ? pill("demo", "tag") : null, mutedPill(e),
        el("span", {}, `Last log ${agoText(e.last_seen)}, ${e.events_24h.toLocaleString()} events in 24 hours`),
        el("a", { href: `#entity/host/${encodeURIComponent(e.host)}` }, "Risk and history"))),
    admin ? el("div", { class: "row" }, silenceButton(e, () => endpointDetail(e.host)),
      egressButton(e, () => endpointDetail(e.host)), buttons(),
      el("button", { type: "button", class: "danger", onclick: () => removeEndpoint(e) }, "Remove endpoint")) : null);
}

const EXCEPTION_NOTE = "No alerts from this rule for matching connections on this endpoint. The logs are still saved. Addresses on a threat list still alert.";
const exceptionTail = (e) => [
  el("label", {}, "Reason (kept in the audit log)", el("input", { name: "reason", required: true, minlength: 5, maxlength: 2000 })),
  expiryField(e.limits)];
const confirmTruePositive = () => el("label", { class: "check-line", hidden: true },
  el("input", { type: "checkbox", name: "acknowledge" }), "This hides activity I closed as a true positive. I am sure it is normal.");

function suggestionsCard(e) {
  if (e.stage !== "review") return null;
  const admin = can("admin");
  const confirmBox = confirmTruePositive();
  const submit = el("button", { type: "submit" });
  const remove = el("button", { type: "button", class: "ghost", onclick: () => removeFindings(e, chosen().flatMap((s) => s.finding_ids)) });
  const boxes = e.suggestions.map((s) => el("input", { type: "checkbox", "aria-label": `Select ${conditionText(s.conditions)}`,
    disabled: !admin, checked: admin && s.available && s.verdict === "suggested" }));
  const chosen = () => e.suggestions.filter((_, i) => boxes[i].checked);
  const sync = () => {
    const picked = chosen();
    submit.disabled = !picked.length || picked.some((s) => !s.available);
    submit.textContent = picked.length > 1 ? `Add ${picked.length} to whitelist` : "Add to whitelist";
    remove.disabled = !picked.length;
    remove.textContent = picked.length > 1 ? `Remove ${picked.length} from pool` : "Remove from pool";
    const risky = picked.some((s) => s.true_positives);
    confirmBox.hidden = !risky;
    confirmBox.firstChild.required = risky;
    if (!risky) confirmBox.firstChild.checked = false;
  };
  boxes.forEach((b) => b.addEventListener("change", sync));
  sync();
  const form = el("form", { id: "suggestion-form" },
    el("ul", { class: "suggestions" }, e.suggestions.map((s, i) => el("li", { class: `suggestion is-${s.verdict}` },
      boxes[i],
      el("div", {},
        el("p", { class: "suggestion-title" }, el("strong", {}, conditionText(s.conditions)), " ",
          pill(s.verdict === "suggested" ? "looks normal" : "check first", s.verdict === "suggested" ? "st-ok" : "st-pending")),
        el("p", { class: "muted" }, `${s.rule_name}. ${countText(s.findings, "finding")}, ${countText(s.events, "matching log event")} on ${countText(s.days, "day")}.`),
        s.addresses.length > 1 ? el("p", { class: "muted" }, `Seen: ${s.addresses.join(", ")}${s.addresses_omitted ? ` and ${s.addresses_omitted} more` : ""}`) : null,
        s.concerns.length ? el("ul", { class: "concerns" }, s.concerns.map((c) => el("li", {}, c))) : null),
      admin ? el("button", { type: "button", class: "ghost", "aria-label": `Remove ${conditionText(s.conditions)} from the pool`,
        onclick: () => removeFindings(e, s.finding_ids) }, "Remove") : null))),
    admin ? el("div", { class: "row" }, exceptionTail(e)) : null, admin ? confirmBox : null,
    admin ? el("div", { class: "row suggestion-actions" }, submit, remove) : null);
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    endpointAction(e.host, "/api/endpoints/exceptions", { host: e.host, origin: "suggested", reason: f.get("reason"), days: Number(f.get("days")),
      acknowledge_true_positive: confirmBox.firstChild.checked,
      exceptions: chosen().map((s) => ({ rule_id: s.rule_id, conditions: s.conditions })) }, (r) => `${r.created.length.toLocaleString()} added to the whitelist`);
  });
  return el("div", { class: "card", id: "endpoint-suggestions" },
    el("h2", {}, "Suggested whitelist entries"),
    e.suggestions.length ? [el("p", { class: "muted" }, "Based on the pool and this endpoint's logs during learning. Tick what is normal and add it to the whitelist, or remove it from the pool."), form]
      : el("p", { class: "muted" }, e.pool_counts.pending ? "No narrow whitelist entry fits the findings left in the pool. You can add one by hand below." : "Nothing left to decide in the pool."),
    e.suggestions_omitted ? el("p", { class: "muted" }, `${countText(e.suggestions_omitted, "other pattern")} not shown.`) : null,
    admin ? el("div", { class: "row review-done" }, readyButton(e, e.suggestions.length ? "ghost" : ""),
      el("span", { class: "muted" }, e.pool_counts.pending ? `Clears the ${countText(e.pool_counts.pending, "finding")} without a decision. Your whitelist stays.` : "Every finding has a decision.")) : null);
}

// `from` is a pool finding: the dialog opens with its rule chosen.
function endpointExceptionDialog(e, from = null, seed = null) {
  const confirmBox = confirmTruePositive();
  const rule = el("select", { name: "rule_id", required: true },
    // Filled from a log with no rule of its own: the rule must be picked, not left on the first one.
    seed && !e.rules.some((r) => r.id === from?.rule_id) ? el("option", { value: "" }, "Choose a rule…") : null,
    e.rules.map((r) => el("option", { value: r.id }, r.name)));
  if (from && e.rules.some((r) => r.id === from.rule_id)) rule.value = from.rule_id;
  const filled = (label, name, attrs = {}) => el("label", {}, label, el("input", { name, ...attrs, value: seed?.[name] ?? null }));
  const error = el("p", { class: "error", role: "alert" });
  const form = el("form", {},
    el("h2", {}, `Add to connections whitelist: ${e.host}`),
    from ? el("p", {}, from.title) : null,
    el("p", { class: "muted" }, `${EXCEPTION_NOTE} Fill in at least one condition; all of them must match.`),
    el("label", {}, "Rule", rule),
    filled("Destination address or network", "dest_ip", { class: "mono", placeholder: "e.g. 91.189.91.0/24", maxlength: 64 }),
    filled("Destination port", "dest_port", { type: "number", min: 1, max: 65535 }),
    filled("Source address or network", "src_ip", { class: "mono", maxlength: 64 }),
    filled("Account", "user", { maxlength: 256 }),
    exceptionTail(e), confirmBox, error,
    el("div", { class: "row" }, el("button", { type: "submit" }, "Add to whitelist"),
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    const conditions = {};
    for (const k of ["dest_ip", "src_ip", "user"]) if (f.get(k).trim()) conditions[k] = f.get(k).trim();
    if (f.get("dest_port")) conditions.dest_port = Number(f.get("dest_port"));
    try {
      await api("/api/endpoints/exceptions", { method: "POST", body: { host: e.host, origin: "manual", reason: f.get("reason"), days: Number(f.get("days")),
        acknowledge_true_positive: confirmBox.firstChild.checked, exceptions: [{ rule_id: f.get("rule_id"), conditions }] } });
      $("#modal").close(); toast("Added to the whitelist"); guarded(() => endpointDetail(e.host));
    } catch (err) {
      error.textContent = err.message;
      if (err.status === 409 && /true positive/.test(err.message)) confirmBox.hidden = false;
    }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

// Suggests subnets for single-address entries. The server works them out; nothing changes until Apply.
async function normalizationDialog(e) {
  const path = "/api/endpoints/exceptions/normalize";
  let plan;
  try { plan = await api(path, { method: "POST", body: { host: e.host, preview: true } }); }
  catch (err) { toast(err.status === 404 ? "Restart Watchpost to use this: the running server is older than this page." : err.message, true); return; }
  const { merges } = plan;
  const boxes = merges.map((m) => el("input", { type: "checkbox", checked: true, "aria-label": `Select ${m.conditions.dest_ip}` }));
  const chosen = () => merges.filter((_, i) => boxes[i].checked);
  const confirmBox = confirmTruePositive();
  const remove = el("input", { type: "checkbox", checked: true });
  const error = el("p", { class: "error", role: "alert" });
  const submit = el("button", { type: "submit" });
  const summary = el("p", { "aria-live": "polite" });
  const sync = () => {
    const picked = chosen();
    const replaced = picked.reduce((n, m) => n + m.ids.length, 0);
    const extra = picked.reduce((n, m) => n + m.extra_addresses, 0);
    const untouched = plan.active - (remove.checked ? replaced : 0);
    summary.textContent = `${countText(plan.active, "entry", "entries")} now, ${(untouched + picked.length).toLocaleString()} after applying. `
      + `${extra.toLocaleString()} more ${extra === 1 ? "address" : "addresses"} allowed. `
      + (remove.checked ? `${countText(replaced, "entry", "entries")} removed.` : "No entry is removed.");
    submit.disabled = !picked.length;
    submit.textContent = `Apply ${countText(picked.length, "suggestion")}`;
    const risky = picked.some((m) => m.true_positives.length);
    confirmBox.hidden = !risky;
    confirmBox.firstChild.required = risky;
    if (!risky) confirmBox.firstChild.checked = false;
  };
  [...boxes, remove].forEach((b) => b.addEventListener("change", sync));
  const expiryNote = (m) => (m.expiry_differs ? el("small", { class: "muted" },
    `Expiry dates differ: the new entry ${m.expires_at ? `ends ${fmtTime(m.expires_at).slice(0, 10)}, the earliest` : "never expires"}.`) : null);
  const form = el("form", {},
    el("h2", {}, `Suggestion normalization: ${e.host}`),
    el("p", { class: "muted" }, "Single addresses that share their first three numbers, rule, port and source, as the smallest subnet that holds them. A subnet also allows the addresses in it that you did not list."),
    merges.length ? [
      table(["Use", "New entry", "Replaces", "Extra addresses allowed"], merges.map((m, i) => ({ cells: [boxes[i],
        el("div", {}, el("code", {}, conditionText(m.conditions)), el("br"), el("small", { class: "muted" }, m.rule_name || m.rule_id)),
        el("div", {}, m.replaces.map((r) => el("div", { title: r.reason }, el("code", {}, r.dest_ip))), expiryNote(m)),
        m.extra_addresses.toLocaleString()] })), null, "normalization"),
      el("label", { class: "check-line" }, remove, "Remove the entries being replaced"),
      summary,
      el("label", {}, "Reason (kept in the audit log)", el("input", { name: "reason", required: true, minlength: 5, maxlength: 1500 })),
      confirmBox, error,
    ] : el("p", {}, `Nothing to combine: no two of the ${countText(plan.active, "entry", "entries")} can share a subnet.`),
    el("div", { class: "row" }, merges.length ? submit : null,
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, merges.length ? "Cancel" : "Close")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    submit.disabled = true;
    try {
      const r = await api(path, { method: "POST", body: { host: e.host, merges: chosen().map((m) => m.ids),
        reason: new FormData(form).get("reason"), acknowledge_true_positive: confirmBox.firstChild.checked,
        remove_replaced: remove.checked } });
      $("#modal").close();
      toast(r.removed ? `${countText(r.removed, "entry", "entries")} replaced by ${countText(r.created.length, "subnet")}`
        : `${countText(r.created.length, "subnet")} added; no entry removed`);
      guarded(() => endpointDetail(e.host));
    } catch (err) {
      error.textContent = err.message;
      submit.disabled = false;
    }
  });
  if (merges.length) sync();
  $("#modal-body").replaceChildren(form);
  openModal();
}

const CONNECTION_ICON = "M9 7H7a5 5 0 0 0 0 10h2M15 7h2a5 5 0 0 1 0 10h-2M8 12h8";

// One request per finding: the server raises one pool entry at a time.
async function raiseSelected(e, ids) {
  let raised = 0;
  try {
    for (const id of ids) {
      await api(`/api/endpoints/pool/${id}/alert`, { method: "POST", body: {} });
      raised += 1;
    }
    toast(`${countText(raised, "alert")} raised`);
  } catch (err) {
    toast(`${raised} of ${countText(ids.length, "alert")} raised: ${err.message}`, true);
  }
  guarded(() => endpointDetail(e.host));
}

// Lists only what still waits for a decision, and only while learning runs. Whitelisted findings are under
// Whitelisted connections; after learning, what is left is handled by Suggested whitelist entries and Mark as ready.
function poolPanel(e) {
  const open = e.stage === "learning" ? e.pool.filter((p) => p.status === "pending") : [];
  const waiting = e.stage === "learning" ? e.pool_counts.pending : 0;
  const boxes = new Map(can("analyst") ? open
    .map((p) => [p.id, el("input", { type: "checkbox", "aria-label": `Select ${p.title}` })]) : []);
  const ticked = () => [...boxes].filter(([, box]) => box.checked).map(([id]) => id);
  const removeTicked = el("button", { type: "button", class: "ghost", disabled: true, onclick: () => removeFindings(e, ticked()) }, "Remove selected");
  const approveTicked = el("button", { type: "button", class: "ghost", disabled: true,
    onclick: () => bulkExceptionDialog(ticked(), { host: e.host, done: () => guarded(() => endpointDetail(e.host)) }) }, "Approve selected");
  const alertTicked = el("button", { type: "button", class: "ghost", disabled: true,
    onclick: () => { alertTicked.disabled = true; raiseSelected(e, ticked()); } }, "Alert selected");
  boxes.forEach((box) => box.addEventListener("change", () => {
    removeTicked.disabled = approveTicked.disabled = alertTicked.disabled = !ticked().length;
  }));
  return el("div", { class: "exc-panel", id: "endpoint-pool" },
    el("h3", {}, `Learning pool (${waiting.toLocaleString()})`),
    el("p", { class: "muted" }, `${countText(waiting, "finding")} waiting for a decision.`),
    boxes.size ? el("div", { class: "row" }, can("admin") ? [removeTicked,
      twiceButton("Remove all without a decision", () => removeFindings(e, [...boxes.keys()])), approveTicked] : null, alertTicked) : null,
    table([...(boxes.size ? [el("span", { class: "sr-only" }, "Select")] : []), "Severity", "Finding", "Rule", "Events", "Last seen"],
      open.map((p) => ({ menu: () => RadialMenus.finding(e, p), cells: [...(boxes.size ? [boxes.get(p.id) || ""] : []), sev(p.severity),
        el("span", { class: "pool-finding", title: p.explanation }, p.title, " ", p.threat.length ? pill("threat list", "sev-critical") : null),
        el("span", { class: "pool-rule", title: p.rule_name || p.rule_id }, p.rule_name || p.rule_id),
        el("span", { class: "pool-count" }, countText(p.event_count, "event")), stamp(p.last_seen)] })),
      null, "endpoint-pool", { monitoring: "Learning has not started on this endpoint.",
        review: "Learning has ended: the pool is empty.",
        ready: "The endpoint is ready: the learning pool was cleared." }[e.stage] || "Nothing is waiting for a decision."),
    waiting > open.length ? el("p", { class: "muted" }, `${(waiting - open.length).toLocaleString()} more not shown.`) : null);
}

const NO_EXCEPTION_ICON = "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18zM5.6 5.6l12.8 12.8";
const SCOPE_CHIPS = [["Endpoint only", "What these whitelist entries cover"], ["Rule-wide", "Set under Detection rules, not here"],
  ["Global", "Process log exclusions can apply to every server"]];

function endpointExceptionsPanel(e) {
  const active = e.exceptions.filter((x) => x.active), past = e.exceptions.length - active.length;
  return el("div", { class: "exc-panel", id: "endpoint-exceptions" },
    el("div", { class: "row card-head" }, el("h3", {}, `Whitelisted connections (${active.length})`),
      can("admin") ? el("div", { class: "row" },
        el("button", { type: "button", class: "ghost", disabled: active.length < 2, onclick: () => normalizationDialog(e) }, "Suggestion normalization"),
        el("button", { type: "button", class: "ghost", onclick: () => endpointExceptionDialog(e) }, "+ Add to whitelist")) : null),
    el("p", { class: "muted" }, EXCEPTION_NOTE),
    active.length ? el("ul", { class: "learn-items learn-scroll" }, active.map((x) => el("li", {},
      el("div", { class: "learn-item-body" },
        el("code", {}, conditionText(x.conditions)),
        el("small", {}, x.rule_name || x.rule_id),
        el("small", { class: "muted" }, `${x.reason}. Added by ${x.created_by}${x.origin === "suggested" ? " (suggested)" : ""}, ${x.expires_at ? `expires ${fmtTime(x.expires_at).slice(0, 10)}` : "never expires"}`)),
      pill("Endpoint only", "tag"),
      can("admin") ? el("button", { type: "button", class: "ghost", "aria-label": `Remove from whitelist: ${conditionText(x.conditions)}`,
        onclick: () => endpointAction(e.host, `/api/endpoints/exceptions/${x.id}/revoke`, {}, "Removed from the whitelist") }, "Remove") : null)))
      : el("div", { class: "learn-empty" }, lineIcon(NO_EXCEPTION_ICON),
        el("p", {}, "Nothing is whitelisted on this endpoint"),
        el("div", { class: "row" }, SCOPE_CHIPS.map(([name, about]) => el("span", { class: "pill tag", title: about }, name)))),
    past ? el("p", { class: "muted" }, `${countText(past, "earlier whitelist entry", "earlier whitelist entries")} expired or removed; the audit log keeps them.`) : null);
}

const connectionSection = (e) => exceptionSectionCard({ id: "connection-exceptions", title: "Connections Whitelist", icon: CONNECTION_ICON,
  about: "Whitelisting stops alerts, such as for a new external destination. The connections are still logged and saved.",
  leftPanel: poolPanel(e), rightPanel: endpointExceptionsPanel(e) });

// What the endpoint's audit log reported. Only drawn for an endpoint that sends one.
function endpointAuditCard(e) {
  const audit = e.audit;
  if (!audit || !audit.recent_events.length) return "";
  const total = audit.operations.reduce((n, o) => n + o.events, 0);
  const hunt = (o) => huntHref(`host:${huntValue(e.host)} operation:"${o.operation}" last:24h`);
  return el("div", { class: "card endpoint-audit" }, el("h2", {}, "Audit events"),
    el("p", { class: "muted" }, total ? `${total.toLocaleString()} in the last 24 hours, by operation. Select one to hunt its events.`
      : "Nothing in the last 24 hours. The newest ones are below."),
    total ? fiveRows(table(["Operation", "Category", "Events 24h", "Failed"], audit.operations.map((o) => ({ cells: [
      el("a", { href: hunt(o) }, o.operation), o.category ?? "—", { num: o.events.toLocaleString() }, { num: o.failed.toLocaleString() }] })))) : null,
    el("h3", {}, "Newest first"),
    fiveRows(table(["Time", "Severity", "Operation", "User", "File or command"],
      audit.recent_events.map((x) => ({ id: x.id,
      menu: (row) => RadialMenus.event({ ...x, host: e.host, message: x.cmdline || x.file_path || x.exe || x.operation }, row), cells: [stamp(x.ts), sev(x.severity),
        el("span", {}, x.operation, x.outcome === "failure" ? [" ", pill("failed", "st-failing")] : null),
        el("span", {}, x.user ?? "—", x.effective_user && x.effective_user !== x.user ? el("small", { class: "muted" }, ` as ${x.effective_user}`) : null),
        el("div", {}, el("code", { class: "audit-target" }, x.file_path || x.cmdline || x.exe || "—"),
          el("button", { type: "button", class: "event-details ghost", "aria-haspopup": "dialog", "aria-label": `View details for event #${x.id}` }, "View details"))] })),
      (r, row) => guarded(() => eventDialog(r.id, row)), "endpoint-audit-events")));
}

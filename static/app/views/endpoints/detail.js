// static/app/views/endpoints/detail.js
function startLearningDialog(e) {
  const form = el("form", {},
    el("h2", {}, `Start learning: ${e.host}`),
    el("p", {}, "Logs are still collected. Anything a rule finds goes to the learning pool instead of creating an alert."),
    el("p", { class: "guidance" }, "A real attack in this period will not alert either, so check the pool while it runs. A log source that goes silent still alerts."),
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
function exceptionSectionCard({ id, title, icon, actions, leftPanel, rightPanel }) {
  return el("section", { class: "card exc-section", id, "aria-label": title },
    el("div", { class: "row card-head" }, el("h2", { class: "exc-title" }, lineIcon(icon), title), actions),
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
      el("p", { class: "learn-meta" }, pill(e.state, ENDPOINT_STATE[e.state]), e.synthetic ? pill("demo", "tag") : null,
        el("span", {}, `Last log ${agoText(e.last_seen)}, ${e.events_24h.toLocaleString()} events in 24 hours`),
        el("a", { href: `#entity/host/${encodeURIComponent(e.host)}` }, "Risk and history"))),
    admin ? el("div", { class: "row" }, buttons(),
      el("button", { type: "button", class: "danger", onclick: () => removeEndpoint(e) }, "Remove endpoint")) : null);
}

const EXCEPTION_NOTE = "Hides matching findings of this rule for this endpoint only. Addresses on a threat list still alert.";
const exceptionTail = (e) => [
  el("label", {}, "Reason (kept in the audit log)", el("input", { name: "reason", required: true, minlength: 5, maxlength: 2000 })),
  el("label", {}, `Expires after (days, 1–${e.limits.exception_days})`,
    el("input", { name: "days", type: "number", min: 1, max: e.limits.exception_days, value: e.limits.exception_days, required: true }))];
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
    submit.textContent = picked.length > 1 ? `Add ${picked.length} exceptions` : "Add exception";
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
      exceptions: chosen().map((s) => ({ rule_id: s.rule_id, conditions: s.conditions })) }, (r) => `${countText(r.created.length, "exception")} added`);
  });
  return el("div", { class: "card", id: "endpoint-suggestions" },
    el("h2", {}, "Suggested exceptions"),
    e.suggestions.length ? [el("p", { class: "muted" }, "Based on the pool and this endpoint's logs during learning. Tick what is normal and add it as an exception, or remove it from the pool."), form]
      : el("p", { class: "muted" }, e.pool_counts.pending ? "No narrow exception fits the findings left in the pool. You can add one by hand below." : "Nothing left to decide in the pool."),
    e.suggestions_omitted ? el("p", { class: "muted" }, `${countText(e.suggestions_omitted, "other pattern")} not shown.`) : null,
    admin ? el("div", { class: "row review-done" }, readyButton(e, e.suggestions.length ? "ghost" : ""),
      el("span", { class: "muted" }, e.pool_counts.pending ? `Clears the ${countText(e.pool_counts.pending, "finding")} without a decision. Your exceptions stay.` : "Every finding has a decision.")) : null);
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
    el("h2", {}, `Add exception: ${e.host}`),
    from ? el("p", {}, from.title) : null,
    el("p", { class: "muted" }, `${EXCEPTION_NOTE} Fill in at least one condition; all of them must match.`),
    el("label", {}, "Rule", rule),
    filled("Destination address or network", "dest_ip", { class: "mono", placeholder: "e.g. 91.189.91.0/24", maxlength: 64 }),
    filled("Destination port", "dest_port", { type: "number", min: 1, max: 65535 }),
    filled("Source address or network", "src_ip", { class: "mono", maxlength: 64 }),
    filled("Account", "user", { maxlength: 256 }),
    exceptionTail(e), confirmBox, error,
    el("div", { class: "row" }, el("button", { type: "submit" }, "Add exception"),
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
      $("#modal").close(); toast("Exception added"); guarded(() => endpointDetail(e.host));
    } catch (err) {
      error.textContent = err.message;
      if (err.status === 409 && /true positive/.test(err.message)) confirmBox.hidden = false;
    }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

const CONNECTION_ICON = "M9 7H7a5 5 0 0 0 0 10h2M15 7h2a5 5 0 0 1 0 10h-2M8 12h8";

// Empty before learning and after the endpoint is marked ready: the server sends no pool then.
function poolPanel(e) {
  const { pending, excepted, alerted } = e.pool_counts;
  const decided = { excepted: "excepted", alerted: "raised as alert", pending: "no decision" };
  const boxes = new Map(can("admin") ? e.pool.filter((p) => p.status === "pending")
    .map((p) => [p.id, el("input", { type: "checkbox", "aria-label": `Select ${p.title}` })]) : []);
  const ticked = () => [...boxes].filter(([, box]) => box.checked).map(([id]) => id);
  const removeTicked = el("button", { type: "button", class: "ghost", disabled: true, onclick: () => removeFindings(e, ticked()) }, "Remove selected");
  const approveTicked = el("button", { type: "button", class: "ghost", disabled: true,
    onclick: () => bulkExceptionDialog(ticked(), { host: e.host, done: () => guarded(() => endpointDetail(e.host)) }) }, "Approve selected");
  boxes.forEach((box) => box.addEventListener("change", () => { removeTicked.disabled = approveTicked.disabled = !ticked().length; }));
  return el("div", { class: "exc-panel", id: "endpoint-pool" },
    el("h3", {}, `Learning pool (${(pending + excepted + alerted).toLocaleString()})`),
    el("p", { class: "muted" }, `${countText(pending, "unresolved finding")} during learning · ${excepted} covered by exceptions · ${alerted} raised as alerts.`),
    boxes.size ? el("div", { class: "row" }, removeTicked,
      twiceButton("Remove all without a decision", () => removeFindings(e, [...boxes.keys()])), approveTicked) : null,
    table([...(boxes.size ? [el("span", { class: "sr-only" }, "Select")] : []), "Severity", "Finding", "Rule", "Events", "Last seen", "Decision"],
      e.pool.map((p) => ({ menu: () => RadialMenus.finding(e, p), cells: [...(boxes.size ? [boxes.get(p.id) || ""] : []), sev(p.severity),
        el("span", { class: "pool-finding", title: p.explanation }, p.title, " ", p.threat.length ? pill("threat list", "sev-critical") : null),
        el("span", { class: "pool-rule", title: p.rule_name || p.rule_id }, p.rule_name || p.rule_id),
        el("span", { class: "pool-count" }, countText(p.event_count, "event")), stamp(p.last_seen),
        p.alert_id ? el("a", { href: `#alerts/${p.alert_id}` }, `alert #${p.alert_id}`)
          : p.status !== "pending" || !can("analyst") ? decided[p.status] : el("span", { class: "row" },
            can("admin") && e.rules.some((r) => r.id === p.rule_id) ? el("button", { type: "button", class: "ghost", "aria-label": `Approve: add exception for ${p.title}`, onclick: () => endpointExceptionDialog(e, p) }, "Approve") : null,
            el("button", { type: "button", class: "ghost", "aria-label": `Raise as alert: ${p.title}`,
              onclick: () => endpointAction(e.host, `/api/endpoints/pool/${p.id}/alert`, {}, (r) => `Alert #${r.alert_id} raised`) }, "Alert"),
            can("admin") ? el("button", { type: "button", class: "ghost", "aria-label": `Remove ${p.title} from the pool`, onclick: () => removeFindings(e, [p.id]) }, "Remove") : null)] })),
      null, "endpoint-pool", { monitoring: "Learning has not started on this endpoint.",
        ready: "The endpoint is ready: the learning pool was cleared." }[e.stage] || "Nothing has been found on this endpoint since learning started."),
    e.pool_omitted ? el("p", { class: "muted" }, `${e.pool_omitted.toLocaleString()} more not shown.`) : null);
}

const NO_EXCEPTION_ICON = "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18zM5.6 5.6l12.8 12.8";
const SCOPE_CHIPS = [["Endpoint only", "What these exceptions cover"], ["Rule-wide", "Set on the Rules page, not here"],
  ["Global", "Process exceptions can apply to every server"]];

function endpointExceptionsPanel(e) {
  const active = e.exceptions.filter((x) => x.active), past = e.exceptions.length - active.length;
  return el("div", { class: "exc-panel", id: "endpoint-exceptions" },
    el("div", { class: "row card-head" }, el("h3", {}, `Approved exceptions (${active.length})`),
      can("admin") ? el("button", { type: "button", class: "ghost", onclick: () => endpointExceptionDialog(e) }, "+ Add exception") : null),
    el("p", { class: "muted" }, EXCEPTION_NOTE),
    active.length ? el("ul", { class: "learn-items learn-scroll" }, active.map((x) => el("li", {},
      el("div", { class: "learn-item-body" },
        el("code", {}, conditionText(x.conditions)),
        el("small", {}, x.rule_name || x.rule_id),
        el("small", { class: "muted" }, `${x.reason}. Added by ${x.created_by}${x.origin === "suggested" ? " (suggested)" : ""}, expires ${fmtTime(x.expires_at).slice(0, 10)}`)),
      pill("Endpoint only", "tag"),
      can("admin") ? el("button", { type: "button", class: "ghost", "aria-label": `Remove exception ${conditionText(x.conditions)}`,
        onclick: () => endpointAction(e.host, `/api/endpoints/exceptions/${x.id}/revoke`, {}, "Exception removed") }, "Remove") : null)))
      : el("div", { class: "learn-empty" }, lineIcon(NO_EXCEPTION_ICON),
        el("p", {}, "No exceptions configured for this endpoint"),
        el("div", { class: "row" }, SCOPE_CHIPS.map(([name, about]) => el("span", { class: "pill tag", title: about }, name)))),
    past ? el("p", { class: "muted" }, `${countText(past, "earlier exception")} expired or removed; the audit log keeps them.`) : null);
}

const connectionSection = (e) => exceptionSectionCard({ id: "connection-exceptions", title: "Connection Exceptions", icon: CONNECTION_ICON,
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
    total ? table(["Operation", "Category", "Events 24h", "Failed"], audit.operations.map((o) => ({ cells: [
      el("a", { href: hunt(o) }, o.operation), o.category ?? "—", { num: o.events.toLocaleString() }, { num: o.failed.toLocaleString() }] }))) : null,
    el("h3", {}, "Latest audit events"),
    table(["Time", "Severity", "Operation", "User", "File or command"],
      audit.recent_events.map((x) => ({ id: x.id,
      menu: (row) => RadialMenus.event({ ...x, host: e.host, message: x.cmdline || x.file_path || x.exe || x.operation }, row), cells: [stamp(x.ts), sev(x.severity),
        el("span", {}, x.operation, x.outcome === "failure" ? [" ", pill("failed", "st-failing")] : null),
        el("span", {}, x.user ?? "—", x.effective_user && x.effective_user !== x.user ? el("small", { class: "muted" }, ` as ${x.effective_user}`) : null),
        el("div", {}, el("code", { class: "audit-target" }, x.file_path || x.cmdline || x.exe || "—"),
          el("button", { type: "button", class: "event-details ghost", "aria-haspopup": "dialog", "aria-label": `View details for event #${x.id}` }, "View details"))] })),
      (r, row) => guarded(() => eventDialog(r.id, row)), "endpoint-audit-events"));
}

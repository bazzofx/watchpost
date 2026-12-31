// static/app/views/agent.js
// ---------- agentic SOC ----------
// Findings and settings of the separate watchpost-agent program (watchpost/agent_api.py). Every value from
// a log or a model is drawn as text.
const agentView = { tab: "findings", filter: "open", open: new Set() };
const AGENT_STATUS = { open: "st-failing", acknowledged: "st-degraded", resolved: "st-ok", dismissed: "st-pending" };
const AGENT_DETECTORS = {
  service_shell: "Service account or server starting a shell",
  suspicious_command: "Suspicious command lines",
  rare_program: "Program never seen on the host before",
  login_then_change: "Failed logins, then access or a change",
  persistence_change: "Persistence and security configuration changes",
  exec_then_egress: "New outbound destination after a tool ran",
};

async function agentPage() {
  const admin = can("admin");
  const [data, config, ruleList] = await Promise.all([
    api(`/api/agent/findings${agentView.filter ? `?status=${agentView.filter}` : ""}`),
    admin ? api("/api/agent/settings") : null,
    admin ? api("/api/rules") : null]);
  if (state.view !== "agent") return;
  const items = [{ id: "findings", label: `Findings (${data.counts.open || 0} open)`, content: agentFindings(data) }];
  if (admin) items.push({ id: "settings", label: "Settings", content: agentSettingsForm(config, ruleList) });
  render(
    el("h1", {}, "Agent"),
    agentStatusCard(data),
    tabs(items, { active: admin ? agentView.tab : "findings", base: "agent", label: "Agent sections",
      onSelect: (id) => { agentView.tab = id; } }));
}

function agentStatusCard(data) {
  const last = data.runs[0];
  const facts = last
    ? [["Last run", fmtTime(last.finished_at)], ["Result", pill(last.status, last.status === "ok" ? "st-ok" : last.status === "partial" ? "st-degraded" : "st-failing")],
      ["Newest event it has", last.cursor ? `${durationText(last.lag_seconds)} old` : "none yet"],
      ["Model calls, 24h", `${data.usage_24h.calls} (${data.usage_24h.tokens.toLocaleString()} tokens)`]]
    : [["Last run", "The agent has not reported yet. Start it with start_agent.ps1."]];
  return el("div", { class: "card" },
    el("div", { class: "agent-facts" }, facts.map(([name, value]) => el("div", {}, el("small", { class: "muted" }, name), el("div", {}, value)))),
    last?.error ? el("p", { class: "error", role: "alert" }, last.error) : null,
    el("p", { class: "muted" }, "The agent only reads events and writes findings; it changes nothing on any host. It cannot see events dropped by Process Log Exclusion or counted by traffic aggregation."),
    el("div", { class: "row" },
      el("button", { type: "button", onclick: () => guarded(agentPage) }, "Refresh"),
      can("analyst") ? el("button", { type: "button", class: "ghost", onclick: () => guarded(async () => {
        await api("/api/agent/run-now", { method: "POST" });
        toast("The agent will run at its next check");
      }) }, "Analyse now") : null));
}

function agentFindings(data) {
  const filter = el("select", { name: "status" },
    [["open", "Open"], ["acknowledged", "Acknowledged"], ["resolved", "Resolved"], ["dismissed", "Dismissed"], ["", "All"]]
      .map(([value, text]) => el("option", { value, selected: value === agentView.filter }, text)));
  filter.addEventListener("change", () => { agentView.filter = filter.value; guarded(agentPage); });
  return [
    el("div", { class: "row" }, el("label", {}, "Show", filter)),
    data.omitted ? el("p", { class: "muted" }, `${data.omitted} older findings are not listed.`) : null,
    ...(data.findings.length ? data.findings.map(agentFindingCard) : [el("p", { class: "table-empty muted" }, "No findings to show.")]),
  ];
}

function agentFindingCard(f) {
  const list = (title, values) => (values.length ? [el("h3", {}, title), el("ul", {}, values.map((v) => el("li", {}, v)))] : null);
  const setStatus = (status, text) => (f.status === status ? null : el("button", { type: "button", class: "ghost",
    "aria-label": `${text}: ${f.title}`, onclick: () => guarded(async () => {
      await api(`/api/agent/findings/${f.id}/status`, { method: "POST", body: { status } });
      await agentPage();
    }) }, text));
  const card = el("details", { class: "card agent-finding", open: agentView.open.has(f.id) },
    el("summary", {}, sev(f.severity), " ", pill(f.status, AGENT_STATUS[f.status]), " ", el("b", {}, f.title),
      el("span", { class: "muted" }, ` · ${fmtTime(f.last_seen)}${f.analysed ? ` · confidence ${pct(f.confidence)}` : " · not analysed"}`)),
    el("p", {}, f.summary),
    f.hypothesis ? [el("h3", {}, "Hypothesis"), el("p", {}, f.hypothesis)] : null,
    list("Why it was picked up", f.reasons),
    list("Other explanations", f.alternatives),
    list("Suggested checks", f.next_steps),
    f.alert_ids.length ? el("p", {}, "Watchpost alerts: ", f.alert_ids.flatMap((id) => [el("a", { href: `#alerts/${id}` }, `#${id}`), " "])) : null,
    el("h3", {}, "Evidence"),
    table(["Event", "Time", "Type", "User", "Command or message"], f.evidence.map((e) => ({ cells: [
      `#${e.id}`, fmtTime(e.ts), e.operation || e.event_type, e.user || "—", el("code", { class: "agent-evidence" }, e.cmdline || e.message || "")] })),
      null, null, "No evidence was kept."),
    el("p", { class: "muted" }, f.model ? `Analysis by ${f.model}. A model can be wrong: check the evidence.` : "Raised by the detectors alone."),
    can("analyst") ? el("div", { class: "row" }, setStatus("acknowledged", "Acknowledge"), setStatus("resolved", "Resolve"),
      setStatus("dismissed", "Dismiss"), setStatus("open", "Reopen")) : null);
  card.addEventListener("toggle", () => { agentView.open[card.open ? "add" : "delete"](f.id); });
  return card;
}

function agentSettingsForm(config, ruleList) {
  const s = config.settings;
  const check = (name, text, on, value) => el("label", { class: "agent-check" },
    el("input", { type: "checkbox", name, value, checked: on }), ` ${text}`);
  const number = (name, text, min, max) => el("label", {}, text,
    el("input", { name, type: "number", min, max, required: true, value: s[name] }));
  const form = el("form", { class: "agent-settings", "aria-label": "Agent settings" },
    el("fieldset", {}, el("legend", {}, "What runs"),
      check("enabled", "Agent on", s.enabled),
      check("telemetry_enabled", "Review the logs on a schedule", s.telemetry_enabled),
      check("alerts_enabled", "Investigate Watchpost alerts", s.alerts_enabled),
      check("include_synthetic", "Include demo (synthetic) data", s.include_synthetic)),
    el("fieldset", {}, el("legend", {}, "Schedule"), el("div", { class: "row" },
      number("interval_minutes", "Run every (minutes)", 1, 1440),
      number("lookback_minutes", "Look back over (minutes)", 5, 1440),
      number("fast_poll_seconds", "Check for urgent activity every (seconds)", 10, 600),
      number("score_threshold", "Raise a finding at score", 1, 100),
      number("immediate_score", "Do not wait at score", 1, 100))),
    el("fieldset", {}, el("legend", {}, "Detectors"),
      config.detector_names.map((name) => check("detector", AGENT_DETECTORS[name] || name, s.detectors[name], name))),
    el("fieldset", {}, el("legend", {}, "Ignore known activity"),
      el("label", {}, "One per line: text found in a command or message; start with host=name to limit it",
        el("textarea", { name: "suppressions", rows: 4 }, s.suppressions.join("\n")))),
    el("fieldset", {}, el("legend", {}, "Watchpost alerts to investigate"),
      el("label", {}, "Lowest severity", el("select", { name: "alert_min_severity" },
        Object.keys(SEVERITY_RANK).map((v) => el("option", { value: v, selected: v === s.alert_min_severity }, v)))),
      el("p", { class: "muted" }, "Tick rules to investigate only those. With none ticked, every rule counts."),
      el("div", { class: "agent-rules" }, ruleList.map((r) => check("alert_rule", r.name, s.alert_rules.includes(r.id), r.id)))),
    el("fieldset", {}, el("legend", {}, "Model (Ollama)"),
      check("llm_enabled", "Ask the model for a hypothesis", s.llm_enabled),
      check("window_review", "Also review a summary of each window, not only what detectors flag", s.window_review),
      el("div", { class: "row" },
        el("label", {}, "Model", el("input", { name: "model", required: true, maxlength: 128, value: s.model })),
        number("max_model_calls_per_hour", "Most calls an hour", 0, 1000),
        number("max_tokens_per_day", "Most tokens a day", 0, 100000000))),
    el("button", { type: "submit" }, "Save settings"),
    config.updated_by ? el("p", { class: "muted" }, `Last changed by ${config.updated_by} at ${fmtTime(config.updated_at)}.`) : null);
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    const body = {};
    for (const name of ["enabled", "telemetry_enabled", "alerts_enabled", "include_synthetic", "llm_enabled", "window_review"]) body[name] = f.has(name);
    for (const name of ["interval_minutes", "lookback_minutes", "fast_poll_seconds", "score_threshold", "immediate_score", "max_model_calls_per_hour", "max_tokens_per_day"]) body[name] = Number(f.get(name));
    const ticked = f.getAll("detector");
    body.detectors = Object.fromEntries(config.detector_names.map((name) => [name, ticked.includes(name)]));
    body.suppressions = f.get("suppressions").split("\n").map((line) => line.trim()).filter(Boolean);
    body.alert_rules = f.getAll("alert_rule");
    body.alert_min_severity = f.get("alert_min_severity");
    body.model = f.get("model").trim();
    guarded(async () => {
      await api("/api/agent/settings", { method: "POST", body });
      toast("Agent settings saved");
      await agentPage();
    });
  });
  return el("div", { class: "card" }, form);
}

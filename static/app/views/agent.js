// static/app/views/agent.js
// ---------- agentic SOC ----------
// Findings and settings of the separate watchpost-agent program (watchpost/agent_api.py). Every value from
// a log or a model is drawn as text.
const agentView = { tab: "today", filter: "open", open: new Set(), said: null };
const AGENT_STATUS = { open: "st-failing", acknowledged: "st-degraded", resolved: "st-ok", dismissed: "st-pending" };
// The agent's powers: what it watches the logs for. The server and the agent call them detectors.
const AGENT_POWERS = {
  service_shell: ["Service account or server starting a shell", "A shell or network tool started by a service account such as www-data or postgres, or by a web or database server."],
  suspicious_command: ["Suspicious command lines", "Downloads piped to a shell, reverse shells, removed logs, auditing or the firewall turned off, programs run from temporary folders."],
  rare_program: ["Program never seen on the host before", "A new program or sudo command on a server."],
  login_then_change: ["Failed logins, then access or a change", "Repeated failed logins followed by a success or a privilege or account change."],
  persistence_change: ["Persistence and security configuration changes", "Changes to accounts, SSH, scheduled tasks, services, security settings, the firewall or kernel modules."],
  exec_then_egress: ["New outbound destination after a tool ran", "A first-time destination just after a network tool or a program in /tmp ran."],
};

const AGENT_EXCEPTIONS = [
  ["ips", "IP addresses or networks (the destination of an outbound connection, else the source)", "192.168.0.0/16\n10.*\n162.159.*.*"],
  ["programs", "Programs: a file name, or a full path", "uname\n/usr/lib/postgresql/*/bin/pg_isready"],
  ["commands", "Commands: the whole command line", "systemd-run --quiet --wait /usr/bin/uname *"],
];

async function agentPage() {
  // A link such as #agent/notes opens that tab once; later redraws keep the tab chosen since.
  if (state.viewId) { agentView.tab = state.viewId; state.viewId = undefined; }
  const admin = can("admin");
  const [data, config, ruleList] = await Promise.all([
    api(`/api/agent/findings${agentView.filter ? `?status=${agentView.filter}` : ""}`),
    admin ? api("/api/agent/settings") : null,
    admin ? api("/api/rules") : null]);
  if (state.view !== "agent") return;
  const items = [{ id: "findings", label: `Findings (${data.counts.open || 0} open)`, content: agentFindings(data) }];
  // What the agent learned and noted can hold names a viewer's masked view would not.
  if (can("analyst")) {
    items.unshift({ id: "today", label: "Today", content: agentToday() });
    items.push({ id: "notes", label: "Notes", content: agentNotes() },
      { id: "memory", label: "Memory", content: el("div", {}, agentRemarks(), agentMemoryList()) },
      { id: "activity", label: "Activity", content: agentActivity() });
  }
  if (admin) items.push({ id: "powers", label: "Powers", content: agentPowersForm(config) },
    { id: "settings", label: "Settings", content: agentSettingsForm(config, ruleList) },
    { id: "health", label: "Health", content: agentHealthPanel() });
  const active = items.some((item) => item.id === agentView.tab) ? agentView.tab : items[0].id;
  render(
    el("h1", {}, "Agent"),
    agentBanner(data),
    agentStatusCard(data),
    tabs(items, { active, base: "agent", label: "Agent sections",
      onSelect: (id) => { agentView.tab = id; } }));
}

// The banner follows the agent while the page stays open, without redrawing the forms under it.
function agentBanner(data) {
  // A server not yet restarted sends no `status`.
  const info = data.status || { enabled: true, interval_minutes: 5, last_run: data.runs[0] };
  let shown = AgentBanner.stateFor(info);
  const banner = AgentBanner.create(shown);
  if (!data.status) return banner.root;
  let failures = 0;
  const poll = async () => {
    if (!banner.root.isConnected) return;
    try {
      const next = AgentBanner.stateFor(await api("/api/agent/status"));
      failures = 0;
      banner.set(next);
      // Bring the card and findings up to date too, unless that would discard typed settings.
      if (next !== shown && !["powers", "settings"].includes(agentView.tab) && !document.querySelector(".agent-verdict[open]")) return guarded(agentPage);
      shown = next;
    } catch (e) {
      if (e.message === "Session expired") return;
      if (++failures > 1) banner.set("error");
    }
    setTimeout(poll, 10000);
  };
  setTimeout(poll, 10000);
  return banner.root;
}

function agentStatusCard(data) {
  const last = data.runs[0];
  const facts = last
    ? [["Last run", fmtTime(last.finished_at)], ["Result", pill(last.status, last.status === "ok" ? "st-ok" : last.status === "partial" ? "st-degraded" : "st-failing")],
      ["Newest event it has", last.cursor ? `${durationText(last.lag_seconds)} old` : "none yet"],
      ["Model calls, 24h", `${data.usage_24h.calls} (${data.usage_24h.tokens.toLocaleString()} tokens)`]]
    : [["Last run", "The agent has not reported yet. Press Start, or run start_agent.ps1."]];
  return el("div", { class: "card" },
    el("div", { class: "agent-facts" }, facts.map(([name, value]) => el("div", {}, el("small", { class: "muted" }, name), el("div", {}, value)))),
    last?.error ? el("p", { class: "error", role: "alert" }, last.error) : null,
    el("p", { class: "muted" }, "The agent only reads events and writes findings; it changes nothing on any host. It cannot see events dropped by Process Log Exclusion or counted by traffic aggregation."),
    agentControlNote(),
    el("div", { class: "row" },
      agentControls(data.status),
      el("button", { type: "button", onclick: () => guarded(agentPage) }, "Refresh"),
      can("analyst") ? el("button", { type: "button", class: "ghost", onclick: () => guarded(async () => {
        await api("/api/agent/run-now", { method: "POST" });
        toast("The agent will run at its next check");
      }) }, "Analyse now") : null));
}

// Start, pause and stop (admin). A server not yet restarted sends no `running`, and has no routes for these.
function agentControls(status) {
  if (!can("admin") || !status || status.running === undefined) return null;
  // `running` is null until a new server has heard from an agent: offer Start and Stop then.
  const paused = !status.enabled, up = status.running === true, maybeUp = status.running !== false;
  const button = (action, text, busy, ghost) => el("button", { type: "button", class: ghost ? "ghost" : null,
    onclick: (ev) => guarded(async () => {
      const pressed = ev.currentTarget, row = pressed.parentElement;
      row.querySelectorAll("button").forEach((b) => { b.disabled = true; });
      pressed.textContent = busy;
      try {
        agentView.said = await api(`/api/agent/${action}`, { method: "POST" });
        if (agentView.said.ok) toast(agentView.said.message);
      } finally {
        await agentPage();
      }
    }) }, text);
  return [
    !up || paused ? button("start", up ? "Resume" : "Start", "Starting…") : null,
    maybeUp && !paused ? button("pause", "Pause", "Pausing…", true) : null,
    maybeUp ? button("stop", "Stop", "Stopping…", true) : null,
  ];
}

// Why the last Start did not work stays on the page, with how to install Ollama when that is the reason.
function agentControlNote() {
  const said = agentView.said;
  if (!said || said.ok) return null;
  return el("div", { class: "error", role: "alert" }, el("p", {}, said.message),
    said.install_url ? el("p", {}, el("a", { href: said.install_url, target: "_blank", rel: "noopener noreferrer" },
      "Download Ollama"), " or run ", el("code", {}, said.install_command), " on the Watchpost machine.") : null);
}

function agentFindings(data) {
  const filter = el("select", { name: "status" },
    [["open", "Open"], ["acknowledged", "Acknowledged"], ["resolved", "Resolved"], ["dismissed", "Dismissed"], ["", "All"]]
      .map(([value, text]) => el("option", { value, selected: value === agentView.filter }, text)));
  filter.addEventListener("change", () => { agentView.filter = filter.value; guarded(agentPage); });
  return [
    el("div", { class: "row" }, el("label", {}, "Show", filter)),
    data.omitted ? el("p", { class: "muted" }, `${data.omitted} older findings are not listed.`) : null,
    agentScorecard(data.scorecard),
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
      f.disposition ? [" ", pill(AGENT_VERDICT_TEXT[f.disposition], f.disposition === "true_positive" ? "st-failing" : "st-ok")] : null,
      el("span", { class: "muted" }, ` · ${fmtTime(f.last_seen)}${f.analysed ? ` · confidence ${pct(f.confidence)}` : " · not analysed"}`)),
    el("p", {}, f.summary),
    f.disposition ? el("p", { class: "muted" }, `${AGENT_VERDICT_TEXT[f.disposition]}: ${f.disposition_reason}`) : null,
    (f.memory || []).map((m) => el("p", { class: "agent-recall" },
      `You closed something similar as ${AGENT_VERDICT_TEXT[m.verdict].toLowerCase()}: ${m.reason} (${m.created_by}, ${fmtTime(m.created_at)})`)),
    f.hypothesis ? [el("h3", {}, "Hypothesis"), el("p", {}, f.hypothesis)] : null,
    list("Why it was picked up", f.reasons),
    list("Other explanations", f.alternatives),
    list("Suggested checks", f.next_steps),
    f.alert_ids.length ? el("p", {}, "Watchpost alerts: ", f.alert_ids.flatMap((id) => [el("a", { href: `#alerts/${id}` }, `#${id}`), " "])) : null,
    el("h3", {}, "Evidence"),
    table(["Event", "Time", "Type", "User", "Command or message"], f.evidence.map((e) => ({ cells: [
      `#${e.id}`, fmtTime(e.ts), e.operation || e.event_type, e.user || "—", el("code", { class: "agent-evidence" }, e.cmdline || e.message || "")] })),
      null, null, "No evidence was kept."),
    el("p", { class: "muted" }, f.model ? `Analysis by ${f.model}. A model can be wrong: check the evidence.` : "Raised by the agent's powers alone."),
    can("analyst") ? el("div", { class: "row" }, setStatus("acknowledged", "Acknowledge"), setStatus("resolved", "Resolve"),
      setStatus("dismissed", "Dismiss"), setStatus("open", "Reopen")) : null,
    can("analyst") ? agentVerdictForm(f, agentPage) : null);
  card.addEventListener("toggle", () => { agentView.open[card.open ? "add" : "delete"](f.id); });
  return card;
}

function agentPowersForm(config) {
  const s = config.settings;
  const paused = !s.enabled ? "The agent is off" : !s.telemetry_enabled ? "Scheduled log review is off" : "";
  const form = el("form", { class: "agent-settings", "aria-label": "Agent powers" },
    el("p", { class: "muted" }, "The agent watches the logs for what is ticked here. A change applies at its next check."),
    paused ? el("p", { class: "error", role: "status" }, `${paused}, so no power is running. Turn it on in the Settings tab.`) : null,
    el("fieldset", {}, el("legend", {}, "Powers"),
      config.detector_names.map((name) => {
        const [title, text] = AGENT_POWERS[name] || [name, ""];
        return el("div", { class: "agent-power" },
          el("label", { class: "agent-check" },
            el("input", { type: "checkbox", name: "power", value: name, checked: s.detectors[name] }), ` ${title}`),
          text ? el("p", { class: "muted" }, text) : null);
      })),
    el("button", { type: "submit" }, "Save powers"),
    config.updated_by ? el("p", { class: "muted" }, `Settings last changed by ${config.updated_by} at ${fmtTime(config.updated_at)}.`) : null);
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const ticked = new FormData(form).getAll("power");
    const detectors = Object.fromEntries(config.detector_names.map((name) => [name, ticked.includes(name)]));
    guarded(async () => {
      await api("/api/agent/settings", { method: "POST", body: { detectors } });
      toast("Agent powers saved");
      await agentPage();
    });
  });
  return el("div", { class: "card" }, form);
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
    s.exceptions ? el("fieldset", {}, el("legend", {}, "Exceptions (all servers)"),
      el("p", { class: "muted" }, "The agent raises nothing for these; one per line, * matches any text. The events are still read and kept, and threat-listed ones are never excepted. Watchpost's own alerts are not changed. Each server's Connections Whitelist is followed too, without listing it here."),
      AGENT_EXCEPTIONS.map(([kind, text, hint]) => el("label", {}, text,
        el("textarea", { name: `exceptions_${kind}`, rows: 4, placeholder: hint, spellcheck: "false" },
          s.exceptions[kind].join("\n"))))) : null,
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
      check("window_review", "Also review a summary of each window, not only what the powers flag", s.window_review),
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
    const lines = (name) => f.get(name).split("\n").map((line) => line.trim()).filter(Boolean);
    body.suppressions = lines("suppressions");
    if (s.exceptions) body.exceptions = Object.fromEntries(AGENT_EXCEPTIONS.map(([kind]) => [kind, lines(`exceptions_${kind}`)]));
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

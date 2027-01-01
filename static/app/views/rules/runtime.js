// static/app/views/rules/runtime.js
// ---------- runtime detection ----------
// The Falco-inspired rules on auditd events (watchpost/runtime_rules.py). Detection rules > Runtime turns them on
// and off; the Noise Lab tests one on stored events.

// Rules left open, kept across the re-render that follows turning detection on or off.
const runtimeOpen = new Set();

function runtimeTestResult(result) {
  const head = el("p", {}, `${result.matches} match(es) in ${result.events_read} auditd event(s) of the last ${result.days} day(s).`,
    result.truncated ? " Only the newest events were read." : "",
    result.events_read ? "" : " No auditd events are stored for this range: see Host telemetry.");
  const expected = result.expected.length
    ? table(["Expected event", "Outcome", "Why"], result.expected.map((e) => ({ cells: [
      `#${e.event_id}`, pill(e.matched ? "matched" : "missed", e.matched ? "st-ok" : "st-failing"), e.why] })))
    : null;
  const matches = result.shown.length
    ? table(["Event", "Time", "Source", "Matched fields"], result.shown.map((m) => ({ cells: [
      `#${m.event_id}`, fmtTime(m.ts), `${m.host || "unknown host"} · ${m.source}`, m.why] })))
    : null;
  return [head, expected, matches];
}

function runtimeTester(rule) {
  const out = el("div", { class: "nr-smoke-out", "aria-live": "polite" });
  const ids = el("input", { type: "text", "aria-label": `Event numbers ${rule.name} should match`,
    maxlength: 1000, placeholder: "Event numbers that should match (optional)" });
  const days = el("input", { type: "number", min: 1, max: 30, value: 7, "aria-label": "Days of stored events" });
  const button = el("button", { class: "ghost", type: "button", disabled: !can("analyst"),
    title: can("analyst") ? "Read stored auditd events and show what matches. No alert is raised." : "Analyst role required" },
    "Test on stored events");
  button.addEventListener("click", () => guarded(async () => {
    button.disabled = true;
    out.replaceChildren(el("p", { class: "muted" }, "Testing…"));
    try {
      const event_ids = ids.value.split(/[\s,#]+/).filter(Boolean).map(Number);
      const result = await api(`/api/rules/${rule.id}/runtime-test`, { method: "POST", body: { event_ids, days: Number(days.value) || 7 } });
      out.replaceChildren(...runtimeTestResult(result).filter(Boolean));
    } catch (e) {
      out.replaceChildren(el("p", { class: "error", role: "alert" }, e.message));
    } finally {
      button.disabled = !can("analyst");
    }
  }));
  return el("div", {}, el("div", { class: "runtime-test" }, ids, days, button), out);
}

function runtimeRule(rule) {
  const node = el("details", { class: "runtime-rule", open: runtimeOpen.has(rule.id) },
    el("summary", {}, el("b", {}, rule.name), " ", pill(rule.severity, `sev-${rule.severity}`), " ",
      pill(rule.enabled ? "on" : "off", rule.enabled ? "st-ok" : "st-rejected"), " ",
      pill(`synthetic test ${rule.synthetic_test}`, rule.synthetic_test === "passed" ? "st-ok" : "st-failing")),
    el("p", {}, rule.description),
    el("p", { class: "muted" }, "Why: ", rule.rationale),
    el("p", { class: "muted" }, "Rule ", el("code", {}, rule.id), " · Falco: ", rule.falco),
    el("p", { class: "muted" }, "ATT&CK: ", rule.techniques.map((t) => `${t.id} ${t.name} (${t.tactic})`).join(", ")),
    el("p", { class: "muted" }, "Fields: ", rule.fields.join(", "), ` · needs auditd ${rule.needs} data`),
    el("p", { class: "muted" }, rule.test_status),
    runtimeTester(rule));
  node.addEventListener("toggle", () => { if (node.open) runtimeOpen.add(rule.id); else runtimeOpen.delete(rule.id); });
  return node;
}

function runtimeCard(runtime) {
  if (!runtime || !runtime.rules) return null;   // an older server has no such route until it is restarted
  return el("div", { class: "card", id: "runtime-detection" },
    el("h2", {}, "Runtime detection ", pill(runtime.enabled ? "on" : "off", runtime.enabled ? "st-ok" : "st-rejected")),
    el("p", {}, `${runtime.rules.length} rules modelled on Falco, run only on auditd events. Web requests are left to the web and OWASP rules. `,
      runtime.enabled ? "" : "While off they raise no alerts; you can still test them on stored events. ",
      el("a", { href: "#matrix/runtime" }, "Turn rules on or off in Detection rules")),
    runtime.rules.map(runtimeRule));
}

// One rule is switched through a reviewed change, like any other rule: an admin is taken straight to the
// approval, which asks for the acknowledgement when turning it off loses a labeled attack.
function runtimeSwitch(rule) {
  return guarded(async () => {
    const change = await api(`/api/rules/${rule.id}/proposals`, { method: "POST",
      body: { enabled: !rule.enabled, reason: `${rule.enabled ? "Turn off" : "Turn on"} from Detection rules, Runtime tab` } });
    await rules();
    if (can("admin")) review(change, "approve");
    else toast(`Proposed as change #${change.id}; an admin must approve it`);
  });
}

// The Runtime tab of Detection rules: the collection switch, and each rule with whether it is applied.
function runtimePanel(runtime, list, pending) {
  const stored = new Map(list.map((r) => [r.id, r]));
  const applied = runtime.rules.filter((r) => runtime.enabled && r.enabled).length;
  const toggle = el("button", { class: runtime.enabled ? "danger" : "", type: "button" }, runtime.enabled ? "Turn all off" : "Turn on");
  toggle.addEventListener("click", () => {
    if (runtime.enabled && !confirm("Turn runtime detection off? All of its rules stop raising alerts. Turning it on again enables every one of them.")) return;
    guarded(async () => {
      toggle.disabled = true;
      await api("/api/runtime-detection", { method: "POST", body: { enabled: !runtime.enabled } });
      toast(runtime.enabled ? "Runtime detection turned off" : "Runtime detection turned on");
      rules();
    });
  });
  const control = (rule) => {
    const change = pending.find((c) => c.kind === "rule_update" && c.target === rule.id);
    if (change) {
      return el("span", { class: "row" }, pill(`#${change.id} pending`, "st-degraded"),
        can("admin") ? el("button", { type: "button", class: "ghost", "aria-label": `Review the change to ${rule.name}`, onclick: () => review(change, "approve") }, "Review") : null);
    }
    if (!runtime.enabled || !rule.added || !can("analyst")) return "";
    return el("button", { type: "button", class: "ghost", "aria-label": `Turn ${rule.enabled ? "off" : "on"} ${rule.name}`, onclick: () => runtimeSwitch(rule) },
      rule.enabled ? "Turn off" : "Turn on");
  };
  return el("div", { class: "card" },
    el("h2", {}, "Runtime detection ", pill(runtime.enabled ? "on" : "off", runtime.enabled ? "st-ok" : "st-rejected")),
    el("p", {}, el("strong", {}, `${applied} of ${runtime.rules.length} rules applied`), " to auditd events as they are uploaded. ",
      el("a", { href: "#noise" }, "Test them in the Noise Lab")),
    el("p", { class: "muted" }, runtime.enabled
      ? "Turning one rule off or on is a change an admin approves. It is listed under Changes."
      : "Turn runtime detection on to apply these rules. Then switch single rules off or on here."),
    can("admin") ? el("p", {}, toggle) : null,
    table(["Rule", "Applied", "Severity", "Alerts"], runtime.rules.map((rule) => {
      const row = stored.get(rule.id);
      const on = runtime.enabled && rule.enabled;
      return { cells: [
        el("div", { class: "runtime-name" }, row ? el("a", { href: `#matrix/${rule.id}` }, rule.name) : el("b", {}, rule.name),
          el("div", { class: "muted" }, rule.description),
          el("div", { class: "muted" }, `ATT&CK ${rule.techniques.map((t) => t.id).join(", ")} · needs auditd ${rule.needs} data`)),
        el("div", { class: "runtime-applied" }, pill(on ? "applied" : "off", on ? "st-ok" : "st-rejected"), control(rule)),
        sev(rule.severity),
        { num: row?.performance?.total ?? 0 }] };
    })));
}

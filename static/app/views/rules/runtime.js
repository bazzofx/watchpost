// static/app/views/rules/runtime.js
// ---------- runtime detection ----------
// The Falco-inspired rules (watchpost/runtime_rules.py, falco_rules.py): host rules on auditd events and Docker rules
// on the Docker collector's. Detection rules > Runtime and > Dockers switch them; the Noise Lab tests one.
const COLLECTIONS = {
  host: { label: "Runtime detection", telemetry: "auditd events", tab: "runtime", tabLabel: "Runtime" },
  docker: { label: "Docker detection", telemetry: "Docker collector events", tab: "dockers", tabLabel: "Dockers" },
};

// Rules left open, kept across the re-render that follows turning detection on or off.
const runtimeOpen = new Set();

function runtimeTestResult(result) {
  const head = el("p", {}, `${result.matches} match(es) in ${result.events_read} event(s) of the last ${result.days} day(s).`,
    result.truncated ? " Only the newest events were read." : "",
    result.events_read ? "" : " No events of this kind are stored for this range: see Host telemetry.");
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
    title: can("analyst") ? "Read stored events and show what matches. No alert is raised." : "Analyst role required" },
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

const NEEDS = { execve: "auditd -execve", watch: "audit watches (-audit or -extended)", reads: "audit -reads",
  syscall: "audit -extended", network: "audit -network", container: "the agent's -docker option",
  "module watch": "audit -audit", environment: "the Verbose Agent", sensor: "the Verbose Agent", "service records": "auditd service records" };

function runtimeRule(rule) {
  const node = el("details", { class: "runtime-rule", open: runtimeOpen.has(rule.id) },
    el("summary", {}, el("b", {}, rule.name), " ", pill(rule.severity, `sev-${rule.severity}`), " ",
      pill(rule.enabled ? "on" : "off", rule.enabled ? "st-ok" : "st-rejected"), " ",
      pill(`synthetic test ${rule.synthetic_test}`, rule.synthetic_test === "passed" ? "st-ok" : "st-failing")),
    el("p", {}, rule.description),
    el("p", { class: "muted" }, "Why: ", rule.rationale),
    el("p", { class: "muted" }, "Rule ", el("code", {}, rule.id), " · Falco: ", rule.falco, rule.default ? "" : " · added switched off (noisy)"),
    el("p", { class: "muted" }, "ATT&CK: ", rule.techniques.map((t) => `${t.id} ${t.name} (${t.tactic})`).join(", ")),
    el("p", { class: "muted" }, "Fields: ", rule.fields.join(", "), ` · needs ${NEEDS[rule.needs] || rule.needs}`),
    el("p", { class: "muted" }, rule.test_status),
    runtimeTester(rule));
  node.addEventListener("toggle", () => { if (node.open) runtimeOpen.add(rule.id); else runtimeOpen.delete(rule.id); });
  return node;
}

function runtimeCard(runtime) {
  if (!runtime || !runtime.catalogue) return null;   // an older server has no such route until it is restarted
  const kind = COLLECTIONS[runtime.collection];
  return el("div", { class: "card", id: `${kind.tab}-detection` },
    el("h2", {}, `${kind.label} `, pill(runtime.enabled ? "on" : "off", runtime.enabled ? "st-ok" : "st-rejected")),
    el("p", {}, `${runtime.rules.length} rules modelled on Falco, run only on ${kind.telemetry}. `,
      runtime.enabled ? "" : "While off they raise no alerts; you can still test them on stored events. ",
      el("a", { href: `#matrix/${kind.tab}` }, `Turn rules on or off in Detection rules, ${kind.tabLabel}`)),
    runtime.rules.map(runtimeRule));
}

// Every upstream Falco rule of this collection: which rule stands for it, or why none can.
function falcoCatalogue(runtime) {
  const names = new Map(runtime.rules.map((r) => [r.id, r.name]));
  const blocked = runtime.catalogue.filter((c) => !c.rule_id);
  return el("details", { class: "runtime-rule" },
    el("summary", {}, el("b", {}, `Falco coverage: ${runtime.catalogue.length - blocked.length} of ${runtime.catalogue.length} upstream rules, ${blocked.length} cannot run`)),
    table(["Falco rule", "Here"], [...blocked, ...runtime.catalogue.filter((c) => c.rule_id)].map((c) => ({ cells: [
      c.name,
      c.rule_id ? el("a", { href: `#matrix/${c.rule_id}` }, names.get(c.rule_id) || c.rule_id)
        : el("span", {}, pill("cannot run", "st-degraded"), ` ${c.why}`)] }))));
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

// The Runtime and Dockers tabs of Detection rules: the collection switch, and each rule with whether it is applied.
function runtimePanel(runtime, list, pending) {
  const kind = COLLECTIONS[runtime.collection];
  const stored = new Map(list.map((r) => [r.id, r]));
  const applied = runtime.rules.filter((r) => runtime.enabled && r.enabled).length;
  const toggle = el("button", { class: runtime.enabled ? "danger" : "", type: "button" }, runtime.enabled ? "Turn all off" : "Turn on");
  toggle.addEventListener("click", () => {
    if (runtime.enabled && !confirm(`Turn ${kind.label} off? All of its rules stop raising alerts. Turning it on again enables every rule that is on by default.`)) return;
    guarded(async () => {
      toggle.disabled = true;
      await api("/api/runtime-detection", { method: "POST", body: { enabled: !runtime.enabled, collection: runtime.collection } });
      toast(`${kind.label} turned ${runtime.enabled ? "off" : "on"}`);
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
  // Replays the rule's attack and look-alike as synthetic events. A rule that is not applied raises nothing.
  const smoke = (rule) => {
    if (!runtime.enabled || !rule.added) return null;
    const node = smokeRunner([`${rule.id}_attack`, `${rule.id}_lookalike`], "Smoke test");
    node.querySelector("button").setAttribute("aria-label", `Smoke test ${rule.name}`);
    return node;
  };
  // The same controls as the rule's card on the Rules tab.
  const manage = (row) => {
    if (!row) return null;
    const buttons = ruleButtons(row).filter(Boolean);
    for (const button of buttons) button.setAttribute("aria-label", `${button.textContent} ${row.name}`);
    return el("div", { class: "row runtime-controls" }, ...buttons);
  };
  return el("div", { class: "card" },
    el("h2", {}, `${kind.label} `, pill(runtime.enabled ? "on" : "off", runtime.enabled ? "st-ok" : "st-rejected")),
    el("p", {}, el("strong", {}, `${applied} of ${runtime.rules.length} rules applied`), ` to ${kind.telemetry} as they are uploaded. `,
      el("a", { href: "#noise" }, "Test them in the Noise Lab")),
    el("p", { class: "muted" }, runtime.enabled
      ? "Turning one rule off or on is a change an admin approves. It is listed under Changes."
      : `Turn ${kind.label} on to apply these rules (noisy ones stay off). Then switch single rules off or on here.`),
    runtime.collection === "docker"
      ? el("p", { class: "muted" }, "Needs the agent on the Docker host: download it again from the Admin page and run ", el("code", {}, "sudo ./install.sh -docker"), " with your other options.") : null,
    can("admin") ? el("p", {}, toggle) : null,
    table(["Rule", "Applied", "Severity", "Alerts"], runtime.rules.map((rule) => {
      const row = stored.get(rule.id);
      const on = runtime.enabled && rule.enabled;
      return { cells: [
        el("div", { class: "runtime-name" }, row ? el("a", { href: `#matrix/${rule.id}` }, rule.name) : el("b", {}, rule.name),
          el("div", { class: "muted" }, rule.description),
          el("div", { class: "muted" }, `ATT&CK ${rule.techniques.map((t) => t.id).join(", ")} · needs ${NEEDS[rule.needs] || rule.needs}${rule.default ? "" : " · off by default (noisy)"}`),
          manage(row),
          smoke(rule)),
        el("div", { class: "runtime-applied" }, pill(on ? "applied" : "off", on ? "st-ok" : "st-rejected"), control(rule)),
        sev(rule.severity),
        { num: row?.performance?.total ?? 0 }] };
    })),
    falcoCatalogue(runtime));
}

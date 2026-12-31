// static/app/views/rules/noise-lab.js
// ---------- noise lab ----------
const VERDICT_CLASS = { quiet: "st-ok", noisy: "st-degraded", blind: "st-failing", disabled: "st-rejected", untested: "st-rejected" };

function ruleLabPill(mark) {
  if (!mark) return null;
  return el("span", {
    class: `pill rule-lab ${VERDICT_CLASS[mark.verdict] || "st-rejected"}`,
    title: mark.summary || null,
    "aria-label": `Noise lab ${mark.verdict}`,
  }, mark.verdict);
}

// A rule id may break after an underscore when the column is narrow. The characters stay the id.
function ruleId(id) {
  const parts = String(id).split("_");
  const children = [];
  parts.forEach((part, i) => {
    if (i) children.push("_", el("wbr"));
    children.push(part);
  });
  return el("code", { class: "nr-id" }, children);
}

function tokenList(list) {
  if (!list.length) return el("span", { class: "muted" }, "none");
  return el("span", { class: "tokens" }, list.map((n) => el("code", {}, n)));
}

function noiseStat(cls, label, value) {
  return el("div", { class: `nr-stat ${cls}` }, el("span", {}, label), el("b", {}, value));
}

// Three counts and a pass/fail word. Null when the payload has no strip, so the page still renders.
function noiseStripFacts(strip) {
  if (!strip || typeof strip.scenarios !== "number" || typeof strip.detected_attacks !== "number"
      || typeof strip.false_positives !== "number") return null;
  const pass = strip.verdict === "pass";
  const detected = Number.isInteger(strip.attacks) && strip.attacks > 0
    ? `${strip.detected_attacks} of ${strip.attacks}`
    : String(strip.detected_attacks);
  return {
    verdict: pass ? "pass" : "fail",
    scenarios: String(strip.scenarios),
    detected,
    falsePositives: String(strip.false_positives),
    missed: Array.isArray(strip.missed) ? strip.missed : [],
    fired: Array.isArray(strip.false_positive_scenarios) ? strip.false_positive_scenarios : [],
  };
}

function noiseStripStat(label, value, title) {
  return el("div", { class: "lab-fig", title: title || null }, el("b", {}, value), el("span", {}, label));
}

function noiseStrip(strip) {
  const facts = noiseStripFacts(strip);
  if (!facts) return null;
  const pass = facts.verdict === "pass";
  return el("div", { id: "noise-strip", class: `lab-strip ${pass ? "lab-pass" : "lab-fail"}`, role: "status" },
    pill(facts.verdict, pass ? "st-ok" : "st-failing"),
    noiseStripStat("Scenarios", facts.scenarios, "Scenarios in this run"),
    noiseStripStat("Detected attacks", facts.detected,
      facts.missed.length ? `Missed: ${facts.missed.join(", ")}` : "Every labeled attack was detected"),
    noiseStripStat("False positives", facts.falsePositives,
      facts.fired.length ? facts.fired.join(", ") : "No benign scenario fired"));
}

// Malicious scenario names each rule is expected to prove. Built once per view from the
// labelled scenarios (their `expected_rules` map a rule id to the scenario that must fire it).
function noiseProves(lab) {
  const proves = new Map();
  for (const s of lab.scenarios) {
    if (!s.malicious) continue;
    for (const rid of s.expected_rules || []) {
      if (!proves.has(rid)) proves.set(rid, []);
      proves.get(rid).push(s.name);
    }
  }
  return proves;
}

// The scenario names to replay to smoke-test one rule: the attacks it should catch, then the
// benign look-alikes that should stay quiet (or that fired, matching the verdict shown).
function noiseSmokePackage(rule, lab) {
  const attacks = (noiseProves(lab).get(rule.rule_id) || []).filter((n) => !n.startsWith("labeled sample:"));
  const lookalikes = (rule.lookalikes_tested || []).filter((n) => !n.startsWith("labeled sample:"));
  return { attacks, lookalikes };
}

// Full-width "How to reproduce" disclosure under a rule: CLI commands that replay its labelled
// attack and benign look-alike scenarios, plus the detection-verdict file references.
function noiseRepro(rule, lab) {
  const { attacks, lookalikes } = noiseSmokePackage(rule, lab);
  const host = location.origin || `http://${location.host}`;
  const cmds = [];
  for (const name of attacks) {
    cmds.push(el("li", {}, el("code", {}, name), ": replay the labelled attack that should fire this rule.",
      el("pre", {}, `python3 -m watchpost.simulate --scenario ${name} --token "$SIEM_INGEST_TOKEN" --url ${host}`)));
  }
  for (const name of lookalikes) {
    cmds.push(el("li", {}, el("code", {}, name), ": replay the benign look-alike, expected to stay quiet (someone who can is shown a fired verdict).",
      el("pre", {}, `python3 -m watchpost.simulate --scenario ${name} --token "$SIEM_INGEST_TOKEN" --url ${host}`)));
  }
  return el("details", { class: "nr-repro" },
    el("summary", {}, "How to reproduce"),
    el("p", {}, "Replay the labelled scenarios below into this instance; then read ",
      el("code", {}, "GET /api/noise-lab"), " (or the Alert queue) to re-check this rule's verdict against fresh events."),
    cmds.length ? el("ul", {}, cmds) : el("p", { class: "muted" }, "No labelled scenario proves this rule (it may be an imported Sigma rule or a promoted saved search)."),
    el("p", { class: "muted" }, "Detection function: ", el("code", {}, `watchpost/rules.py`),
      el("span", { class: "nr-exception" }, rule.rule_id === "log_source_silent" ? " (watchpost/sources.py)" : ""),
      " · verdict logic: ", el("code", {}, "watchpost/improve.py::evaluate & _verdict"),
      " · scenario builders: ", el("code", {}, "watchpost/simulate.py::SCENARIOS")));
}

// One rule's live "Smoke test" button (analyst+): replays its labelled attack and benign
// look-alikes through /api/demo/simulate using the current session, then refreshes the view so
// the verdicts reflect the fresh events. Lower roles get the read-only reproduction above.
function noiseSmokeButton(rule, lab) {
  const { attacks, lookalikes } = noiseSmokePackage(rule, lab);
  const names = attacks.concat(lookalikes);
  const out = el("div", { class: "nr-smoke-out" });
  if (!names.length) {
    return el("span", { class: "muted" }, "No labelled scenario to smoke-test.");
  }
  const button = el("button", { class: "ghost", type: "button", disabled: !can("analyst"),
    title: can("analyst") ? "Replay this rule's labelled scenarios and re-evaluate" : "Analyst role required" },
    can("analyst") ? `Smoke test (${names.length})` : "Smoke test (analyst only)");
  button.addEventListener("click", () => guarded(async () => {
    button.disabled = true;
    out.replaceChildren(el("p", { class: "muted" }, "Replaying…"));
    try {
      for (const name of names) {
        const r = await api("/api/demo/simulate", { method: "POST", body: { scenario: name } });
        out.append(noiseSmokeRow(name, r));
      }
      toast("Smoke test replayed its scenarios");
      refreshBanner();
      noiseLab();
    } catch (e) {
      out.append(el("p", { class: "error", role: "alert" }, e.message));
      button.disabled = !can("analyst");
    }
  }));
  return el("div", { class: "nr-smoke" }, button, out);
}

function noiseSmokeRow(name, r) {
  const d = r.detection || {};
  const alerts = (d.alerts_created ?? 0) + (d.alerts_updated ?? 0);
  return el("div", { class: `nr-smoke-row ${alerts ? "nr-smoke-hit" : "nr-smoke-quiet"}` },
    el("code", {}, name),
    el("span", {}, `accepted ${r.accepted}, rejected ${r.rejected} · alerts ${alerts} · detection ${d.status}${d.error ? ` (${d.error})` : ""}`));
}

// ATT&CK ids of a scenario, each a link to its technique panel. `attack` is absent until the server restarts.
function attackLinks(scenario) {
  const list = scenario.attack || [];
  if (!list.length) return el("span", { class: "muted" }, "none");
  return el("span", { class: "tokens" }, list.map((t) => el("a", { href: `#matrix/${t.id}`, title: `${t.name} (${t.tactic})` },
    el("code", {}, t.id))));
}

// Replays the named scenarios one by one and lists what each raised. An attack should raise alerts.
function smokeRunner(names, label) {
  const out = el("div", { class: "nr-smoke-out", "aria-live": "polite" });
  const button = el("button", { class: "ghost", type: "button", disabled: !can("analyst"),
    title: can("analyst") ? "Replay into this instance as synthetic events and run detection" : "Analyst role required" },
    label);
  button.addEventListener("click", () => guarded(async () => {
    button.disabled = true;
    out.replaceChildren();
    try {
      for (const name of names) {
        out.append(noiseSmokeRow(name, await api("/api/demo/simulate", { method: "POST", body: { scenario: name } })));
      }
      refreshBanner();
    } catch (e) {
      out.append(el("p", { class: "error", role: "alert" }, e.message));
    } finally {
      button.disabled = !can("analyst");
    }
  }));
  return el("div", { class: "nr-smoke" }, button, out);
}

const scenarioKind = (s) => (s.malicious ? "Attack" : s.lookalike_of ? "Look-alike" : "Normal activity");

async function noiseLab() {
  const lab = await readView("noise", () => api("/api/noise-lab"));
  if (!lab) return;
  const rules = lab.rules.map((r) => el("article", { class: "nr" },
    el("h3", {}, r.name),
    ruleId(r.rule_id),
    el("div", { class: "nr-field nr-tested" }, el("span", {}, "Look-alikes tested"), tokenList(r.lookalikes_tested)),
    el("div", { class: "nr-field nr-fired" }, el("span", {}, "Benign scenarios that fired"), tokenList(r.lookalikes_fired.concat(r.other_benign_fired))),
    noiseStat("nr-recall", "Recall", pct(r.recall)),
    noiseStat("nr-precision", "Precision", pct(r.precision)),
    noiseStat("nr-excepted", "Excepted", String(r.suppressed)),
    pill(r.verdict, VERDICT_CLASS[r.verdict] || "st-rejected"),
    el("p", { class: "nr-read" }, r.summary),
    el("div", { class: "nr-test" }, noiseSmokeButton(r, lab), noiseRepro(r, lab))));
  const linked = lab.scenarios.filter((s) => (s.attack || []).length).length;
  render(
    el("h1", {}, "Noise lab"),
    noiseStrip(lab.strip),
    el("div", { class: "card" },
      el("h2", {}, "Where the rules get noisy"),
      el("p", {}, `Each rule runs against the attacks and ${lab.summary.lookalikes} benign look-alikes in isolation. ${lab.summary.noisy} of ${lab.summary.rules} rules fire on benign activity.`),
      el("p", { class: "muted" }, "Recall measures attacks caught. Precision measures the share of detections that are attacks. This run uses current rules and approved exceptions (seed ", lab.seed, "). data_exfil_volume uses flat thresholds, so the nightly backup fires here until a tuning exception for the backup server is approved; only then is that one principal compared with its own history.")),
    el("div", { class: "card" }, el("h2", {}, "Rules against their look-alikes"),
      el("div", { class: "noise-rules" }, rules)),
    el("div", { class: "card", id: "noise-scenarios" }, el("h2", {}, "Scenarios and MITRE ATT&CK"),
      el("p", {}, `${linked} of ${lab.scenarios.length} scenarios are linked to a technique. An attack shows its technique; a look-alike shows the one it resembles.`),
      table(["Scenario", "Kind", "ATT&CK", "Smoke test", "Written for", "What happens"], lab.scenarios.map((s) => ({ cells: [
        el("code", {}, s.name), scenarioKind(s), attackLinks(s), smokeRunner([s.name], "Smoke test"),
        s.lookalike_of ? el("code", {}, s.lookalike_of) : tokenList(s.expected_rules || []),
        s.description] })))),
  );
}

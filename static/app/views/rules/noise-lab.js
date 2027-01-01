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

// Line drawings for the Noise lab. `el` builds HTML elements only, so SVG needs its own namespace.
function noiseSvg(cls, viewBox, paths) {
  const ns = "http://www.w3.org/2000/svg";
  const node = document.createElementNS(ns, "svg");
  for (const [k, v] of Object.entries({ class: cls, viewBox, fill: "none", "aria-hidden": "true", focusable: "false" })) node.setAttribute(k, v);
  for (const [d, tone] of paths) {
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", d);
    if (tone) path.setAttribute("class", tone);
    node.append(path);
  }
  return node;
}

// Recall or precision: a percentage beside eight bars. A missing score fills none.
function noiseStat(cls, label, value) {
  const filled = value === null || value === undefined ? 0 : Math.round(value * 8);
  return el("span", { class: `nr-stat ${cls}` }, el("span", {}, label),
    el("span", { class: "nr-meter" }, el("b", {}, pct(value)),
      el("span", { class: "nr-bars", "aria-hidden": "true" },
        Array.from({ length: 8 }, (_, i) => el("i", { class: i < filled ? "on" : null })))));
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

function noiseStripStat(label, value, title, ...extra) {
  return el("div", { class: "lab-fig", title: title || null }, el("b", {}, value), el("span", {}, label), ...extra);
}

function noiseBar(part, whole, tone) {
  const share = whole > 0 ? Math.min(100, Math.round((part / whole) * 100)) : 0;
  return el("div", { class: `lab-bar ${tone}`, "aria-hidden": "true" }, el("i", { style: { width: `${share}%` } }));
}

// The summary banner: title, three figures, a signal drawing and what the figures mean.
function noiseStrip(strip) {
  const facts = noiseStripFacts(strip);
  if (!facts) return null;
  const pass = facts.verdict === "pass";
  const attacks = strip.attacks || 0;
  const recall = attacks ? pct(strip.detected_attacks / attacks) : "—";
  return el("div", { id: "noise-strip", class: `lab-strip ${pass ? "lab-pass" : "lab-fail"}`, role: "status" },
    el("div", { class: "lab-title" },
      el("h2", {}, "Noise Lab Summary"),
      el("p", {}, "Continuous tuning & look-alike testing environment"),
      pill(facts.verdict, pass ? "st-ok" : "st-failing")),
    el("div", { class: "lab-figs" },
      noiseStripStat("Scenarios", facts.scenarios, "Scenarios in this run",
        el("small", {}, "Total test scenarios run"),
        noiseSvg("lab-pulse", "0 0 64 36", [["M2 18H10L14 10L18 26L23 6L28 30L33 12L38 22L43 16L47 20H62"]])),
      noiseStripStat("Detected attacks", facts.detected,
        facts.missed.length ? `Missed: ${facts.missed.join(", ")}` : "Every labeled attack was detected",
        el("div", { class: "lab-rate" }, el("b", {}, recall), el("span", {}, "Recall")),
        noiseBar(strip.detected_attacks, attacks, "lab-bar-ok")),
      noiseStripStat("False positives", facts.falsePositives,
        facts.fired.length ? facts.fired.join(", ") : "No benign scenario fired",
        noiseSvg("lab-warn", "0 0 24 24", [["M12 9v3.75m0 3.75h.008M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"]]),
        noiseBar(strip.false_positives, strip.scenarios - attacks, "lab-bar-warn"))),
    noiseSvg("lab-wave", "0 0 220 72", [
      ["M0 36H220", "axis"],
      ["M0 36Q14 28 28 36T56 36T84 22T112 48T140 24T168 42T196 34T220 36", "noise"],
      ["M0 36H36L46 31L54 42L64 25L74 47L84 18L94 56L104 8L114 64L124 14L134 52L144 26L154 44L164 32L174 39L184 36H220", "signal"]]));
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
      el("span", { class: "nr-exception" }, rule.rule_id === "log_source_silent" ? " (watchpost/sources.py)"
        : rule.rule_id.startsWith("runtime_") ? " (watchpost/runtime_rules.py or falco_rules.py)" : ""),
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
      noisePage();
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

// Rows left open and the toolbar choices, kept across the re-render that follows a smoke test.
// Null until the first render, which opens the first noisy rule.
let noiseOpen = null;
const noiseFilter = { q: "", status: "all", type: "all" };
const noiseKind = (r) => (!r ? "builtin" : r.id.startsWith("crs_") ? "crs" : r.runtime ? "runtime" : r.sigma ? "sigma" : r.search ? "search" : "builtin");
const NOISE_KIND_LABELS = { builtin: "Built-in", runtime: "Runtime", crs: "OWASP CRS", sigma: "Sigma", search: "Saved search" };
const noiseTitle = (word) => word.charAt(0).toUpperCase() + word.slice(1);

// One rule: a header row that opens onto its look-alikes, reading and test controls.
function noiseRow(r, lab) {
  const fired = r.lookalikes_fired.concat(r.other_benign_fired);
  const bodyId = `noise-rule-${r.rule_id}`;
  const open = noiseOpen.has(r.rule_id);
  const article = el("article", { class: `nr nr-${r.verdict}${open ? " nr-open" : ""}` });
  const head = el("button", { type: "button", class: "nr-head", "aria-expanded": String(open), "aria-controls": bodyId },
    noiseSvg("nr-chevron", "0 0 24 24", [["M9 5l7 7-7 7"]]),
    el("span", { class: "nr-name" }, el("span", { class: "nr-title" }, r.name), ruleId(r.rule_id)),
    noiseStat("nr-recall", "Recall", r.recall),
    noiseStat("nr-precision", "Precision", r.precision),
    el("span", { class: "nr-stat nr-excepted" }, el("span", {}, "Excepted"), el("b", {}, String(r.suppressed))),
    pill(r.verdict, VERDICT_CLASS[r.verdict] || "st-rejected"));
  head.addEventListener("click", () => {
    const now = !noiseOpen.has(r.rule_id);
    if (now) noiseOpen.add(r.rule_id); else noiseOpen.delete(r.rule_id);
    article.classList.toggle("nr-open", now);
    head.setAttribute("aria-expanded", String(now));
  });
  article.append(el("h3", {}, head),
    el("div", { class: "nr-body", id: bodyId }, el("div", { class: "nr-clip" }, el("div", { class: "nr-detail" },
      el("div", { class: "nr-boxes" },
        el("div", { class: "nr-field nr-tested" }, el("span", {}, "Look-alikes tested"), tokenList(r.lookalikes_tested)),
        el("div", { class: "nr-field nr-fired" }, el("span", {}, "Benign scenarios that fired"), tokenList(fired))),
      el("p", { class: "nr-read" }, r.summary),
      r.rule_id === "data_exfil_volume" ? el("p", { class: "muted" }, "This rule uses flat thresholds, so the nightly backup fires here until a tuning exception for the backup server is approved; only then is that one principal compared with its own history.") : null,
      el("div", { class: "nr-test" }, noiseSmokeButton(r, lab), noiseRepro(r, lab))))));
  return article;
}

// The rule rows under their toolbar: a text search and filters on verdict and rule type.
function noiseRules(lab, list) {
  if (noiseOpen === null) noiseOpen = new Set(lab.rules.filter((r) => r.verdict === "noisy").slice(0, 1).map((r) => r.rule_id));
  const byId = new Map(list.map((r) => [r.id, r]));
  const rows = lab.rules.map((r) => ({
    node: noiseRow(r, lab), verdict: r.verdict, type: noiseKind(byId.get(r.rule_id)),
    text: [r.name, r.rule_id, r.verdict, ...r.lookalikes_tested, ...r.lookalikes_fired, ...r.other_benign_fired].join(" ").toLowerCase(),
  }));
  const count = el("span", { class: "nr-count", role: "status" });
  const empty = el("div", { class: "nr-empty", hidden: true }, el("b", {}, "No rules match your current filters"),
    el("span", {}, "Clear the search or set Status and Type to All."));
  const apply = () => {
    const needle = noiseFilter.q.trim().toLowerCase();
    let shown = 0;
    for (const row of rows) {
      const match = (noiseFilter.status === "all" || row.verdict === noiseFilter.status)
        && (noiseFilter.type === "all" || row.type === noiseFilter.type)
        && (!needle || row.text.includes(needle));
      row.node.hidden = !match;
      if (match) shown += 1;
    }
    empty.hidden = shown > 0;
    count.textContent = `Showing ${shown} of ${rows.length} rules`;
  };
  const picker = (key, label, values, text) => {
    if (!values.includes(noiseFilter[key])) noiseFilter[key] = "all";
    const select = el("select", { "aria-label": `Filter by ${label.toLowerCase()}`, onchange: (ev) => { noiseFilter[key] = ev.target.value; apply(); } },
      el("option", { value: "all" }, `${label}: All`),
      values.map((v) => el("option", { value: v }, `${label}: ${text(v)}`)));
    select.value = noiseFilter[key];
    return select;
  };
  // Noisy and Quiet are always offered; other verdicts only when a rule has one.
  const verdicts = [...new Set(["noisy", "quiet", ...rows.map((r) => r.verdict)])];
  const search = el("input", { type: "search", class: "nr-search", maxlength: 200, autocomplete: "off", spellcheck: "false",
    placeholder: "Search rules, tags, or look-alikes…", "aria-label": "Search rules, tags, or look-alikes",
    oninput: (ev) => { noiseFilter.q = ev.target.value; apply(); } });
  search.value = noiseFilter.q;
  const panel = el("section", { class: "noise-panel" },
    el("div", { class: "nr-toolbar" }, el("h2", {}, "Rules against their look-alikes"),
      el("div", { class: "nr-filters" }, search,
        picker("status", "Status", verdicts, noiseTitle),
        picker("type", "Type", [...new Set(rows.map((r) => r.type))], (v) => NOISE_KIND_LABELS[v]),
        count)),
    el("div", { class: "noise-rules" }, rows.map((r) => r.node)),
    empty);
  apply();
  return panel;
}

// The body of the Noise Lab page.
function noiseLab(lab, list) {
  const linked = lab.scenarios.filter((s) => (s.attack || []).length).length;
  const banner = noiseStrip(lab.strip);
  banner?.append(el("p", { class: "lab-caption", title: `Scenario seed ${lab.seed}` },
    `Each rule runs against the attacks and ${lab.summary.lookalikes} benign look-alikes in isolation. ${lab.summary.noisy} of ${lab.summary.rules} rules fire on benign activity. Recall measures attacks caught. Precision measures the share of detections that are attacks. This run uses current rules and approved exceptions.`));
  return [
    banner,
    noiseRules(lab, list),
    el("div", { class: "card", id: "noise-scenarios" }, el("h2", {}, "Scenarios and MITRE ATT&CK"),
      el("p", {}, `${linked} of ${lab.scenarios.length} scenarios are linked to a technique. An attack shows its technique; a look-alike shows the one it resembles.`),
      table(["Scenario", "Kind", "ATT&CK", "Smoke test", "Written for", "What happens"], lab.scenarios.map((s) => ({ cells: [
        el("code", {}, s.name), scenarioKind(s), attackLinks(s), smokeRunner([s.name], "Smoke test"),
        s.lookalike_of ? el("code", {}, s.lookalike_of) : tokenList(s.expected_rules || []),
        s.description] })))),
  ];
}

function evaluationCard(evals) {
  return el("div", { class: "card" }, el("h2", {}, "Evaluation history"),
    table(["When", "Trigger", "By", "Summary"], evals.map((e) => ({ cells: [fmtTime(e.created_at), e.trigger, e.created_by,
      Object.entries(e.results.rules).map(([id, r]) => `${id}: TP ${r.tp} FN ${r.fn} FP ${r.fp}`).join(" · ")] }))));
}

async function noisePage() {
  // The Noise Lab page. A smoke test calls this to reload it.
  const result = await readView("noise", () => Promise.all([api("/api/noise-lab"), api("/api/rules"), api("/api/evaluations"),
    api("/api/runtime-detection", { allow: [404] }), api("/api/runtime-detection?collection=docker", { allow: [404] })]));
  if (!result) return;
  const [lab, list, evals, runtime, dockers] = result;
  render(
    el("div", { class: "page-head" }, el("h1", {}, "Noise Lab")),
    el("div", { class: "noise-view" }, noiseLab(lab, list), runtimeCard(runtime), runtimeCard(dockers), evaluationCard(evals)));
}

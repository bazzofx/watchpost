// static/app/views/rules/matrix.js
// ---------- coverage + rules: the matrix panel ----------
const LEVEL_WORD = { validated: "Validated", mapped: "Mapped only", disabled: "Disabled", gap: "Gap" };
const levelPill = (level) => pill(LEVEL_WORD[level] || level, `lv-${level}`);

let matrixTech = null;  // technique whose rules are listed
let matrixRule = null;  // rule open in the side panel

function closeRuleDrawer(now = false) {
  const drawer = document.getElementById("rule-drawer");
  const scrim = document.getElementById("rule-scrim");
  if (!drawer) return;
  const opener = matrixRule;
  matrixRule = null;
  for (const node of [$("#main"), $("#rail")]) node.inert = false;
  const drop = () => { drawer.remove(); scrim.remove(); };
  if (now) return drop();
  drawer.removeAttribute("id"); scrim.removeAttribute("id");  // a click while it slides out opens a fresh one
  drawer.classList.remove("open"); scrim.classList.remove("open");
  setTimeout(drop, 250);
  document.querySelector(`#view [data-rule="${CSS.escape(opener || "")}"]`)?.focus();
}

document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Escape" || $("#modal").open || !document.getElementById("rule-drawer")) return;
  ev.preventDefault();
  closeRuleDrawer();
});

// Slides the panel in from the right, or swaps its content when it is already open.
function showRuleDrawer(label, body) {
  let drawer = document.getElementById("rule-drawer");
  const fresh = !drawer;
  if (fresh) {
    const scrim = el("div", { id: "rule-scrim", class: "rule-scrim", onclick: () => closeRuleDrawer() });
    drawer = el("aside", { id: "rule-drawer", class: "rule-drawer", role: "dialog", "aria-modal": "true", tabindex: "-1" });
    document.body.append(scrim, drawer);
    drawer.getBoundingClientRect();  // lay out off screen first, so the slide runs
    scrim.classList.add("open");
  }
  const scroll = drawer.dataset.rule === matrixRule ? drawer.scrollTop : 0;
  drawer.dataset.rule = matrixRule;
  drawer.setAttribute("aria-label", label);
  drawer.replaceChildren(...body.filter(Boolean));
  drawer.classList.add("open");
  drawer.scrollTop = scroll;
  for (const node of [$("#main"), $("#rail")]) node.inert = true;
  if (fresh) drawer.focus({ preventScroll: true });
}

function matrixPanel({ cov, list, changes, changeRow, exceptions, suppressionWindows, lab }) {
  const byId = new Map(list.map((r) => [r.id, r]));
  const ruleKinds = ["rule_update", "suppression_add", "rule_suppression_add", "sigma_sample", "search_sample"];
  const pendingFor = (id) => changes.filter((c) => c.target === id && ruleKinds.includes(c.kind));
  const lv = cov.summary.levels;

  const openRule = (id) => {
    const r = byId.get(id);
    if (!r) return closeRuleDrawer(true);
    matrixRule = id;
    const noise = lab.rules.find((x) => x.rule_id === id);
    const p = r.performance || {};
    const waiting = pendingFor(id);
    const excepted = exceptions.filter((x) => x.rule_id === id && x.active);
    const windows = suppressionWindows.filter((x) => x.rule_id === id && ["active", "upcoming"].includes(x.state));
    const stat = (label, value) => el("div", { class: "rd-stat" }, el("b", {}, value), el("span", {}, label));
    showRuleDrawer(`Rule: ${r.name}`, [
      el("div", { class: "rd-head" },
        el("div", {}, el("h2", {}, r.name), el("code", {}, r.id)),
        el("button", { type: "button", class: "ghost", "aria-label": "Close rule panel", onclick: () => closeRuleDrawer() }, "✕")),
      el("div", { class: "row" }, sev(r.severity), r.enabled ? pill("enabled", "st-ok") : pill("disabled", "st-rejected"), ruleLabPill(ruleLabMark(r, lab.rules))),
      el("div", { class: "rd-actions row" }, ...ruleButtons(r)),
      ...ruleAbout(r),
      el("h3", {}, `Pending review (${waiting.length})`),
      waiting.length ? el("div", {}, waiting.map((c) => {
        const cells = changeRow(c).cells;  // same change, evidence and buttons as the Change requests tab
        return el("div", { class: "rd-change" },
          el("p", {}, el("strong", {}, `#${c.id} `), cells[2], ` · proposed by ${c.proposed_by}`),
          el("p", {}, c.reason), cells[3], cells[5],
          can("admin") ? cells[8] : el("p", { class: "muted" }, "An admin approves or rejects it."));
      })) : el("p", { class: "muted" }, "Nothing is waiting for review on this rule."),
      el("h3", {}, "Current metrics"),
      el("div", { class: "rd-stats" },
        stat("Live alerts", p.total ?? 0), stat("Open", p.open ?? 0), stat("Live precision", pct(p.precision)),
        noise ? stat("Lab recall", pct(noise.recall)) : null, noise ? stat("Lab precision", pct(noise.precision)) : null,
        noise ? stat("Excepted", noise.suppressed) : null),
      noise ? el("p", { class: "muted" }, noise.summary) : el("p", { class: "muted" }, "The noise lab has no result for this rule."),
      ruleFeedback(r),
      el("div", { class: "row" },
        can("analyst") ? el("button", { type: "button", class: "ghost", onclick: () => guarded(async () => { await api("/api/evaluations", { method: "POST" }); toast("Evaluation recorded"); rules(); }) }, "Run evaluation") : null),
      excepted.length || windows.length ? el("div", {}, el("h3", {}, "Exceptions and suppression"),
        excepted.map((x) => el("p", {}, "Exception ", el("code", {}, x.group_key), ` until ${fmtTime(x.expires_at)}: ${x.reason}`)),
        windows.map((x) => el("p", {}, `Suppression window (${x.state}) ${fmtTime(x.starts_at)} → ${fmtTime(x.expires_at)}: ${x.reason}`))) : null,
      ruleDefinition(r)]);
  };

  const ruleRow = (r, hits) => {
    const noise = lab.rules.find((x) => x.rule_id === r.id);
    const waiting = pendingFor(r.id).length;
    return el("button", { type: "button", class: "ghost rd-row", "data-rule": r.id, "aria-haspopup": "dialog", onclick: () => openRule(r.id) },
      el("b", {}, r.name),
      el("span", { class: "row" },
        waiting ? pill(`${waiting} pending`, "st-pending") : null,
        r.enabled ? pill("enabled", "st-ok") : pill("disabled", "st-rejected"),
        noise ? pill(noise.verdict, VERDICT_CLASS[noise.verdict] || "st-rejected") : null,
        el("span", { class: "muted" }, `${hits} alert(s)`)));
  };

  const detail = el("div", { class: "card", "aria-live": "polite" },
    el("p", { class: "muted" }, "Select a technique to list its rules, then select a rule to review it, see its metrics and propose a change."));
  const cells = new Map();
  // The noise lab scenarios listed under one technique, with a button that replays them.
  const labPanel = (t) => {
    const list = lab.scenarios.filter((s) => (s.attack || []).some((a) => a.id === t.id));
    return el("div", { class: "cov-lab" },
      el("h3", {}, `Noise lab scenarios (${list.length})`),
      list.length ? el("ul", {}, list.map((s) => el("li", {}, el("code", {}, s.name), ` ${scenarioKind(s)}: ${s.description}`)))
        : el("p", { class: "muted" }, "No noise lab scenario is listed under this technique."),
      list.length ? smokeRunner(list.map((s) => s.name), `Smoke test (${list.length})`) : null);
  };

  // Looser links (OWASP CRS, or a rule that can show a sign of it). They never count as covered.
  const linkName = (k) => k.kind === "crs_rules" ? `CRS ${k.ids.join(", ")}`
    : k.kind === "crs_categories" ? `All CRS ${k.ids.join(", ")} rules` : k.ids.join(", ");
  const linkPanel = (t) => [
    t.priority ? el("p", { class: "muted" }, `Priority: ${t.priority}. To detect it properly Watchpost needs ${t.needs}.`) : null,
    t.links.length ? el("h3", {}, `Looser links (${t.links.length})`) : null,
    t.links.length ? el("ul", { class: "cov-links" }, t.links.map((k) => el("li", {},
      el("code", {}, linkName(k)), ` ${k.confidence} confidence: ${k.note}. `,
      k.active ? pill("running", "st-ok") : el("span", { class: "muted" }, `Not running: ${k.off_reason}.`)))) : null];

  const show = (t) => {
    matrixTech = t.id;
    cells.forEach((b, id) => b.setAttribute("aria-pressed", String(id === t.id)));
    detail.replaceChildren(...[el("h2", {}, `${t.id} ${t.name}`),
      el("p", {}, levelPill(t.level), " ", cov.level_meaning[t.level]),
      t.level === "mapped" && t.why ? el("p", { class: "cov-why" }, t.why) : null,
      el("p", { class: "muted" }, `Tactic: ${t.tactic}. ${t.hits} live alert(s). Proving scenarios: ${t.scenarios.join(", ") || "none"}.`),
      el("h3", {}, `Rules (${t.rules.length})`),
      t.rules.length ? el("div", { class: "rd-list" }, t.rules.map((r) => ruleRow(r, r.hits)))
        : el("p", { class: "muted" }, "No rule maps to this technique."),
      ...linkPanel(t),
      labPanel(t)].filter(Boolean));
  };

  const columns = cov.tactics.map((tac) => [tac, cov.techniques.filter((t) => t.tactic === tac.name)])
    .filter(([, in_tactic]) => in_tactic.length)
    .map(([tac, in_tactic]) => el("div", { class: "cov-col", role: "group", "aria-label": `${tac.name}: ${in_tactic.length} technique(s)` },
      el("div", { class: "cov-head" }, tac.name),
      in_tactic.map((t) => {
        const waiting = t.rules.reduce((n, r) => n + pendingFor(r.id).length, 0);
        const b = el("button", { type: "button", class: `cov-cell lv-${t.level}`, "aria-pressed": "false",
          "aria-label": `${t.id} ${t.name}: ${LEVEL_WORD[t.level]}, ${t.rules.length} rule(s), ${t.hits} alert(s)`,
          onclick: () => { show(t); detail.scrollIntoView({ block: "nearest" }); } },
        el("b", {}, t.id), el("span", {}, t.name.split(": ").pop()),
        el("small", {}, LEVEL_WORD[t.level], ` · ${t.rules.length} rule(s)`, t.links.length ? ` · ${t.links.length} link(s)` : "", t.hits ? ` · ${t.hits} alerts` : "", waiting ? ` · ${waiting} pending` : ""));
        cells.set(t.id, b);
        return b;
      })));

  // Rules the matrix cannot show still need a way in.
  const mapped = new Set(cov.techniques.flatMap((t) => t.rules.map((r) => r.id)));
  const unmapped = list.filter((r) => !mapped.has(r.id));
  const content = el("div", {},
    el("div", { class: "card" },
      el("div", { class: "cov-levels", role: "list", "aria-label": "Technique coverage by level" }, cov.levels.map((l) =>
        el("div", { class: "cov-level", role: "listitem" },
          el("div", { class: `cov-level-count lv-${l}` },
            el("b", {}, l === "validated" ? `${lv[l]} / ${cov.summary.techniques}` : lv[l]), " ", LEVEL_WORD[l]),
          el("p", {}, cov.level_meaning[l]))))),
    el("div", { class: "card" }, el("h2", {}, "Tactics × techniques"),
      el("div", { class: "cov-scroll" }, el("div", { class: "cov-grid" }, columns))),
    detail,
    unmapped.length ? el("div", { class: "card" }, el("h2", {}, `Rules with no ATT&CK technique (${unmapped.length})`),
      el("div", { class: "rd-list" }, unmapped.map((r) => ruleRow(r, r.performance?.total ?? 0)))) : null);

  // After a reload (an approval, a proposal) keep the same technique and rule on screen.
  const restore = () => {
    const t = cov.techniques.find((x) => x.id === matrixTech);
    if (t) show(t);
    if (matrixRule) openRule(matrixRule);
  };
  return { content, restore };
}

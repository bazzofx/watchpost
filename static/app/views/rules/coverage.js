// static/app/views/rules/coverage.js
// ---------- ATT&CK coverage ----------
const LEVEL_WORD = { validated: "Validated", mapped: "Mapped only", disabled: "Disabled", gap: "Gap" };
const levelPill = (level) => pill(LEVEL_WORD[level] || level, `lv-${level}`);

function coverageDetail(t, meaning) {
  return el("div", {},
    el("h2", {}, `${t.id} ${t.name}`),
    el("p", {}, levelPill(t.level), " ", meaning[t.level]),
    t.level === "mapped" && t.why ? el("p", { class: "cov-why" }, t.why) : null,
    el("p", { class: "muted" }, `Tactic: ${t.tactic}. ${t.hits} live alert(s) from the rules mapped here.`),
    el("h3", {}, "Proving scenarios"),
    t.scenarios.length
      ? el("div", { class: "row" }, t.scenarios.map((n) => el("code", {}, n)))
      : el("p", { class: "muted" }, "None: no labeled attack scenario proves that a running rule detects this technique."),
    el("h3", {}, "Rules"),
    t.rules.length ? table(["Rule", "State", "Noise-lab verdict", "Benign scenarios that fired", "Proves", "Alerts"], t.rules.map((r) => ({ cells: [
      el("a", { href: `#rules/${encodeURIComponent(r.id)}`, title: "Open in Coverage + rules" }, r.name),
      r.enabled ? pill("enabled", "st-ok") : pill("disabled", "st-rejected"),
      r.verdict ? pill(r.verdict, VERDICT_CLASS[r.verdict] || "st-rejected") : "—",
      r.lookalikes_fired.length ? r.lookalikes_fired.join(", ") : `none (${r.lookalikes_tested.length} look-alike(s) tested)`,
      r.proves.length ? r.proves.join(", ") : "—", { num: r.hits }] })))
      : el("p", { class: "muted" }, "No rule maps to this technique."));
}

async function coverageView(techniqueId) {
  const cov = await readView("coverage", () => api("/api/attack/coverage"));
  if (!cov) return;
  const lv = cov.summary.levels;
  const detail = el("div", { class: "card", "aria-live": "polite" },
    el("p", { class: "muted" }, "Select a technique to see its rules, their noise-lab verdicts, the scenarios that prove it, and its alerts."));
  const cells = new Map();
  const show = (t) => {
    cells.forEach((b, id) => b.setAttribute("aria-pressed", String(id === t.id)));
    detail.replaceChildren(coverageDetail(t, cov.level_meaning));
  };
  const quiet = [];
  const columns = [];
  for (const tac of cov.tactics) {
    const list = cov.techniques.filter((t) => t.tactic === tac.name);
    // A tactic with nothing in the catalog is a blank column. Name it once under the grid.
    if (!list.length) { quiet.push(tac.name); continue; }
    columns.push(el("div", { class: "cov-col", role: "group", "aria-label": `${tac.name}: ${list.length} technique(s)` },
      el("div", { class: "cov-head" }, tac.name),
      ...list.map((t) => {
        const b = el("button", { type: "button", class: `cov-cell lv-${t.level}`, "aria-pressed": "false",
          "aria-label": `${t.id} ${t.name}: ${LEVEL_WORD[t.level]}, ${t.hits} alert(s)`, onclick: () => show(t) },
          el("b", {}, t.id), el("span", {}, t.name.split(": ").pop()),
          el("small", {}, LEVEL_WORD[t.level], t.hits ? ` · ${t.hits} alerts` : ""));
        cells.set(t.id, b);
        return b;
      })));
  }
  const order = { gap: 0, disabled: 1, mapped: 2 };
  const gaps = cov.techniques.filter((t) => t.level !== "validated").sort((a, b) => order[a.level] - order[b.level] || a.id.localeCompare(b.id));
  render(
    el("div", { class: "page-head" }, el("h1", {}, "ATT&CK coverage"),
      el("a", { href: "/api/attack/navigator.json", download: "watchpost-navigator-layer.json" }, "Export Navigator layer")),
    el("div", { class: "card" },
      el("p", {}, `${lv.validated} of ${cov.summary.techniques} catalog techniques validated · ${lv.mapped} mapped only · ${lv.disabled} disabled · ${lv.gap} gaps`),
      el("div", { class: "legend", role: "list", "aria-label": "Levels" }, cov.levels.map((l) =>
        el("span", { role: "listitem" }, levelPill(l), " ", cov.level_meaning[l])))),
    el("div", { class: "card" }, el("h2", {}, "Tactics × techniques"),
      quiet.length ? el("p", { class: "cov-quiet" }, `No catalog techniques: ${quiet.join(", ")}.`) : null,
      el("div", { class: "cov-scroll" }, el("div", { class: "cov-grid" }, columns))),
    detail,
    el("div", { class: "card" }, el("h2", {}, `Gaps: not validated (${gaps.length})`),
      gaps.length ? el("ul", { class: "cov-gaps" }, gaps.map((t) => el("li", {}, levelPill(t.level), " ",
        el("button", { type: "button", class: "ghost mini", onclick: () => { show(t); detail.scrollIntoView({ block: "nearest" }); } }, `${t.id} ${t.name}`),
        t.level === "mapped" && t.why ? el("span", { class: "cov-why" }, t.why) : null,
        " ", el("span", { class: "muted" }, t.rules.length ? `Rules: ${t.rules.map((r) => r.id + (r.enabled ? "" : " (disabled)")).join(", ")}` : "No rule"))))
        : el("p", { class: "muted" }, "Every catalog technique is validated on the labeled scenarios.")),
  );
  // #coverage/T1110 (a tag on the Ingest page) opens that technique.
  const linked = cov.techniques.find((t) => t.id === techniqueId);
  if (linked) {
    show(linked);
    detail.scrollIntoView({ block: "nearest" });
  }
}

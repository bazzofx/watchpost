// static/app/views/rules/rules.js
// Noise-lab word for a built-in rule. Imported Sigma rules and promoted searches are proved by
// their own labeled sample, so they stay unmarked here. Unknown words are dropped.
function ruleLabMark(rule, labRules) {
  if (!rule || rule.sigma || rule.search || !Array.isArray(labRules)) return null;
  const row = labRules.find((r) => r && r.rule_id === rule.id);
  const verdict = row && row.verdict;
  if (!["quiet", "noisy", "blind", "disabled", "untested"].includes(verdict)) return null;
  return { verdict, summary: typeof row.summary === "string" ? row.summary : "" };
}

// How many CRS rules the configured paranoia level adds to a category rule, over level 1.
function paranoiaExtra(extra) {
  return extra ? el("span", { class: "paranoia-extra", title: `${extra} more CRS rules than at paranoia level 1` }, `+${extra}`) : null;
}
const PARANOIA_NOTE = "A yellow +number is how many extra CRS rules the current paranoia level adds, compared with paranoia level 1.";

// ---------- rules ----------
// The open tab of the Detection rules view, remembered across same-view re-renders (a rule action
// reloads the whole view, and we do not want the tab to jump back to Rules each time).
let rulesActiveTab = "rules";
const RULE_TABS = ["coverage", "rules", "runtime", "dockers", "crs", "changes", "exceptions"];

// Rules whose card is expanded in the Rules tab; cards start collapsed and stay as left across re-renders.
const openRules = new Set();
// The ATT&CK tactic the Rules tab is filtered to ("" shows every rule), also kept across re-renders.
let ruleTactic = "";
const ruleTactics = (r) => [...new Set((r.techniques || []).map((t) => t.tactic).filter(Boolean))];

// The parts of one rule, shared by the Rules tab cards and the rule side panel.
function ruleAbout(r) {
  return [el("p", { class: "muted" }, r.description),
    el("p", {}, el("strong", {}, "MITRE ATT&CK: "), techniques(r.techniques)),
    el("p", {}, el("strong", {}, "Alert grouping: "), r.grouping.length ? r.grouping.join(" + ") : "rule default",
      el("span", { class: "muted" }, " · alert deduplication only; incident correlation is separate"))];
}

function ruleDefinition(r) {
  return r.sigma ? sigmaDetail(r) : r.search ? searchDetail(r) : el("div", {}, el("h3", {}, `Parameters (v${r.version})`), el("pre", {}, JSON.stringify(r.params, null, 2)));
}

function ruleFeedback(r) {
  const p = r.performance || {};
  const ev = r.evaluation;
  return el("div", {},
    el("h3", {}, "Analyst feedback"),
    el("dl", { class: "kv" }, ...[["Alerts", p.total], ["Open / investigating", `${p.open} / ${p.investigating}`], ["True positives", p.tp], ["False positives", p.fp], ["Benign", p.benign], ["Precision (TP / (TP+FP))", pct(p.precision)]]
      .flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v ?? 0)])),
    el("h3", {}, "Latest scenario evaluation"),
    ev ? el("dl", { class: "kv" }, ...[["Detected", ev.detected.join(", ") || "—"], ["Missed", ev.missed.join(", ") || "none"], ["False positives on", ev.false_positives.join(", ") || "none"], ["Recall", pct(ev.recall)], ["Precision", pct(ev.precision)]]
      .flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])) : el("p", { class: "muted" }, "Not evaluated yet — use 'Run evaluation'."));
}

function ruleButtons(r) {
  return [
    can("analyst") ? el("button", { class: "ghost", onclick: () => proposeDialog(r) }, "Propose change…") : null,
    can("analyst") ? el("button", { class: "ghost", onclick: () => exceptionDialog(r) }, "Propose exception…") : null,
    can("analyst") ? el("button", { class: "ghost", onclick: () => suppressionWindowDialog(r) }, "Schedule suppression…") : null,
    can("analyst") && (r.sigma || r.search) ? el("button", { class: "ghost", onclick: () => sigmaSampleDialog(r) }, "Labeled sample…") : null,
    el("button", { class: "ghost", onclick: () => guarded(() => historyDialog(r)) }, "History")];
}

async function rules(focus) {
  // The Detection rules view. Every dialog that changes a rule calls this to reload it.
  const result = await readView("matrix", () => Promise.all([api("/api/rules"), api("/api/changes"), api("/api/evaluations"), api("/api/suppressions"), api("/api/rule-suppression-windows"), api("/api/noise-lab"), api("/api/attack/coverage")]));
  if (!result) return;
  const [list, changes, evals, exceptions, suppressionWindows, lab, cov] = result;
  const pending = changes.filter((c) => c.status === "pending");
  // Everything the Rules-tab search box matches against (name, id, description, technique ids). Lowercased once so
  // the filter in the Rules tab can hide a card with a single indexOf(). Stored on the card in a data attribute.
  const searchTextOf = (r) => [r.name, r.id, r.description, (r.techniques || []).map((t) => `${t.id} ${t.name}`).join(" ")]
    .join(" ").toLowerCase();
  const ruleCards = list.map((r) => {
    const card = el("details", { class: "card rule-card", id: `rule-${r.id}`, open: openRules.has(r.id), "data-search-text": searchTextOf(r), "data-tactics": ruleTactics(r).join("|") },
      el("summary", { class: "row rule-head", style: { justifyContent: "space-between" } },
        el("div", { class: "row rule-name" }, el("h2", {}, r.name), paranoiaExtra(r.paranoia_extra), ruleLabPill(ruleLabMark(r, lab.rules)),
          ruleTactics(r).map((name) => el("span", { class: "tag" }, name))),
        el("span", {}, sev(r.severity), " ", r.enabled ? pill("enabled", "st-ok") : pill("disabled", "st-rejected"))),
      ...ruleAbout(r),
      el("div", { class: "grid" }, ruleDefinition(r), ruleFeedback(r)),
      el("div", { class: "row" }, ...ruleButtons(r)));
    card.addEventListener("toggle", () => { if (card.open) openRules.add(r.id); else openRules.delete(r.id); });
    return card;
  });

  // Exception evidence from this database: the labeled scenarios alone cannot show what a key hides.
  const counts = (o) => Object.entries(o).map(([k, n]) => `${k} ${n}`).join(", ");
  const liveImpact = (li) => (li ? el("div", { class: "muted" },
    li.in_labeled_scenario !== false ? null : el("div", {}, el("strong", {}, "The scenario numbers do not cover this group key: "), "no labeled scenario contains it, so before and after say nothing about what it changes."),
    el("div", {}, `Live impact: ${li.alerts} existing alert(s) match`, li.alerts ? ` (${counts(li.by_status)}${Object.keys(li.by_disposition).length ? `; closed as ${counts(li.by_disposition)}` : ""})` : "", ". ", li.effect_note ?? ""),
    li.recent.map((a) => el("div", {}, `#${a.id} ${a.title} (${a.disposition || a.status})`)),
    li.ever_true_positive ? el("div", {}, el("strong", {}, `${li.ever_true_positive} matching alert(s) have been closed as a true positive at some point.`)) : null,
    li.proposer_verdict_changes?.count ? el("div", {}, el("strong", {}, `The proposer changed the status or verdict of these alerts ${li.proposer_verdict_changes.count} time(s): `),
      li.proposer_verdict_changes.recent.map((x) => `#${x.alert_id} ${x.detail} at ${fmtTime(x.created_at)}`).join("; ")) : null) : null);
  const lostNote = (c) => (["rule_update", "rule_suppression_add"].includes(c.kind) && detectionLoss(c).length
    ? el("div", {}, el("strong", {}, `Loses detection of labeled attack(s): ${detectionLoss(c).join(", ")}. `), "Approving requires an explicit acknowledgement.") : null);

  const changeRow = (c) => ({ cells: [
    `#${c.id}`, status(c.status), el("code", {}, isAssetChange(c) ? `asset:${c.evaluation?.asset ?? c.target}` : `${{ rule_update: "rule", suppression_add: "exception", rule_suppression_add: "suppression window", sigma_add: "sigma", sigma_sample: "sample", search_add: "search", search_sample: "sample", maintenance_add: "maintenance" }[c.kind] || "setting"}:${c.target}`),
    isAssetChange(c) ? assetDiff(c) : isSigmaChange(c) ? (c.kind.endsWith("_add") ? el("code", {}, c.evaluation?.conditions ?? "—") : "labeled sample") : el("pre", {}, JSON.stringify(c.payload)), c.reason,
    isAssetChange(c) ? assetImpact(c) : isSigmaChange(c) ? sigmaEvidence(c) : c.evaluation ? el("span", {}, `FP ${c.evaluation.before.fp}→${c.evaluation.after.fp}, TP ${c.evaluation.before.tp}→${c.evaluation.after.tp}, missed ${c.evaluation.after.missed.join(", ") || "none"}`, lostNote(c), liveImpact(c.evaluation.live_impact),
      (c.evaluation.ignore_additions || []).map((x) => el("div", {}, el("strong", {}, `${x.change === "removed" ? "Removes" : "Adds"} ${x.value} ${x.change === "removed" ? "from" : "to"} ${x.param} (permanent, no expiry).`), liveImpact(x.live_impact))),
      backtestBlock(c.evaluation.backtest)) : "—",
    c.proposed_by, c.reviewed_by ? `${c.reviewed_by}${c.review_note ? `: ${c.review_note}` : ""}` : "—",
    c.status === "pending" && can("admin") ? el("span", { class: "row" },
      el("button", { onclick: () => review(c, "approve") }, "Approve"),
      el("button", { class: "ghost", onclick: () => review(c, "reject") }, "Reject")) : "",
  ] });
  const changeRows = changes.slice(0, 30).map(changeRow);

  // A deep link to one rule comes through `focus`: jump to the Rules tab and scroll to it.
  // #matrix/<tab> opens that tab; #matrix/<rule id> opens the rule.
  if (focus) rulesActiveTab = RULE_TABS.includes(focus) ? focus : "rules";

  // Both open from buttons beside the page title. The reload after an action would leave the dialog open, so close it first.
  const openRulesDialog = (...body) => {
    $("#modal-body").replaceChildren(...body,
      el("div", { class: "row" }, el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Close")));
    openModal();
  };
  const howChangesDialog = () => openRulesDialog(
    el("h2", {}, "How rules change"),
    el("p", {}, "Rule and security changes, plus asset edits that could lower severity, require ",
      el("strong", {}, "admin approval"), ". Proposals are tested against labeled scenarios. Two false positives with a shared cause can trigger a suggested exclusion or threshold change."),
    el("p", { class: "muted" }, evals[0] ? `Last evaluation ${fmtTime(evals[0].created_at)} (${evals[0].trigger})` : "No evaluations yet"),
    el("div", { class: "row" },
      can("analyst") ? el("button", { type: "button", onclick: () => { $("#modal").close(); guarded(async () => { const r = await api("/api/rules/suggestions", { method: "POST" }); toast(r.message); rules(); }); } }, "Suggest improvements from feedback") : null,
      can("analyst") ? el("button", { type: "button", class: "ghost", onclick: () => { $("#modal").close(); guarded(async () => { await api("/api/evaluations", { method: "POST" }); toast("Evaluation recorded"); rules(); }); } }, "Run evaluation") : null));
  const importExportDialog = () => openRulesDialog(
    el("h2", {}, "Export and import tuning"),
    el("p", { class: "muted" }, "The export holds each rule's parameters and enabled state as JSON. Detection logic is code and is not exported, so an import can only retune rules this instance already has. An import applies nothing: each rule that differs becomes a change request for the usual review and backtest."),
    el("div", { class: "row" },
      el("a", { class: "button", href: "/api/rules/export", download: "watchpost-rules.json" }, "Export rules (JSON)"),
      can("analyst") ? el("button", { type: "button", class: "ghost", onclick: () => importDialog() }, "Import rules…") : null,
      can("analyst") ? el("button", { type: "button", class: "ghost", onclick: () => sigmaDialog() }, "Import Sigma rule…") : null),
    el("p", { class: "muted" }, "A Sigma rule (a documented subset; see the README) is the one way to add detection logic. It becomes a change request, is added disabled, and can be enabled only once its labeled sample passes."));
  const changesCard = el("div", { class: "card" }, el("h2", {}, `Change requests (${pending.length} pending)`),
    table(["ID", "Status", "Target", "Change", "Reason", "Scenario impact (before→after)", "Proposed by", "Reviewed", ""], changeRows));
  const activeExceptions = exceptions.filter((x) => x.active).length;
  const exceptionsCard = el("div", { class: "card" }, el("h2", {}, `Tuning exceptions (${activeExceptions} active)`),
    el("p", { class: "muted" }, "An exception skips findings of one rule for one group key until it expires or an admin revokes it. The rule itself is not edited. An analyst proposes it, an admin approves it, and each detection run counts what it skipped. One rule differs: for data_exfil_volume nothing is skipped. The exception turns on a baseline for that principal, which then alerts only when a burst is baseline_multiplier times its own recent normal or more."),
    table(["Rule", "Group key", "Reason", "Expires", "Proposed by", "Approved by", "Change", "State", ""], exceptions.map((x) => ({ cells: [
      el("code", {}, x.rule_id), el("code", {}, x.group_key), x.reason, fmtTime(x.expires_at), x.proposed_by, x.approved_by,
      x.change_request_id ? `#${x.change_request_id}` : "—",
      x.revoked_at ? el("span", { title: `Revoked by ${x.revoked_by} at ${fmtTime(x.revoked_at)}` }, pill("revoked", "st-rejected"), ` by ${x.revoked_by} ${fmtTime(x.revoked_at)}`)
        : x.active ? pill("active", "st-ok") : pill("expired", "st-rejected"),
      x.active && can("admin") ? el("button", { class: "danger", onclick: () => confirm(`Revoke the exception for ${x.rule_id} / ${x.group_key}? It stops applying at once.`) && guarded(async () => { await api(`/api/suppressions/${x.id}/revoke`, { method: "POST" }); toast("Exception revoked"); rules(); }) }, "Revoke") : ""] }))));
  const activeWindows = suppressionWindows.filter((x) => x.active).length;
  const windowsCard = el("div", { class: "card" }, el("h2", {}, `Rule suppression windows (${activeWindows} active)`),
    el("p", { class: "muted" }, "A reviewed window pauses every finding from one rule for a bounded operational period. Review evidence names the labeled detections that will be missed, and approval requires explicit acknowledgement. Detection runs still count suppressed findings; expired and ended windows remain here as history."),
    table(["Rule", "Starts", "Expires", "Reason", "Proposed by", "Approved by", "Change", "State", ""], suppressionWindows.map((x) => ({ cells: [
      el("code", {}, x.rule_id), fmtTime(x.starts_at), fmtTime(x.expires_at), x.reason, x.proposed_by, x.approved_by,
      x.change_request_id ? `#${x.change_request_id}` : "—",
      x.ended_at ? el("span", { title: `Ended by ${x.ended_by} at ${fmtTime(x.ended_at)}` }, pill("ended", "st-rejected"))
        : pill(x.state, x.state === "active" ? "st-ok" : x.state === "upcoming" ? "st-degraded" : "st-rejected"),
      ["active", "upcoming"].includes(x.state) && can("admin") ? el("button", { class: "danger", onclick: () => confirm(`End the suppression window for ${x.rule_id}?`) && guarded(async () => { await api(`/api/rule-suppression-windows/${x.id}/end`, { method: "POST" }); toast("Suppression window ended"); rules(); }) }, "End") : ""] }))));
  // Rules-tab search: the input filters the rule cards in place (matching name, id, description or technique),
  // and the Search button is the explicit trigger. Cards are toggled with the same [hidden] rule as the tab
  // panels, so the rest of the page is untouched and there is no refetch.
  const rulesList = el("div", { class: "rules-list" }, ...ruleCards);
  const applyRuleFilter = () => {
    const needle = ruleFilterInput.value.trim().toLowerCase();
    let shown = 0;
    for (const card of rulesList.children) {
      const match = (!needle || (card.dataset.searchText || "").includes(needle))
        && (!ruleTactic || (card.dataset.tactics || "").split("|").includes(ruleTactic));
      card.hidden = !match;
      if (match) shown += 1;
    }
    const count = $("#rule-filter-count");
    if (count) count.textContent = needle || ruleTactic ? `${shown} of ${list.length} rules match` : `${list.length} rules`;
  };
  const ruleFilterInput = el("input", { name: "q", type: "search", maxlength: 200, autocomplete: "off", spellcheck: "false",
    placeholder: "Filter by rule name, id, description or ATT&CK technique…", style: { width: "100%" }, "data-search": "",
    oninput: () => applyRuleFilter() });
  // One button per tactic column of the Coverage matrix, in the same order. A rule with techniques under
  // several tactics is listed under each of them.
  if (focus) ruleTactic = "";  // a linked rule must not be hidden by an earlier filter
  const tacticButtons = [{ name: "", label: "All", count: list.length },
    ...cov.tactics.filter((tac) => cov.techniques.some((t) => t.tactic === tac.name))
      .map((tac) => ({ name: tac.name, label: tac.name, count: list.filter((r) => ruleTactics(r).includes(tac.name)).length }))]
    .map(({ name, label, count }) => el("button", { type: "button", class: "ghost", "data-tactic": name,
      "aria-pressed": String(name === ruleTactic), disabled: Boolean(name) && !count,
      onclick: () => {
        ruleTactic = ruleTactic === name ? "" : name;
        for (const b of tacticButtons) b.setAttribute("aria-pressed", String(b.dataset.tactic === ruleTactic));
        applyRuleFilter();
      } }, `${label} (${count})`));
  const rulesSearch = el("form", { class: "card rules-search", role: "search" },
    el("div", { class: "row" },
      el("label", { style: { flex: "1 1 300px", minWidth: "0" } }, "Search rules", ruleFilterInput),
      el("button", { type: "submit" }, "Search"),
      el("button", { type: "button", class: "ghost", onclick: () => { ruleFilterInput.value = ""; tacticButtons[0].click(); ruleFilterInput.focus(); } }, "Clear")),
    el("div", { class: "tactic-filter", role: "group", "aria-label": "Filter rules by ATT&CK tactic" }, tacticButtons),
    el("p", { class: "muted rule-filter-count", id: "rule-filter-count" }, `${list.length} rules`));
  rulesSearch.addEventListener("submit", (ev) => { ev.preventDefault(); applyRuleFilter(); });

  // #matrix/T1110 (a tag on the Ingest page) opens that technique on the Coverage tab.
  if (cov.techniques.some((t) => t.id === focus)) { matrixTech = focus; rulesActiveTab = "coverage"; }
  const matrix = matrixPanel({ cov, list, changes: pending, changeRow, exceptions, suppressionWindows, lab });
  // Loaded when its tab is first opened: listing the CRS rules reads the whole rule set.
  const crsPanel = el("div");
  let crsAsked = false;
  const loadCrs = () => {
    if (crsAsked) return;
    crsAsked = true;
    crsPanel.replaceChildren(el("p", { class: "muted", role: "status" }, "Loading OWASP CRS…"));
    guarded(async () => {
      try { crsPanel.replaceChildren(...crsCards(await api("/api/crs"))); }
      catch (e) {
        if (e.status !== 404) { crsAsked = false; throw e; }  // 404: the server was not restarted after an update
        crsPanel.replaceChildren(el("p", { class: "muted" }, "Restart the server to use OWASP CRS."));
      }
    });
  };
  // Loaded when its tab is first opened: the server runs each rule's synthetic test for it.
  const detectionPanel = (collection, what) => {
    const node = el("div");
    let asked = false;
    return { node, load: () => {
      if (asked) return;
      asked = true;
      node.replaceChildren(el("p", { class: "muted", role: "status" }, `Loading ${what} rules…`));
      guarded(async () => {
        try {
          const found = await api(`/api/runtime-detection?collection=${collection}`, { allow: [404] });
          node.replaceChildren(found && found.catalogue ? runtimePanel(found, list, pending)
            : el("p", { class: "muted" }, `Restart the server to use ${what} detection.`));
        } catch (e) { asked = false; throw e; }
      });
    } };
  };
  const lazy = { runtime: detectionPanel("host", "runtime"), dockers: detectionPanel("docker", "Docker") };
  const sections = [
    { id: "coverage", label: "Coverage", content: matrix.content },
    { id: "rules", label: `Rules (${list.length})`, content: el("div", {}, rulesSearch,
      list.some((r) => r.paranoia_extra) ? el("p", { class: "muted" }, PARANOIA_NOTE) : null, rulesList) },
    { id: "runtime", label: "Runtime", content: lazy.runtime.node },
    { id: "dockers", label: "Dockers", content: lazy.dockers.node },
    { id: "crs", label: "OWASP CRS", content: crsPanel },
    { id: "changes", label: `Changes (${pending.length})`, content: changesCard },
    { id: "exceptions", label: `Exceptions (${activeExceptions + activeWindows})`, content: el("div", {}, exceptionsCard, windowsCard) },
  ];
  render(
    el("div", { class: "page-head rules-head" }, el("h1", {}, "Detection rules"),
      el("div", { class: "row rules-head-actions" },
        el("button", { type: "button", class: "ghost", "aria-haspopup": "dialog", onclick: howChangesDialog }, "How rules change"),
        el("button", { type: "button", class: "ghost", "aria-haspopup": "dialog", onclick: importExportDialog }, "Export / import"))),
    tabs(sections, { active: rulesActiveTab, onSelect: (id) => { rulesActiveTab = id; if (id === "crs") loadCrs(); lazy[id]?.load(); }, label: "Detection rules sections" }));
  if (rulesActiveTab === "crs") loadCrs();
  lazy[rulesActiveTab]?.load();
  matrix.restore();
  applyRuleFilter();  // a remembered tactic applies to the freshly built cards
  const card = focus && document.getElementById(`rule-${focus}`);  // linked from an alert or a technique's rule list
  if (card) { card.open = true; card.scrollIntoView({ block: "start" }); card.querySelector("summary").focus({ preventScroll: true }); }
}

// static/app/views/alerts/detail.js
async function alertDetail(id) {
  if (Number(state.viewId) !== id) return;
  const a = await readView("alerts", () => api(`/api/alerts/${id}`));
  if (!a) return;
  // Triage keys (see keyboard section): Esc for everyone; a and r only for roles that may act.
  state.keys = state.view === "alerts" ? { Escape: () => { state.restore = id; go("alerts"); } } : null;
  if (state.keys && can("analyst") && a.status !== "resolved") {
    state.keys.a = () => (a.status === "open" ? setStatus(id, { status: "investigating" }) : toast("Already investigating"));
    state.keys.r = () => resolveDialog(id);
  }
  const actions = el("div", { class: "row" });
  if (can("analyst")) {
    if (a.status === "open") actions.append(el("button", { onclick: () => setStatus(id, { status: "investigating" }) }, "Start investigating"));
    if (a.status !== "resolved") actions.append(el("button", { onclick: () => resolveDialog(id) }, "Resolve…"));
    else actions.append(el("button", { class: "ghost", onclick: () => setStatus(id, { status: "open" }) }, "Reopen"));
  }
  if (can("admin") && (a.evidence || []).some((x) => x.host)) {
    actions.append(el("button", { class: "ghost", onclick: () => guarded(() => alertExceptionDialog(a)) }, "Add exception to endpoint…"));
  }
  actions.append(reportLinks("alerts", id));
  const noteForm = can("analyst") ? el("form", {},
    el("textarea", { name: "body", maxlength: 5000, required: true, placeholder: "Add an investigation note…", "aria-label": "Investigation note" }),
    el("button", { type: "submit" }, "Add note")) : null;
  noteForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    guarded(async () => {
      await api(`/api/alerts/${id}/notes`, { method: "POST", body: { body: new FormData(noteForm).get("body") } });
      alertDetail(id);
    });
  });

  render(
    el("p", {}, backLink("#alerts", "← All alerts")),
    threatBanner(a),
    el("div", { class: "split" },
      el("div", {},
        el("div", { class: "card" },
          el("div", { class: "row alert-head" }, alertHeaderSevs(a), status(a.status)),
          el("h1", { style: { marginTop: "8px" } }, a.title),
          el("div", { class: "explain" }, el("strong", {}, "Why this fired: "), a.explanation),
          el("p", { class: "muted" }, "Rule: ",
            el("a", { class: "alert-rule-link", href: `#rules/${encodeURIComponent(a.rule_id)}`,
              title: "Open this rule in Coverage + rules to edit" }, a.rule?.name ?? a.rule_id),
            ` (v${a.rule_version}). `,
            a.rule?.name && a.rule.name !== a.rule_id ? el("code", { class: "alert-rule-id" }, a.rule_id) : null,
            a.rule?.description ?? ""),
          el("p", {}, el("strong", {}, "MITRE ATT&CK: "), techniques(a.rule?.techniques)),
          el("p", {}, el("strong", {}, "Assets: "), assetChips(a.assets),
            a.base_severity && a.base_severity !== a.severity ? el("span", { class: "muted" }, ` Rule severity ${a.base_severity}; ${a.severity_note}.`) : null),
          actions),
        playbookCard(a),
        behaviourCard(a.id),
        el("div", { class: "card" }, el("h2", {}, `Evidence (${a.evidence.length} events)`),
          table(["Time", "Type", "User", "Source IP", "Host", "Message"],
            a.evidence.map((e) => ({ menu: (row) => RadialMenus.event(e, row, { rule_id: a.rule_id, title: a.title }), cells: [stamp(e.ts), e.event_type, entityLink("user", e.user), el("span", {}, el("code", {}, entityLink("src_ip", e.src_ip)), " ", threatMark(e.threat)), entityLink("host", e.host), eventMessage(e)] })))),
        el("div", { class: "card" }, el("h2", {}, "Related timeline"),
          el("p", { class: "muted" }, "Every event involving these IPs or accounts from 30 minutes before to 30 minutes after. Highlighted rows are evidence."),
          table(["Time", "Type", "User", "Source IP", "Source", "Message"],
            a.timeline.map((e) => ({ cls: e.is_evidence ? "evidence" : "",
            menu: (row) => RadialMenus.event(e, row, e.is_evidence ? { rule_id: a.rule_id, title: a.title } : null), cells: [stamp(e.ts), e.event_type, entityLink("user", e.user), el("code", {}, entityLink("src_ip", e.src_ip)), e.source, eventMessage(e)] }))))),
      el("div", {},
        el("div", { class: "card" }, el("h2", {}, "Details"), el("dl", { class: "kv" },
          ...[["Alert", `#${a.id}`], ["Group", a.group_key], ["First seen", fmtTime(a.first_seen)], ["Last seen", fmtTime(a.last_seen)],
            ["Assignee", a.assignee ?? "—"], ["Acknowledged", fmtTime(a.acknowledged_at)], ["Verdict", a.disposition ?? "—"], ["Resolved", fmtTime(a.resolved_at)]]
            .flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]))),
        el("div", { class: "card" }, el("h2", {}, "Notes"),
          a.notes.length ? a.notes.map((n) => el("div", { class: "note" }, el("div", { class: "muted" }, `${n.author} · ${fmtTime(n.created_at)}`), el("div", {}, n.body)))
            : el("p", { class: "muted" }, "No notes yet."),
          noteForm),
        el("div", { class: "card" }, el("h2", {}, "Activity"),
          a.activity.map((x) => el("div", { class: "note" }, el("span", { class: "muted" }, `${fmtTime(x.created_at)} · ${x.actor} `), `${x.action.replace("_", " ")}${x.detail ? ` — ${x.detail}` : ""}`))))),
  );
}

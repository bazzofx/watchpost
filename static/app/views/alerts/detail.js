// static/app/views/alerts/detail.js
// One alert, on the same workbench as an incident (shared iw* pieces in views/incidents.js).
// Evidence rows, graph nodes, flow boxes and chart points are linked by event id.

// A panel to open again after the page redraws itself, so a note or a playbook step does not close it.
let alertReopen = null;
// Whether the threat banner and "Why this fired" are folded away; kept while the console stays open.
let alertSummaryHidden = false;

// What the alert's evidence shows: one step per log source and thing it points at, plus other
// outbound destinations seen around the same time, which are not evidence.
function iwAlertModel(a) {
  const evidence = a.evidence || [];
  const events = evidence.map((e) => ({ ...e, alert_ids: [e.id] }));
  const unique = (key) => [...new Set(events.map((e) => e[key]).filter(Boolean))];
  const base = iwModel({ title: a.title, events, alerts: [], entities: { host: unique("host"), src_ip: unique("src_ip"), user: unique("user") } });
  const destination = (e) => (e.dest_ip ? `${e.dest_ip}${e.dest_port ? `:${e.dest_port}` : ""}` : null);
  const groups = new Map();
  const listed = a.threat_matches && new Set(a.threat_matches.map((m) => m.address));
  for (const e of events) {
    const dest = destination(e);
    const label = dest || e.user || e.event_type || "event";
    const key = `${e.source || ""}|${label}`;
    if (!groups.has(key)) {
      groups.set(key, { id: e.id, ids: [], label: e.source || e.event_type || "event", first: e.ts, title: a.title,
        indicator: { label, kind: dest ? "net" : e.user ? "user" : "proc", type: e.event_type, threat: null } });
    }
    const group = groups.get(key);
    group.ids.push(e.id);
    // An event is tagged when either end is listed: a destination is marked only when it is the listed end.
    if (e.threat && !(dest && listed && !listed.has(e.dest_ip))) group.indicator.threat = e.threat;
  }
  const all = [...groups.values()];
  const steps = all.slice(0, IW_DRAWN).map((g) => ({ ...g, time: `${iwClock(g.first).replace(/\.\d+/, "")} · ${g.ids.length} event${g.ids.length === 1 ? "" : "s"}` }));
  const reached = new Set(events.map(destination).filter(Boolean));
  const nearby = new Map();
  // The related timeline carries no destination columns, so it is read from the firewall line. Only what left the
  // evidence's own sources counts: on an inbound record the destination is this server.
  const sources = new Set(events.map((e) => e.src_ip).filter(Boolean));
  const logged = (e) => {
    const ip = /\bDST=([0-9a-fA-F.:]+)/.exec(e.message || "")?.[1];
    const port = /\bDPT=(\d+)/.exec(e.message || "")?.[1];
    return ip ? destination({ dest_ip: ip, dest_port: port }) : null;
  };
  for (const e of a.timeline || []) {
    const dest = destination(e) || (sources.has(e.src_ip) ? logged(e) : null);
    if (e.is_evidence || !dest || reached.has(dest)) continue;
    if (!nearby.has(dest)) nearby.set(dest, { label: dest, kind: "net", ids: [] });
    nearby.get(dest).ids.push(e.id);
  }
  return { center: base.center, actors: base.actors, moreActors: base.moreActors, steps, more: all.length - steps.length,
    extras: [...nearby.values()].slice(0, 3), events };
}

async function alertDetail(id) {
  if (Number(state.viewId) !== id) return;
  const a = await readView("alerts", () => api(`/api/alerts/${id}`));
  if (!a) return;
  let drawer = null, notes = null;  // built below; the keys can only be pressed after that
  // Triage keys (see keyboard section): Esc for everyone; a and r only for roles that may act.
  state.keys = state.view === "alerts" ? { Escape: () => iwEscape(drawer, notes, () => { state.restore = id; go("alerts"); }) } : null;
  if (state.keys && can("analyst") && a.status !== "resolved") {
    state.keys.a = () => (a.status === "open" ? setStatus(id, { status: "investigating" }) : toast("Already investigating"));
    state.keys.r = () => resolveDialog(id);
  }
  const head = el("div", { class: "row alert-head" }, alertHeaderSevs(a), status(a.status));
  const model = iwAlertModel(a);
  const events = model.events;
  const timeline = a.timeline || [];
  const ruleTechniques = a.rule?.techniques || [];
  const tactics = [...new Set(ruleTechniques.map((t) => t.tactic).filter(Boolean))];
  const mapped = { stages: tactics, techniques: ruleTechniques,
    techniques_by_tactic: tactics.map((tactic) => ({ tactic, techniques: ruleTechniques.filter((t) => t.tactic === tactic) })) };
  const unique = (key) => [...new Set(events.map((e) => e[key]).filter(Boolean))];
  const selection = iwSelection(() => root);
  const select = selection.select;
  // A save that finishes after the analyst has left must not reopen the panel on a later visit.
  const reload = (panel) => { alertReopen = state.view === "alerts" && Number(state.viewId) === id ? { id, panel } : null; return alertDetail(id); };
  const omitted = (n, what) => (n ? el("p", { class: "muted iw-more" }, `${n} more ${what} are not shown.`) : null);

  // ---- notes and playbook ----
  const noteForm = can("analyst") ? el("form", { class: "iw-note-form" },
    el("textarea", { name: "body", rows: 3, maxlength: 5000, required: true, placeholder: "Add an investigation note…", "aria-label": "Investigation note" }),
    el("div", { class: "iw-end" }, el("button", { type: "submit" }, "Add note"))) : null;
  noteForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    guarded(async () => {
      await api(`/api/alerts/${id}/notes`, { method: "POST", body: { body: new FormData(noteForm).get("body") } });
      toast("Note added.");
      await reload("notes");
    });
  });
  const written = a.notes || [];
  notes = iwPopover("Alert notes", el("h2", {}, `Notes (${written.length})`),
    el("div", { class: "iw-scroll" },
      [...written].reverse().map((n) => el("div", { class: "iw-note" },
        el("div", { class: "iw-note-head" }, el("b", {}, n.author), el("span", { class: "mono muted" }, fmtTime(n.created_at))),
        el("p", {}, n.body))),
      written.length ? null : el("p", { class: "muted" }, "No notes yet."),
      omitted(a.notes_omitted, "older notes")),
    noteForm);
  notes.badge.textContent = String(written.length);
  drawer = iwDrawer(`Response playbook: Alert #${a.id}`, [tactics.join(", "), model.center.label].filter(Boolean).join(" · "),
    el("div", { class: "iw-scroll" }, playbookCard(a, () => reload("drawer"))));

  // ---- toolbar ----
  const actions = [];
  if (can("analyst")) {
    if (a.status === "open") actions.push(["Start investigating", "check", "iw-primary", () => setStatus(id, { status: "investigating" })]);
    if (a.status !== "resolved") actions.push(["Resolve…", "stop", "", () => resolveDialog(id)]);
    else actions.push(["Reopen", "reopen", "", () => setStatus(id, { status: "open" })]);
  }
  const exception = can("admin") && events.some((e) => e.host)
    ? iwToolButton("Add exception to endpoint…", "shield", { onclick: () => guarded(() => alertExceptionDialog(a)) }) : null;
  const viewButtons = el("span", { class: "iw-tabs" });
  const toolbar = el("div", { class: "iw-bar" },
    el("div", { class: "iw-crumbs" },
      el("span", { class: "iw-brand" }, iwIcon("shield")),
      backLink("#alerts", "← All alerts"),
      el("h1", { title: a.title }, `Alert #${a.id}: ${a.title}`),
      el("nav", { class: "iw-tabs", "aria-label": "Workspace tabs" }, viewButtons,
        el("button", { type: "button", class: "iw-tab", onclick: () => { notes.toggle(false); drawer.toggle(true); } }, iwIcon("list"), "Playbook"))),
    el("div", { class: "iw-tools" },
      iwDownloads("alerts", id),
      exception,
      actions.map(([label, icon, cls, run]) => {
        const button = iwToolButton(label, icon, { onclick: run });
        if (cls) button.classList.add(cls);
        return button;
      }),
      notes.button));

  // ---- left sidebar ----
  const sidebar = el("aside", { class: "iw-side", "aria-label": "Alert summary" },
    el("section", {},
      el("div", { class: "iw-head" }, el("h2", {}, "Summary"), head),
      el("dl", { class: "kv" },
        ...[["Alert", `#${a.id}`], ["Group", a.group_key], ["First seen", fmtTime(a.first_seen)], ["Last seen", fmtTime(a.last_seen)],
          ["Times triggered", String(a.trigger_count ?? 1)], ["Alert raised", fmtTime(a.created_at)],
          ["Last triggered", fmtTime(a.last_triggered_at ?? a.created_at)],
          ["Source IPs", entityLinks("src_ip", unique("src_ip"))], ["Accounts", entityLinks("user", unique("user"))],
          ["Hosts", entityLinks("host", unique("host"))], ["Destinations", unique("dest_ip").join(", ") || "—"],
          ["Assignee", a.assignee ?? "—"], ["Acknowledged", fmtTime(a.acknowledged_at)], ["Verdict", a.disposition ?? "—"],
          ["Resolved", fmtTime(a.resolved_at)]].flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])),
      actions.length ? el("div", { class: "iw-buttons" }, actions.map(([label, , cls, run]) =>
        el("button", { type: "button", class: cls || "ghost", onclick: run }, label))) : null),
    el("section", {}, el("h3", {}, "Assets involved"), assetChips(a.assets),
      a.base_severity && a.base_severity !== a.severity ? el("p", { class: "muted" }, `Rule severity ${a.base_severity}; ${a.severity_note}.`) : null),
    el("section", { class: "iw-mitre" },
      el("div", { class: "iw-head" }, el("h3", {}, "MITRE ATT&CK")),
      mapped.techniques_by_tactic.map((g) => el("div", { class: "iw-tactic" }, el("span", {}, g.tactic),
        g.techniques.map((t) => el("b", {}, `${t.id} ${t.name}`)))),
      tactics.length ? null : el("p", { class: "muted" }, "No mapped technique.")),
    el("section", { class: "iw-highlights" },
      el("div", { class: "iw-head" }, el("h2", {}, "Highlights"), el("span", { class: "muted" }, "evidence in time order")),
      events.slice(0, IW_ALERT_DETAILS).map((e) => el("div", { class: "iw-hl", "data-alerts": e.id },
        el("button", { type: "button", class: "iw-hl-pick", onclick: () => select(e.id) },
          el("span", { class: "iw-hl-head" }, el("b", {}, iwClock(e.ts)), el("small", {}, [e.event_type, e.source].filter(Boolean).join(" · "))),
          el("code", { class: "iw-raw" }, eventMessage(e))))),
      events.length > IW_ALERT_DETAILS ? el("p", { class: "muted" }, `${events.length - IW_ALERT_DETAILS} more events are in the Evidence tab.`) : null));

  // ---- canvas ----
  const why = el("p", { class: "iw-rule-text iw-clamp" },
    a.rule?.name && a.rule.name !== a.rule_id ? el("code", { class: "alert-rule-id" }, a.rule_id) : null,
    " ", a.rule?.description ?? "");
  const more = a.rule?.description ? el("button", { type: "button", class: "iw-link-btn", "aria-expanded": "false", onclick: () => {
    const clamped = why.classList.toggle("iw-clamp");
    more.textContent = clamped ? "Show full rule" : "Show less";
    more.setAttribute("aria-expanded", String(!clamped));
  } }, "Show full rule") : null;
  const whyPanel = el("section", { class: "iw-why" },
    el("div", { class: "iw-head" }, el("h3", {}, "Why this fired"), more),
    el("p", {}, a.explanation),
    el("p", { class: "iw-rule-name" }, "Rule: ",
      el("a", { class: "alert-rule-link", href: `#rules/${encodeURIComponent(a.rule_id)}`,
        title: "Open this rule in Coverage + rules to edit" }, a.rule?.name ?? a.rule_id), ` (v${a.rule_version})`),
    why);
  // The threat banner and "Why this fired" fold away together, leaving the arrow, to give the attack chain room.
  const summaryBody = el("div", { class: "iw-summary-body" }, threatBanner(a), whyPanel);
  const fold = el("button", { type: "button", class: "iw-fold", onclick: () => {
    alertSummaryHidden = !alertSummaryHidden;
    showSummary();
  } });
  const showSummary = () => {
    const label = alertSummaryHidden ? "Show why this alert fired" : "Hide why this alert fired";
    summaryBody.hidden = alertSummaryHidden;
    fold.textContent = alertSummaryHidden ? "▼" : "▲";
    fold.title = label;
    fold.setAttribute("aria-label", label);
    fold.setAttribute("aria-expanded", String(!alertSummaryHidden));
  };
  showSummary();
  const summary = el("div", { class: "iw-summary" }, summaryBody, fold);
  const drawn = [model.more > 0 ? `${model.more} more groups of events` : null, model.moreActors > 0 ? `${model.moreActors} more sources` : null]
    .filter(Boolean).join(" and ");
  const graphPanel = iwGraphPanel(model, (first, ids) => select(ids), drawn ? `${drawn} are not drawn.` : null);
  const flowPanel = el("section", { class: "iw-flow-panel" },
    iwPanelHead("Root-Cause Flow", "Full-width causal chain"),
    el("div", { class: "iw-flow-scroll" }, iwFlow(model, mapped, (first, ids) => select(ids))));
  const chartPanel = el("section", { class: "iw-chart-panel", hidden: true },
    iwPanelHead("Event Timeline", "Click a point to link its evidence"),
    iwChart({ events }, select),
    events.length > IW_DOTS ? el("p", { class: "muted iw-more" }, `The first ${IW_DOTS} of ${events.length} events are plotted.`) : null);
  viewButtons.append(...iwViews([graphPanel, flowPanel], chartPanel));

  // ---- lower dock ----
  const from = { rule_id: a.rule_id, title: a.title };
  const evidence = iwEvidence(events, select, (e, at) => RadialMenus.event(e, at, from));
  const related = iwTagRows(table(["Time", "Type", "User", "Source IP", "Source", "Message"],
    timeline.map((e) => ({ cls: e.is_evidence ? "evidence iw-ev-row" : "",
      menu: (at) => RadialMenus.event(e, at, e.is_evidence ? from : null),
      cells: [stamp(e.ts), e.event_type, entityLink("user", e.user), el("code", {}, entityLink("src_ip", e.src_ip)), e.source,
        el("button", { type: "button", class: "iw-msg", onclick: () => select(e.id) }, eventMessage(e))] })),
    null, null, "No related events."), timeline.map((e) => [e.id]));
  const activity = a.activity || [];
  const dock = iwDock("Evidence, related timeline and activity", [
    { label: `Evidence (${events.length} events)`, content: [evidence.content, omitted(a.evidence_omitted, "events")], extra: evidence.extra },
    { label: `Related timeline (${timeline.length})`, content: [
      el("p", { class: "muted iw-more" }, "Every event involving these IPs or accounts from 30 minutes before to 30 minutes after. Highlighted rows are evidence."),
      related, omitted(a.timeline_omitted, "events")] },
    { label: `Activity (${activity.length})`, content: [
      table(["When", "Who", "What"], activity.map((x) => ({ cells: [stamp(x.created_at), x.actor, `${x.action.replace("_", " ")}${x.detail ? `: ${x.detail}` : ""}`] })),
        null, null, "No activity yet."), omitted(a.activity_omitted, "older entries")] }]);

  const root = iwPage({ toolbar, sidebar, assetsTarget: graphPanel, clear: selection.clear,
    canvas: [summary, graphPanel, flowPanel, behaviourCard(a.id), chartPanel], dock, notes, drawer });
  iwShow(root);
  if (alertReopen?.id === id) {
    if (alertReopen.panel === "drawer") drawer.toggle(true); else notes.toggle(true);
  }
  alertReopen = null;
}

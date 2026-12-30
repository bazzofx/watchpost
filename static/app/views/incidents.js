// static/app/views/incidents.js
// Full Enterprise kill chain for one incident. `tactics` is [name, short] in kill-chain order
// (dashboard.js TACTICS). Fired stages come from the incident; technique ids come from the
// grouped rule metadata. A stage the catalog does not name is appended, not dropped.
function incidentKillChain(tactics, incident) {
  const names = tactics.map((pair) => pair[0]);
  const seen = new Set(names);
  for (const name of incident.stages || []) {
    if (name && !seen.has(name)) {
      seen.add(name);
      names.push(name);
    }
  }
  const byTactic = new Map();
  for (const group of incident.techniques_by_tactic || []) {
    const ids = [];
    for (const t of group.techniques || []) {
      const id = typeof t === "string" ? t : t && t.id;
      if (id && !ids.includes(id)) ids.push(id);
    }
    byTactic.set(group.tactic, ids);
  }
  const fired = new Set(incident.stages || []);
  return names.map((name) => ({ name, fired: fired.has(name), techniques: byTactic.get(name) || [] }));
}

function killChainList(incident) {
  const stages = incidentKillChain(TACTICS, incident);
  return el("div", { class: "killchain-wrap" },
    el("ol", { class: "killchain", "aria-label": "ATT&CK kill chain. Filled stages fired in this incident. Dim stages were not observed." },
      stages.map((s) => el("li", { class: s.fired ? "kc fired" : "kc quiet" },
        el("span", { class: "kc-name" }, s.name),
        el("span", { class: "sr-only" }, s.fired ? ", observed. " : ", not observed. "),
        el("span", { class: "kc-ids" }, s.techniques.length ? s.techniques.join(" ") : "—")))),
    el("p", { class: "muted kc-note" }, "Filled stages fired in this incident. Dim stages were not observed."));
}

// Plain correlation rule (correlate.rule_summary). The server sentence wins; the fallback matches
// the default 30-minute window so the entity list is never unlabeled.
function correlationRule(incident) {
  const text = incident && typeof incident.correlation_rule === "string" ? incident.correlation_rule.trim() : "";
  return text || "Alerts that share a source IP, account, or host within 30 minutes are grouped into this incident.";
}

// ---------- incidents ----------
// The standalone board owns its panel read. The live dashboard shares the board components.
async function incidentList() {
  const result = await readView("incidents", async () => {
    await Live.refreshIncidents();
    const inc = Live.incidents;
    const alerts = inc.state === "ok" ? [] : await api("/api/alerts?limit=200");
    return { inc, alerts };
  });
  if (!result) return;
  const { inc, alerts } = result;
  render(
    el("div", { class: "page-head" }, el("h1", {}, "Incidents"), inc.state === "ok" ? null : incidentFallbackChip(inc.state)),
    inc.state !== "ok" ? el("p", { class: "muted" }, inc.state === "error" ? inc.error
      : "Alerts become incidents once the correlation engine ships (GET /api/incidents). Until then this board groups alerts by status.") : null,
    el("div", { class: "board big", "data-kbd-list": "incidents" }, ...incidentBoard(inc, alerts, 50)));
  restoreSelection(`[data-kbd-list] a.bcard[href="#incidents/${state.restore}"]`);
}

async function incidentDetail(id) {
  if (Number(state.viewId) !== id) return;
  const i = await readView("incidents", () => api(`/api/incidents/${id}`));
  if (!i) return;
  const setIncident = (body) => guarded(async () => { await api(`/api/incidents/${id}/status`, { method: "POST", body }); incidentDetail(id); });
  state.keys = state.view === "incidents" ? { Escape: () => { state.restore = id; go("incidents"); } } : null;
  if (state.keys && can("analyst") && i.status === "open") state.keys.a = () => setIncident({ status: "investigating" });
  const actions = el("div", { class: "row" });
  if (can("analyst")) {
    if (i.status === "open") actions.append(el("button", { onclick: () => setIncident({ status: "investigating" }) }, "Start investigating"));
    if (i.status !== "resolved") actions.append(el("button", { class: "ghost", onclick: () => setIncident({ status: "resolved" }) }, "Resolve"));
    else actions.append(el("button", { class: "ghost", onclick: () => setIncident({ status: "open" }) }, "Reopen"));
  }
  const downloads = el("div", { class: "row incident-downloads" }, reportLinks("incidents", id),
    el("a", { class: "button", href: `/api/incidents/${id}/case.json`, download: "" }, "Case timeline (JSON)"),
    el("a", { class: "button", href: `/api/incidents/${id}/case.md`, download: "" }, "Case timeline (Markdown)"));
  render(
    el("p", {}, backLink("#incidents", "← Incidents")),
    el("div", { class: "split" },
      el("div", {},
        el("div", { class: "card" },
          el("div", { class: "row" }, sev(i.severity), status(i.status), i.escalated ? pill("escalated: 3+ tactics", "sev-critical") : null),
          el("h1", { style: { marginTop: "8px" } }, `Incident #${i.id}: ${i.title}`),
          actions,
          killChainList(i), downloads),
        i.patterns?.length ? el("div", { class: "card" }, el("h2", {}, "Correlation rules matched"),
          el("p", { class: "muted" }, "Shapes that matter more than their parts. Each needs the same source address or account across its stages, within 24 hours, and raises the incident to at least its own severity."),
          i.patterns.map((p) => el("div", { class: "note" }, el("div", { class: "row" }, sev(p.severity), el("strong", {}, p.name)),
            el("div", {}, p.description), el("div", { class: "muted" }, `Alerts ${p.alert_ids.map((a) => `#${a}`).join(", ")}`)))) : null,
        el("div", { class: "card" }, el("h2", {}, `Alert timeline (${i.alerts.length})`),
          table(["First seen", "Severity", "Alert", "Tactics", "Techniques", "Status"],
            i.timeline.map((t) => ({ id: t.alert_id, cells: [stamp(t.ts), sev(t.severity), t.title, t.tactics.join(", "), t.techniques.join(", "), status(t.status)] })),
            (r) => go("alerts", r.id))),
        el("div", { class: "card" }, el("h2", {}, `Evidence (${i.events.length} events)`),
          table(["Time", "Type", "User", "Source IP", "Host", "Message"],
            i.events.map((e) => ({ cells: [stamp(e.ts), e.event_type, entityLink("user", e.user), el("code", {}, entityLink("src_ip", e.src_ip)), entityLink("host", e.host), eventMessage(e)] }))))),
      el("div", {},
        el("div", { class: "card" }, el("h2", {}, "Details"),
          el("dl", { class: "kv" },
            ...[["Incident", `#${i.id}`], ["First seen", fmtTime(i.first_seen)], ["Last seen", fmtTime(i.last_seen)]]
              .flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])),
          el("p", { class: "muted entity-rule", id: "correlation-rule" }, correlationRule(i)),
          el("dl", { class: "kv" },
            ...[["Source IPs", entityLinks("src_ip", i.entities.src_ip)], ["Accounts", entityLinks("user", i.entities.user)],
              ["Hosts", entityLinks("host", i.entities.host)], ["Assignee", i.assignee ?? "—"], ["Resolved", fmtTime(i.resolved_at)]]
              .flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]))),
        el("div", { class: "card" }, el("h2", {}, "Assets involved"),
          el("p", { class: "muted" }, "Inventoried systems reached by this incident. Alerts touching high or critical assets, or systems that process sensitive data, carry a raised severity."),
          assetChips(i.assets)),
        el("div", { class: "card" }, el("h2", {}, "MITRE ATT&CK"),
          i.techniques_by_tactic.map((g) => el("div", { class: "note" }, el("h3", {}, g.tactic), techniques(g.techniques)))))),
  );
}

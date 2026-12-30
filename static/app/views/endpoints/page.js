// static/app/views/endpoints/page.js
async function endpointDetail(host) {
  const read = await readView("endpoints", () => Promise.all([api(`/api/endpoints?host=${encodeURIComponent(host)}`),
    // 404: the running server is older than this page.
    api(`/api/endpoints/process?host=${encodeURIComponent(host)}`).catch((err) => { if (err.status === 404) return null; throw err; })]));
  if (!read) return;
  const [e, processes] = read;
  const pool = poolCard(e);
  render(
    el("div", { class: "learn-view" },
      el("div", { class: "row" }, el("a", { href: "#endpoints" }, "← Endpoints"), replayButton(e.host)),
      learningHeader(e),
      suggestionsCard(e),
      el("div", { class: `learn-split${pool ? "" : " no-pool"}` }, pool, endpointExceptionsCard(e)),
      processCard(e, processes)),
    el("div", { class: "card" }, el("h2", {}, `Logs it sends (${e.sources.length})`),
      table(["Log", "Status", "Last log", "Events 24h", "All events"], e.sources.map((s) => ({ cells: [
        el("a", { href: huntHref(`source:${huntValue(s.source)} last:7d`) }, s.source), el("span", { title: s.why }, pill(s.state, ENDPOINT_STATE[s.state])),
        el("time", { datetime: s.last_seen, title: fmtTime(s.last_seen) }, agoText(s.last_seen)), { num: s.events_24h.toLocaleString() }, { num: s.events.toLocaleString() }] })))),
    endpointAuditCard(e),
    el("div", { class: "card" }, el("h2", {}, "Latest events"),
      table(["Time", "Severity", "Type", "User", "Source IP", "Destination", "Log", "Message"],
        e.recent_events.map((x) => ({ menu: (row) => RadialMenus.event(x, row), cells: [stamp(x.ts), sev(x.severity), x.event_type, entityLink("user", x.user), entityLink("src_ip", x.src_ip),
          x.dest_ip ? `${x.dest_ip}${x.dest_port ? `:${x.dest_port}` : ""}` : "—", x.source, eventMessage(x)] })), null, "endpoint-events")));
}

// static/app/views/behaviours.js
// Behaviour summaries: repetitive activity that was counted and archived instead of stored row by row
// (watchpost/aggregation.py).

const behaviourCounts = (counts) => Object.entries(counts || {}).sort((a, b) => b[1] - a[1]).slice(0, 5)
  .map(([name, n]) => `${name} × ${n}`).join(", ") || "—";

function behaviourDetails(b) {
  const lines = [["Methods", behaviourCounts(b.methods)], ["Responses", behaviourCounts(b.statuses)],
    ["User agents", behaviourCounts(b.agents)], ["Request shapes", behaviourCounts(b.templates)],
    ["Parameters", behaviourCounts(b.params)], ["Sample paths", b.samples.slice(0, 8).join("  ") || "—"],
    ["Successful requests", b.successes.slice(0, 8).join("  ") || "none"]];
  return el("details", {}, el("summary", {}, "Show"),
    el("dl", { class: "kv" }, lines.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])));
}

function behaviourTable(records) {
  return table(["Last seen", "Source IP", "To", "What", "Requests", "Stored", "Peak /s", "Details"],
    records.map((b) => ({ cells: [stamp(b.last_seen), el("code", {}, entityLink("src_ip", b.src_ip)),
      b.host || b.source, el("span", {}, b.classification, el("div", { class: "muted" }, `${b.event_type} · ${b.distinct} distinct`)),
      { num: b.total }, { num: b.stored }, { num: b.peak_per_second }, behaviourDetails(b)] })));
}

async function behaviourList() {
  const records = await readView("behaviours", () => api("/api/behaviours"));
  if (!records) return;
  render(el("div", { class: "card" }, el("h1", {}, "Traffic summaries"),
    el("p", { class: "muted" },
      "Repeated requests, failed logins and firewall denials, counted per source address. Lines that were not " +
      "stored one by one are in data/aggregated/ on the server. Needs SIEM_AGGREGATE=1."),
    records.length ? behaviourTable(records) : el("p", { class: "table-empty muted" }, "No repetitive activity yet.")));
}

// The card on an alert: the true totals behind evidence that may be a sample.
function behaviourCard(alertId) {
  const card = el("div", { class: "card", hidden: true }, el("h2", {}, "Traffic summary"));
  api(`/api/behaviours?alert_id=${alertId}`).then((records) => {
    if (!records.some((b) => b.aggregated)) return;
    card.append(el("p", { class: "muted" }, "The evidence is a sample: these are the full counts."), behaviourTable(records));
    card.hidden = false;
  }).catch(() => {});
  return card;
}

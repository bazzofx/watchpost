// static/app/views/threat-intel.js
// ---------- threat intelligence (see watchpost/threat_intel.py) ----------
// A marker for an event whose source or destination address is on a feed.
const synth = (flag) => (flag ? pill("synthetic", "synthetic") : null);
const threatMark = (label) => (label ? el("span", { class: "pill sev-critical", title: label }, "listed") : null);

// Top of an alert's page: which of its addresses is on a feed, and what the feed says about it. A server that
// has not been restarted sends no threat_matches, so the tags on the evidence stand in, without the address.
function threatBanner(alert) {
  let matches = alert.threat_matches;
  if (!matches) {
    const counts = new Map();
    for (const e of alert.evidence) if (e.threat) counts.set(e.threat, (counts.get(e.threat) ?? 0) + 1);
    matches = [...counts].map(([label, events]) => ({ address: null, label, events }));
  }
  if (!matches.length) return null;
  return el("div", { class: "banner bad threat-banner", role: "note" },
    el("strong", {}, "Threat intelligence match"),
    matches.map((m) => el("div", {},
      m.address ? [el("code", {}, entityLink("src_ip", m.address)), " is listed by "] : "Listed by ",
      `${m.label} (${m.events} evidence event${m.events === 1 ? "" : "s"})`)));
}

function byteSize(n) {
  if (n < 1024) return `${n} B`;
  return n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

// The cards of the Threat Intel tab on the Admin page.
function threatCards(t) {
  const act = (path, body, done) => guarded(async () => { const out = await api(path, { method: "POST", body }); toast(done(out)); admin(); });
  const form = el("form", {},
    el("div", { class: "row" },
      el("label", {}, "Feed name", el("input", { name: "name", required: true, maxlength: 32, pattern: "[a-z0-9_\\-]{1,32}", placeholder: "e.g. my-list", size: 16 })),
      el("label", { style: { flexDirection: "row", alignItems: "center" } }, el("input", { type: "checkbox", name: "synthetic" }), "Synthetic (sample data)")),
    el("label", {}, "Addresses and networks, one per line. A note may follow #", el("textarea", { name: "text", required: true, rows: 4, placeholder: "203.0.113.45 # botnet C2\n198.51.100.0/24" })),
    el("button", { type: "submit" }, "Import (replaces the feed)"));
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    act(`/api/threat-intel/feeds/${encodeURIComponent(f.get("name").trim())}`, { text: f.get("text"), synthetic: f.get("synthetic") === "on" },
      (o) => `${o.indicators} entries listed, ${o.refused} refused${o.events_tagged === null ? "" : `, ${o.events_tagged} stored events tagged`}`);
  });
  // Absent until the server has been restarted after the update.
  const { storage, settings } = t;
  // A feed that never fetched has a time of its failed attempt, which is not a sync.
  const synced = (f) => (f.updated_at && f.indicators ? f.updated_at : null);
  const last = t.feeds.map(synced).filter(Boolean).sort().pop();
  const facts = [
    ["Feeds", t.feeds.length.toLocaleString()],
    ["Addresses and networks", t.indicators.toLocaleString()],
    ["Stored events that match", t.tagged_events.toLocaleString()],
    ["Last sync", last ? fmtTime(last) : "never"],
    ...(storage ? [
      ["Database", el("code", {}, storage.database)],
      ["Saved at", el("code", {}, storage.path ?? "—")],
      ["Tables", el("code", {}, storage.tables.join(", "))],
      ["Intel entries take", byteSize(storage.data_bytes)],
      ["Whole database takes", byteSize(storage.database_bytes)]] : []),
    ...(settings ? [
      ["Fetched every", `${settings.interval_minutes} minutes`],
      ["OTX API key", settings.otx_key_set ? "set" : "not set"],
      ["OTX reaches back", `${settings.otx_days} days`]] : []),
  ];
  const status = (f) => (f.last_error ? el("span", { class: "error" }, f.last_error) : pill("ok", "st-ok"));
  const remove = (f) => (f.updated_at ? el("button", { class: "ghost", onclick: () => { if (confirm(`Remove the feed "${f.name}"? Its tags come off the stored events.`)) act(`/api/threat-intel/feeds/${f.name}/delete`, {}, () => `Feed ${f.name} removed`); } }, "Remove") : "");
  return [
    el("div", { class: "card" }, el("h2", {}, "Threat intelligence"),
      el("p", {}, "Events are tagged as they arrive, an alert whose evidence is tagged is raised one severity level, and the hunt ", el("code", {}, "threat:*"), " finds them all."),
      table(["What", "Value"], facts.map(([name, value]) => ({ cells: [name, value] }))),
      storage ? el("p", { class: "muted" }, "Intel entries take counts the text of the entries. SQLite's indexes and free pages use more.")
        : el("p", { class: "muted" }, "Restart Watchpost to see where the feeds are saved and the space they take.")),
    el("div", { class: "card" }, el("h2", {}, "Intel we are consuming"),
      t.feeds.length ? table(["Feed", "From", "Entries", "Refused", "Size", "Last sync", "Status", ""],
        t.feeds.map((f) => ({ cells: [el("span", {}, f.name, " ", synth(f.synthetic)), f.source === "url" ? "fetched" : "imported",
          { num: f.indicators }, { num: f.refused }, storage ? byteSize(storage.feeds[f.name] ?? 0) : "—",
          synced(f) ? `${fmtTime(f.updated_at)} by ${f.updated_by}` : "never", status(f), remove(f)] })), null, "intel-list")
        : el("p", { class: "muted" }, "No feed yet."),
      t.url_feeds.length ? el("div", { class: "row" }, el("button", { class: "ghost", onclick: () => act("/api/threat-intel/refresh", {}, (o) => o.map((r) => `${r.feed}: ${r.error ?? r.skipped ?? `${r.indicators} entries`}`).join("; ")) }, "Fetch the configured feeds now")) : null),
    el("div", { class: "card" }, el("h2", {}, "Open feeds you can turn on"),
      el("p", { class: "muted" }, "Set SIEM_THREAT_FEEDS to the names you want, separated by commas, and restart. Nothing is fetched until you do, and each feed at most once an hour. Each publisher has its own terms: read them before you rely on a feed."),
      table(["Name", "What it lists", "Terms, as read in November 2026", "On"],
        t.presets.map((p) => ({ cells: [el("code", {}, p.name), p.about, el("span", {}, p.use, " ", el("a", { href: p.terms, target: "_blank", rel: "noopener noreferrer" }, "Publisher's terms")), p.enabled ? pill("on", "st-resolved") : "—"] })), null, "intel-list")),
    el("div", { class: "card" }, el("h2", {}, "Import a list"), form),
  ];
}

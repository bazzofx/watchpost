// static/app/views/threat-intel.js
// ---------- threat intelligence (see watchpost/threat_intel.py) ----------
// A marker for an event whose source or destination address is on a feed.
const synth = (flag) => (flag ? pill("synthetic", "synthetic") : null);
const threatMark = (label) => (label ? el("span", { class: "pill sev-critical", title: label }, "listed") : null);

function threatCard(t) {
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
  return el("div", { class: "card" }, el("h2", {}, "Threat intelligence"),
    el("p", {}, `${t.indicators.toLocaleString()} addresses and networks on ${t.feeds.length} feed(s). ${t.tagged_events.toLocaleString()} stored events touch one. Events are tagged as they arrive, an alert whose evidence is tagged is raised one severity level, and the hunt `, el("code", {}, "threat:*"), " finds them all."),
    t.feeds.length ? table(["Feed", "From", "Entries", "Refused", "Updated", ""],
      t.feeds.map((f) => ({ cells: [el("span", {}, f.name, " ", synth(f.synthetic)), f.source === "url" ? "fetched" : "imported", { num: f.indicators }, { num: f.refused },
        f.last_error ? el("span", { class: "error" }, f.last_error) : `${fmtTime(f.updated_at)} by ${f.updated_by}`,
        f.updated_at ? el("button", { class: "ghost", onclick: () => { if (confirm(`Remove the feed "${f.name}"? Its tags come off the stored events.`)) act(`/api/threat-intel/feeds/${f.name}/delete`, {}, () => `Feed ${f.name} removed`); } }, "Remove") : ""] })))
      : el("p", { class: "muted" }, "No feed yet."),
    t.url_feeds.length ? el("div", { class: "row" }, el("button", { class: "ghost", onclick: () => act("/api/threat-intel/refresh", {}, (o) => o.map((r) => `${r.feed}: ${r.error ?? r.skipped ?? `${r.indicators} entries`}`).join("; ")) }, "Fetch the configured feeds now")) : null,
    el("h3", {}, "Open feeds you can turn on"),
    el("p", { class: "muted" }, "Set SIEM_THREAT_FEEDS to the names you want, separated by commas, and restart. Nothing is fetched until you do, and each feed at most once an hour. Each publisher has its own terms: read them before you rely on a feed."),
    table(["Name", "What it lists", "Terms, as read in November 2026", "On"],
      t.presets.map((p) => ({ cells: [el("code", {}, p.name), p.about, el("span", {}, p.use, " ", el("a", { href: p.terms, target: "_blank", rel: "noopener noreferrer" }, "Publisher's terms")), p.enabled ? pill("on", "st-resolved") : "—"] }))),
    el("h3", {}, "Import a list"),
    form);
}

// static/app/views/retention.js
// ---------- tiered retention (see watchpost/retention.py) ----------
const fmtBytes = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n ?? 0} B`);
const TIER_PILL = { warm: "st-investigating", cold: "sev-info", deleted: "st-open" };

// Admin: the policy, what each tier holds, the editable settings and the capacity guidance.
function retentionCard(r) {
  if (!r.enabled) {
    return el("div", { class: "card" }, el("h2", {}, "Retention"),
      el("p", { class: "muted" }, `Retention is off: all ${r.hot.events.toLocaleString()} events stay in the database and nothing is deleted.`,),
      can("admin") ? el("p", {}, "Use the form below to turn retention on by setting how long events stay in the database.") : null,
      can("admin") ? retentionSettingsForm(r) : null,
      capHint(r));
  }
  const p = r.policy, t = r.tiers, run = r.last_run;
  const act = (path, done) => guarded(async () => { const out = await api(path, { method: "POST", body: {} }); toast(done(out)); admin(); });
  return el("div", { class: "card" }, el("h2", {}, "Retention"),
    el("p", {}, `Events stay in the database for ${p.hot_days_in_force} days after they arrive`,
      p.hot_days_in_force !== p.hot_days ? ` (${p.hot_days} configured; the rules read further back)` : "",
      `, then move to one compressed file per day. The files ${p.warm_days ? `go to cold storage after ${p.warm_days} days` : "stay in warm storage"} and ${p.total_days ? `are deleted after ${p.total_days} days` : "are never deleted"}.`),
    can("admin") ? retentionSettingsForm(r) : null,
    el("p", { class: "muted" }, `Database: ${r.hot.events.toLocaleString()} events. Warm: ${t.warm.archives} file(s), ${t.warm.events.toLocaleString()} events, ${fmtBytes(t.warm.bytes)}. Cold: ${t.cold.archives} file(s), ${t.cold.events.toLocaleString()} events, ${fmtBytes(t.cold.bytes)}. Deleted at the end of retention: ${t.deleted.archives} file(s), ${t.deleted.events.toLocaleString()} events.`),
    el("p", { class: "muted" }, run ? `Last run ${fmtTime(run.finished_at)}: ${run.archived_events} events archived, ${run.moved_to_cold} file(s) to cold, ${run.deleted_archives} deleted, ${run.errors.length} error(s).` : "No run yet."),
    run?.errors.length ? el("ul", { class: "error", role: "alert" }, run.errors.map((e) => el("li", {}, e))) : null,
    el("div", { class: "row" },
      el("button", { onclick: () => act("/api/retention/run", (o) => `Retention ran: ${o.archived_events} events archived, ${o.errors.length} errors`) }, "Run now"),
      el("button", { class: "ghost", onclick: () => act("/api/retention/verify", (o) => (o.problems.length ? `${o.problems.length} archive(s) have a problem` : "Every archive matches its recorded hash")) }, "Verify files")),
    table(["Arrival day", "Tier", "Events", "Size", "Checked", "SHA-256", ""],
      r.archives.map((a) => ({ cells: [a.day, pill(a.tier, TIER_PILL[a.tier] ?? "sev-info"), { num: a.events }, a.tier === "deleted" ? "—" : fmtBytes(a.bytes),
        a.problem ? el("span", { class: "error" }, a.problem) : fmtTime(a.tier === "deleted" ? a.deleted_at : a.verified_at),
        el("code", { title: a.sha256 }, a.sha256.slice(0, 12)),
        a.tier === "cold" ? el("button", { class: "ghost", onclick: () => act(`/api/retention/archives/${a.day}/thaw`, () => `${a.day} is searchable again for a week`) }, "Bring back") : ""] }))),
    capHint(r));
}

// The settings form: hot/warm/total days, saved to /api/retention/settings (admins only).
function retentionSettingsForm(r) {
  const s = r.settings || { retention_hot_days: r.policy?.hot_days ?? 0, retention_warm_days: r.policy?.warm_days ?? 0, retention_total_days: r.policy?.total_days ?? 0 };
  const daysInput = (name, label, help) => el("label", { style: { flexDirection: "column", alignItems: "flex-start" } }, label,
    el("input", { type: "number", name, min: 0, max: 3650, value: s[name] ?? 0, style: { width: "88px" } }),
    el("span", { class: "muted" }, help));
  const form = el("form", { class: "row", onsubmit: (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    guarded(async () => {
      await api("/api/retention/settings", { method: "POST", body: {
        retention_hot_days: Number(f.get("retention_hot_days") || 0),
        retention_warm_days: Number(f.get("retention_warm_days") || 0),
        retention_total_days: Number(f.get("retention_total_days") || 0),
      } });
      toast("Retention settings saved and applied");
      admin();
    });
  } },
    daysInput("retention_hot_days", "Keep searchable (days)", "0 turns retention off"),
    daysInput("retention_warm_days", "Keep warm (days)", "0 = never cold"),
    daysInput("retention_total_days", "Delete after (days)", "0 = never deleted"),
    el("button", { type: "submit" }, "Save"));
  return el("div", { class: "retention-settings" }, el("h3", {}, "Retention settings"),
    form,
    el("p", { class: "muted" }, "Changes apply immediately without a restart. Archived files live in the archive directory (SIEM_ARCHIVE_DIR)."));
}

// Capacity guidance: what this instance handles well for common device counts at 5000 logs/hr each.
function capHint(r) {
  const c = r.capacity;
  if (!c || !c.rows?.length) return null;
  return el("div", { class: "cap-card" },
    el("h3", {}, "Suggested limits"),
    el("p", { class: "muted" }, `Reference ${c.as_of}. Read-heavy queries are cached; ingest is the ceiling. Rated per-device rate ≈ what this host takes without latency spikes.`),
    table(["Devices", "Logs/hr (total)", "Logs/s", "Reads OK", "Ingest OK", "Rated per device/hr", "Rated total/hr"],
      c.rows.map((row) => ({ cells: [
        { num: row.devices },
        { num: row.logs_per_hr },
        { num: row.logs_per_s },
        row.ok_read ? el("span", { class: "sev-info" }, "yes") : el("span", { class: "st-open" }, "no"),
        row.ok_write ? el("span", { class: "sev-info" }, "yes") : el("span", { class: "st-open" }, "no"),
        { num: row.rated_per_device_hr },
        { num: row.rated_capacity_hr },
      ] }))),
    el("p", { class: "muted" }, `Hot table now holds ${c.hot_events?.toLocaleString() ?? 0} events. Ingest "OK" = sustained average within the measured ~${c.write_ok_per_s} logs/s single-process ceiling; reads "OK" = within the cached/queries budget of ~${c.read_ok_per_s} logs/s.`));
}

// Events view: search one archived day. Analysts and admins; archive files are not masked, so viewers only see the note.
function archiveCard(r) {
  const warm = r.archives.filter((a) => a.tier === "warm");
  if (!r.enabled || !r.archives.length) return null;
  const note = el("p", { class: "muted" }, `Events that arrived more than ${r.policy.hot_days_in_force} days ago are in archive files, one per day. ${warm.length} day(s) can be searched here; ${r.tiers.cold.archives} are in cold storage.`);
  if (!can("analyst") || !warm.length) return el("div", { class: "card" }, el("h2", {}, "Archived events"), note);
  const out = el("div", { role: "status" });
  const form = el("form", { class: "row" },
    el("label", {}, "Arrival day", el("select", { name: "day" }, warm.map((a) => el("option", { value: a.day }, `${a.day} (${a.events.toLocaleString()} events)`)))),
    el("label", {}, "User", el("input", { name: "user", size: 10 })),
    el("label", {}, "IP (src or dest)", el("input", { name: "ip", size: 13 })),
    el("label", {}, "Message contains", el("input", { name: "q", size: 14 })),
    el("button", { type: "submit" }, "Search archive"));
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = new FormData(form), q = new URLSearchParams({ limit: "200" });
    for (const k of ["user", "ip", "q"]) if (f.get(k).trim()) q.set(k, f.get(k).trim());
    guarded(async () => {
      const found = await api(`/api/retention/archives/${f.get("day")}/events?${q}`);
      out.replaceChildren(
        el("p", { class: "muted" }, `${found.matched.toLocaleString()} of ${found.scanned.toLocaleString()} archived events match${found.truncated ? `; showing the first ${found.events.length}` : ""}.`),
        table(["Time", "Severity", "Type", "User", "Source IP", "Host", "Source", "Message"],
          found.events.map((e) => ({ cells: [fmtTime(e.ts), sev(e.severity), e.event_type, e.user ?? "—", el("code", {}, e.src_ip ?? "—"), e.host ?? "—", el("span", {}, e.source, " ", synth(e.synthetic)), e.message ?? ""] }))));
    });
  });
  return el("div", { class: "card" }, el("h2", {}, "Archived events"), note, form, out);
}

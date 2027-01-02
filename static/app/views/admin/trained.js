// static/app/views/admin/trained.js
// ---------- Trained Telemetry Pool ----------
// Kept across redraws, so a change does not reset the table the admin was reading.
const trainedFilter = { text: "", category: "" };
const TRAINED_ROWS = 100;
const TRAINED_MODES = [["off", "Off"], ["shadow", "Shadow"], ["on", "On"]];
const TRAINED_MEANS = {
  off: "Nothing is matched or dropped. Your own process exceptions still work.",
  shadow: "Matches are counted and every event is still stored.",
  on: "Matching events are counted and not stored. They cannot be searched or detected later.",
};

function trainedCards(data) {
  const { settings, totals } = data;
  const save = (change, done) => guarded(async () => {
    await api("/api/trained-pool", { method: "POST", body: change });
    toast(done);
    admin();
  });
  const flip = (key, name, on) => ({ [key]: on ? [...settings[key], name] : settings[key].filter((n) => n !== name) });

  const previewOut = el("div", { "aria-live": "polite" });
  const previewButton = el("button", { class: "ghost", onclick: () => guarded(async () => {
    previewButton.disabled = true;
    previewOut.replaceChildren(el("p", { class: "muted" }, "Checking stored events…"));
    try {
      const r = await api("/api/trained-pool/preview");
      const titles = Object.fromEntries(data.categories.map((c) => [c.name, c.title]));
      previewOut.replaceChildren(
        el("p", {}, `${r.matched.toLocaleString()} of ${r.scanned.toLocaleString()} stored process executions would be dropped`
          + (r.scanned ? ` (${(100 * r.matched / r.scanned).toFixed(1)}%).` : ".")
          + (r.scanned >= r.limit ? ` Only the newest ${r.limit.toLocaleString()} were checked.` : "")),
        table(["Server", "Would be dropped"], Object.entries(r.hosts).sort((a, b) => b[1] - a[1])
          .map(([host, n]) => ({ cells: [host, { num: n }] })), null, null, "No stored event matches."),
        table(["Category", "Would be dropped"], Object.entries(r.categories).sort((a, b) => b[1] - a[1])
          .map(([name, n]) => ({ cells: [titles[name] ?? name, { num: n }] })), null, null, "No stored event matches."));
    } finally { previewButton.disabled = false; }
  }) }, "Preview on stored events");

  const overview = el("div", { class: "card" }, el("h2", {}, "Trained Telemetry Pool"),
    el("p", {}, pill(settings.mode, settings.mode === "on" ? "st-ok" : "st-degraded"), " ",
      `Version ${data.version}: ${data.rules.length} reviewed commands shipped with Watchpost. ${TRAINED_MEANS[settings.mode]}`),
    el("p", { class: "muted" }, "A command matches on any server, user or folder. Failed runs, runs from a terminal, programs not owned by root, threat-list matches and anything a detection rule matches are always stored. Someone else running one of these exact commands in the background is dropped too while the pool is on."),
    data.error ? el("p", {}, pill("error", "st-rejected"), ` ${data.error}. The pool holds no rules until this is fixed.`) : null,
    el("div", { class: "row" },
      TRAINED_MODES.map(([mode, label]) => el("button", {
        class: settings.mode === mode ? "" : "ghost", "aria-pressed": String(settings.mode === mode), "aria-label": `Trained pool ${label}`,
        onclick: () => {
          if (settings.mode === mode) return;
          if (mode === "on" && !confirm("Turn the trained pool on? Matching events will not be stored.")) return;
          save({ mode }, `Trained pool: ${label}`);
        } }, settings.mode === mode ? `✓ ${label}` : label)),
      previewButton),
    el("p", {}, `Since counting began: ${totals.would_drop.toLocaleString()} matched in shadow, ${totals.dropped.toLocaleString()} dropped.`),
    previewOut);

  const categories = el("div", { class: "card" }, el("h2", {}, "Categories"),
    table(["Category", "What it holds", "Rules", "Matched in shadow", "Dropped", ""], data.categories.map((c) => ({ cells: [
      c.title, el("span", { class: "muted" }, c.why), { num: c.rules }, { num: c.would_drop }, { num: c.dropped },
      el("button", { class: "ghost", "aria-label": `Turn ${c.title} ${c.on ? "off" : "on"}`,
        onclick: () => save(flip("off_categories", c.name, c.on), `${c.title}: ${c.on ? "off" : "on"}`) }, c.on ? "Turn off" : "Turn on")] }))));

  const titles = Object.fromEntries(data.categories.map((c) => [c.name, c.title]));
  const body = el("div");
  const draw = () => {
    const words = trainedFilter.text.trim().toLowerCase();
    const shown = data.rules.filter((r) => (!trainedFilter.category || r.category === trainedFilter.category)
      && (!words || `${r.id} ${r.exe} ${r.args.join(" ")}`.toLowerCase().includes(words)));
    // Rules that have matched first, so what the pool is doing is on top.
    shown.sort((a, b) => (b.shadow + b.on) - (a.shadow + a.on) || a.id.localeCompare(b.id));
    body.replaceChildren(
      el("p", { class: "muted" }, `${shown.length} rules${shown.length > TRAINED_ROWS ? `, showing the first ${TRAINED_ROWS}; filter to find others` : ""}.`),
      table(["Rule", "Command", "Category", "Shadow", "Dropped", "Last match", ""], shown.slice(0, TRAINED_ROWS).map((r) => ({ cells: [
        el("code", {}, r.id),
        el("code", { title: r.exe }, r.args.join(" ").slice(0, 200)),
        titles[r.category],
        { num: r.shadow },
        { num: r.on },
        r.last ? stamp(r.last) : "—",
        settings.off_categories.includes(r.category) ? el("span", { class: "muted" }, "category off")
          : el("button", { class: "ghost", "aria-label": `Turn rule ${r.id} ${r.enabled ? "off" : "on"}`,
            onclick: () => save(flip("off_rules", r.id, r.enabled), `${r.id}: ${r.enabled ? "off" : "on"}`) }, r.enabled ? "Turn off" : "Turn on")] })),
      null, null, "No rule matches the filter."));
  };
  const search = el("input", { name: "text", type: "search", value: trainedFilter.text, placeholder: "dpkg-query or WP-TTP-0001" });
  search.addEventListener("input", () => { trainedFilter.text = search.value; draw(); });
  const select = el("select", { name: "category" }, el("option", { value: "" }, "All"), data.categories.map((c) => el("option", { value: c.name }, c.title)));
  select.value = trainedFilter.category;
  select.addEventListener("change", () => { trainedFilter.category = select.value; draw(); });
  draw();
  const rules = el("div", { class: "card" }, el("h2", {}, "Rules"),
    el("div", { class: "row" }, el("label", {}, "Filter by command or ID", search), el("label", {}, "Category", select)),
    body);

  return [overview, categories, rules];
}

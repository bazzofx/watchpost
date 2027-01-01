// static/app/views/admin/crs.js
// ---------- OWASP CRS ----------
// Kept across redraws, so a change does not reset the table the admin was reading.
const crsFilter = { text: "", category: "", status: "loaded" };
const CRS_STATUS = { full: "full", "url-only": "URL-only", unsupported: "cannot run" };
const CRS_ROWS = 100;

function crsCards(data) {
  const { settings } = data;
  const save = (change, done) => guarded(async () => {
    await api("/api/crs", { method: "POST", body: change });
    toast(done);
    rules();
  });
  const runs = data.rules.filter((r) => r.status !== "unsupported").length;
  const full = data.rules.filter((r) => r.status === "full").length;

  const paranoia = el("select", { name: "paranoia" }, [1, 2, 3, 4].map((n) => el("option", { value: n }, `${n}${n === 1 ? " (fewest false positives)" : ""}`)));
  paranoia.value = settings.paranoia;
  paranoia.disabled = !can("admin");
  paranoia.addEventListener("change", () => save({ paranoia: Number(paranoia.value) }, `Paranoia level ${paranoia.value}`));

  const scanOut = el("p", { class: "muted" });
  const scanButton = el("button", { class: "ghost", disabled: !settings.enabled, onclick: () => guarded(async () => {
    scanButton.disabled = true;
    scanOut.textContent = "Checking stored requests…";
    try {
      const r = await api("/api/crs/scan", { method: "POST", body: {} });
      scanOut.textContent = `Checked ${r.checked} stored requests, ${r.matched} matched`
        + (r.skipped ? `, ${r.skipped} not checked (time limit; scan again)` : "")
        + (r.detection ? `. ${r.detection.alerts_created} new alerts.` : ".");
    } finally { scanButton.disabled = false; }
  }) }, "Scan stored events");

  const overview = el("div", { class: "card" }, el("h2", {}, "OWASP Core Rule Set"),
    el("p", {}, pill(settings.enabled ? "on" : "off", settings.enabled ? "st-ok" : "st-degraded"), " ",
      `CRS ${data.version}: ${runs} of ${data.rules.length} request detection rules can run here, ${full} of them on everything they inspect. `,
      el("a", { href: data.rules_url, target: "_blank", rel: "noopener noreferrer" }, "Rule source")),
    el("p", { class: "muted" }, "Checks each web request as it is uploaded, on its URL, User-Agent and Referer only. Access logs have no request body, cookies or other headers, so attacks sent there are not seen. A match is an attempt, not proof it worked. These rules are separate from Watchpost's own web rules, which stay on."),
    el("div", { class: "row" },
      !can("admin") ? null : el("button", { class: settings.enabled ? "danger" : "", onclick: () => {
        if (settings.enabled && !confirm("Turn OWASP CRS off? New web requests will not be checked against it.")) return;
        save({ enabled: !settings.enabled }, settings.enabled ? "OWASP CRS off" : "OWASP CRS on");
      } }, settings.enabled ? "Turn off" : "Turn on"),
      el("label", {}, "Paranoia level", paranoia),
      can("admin") ? scanButton : null),
    ...(data.categories.some((c) => c.extra) ? [
      el("ul", { class: "paranoia-list", "aria-label": "Alert rules at this paranoia level" }, data.categories.map((c) =>
        el("li", {}, el("code", {}, c.rule_id), " ", paranoiaExtra(c.extra)))),
      el("p", { class: "muted" }, PARANOIA_NOTE)] : []),
    scanOut,
    data.skipped_24h ? el("p", {}, pill("attention", "st-degraded"), ` ${data.skipped_24h} requests uploaded in the last 24 hours were stored but not checked (time limit or error). Scan stored events to check them.`) : null);

  const off = new Set(settings.off_for);
  const servers = el("div", { class: "card" }, el("h2", {}, "Per server"),
    el("p", { class: "muted" }, "Turn checking off for a server that already runs CRS itself, for example nginx with ModSecurity."),
    table(["Web log source", "Checked", ""], data.servers.map((name) => ({ cells: [
      name,
      off.has(name) ? pill("off", "st-degraded") : pill("on", "st-ok"),
      !can("admin") ? "" : el("button", { class: "ghost", "aria-label": `${off.has(name) ? "Check" : "Stop checking"} ${name}`, onclick: () => {
        const next = off.has(name) ? settings.off_for.filter((n) => n !== name) : [...settings.off_for, name];
        save({ off_for: next }, `${name}: CRS ${off.has(name) ? "on" : "off"}`);
      } }, off.has(name) ? "Check" : "Stop checking")] })), null, null, "No web logs yet."));

  return [overview, servers, crsRulesCard(data)];
}

// Turning one rule off hides activity, so it goes through the same review as other rule changes.
function crsToggle(data, rule) {
  const category = data.categories.find((c) => c.category === rule.category);
  const off = data.rules.filter((r) => r.category === rule.category && !r.enabled).map((r) => r.id);
  const reason = prompt(`${rule.enabled ? "Disabling" : "Enabling"} CRS rule ${rule.id} needs approval (under Changes). Reason:`);
  if (reason === null) return;
  guarded(async () => {
    const disabled_ids = rule.enabled ? [...off, rule.id] : off.filter((id) => id !== rule.id);
    const r = await api(`/api/rules/${category.rule_id}/proposals`, { method: "POST", body: { params: { disabled_ids }, reason } });
    toast(`Proposed as change #${r.id}; an admin must approve it`);
  });
}

function crsRulesCard(data) {
  const labels = Object.fromEntries(data.categories.map((c) => [c.category, c.label]));
  const body = el("div");
  const matchesOut = el("div", { "aria-live": "polite" });
  const showMatches = (rule) => guarded(async () => {
    const events = await api(`/api/crs/matches?crs_id=${rule.id}`);
    matchesOut.replaceChildren(el("h3", {}, `Stored requests matched by ${rule.id}`),
      table(["When", "Source", "Address", "Request", "Status"], events.map((e) => ({ cells: [fmtTime(e.ts), e.source, e.src_ip ?? "",
        el("code", {}, `${e.method ?? ""} ${e.url ?? ""}`.slice(0, 200)), e.status_code ?? ""] })), null, null,
      "No stored evidence. Under a flood only a few requests per minute are kept."));
    matchesOut.scrollIntoView({ block: "nearest" });
  });
  const draw = () => {
    const words = crsFilter.text.trim().toLowerCase();
    const shown = data.rules.filter((r) =>
      (!crsFilter.category || r.category === crsFilter.category)
      && (crsFilter.status === "all" || (crsFilter.status === "loaded" ? r.status !== "unsupported" : r.status === crsFilter.status))
      && (!words || `${r.id} ${r.msg} ${[...r.techniques, ...r.related].map((t) => t.id).join(" ")}`.toLowerCase().includes(words)));
    body.replaceChildren(
      el("p", { class: "muted" }, `${shown.length} rules${shown.length > CRS_ROWS ? `, showing the first ${CRS_ROWS}; filter by ID to find one` : ""}.`),
      table(["CRS ID", "Description", "Category", "Paranoia", "Sees", "ATT&CK", "Matches", "Rule"], shown.slice(0, CRS_ROWS).map((r) => ({ cells: [
        el("code", {}, r.id),
        r.msg,
        labels[r.category],
        { num: r.paranoia },
        el("span", { title: r.reason || null }, CRS_STATUS[r.status], r.status === "unsupported" ? el("small", { class: "muted" }, ` (${r.reason})`) : null),
        r.techniques.length
          ? el("span", { title: `${r.confidence} confidence: ${r.rationale}` }, r.techniques.map(technique), ` ${r.confidence}`)
          : el("span", { class: "muted", title: r.rationale }, "none"),
        r.related.length ? el("div", { class: "muted", title: "Looser links shown on the Coverage tab; not put on alerts" },
          "also ", r.related.map(technique)) : null,
        r.matches ? el("button", { class: "ghost", "aria-label": `Show requests matched by ${r.id}`, onclick: () => showMatches(r) }, String(r.matches)) : { num: 0 },
        r.status === "unsupported" ? "—" : data.settings.enabled && can("analyst")
          ? el("button", { class: "ghost", "aria-label": `${r.enabled ? "Disable" : "Enable"} rule ${r.id}`, onclick: () => crsToggle(data, r) }, r.enabled ? "on" : "off")
          : (r.enabled ? "on" : "off")] })), null, null, "No rule matches the filter."));
  };
  const select = (name, label, options) => {
    const node = el("select", { name }, options.map(([value, text]) => el("option", { value }, text)));
    node.value = crsFilter[name];
    node.addEventListener("change", () => { crsFilter[name] = node.value; draw(); });
    return el("label", {}, label, node);
  };
  const search = el("input", { name: "text", type: "search", value: crsFilter.text, placeholder: "942100 or injection" });
  search.addEventListener("input", () => { crsFilter.text = search.value; draw(); });
  draw();
  return el("div", { class: "card" }, el("h2", {}, "Rules"),
    el("div", { class: "row" },
      el("label", {}, "Filter by ID or text", search),
      select("category", "Category", [["", "All"], ...data.categories.map((c) => [c.category, c.label])]),
      select("status", "Sees", [["loaded", "Can run"], ["full", "Full"], ["url-only", "URL-only"], ["unsupported", "Cannot run"], ["all", "All"]])),
    body, matchesOut);
}

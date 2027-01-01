// static/app/views/admin/assets.js
// ---------- asset inventory ----------
function assetsCard(inv) {
  const pending = inv.pending || [];
  const proposed = (c) => el("div", { class: "pending-note st-pending" }, `Proposed: ${assetChangeText(c)} (pending review, `, el("a", { href: "#rules" }, `change #${c.id}`), ")");
  // A delete always needs approval: it is proposed with a reason, never applied from here.
  const remove = (a) => {
    const reason = prompt(`Deleting "${a.name}" needs approval (under Detection rules). Reason for the change request:`);
    if (reason === null) return;
    guarded(async () => {
      const r = await api(`/api/assets/${a.id}/proposals`, { method: "POST", body: { delete: true, reason } });
      toast(`Delete proposed as change #${r.id}; an admin must approve it`);
      admin();
    });
  };
  return el("div", { class: "card" }, el("h2", {}, "Asset inventory"),
    el("p", { class: "muted" }, "Give systems a weight of importance and tag the ones that process sensitive data. Alerts whose evidence touches a ",
      el("strong", {}, "high"), " asset gain one severity level, a ", el("strong", {}, "critical"), " asset two, and any sensitive-data tag one more (capped at two, never past critical). The rule's own severity stays visible on the alert. Changing the inventory re-weighs open alerts at once."),
    el("p", { class: "muted" }, "Edits that could lower alert severity (lower criticality, remove a tag or address, rename, delete, or claim another asset's address) are proposals until an ",
      el("strong", {}, "admin"), " approves them under Detection rules. Everything else applies at once. Both are audited."),
    el("div", { class: "row" }, el("button", { onclick: () => assetDialog(inv) }, "Add asset")),
    pending.filter((c) => c.kind === "asset_add").map(proposed),
    table(["Asset", "Kind", "Criticality", "Sensitive data", "Addresses", "Owner", "Updated", ""], inv.assets.map((a) => ({ cells: [
      el("span", {}, el("strong", {}, a.name), a.description ? el("div", { class: "muted" }, a.synthetic ? a.description.replace(/ \(synthetic\)$/, "") : a.description) : null,
        pending.filter((c) => c.kind !== "asset_add" && c.target === String(a.id)).map(proposed)),
      a.kind, pill(a.criticality, `crit-${a.criticality}`),
      a.data_tags.length ? el("span", { class: "row" }, a.data_tags.map((t) => el("span", { class: "pill tag", title: inv.data_tags[t] || t }, t))) : el("span", { class: "muted" }, "—"),
      a.addresses.length ? el("code", {}, a.addresses.join(", ")) : "—", a.owner ?? "—", `${fmtTime(a.updated_at)} by ${a.updated_by}`,
      el("span", { class: "row" }, el("button", { class: "ghost", onclick: () => assetDialog(inv, a) }, "Edit"), el("button", { class: "danger", onclick: () => remove(a) }, "Delete"))] }))));
}

function assetDialog(inv, asset = null) {
  const opt = (values, current) => values.map((v) => el("option", { value: v, selected: v === current }, v));
  const tags = Object.entries(inv.data_tags).map(([t, help]) => el("label", { class: "check", title: help },
    el("input", { type: "checkbox", name: "data_tags", value: t, checked: asset?.data_tags.includes(t) || null }), ` ${t}`));
  const form = el("form", {},
    el("h2", {}, asset ? `Edit asset: ${asset.name}` : "Add asset"),
    el("label", {}, "Host name (matches the event host field)", el("input", { name: "name", required: true, maxlength: 128, pattern: "[A-Za-z0-9_.:\\-]+", value: asset?.name ?? "", placeholder: "e.g. db01" })),
    el("div", { class: "row" },
      el("label", {}, "Kind", el("select", { name: "kind" }, opt(inv.kinds, asset?.kind ?? "server"))),
      el("label", {}, "Criticality (weight of importance)", el("select", { name: "criticality" }, opt(inv.criticalities, asset?.criticality ?? "medium")))),
    el("fieldset", {}, el("legend", {}, "Processes sensitive data"), el("div", { class: "row" }, tags)),
    el("label", {}, "IP addresses (optional, comma-separated; match src/dest IP)", el("input", { name: "addresses", value: asset?.addresses.join(", ") ?? "", placeholder: "10.0.0.10, 10.0.0.11" })),
    el("label", {}, "Owner (optional)", el("input", { name: "owner", maxlength: 128, value: asset?.owner ?? "" })),
    el("label", {}, "Description (optional)", el("input", { name: "description", maxlength: 500, value: asset?.description ?? "" })),
    el("p", { class: "error", role: "alert", id: "asset-error" }),
    el("div", { id: "asset-review" }),
    el("div", { class: "row" }, el("button", { type: "submit" }, asset ? "Save" : "Add"), el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  // The server refuses an edit that could lower alert severity (409, review_required) and names the
  // proposal route; the same body plus a reason becomes a change request for an admin.
  const offerReview = (data, body) => {
    const reason = el("textarea", { name: "reason", maxlength: 2000 });
    $("#asset-error").textContent = "";
    $("#asset-review").replaceChildren(el("div", { class: "explain" },
      el("p", {}, el("strong", {}, "An admin must approve this edit: "), `it ${data.reasons.join("; ")}.`),
      el("label", {}, "Reason for the change request", reason),
      el("button", { type: "button", onclick: async () => {
        try {
          const r = await api(data.proposal_route, { method: "POST", body: { ...body, reason: reason.value } });
          $("#modal").close();
          toast(`Proposed as change #${r.id}; pending review`);
          admin();
        } catch (e) { $("#asset-error").textContent = e.message; }
      } }, "Propose for review")));
  };
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    const body = { name: f.get("name"), kind: f.get("kind"), criticality: f.get("criticality"), data_tags: f.getAll("data_tags"),
      addresses: f.get("addresses"), owner: f.get("owner"), description: f.get("description"), synthetic: asset?.synthetic ? true : false };
    try {
      const r = await api(asset ? `/api/assets/${asset.id}` : "/api/assets", { method: "POST", body });
      $("#modal").close();
      toast(`Asset saved; ${r.alerts_rescored} open alert(s) changed severity`);
      admin();
    } catch (e) {
      if (e.status === 409 && e.data?.review_required) offerReview(e.data, body);
      else $("#asset-error").textContent = e.message;
    }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

function storyCard() {
  const out = el("div", { class: "story-status muted" }, "Loading…");
  const speed = el("select", { "aria-label": "Storyline speed" }, ...[["1", "Real time (2 min)"], ["2", "2x (1 min)"], ["10", "10x (12 s)"], ["100", "Instant"]].map(([v, t]) => el("option", { value: v }, t)));
  let timer = null;
  const render = (s) => {
    const stage = s.running ? `stage: ${s.stage} · ${Math.round((s.progress || 0) * 100)}%` : s.finished_at ? `last run finished ${fmtTime(s.finished_at)}` : "idle";
    out.replaceChildren(el("div", {}, `${s.running ? "Running" : "Idle"} — ${stage}`),
      el("div", { class: "muted" }, `${s.events_sent ?? 0} events sent, ${s.alerts_created ?? 0} alerts raised${s.error ? ` · error: ${s.error}` : ""}`));
    if (s.running && !timer) timer = setInterval(poll, 2000);
    if (!s.running && timer) { clearInterval(timer); timer = null; refreshBanner(); }
  };
  const poll = () => api("/api/storyline/status").then(render).catch(() => {});
  poll();
  return el("div", { class: "card synthetic-card" },
    el("div", { class: "row pb-head" }, el("h2", {}, "Attack storyline"), el("span", { class: "pb-synthetic" }, "Synthetic data")),
    el("p", { class: "muted" }, "Replays a made-up intrusion: recon, credential attack, foothold, escalation, lateral movement and exfiltration. It writes synthetic events and alerts into this instance. To replay what really happened, use Play back on the dashboard or an endpoint."),
    el("div", { class: "row" }, speed,
      el("button", { type: "button", class: "synthetic-go", onclick: () => guarded(async () => { render(await api("/api/storyline/start", { method: "POST", body: { speed: Number(speed.value) } })); }) }, "▶ Replay synthetic data"),
      el("button", { class: "danger", onclick: () => guarded(async () => { render(await api("/api/storyline/stop", { method: "POST" })); }) }, "Stop"),
      el("a", { href: "#dashboard" }, "Watch on the dashboard")),
    out);
}

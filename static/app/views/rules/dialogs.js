// static/app/views/rules/dialogs.js
function exceptionDialog(rule) {
  const form = el("form", {},
    el("h2", {}, `Propose exception: ${rule.id}`),
    el("p", { class: "muted" }, "Findings of this rule with exactly this group key are skipped until the exception expires. Copy the group key from an alert of this rule. Use it for known, authorized activity such as the internal scanner 10.0.50.5. For data_exfil_volume the principal is not skipped: the exception makes the rule compare it with its own history, so it still alerts on a burst several times its normal."),
    el("label", {}, "Group key", el("input", { name: "group_key", class: "mono", required: true, maxlength: 256 })),
    el("label", {}, "Expires after (days, 1–90)", el("input", { name: "days", type: "number", min: 1, max: 90, value: 30, required: true })),
    el("label", {}, "Reason (required)", el("textarea", { name: "reason", required: true, minlength: 5, maxlength: 2000 })),
    el("p", { class: "error", role: "alert", id: "exception-error" }),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Submit for review"), el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    try {
      await api(`/api/rules/${rule.id}/suppressions`, { method: "POST", body: { group_key: f.get("group_key").trim(), days: Number(f.get("days")), reason: f.get("reason") } });
      $("#modal").close(); toast("Exception submitted; an admin must approve it"); rules();
    } catch (e) { $("#exception-error").textContent = e.message; }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

function datetimeLocalValue(value) {
  const d = new Date(value);
  d.setMinutes(d.getMinutes() - d.getTimezoneOffset());
  return d.toISOString().slice(0, 16);
}

function suppressionWindowDialog(rule) {
  const form = el("form", {},
    el("h2", {}, `Schedule rule suppression: ${rule.id}`),
    el("p", { class: "muted" }, "Every finding from this rule is suppressed during the approved interval (maximum 30 days). The reviewer must explicitly acknowledge the labeled detections the window will miss."),
    el("label", {}, "Starts", el("input", { name: "starts_at", type: "datetime-local", value: datetimeLocalValue(Date.now()), required: true })),
    el("label", {}, "Expires", el("input", { name: "expires_at", type: "datetime-local", value: datetimeLocalValue(Date.now() + 2 * 60 * 60 * 1000), required: true })),
    el("label", {}, "Reason (required)", el("textarea", { name: "reason", required: true, minlength: 5, maxlength: 2000 })),
    el("p", { class: "error", role: "alert", id: "suppression-window-error" }),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Submit for review"), el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    try {
      await api(`/api/rules/${rule.id}/suppression-windows`, { method: "POST", body: {
        starts_at: new Date(f.get("starts_at")).toISOString(),
        expires_at: new Date(f.get("expires_at")).toISOString(),
        reason: f.get("reason"),
      } });
      $("#modal").close(); toast("Suppression window submitted; an admin must approve it"); rules();
    } catch (e) { $("#suppression-window-error").textContent = e.message; }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

function settingDialog(s, redraw) {
  const form = el("form", {},
    el("h2", {}, `Propose: ${s.key}`), el("p", { class: "muted" }, s.description),
    el("label", {}, `New value (${s.min}–${s.max})`, el("input", { name: "value", type: "number", min: s.min, max: s.max, value: s.value, required: true })),
    el("label", {}, "Reason", el("textarea", { name: "reason", required: true, minlength: 5 })),
    el("p", { class: "error", role: "alert", id: "setting-error" }),
    el("div", { class: "row" }, el("button", { type: "submit" }, "Submit for review"), el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    try {
      await api(`/api/settings/${s.key}/proposals`, { method: "POST", body: { value: Number(f.get("value")), reason: f.get("reason") } });
      $("#modal").close(); toast("Proposal submitted; an admin must approve it"); redraw();
    } catch (e) { $("#setting-error").textContent = e.message; }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

async function historyDialog(rule) {
  const h = await api(`/api/rules/${rule.id}/history`);
  $("#modal-body").replaceChildren(el("h2", {}, `History: ${rule.id}`),
    table(["Version", "When", "Proposed by", "Approved by", "Enabled", "Params", "Note"], h.map((x) => ({ cells: [
      `v${x.version}`, fmtTime(x.changed_at), x.changed_by, x.approved_by ?? "—", x.enabled ? "yes" : "no", el("pre", {}, JSON.stringify(x.params)), x.note ?? ""] }))),
    el("p", {}, el("button", { onclick: () => $("#modal").close() }, "Close")));
  openModal();
}

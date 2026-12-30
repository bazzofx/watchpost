// static/app/views/admin/account.js
// ---------- account security ----------
// Sessions are addressed by a non-secret id; the API never returns a session token or its hash.
function sessionsTable(rows, base, redraw, showUser = false) {
  const revoke = (r) => confirm(r.current ? "Revoke this session? You will be signed out." : `Revoke the session started ${fmtTime(r.created_at)}?`) && guarded(async () => {
    await api(`${base}/${r.id}/revoke`, { method: "POST" });
    if (r.current) return showLogin();
    toast("Session revoked");
    redraw();
  });
  const dates = [["Started", "created_at"], ["Last seen", "last_seen_at"], ["Expires", "expires_at"]];
  return table([...(showUser ? ["User"] : []), ...dates.map(([label]) => label), el("span", { class: "sr-only" }, "Actions")],
    rows.map((r) => ({ cls: r.current ? "is-current" : "", cells: [
      ...(showUser ? [r.username] : []),
      ...dates.map(([label, key]) => el("span", { class: "session-date" },
        el("span", { class: "session-label", "aria-hidden": "true" }, label), stamp(r[key]))),
      el("span", { class: "session-actions" }, r.current ? pill("this browser", "st-ok") : null,
        can("analyst") ? el("button", { class: "danger", "aria-label": `Revoke session started ${fmtTime(r.created_at)}${showUser ? ` for ${r.username}` : ""}`, onclick: () => revoke(r) }, "Revoke") : null)] })),
    null, showUser ? "sessions sessions-users" : "sessions");
}

async function account() {
  if (viewerRedirect()) return;
  const result = await readView("account", () => Promise.all([api("/api/auth/mfa/status"), api("/api/auth/sessions")]));
  if (!result) return;
  const [mfa, sessions] = result;
  const out = el("div");
  const codeForm = (label, action, onDone) => {
    const code = el("input", { name: "code", inputmode: "numeric", autocomplete: "one-time-code", pattern: "[0-9]{6}", maxlength: 6, required: true });
    const form = el("form", { class: "row" }, el("label", {}, "Authentication code", code), el("button", { type: "submit" }, label));
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      guarded(async () => { await api(action, { method: "POST", body: { code: code.value.trim() } }); onDone(); });
    });
    return form;
  };
  let twoFactor;
  if (!mfa.available) {
    twoFactor = el("p", { class: "muted" }, "This read-only account signs in with a password only.");
  } else if (mfa.enabled) {
    twoFactor = el("div", {}, el("p", {}, pill("on", "st-ok"), " Sign-in asks for a code from your authenticator app after the password."),
      el("p", { class: "muted" }, "To turn it off, enter a current code."),
      codeForm("Turn off two-factor", "/api/auth/mfa/disable", () => { toast("Two-factor sign-in is off"); account(); }));
  } else {
    const start = el("button", { onclick: () => guarded(async () => {
      const r = await api("/api/auth/mfa/enroll", { method: "POST" });
      out.replaceChildren(el("div", { class: "explain" },
        el("p", {}, "Enter this in your authenticator app (time-based, 6 digits, 30 seconds), then confirm with the code it shows. It is not active until you confirm."),
        el("p", {}, el("strong", {}, "Secret: "), el("code", {}, r.secret)),
        el("p", {}, el("strong", {}, "Setup URI: "), el("code", { style: { wordBreak: "break-all" } }, r.otpauth_uri)),
        codeForm("Confirm and turn on", "/api/auth/mfa/confirm", () => { toast("Two-factor sign-in is on"); account(); })));
    }) }, mfa.pending ? "Start over with a new secret" : "Set up two-factor sign-in");
    twoFactor = el("div", {}, el("p", {}, pill("off", "st-degraded"), " Add a code from an authenticator app to your sign-in."),
      mfa.pending ? el("p", { class: "muted" }, "A setup was started but not confirmed; it is not active.") : null, start, out);
  }
  const passOut = el("div");
  const passForm = el("form", { class: "row" },
    el("label", {}, "Current password", el("input", { name: "current", type: "password", required: true, autocomplete: "current-password" })),
    el("label", {}, "New password", el("input", { name: "next", type: "password", required: true, minlength: 12, maxlength: 256, autocomplete: "new-password" })),
    el("button", { type: "submit" }, "Change password"));
  passForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = new FormData(passForm);
    guarded(async () => {
      await api("/api/auth/password", { method: "POST", body: { current_password: f.get("current"), new_password: f.get("next") } });
      passForm.reset();
      passOut.replaceChildren(el("p", { class: "muted" }, pill("changed", "st-ok"), " Password updated. Your other sessions were signed out."));
    });
  });
  render(
    el("h1", {}, "Account security"),
    el("div", { class: "card" }, el("h2", {}, "Two-factor sign-in"), twoFactor,
      mfa.available ? el("p", { class: "muted" }, "There are no recovery codes: if you lose the app, an admin can reset your two-factor.") : null),
    el("div", { class: "card" }, el("h2", {}, "Change password"),
      el("p", { class: "muted" }, "Old sessions, except this browser, are signed out when you change it."),
      passForm, passOut),
    el("div", { class: "card" }, el("h2", {}, "Your sessions"), sessionsTable(sessions, "/api/auth/sessions", account)),
  );
}

// Result of GET /api/audit/verify: each entry's hash covers its contents and the hash of the entry before it.
function chainBadge(c) {
  const start = c.chain_started ? `entry #${c.chain_started.id} (${fmtTime(c.chain_started.created_at)})` : "";
  const badge = c.status === "verified"
    ? pill(`Chain verified from ${start}: ${c.entries} entries, head ${c.head.hash.slice(0, 12)}`, "st-ok")
    : c.status === "partial"
      // Rows older than the chain start were never hashed: intact is not the same as verified.
      ? pill(`Chain intact from ${start}, but ${c.legacy.entries} earlier entries are not verified`, "st-degraded")
      : pill(`Chain broken at entry #${c.first_break.id ?? "?"}: ${c.first_break.reason.replaceAll("_", " ")}`, "st-failing");
  const legacy = c.status === "broken" && c.legacy?.entries
    ? el("span", {}, " ", pill(`${c.legacy.entries} earlier entries predate the chain and are not verified`, "st-degraded"))
    : null;
  return el("p", {}, badge, legacy, " ",
    el("span", { class: "muted" }, c.status === "broken"
      ? `${c.first_break.detail}. The log was changed outside the application, or the server runs with another SIEM_AUDIT_KEY.`
      : `Edits and deletions after the chain start are detected. Record the head hash and chain start elsewhere to also catch removal of the newest entries, or a chain that restarts.${c.keyed ? "" : " Unkeyed (no SIEM_AUDIT_KEY): anyone who can write the database could recompute the chain."}`));
}

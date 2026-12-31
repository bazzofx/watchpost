// static/app/shell/auth.js
// ---------- auth ----------
function showLogin() {
  closeRuleDrawer(true);
  Dash.unmount();
  graphModule?.unmount();
  viewRevision++;
  state.focusSearch = false;
  state.user = null; state.csrf = null; detailTrail.length = 0;
  document.title = consoleTitle(false);
  Live.stop();
  document.body.classList.remove("authed");
  mfaStep(null);
  $("#rail").hidden = true; $("#strip").hidden = true; $("#who").hidden = true;
  setTabbar(false);
  consoleOn = false;
  render();
  showLanding();
}

// Signed out on a server with SIEM_PUBLIC_DEMO=1, a visitor lands straight inside the read-only console:
// POST /api/auth/demo opens a password-free viewer session and the dashboard appears. Any other server
// answers 404 and we show the ordinary sign-in card instead; that answer is remembered in landingOff.
// "#signin" is the sign-in card's own history entry, so Back returns to the live console.
let landingOff = false, consoleOn = false, demoEntry = null;
async function signInCard() {
  document.documentElement.classList.remove("wp-deciding");
  const back = $("#landing-back");
  back.hidden = true;
  $("#login-view").hidden = false;
  Motion.intro($("#login-view"));
  if (landingOff) return;
  // A direct #signin visit or a password-session reload has never tried demo entry.
  try {
    const res = await fetch("/api/auth/demo", { credentials: "same-origin" });
    back.hidden = !(res.ok && (await res.json()).available === true);
  } catch { /* The password form also works when availability cannot be checked. */ }
}
// The signed-out front door. A demo viewer already holding a session just gets the console; a fresh
// visitor is signed in as the read-only viewer and dropped on the dashboard. "#signin" keeps the card.
function showLanding() {
  $("#login-view").hidden = true;
  if (landingOff || (!state.user && location.hash === "#signin")) return signInCard();
  if (state.user) {
    document.documentElement.classList.remove("wp-deciding");
    if (!consoleOn || !location.hash || location.hash === "#live" || location.hash === "#signin") {
      history.replaceState(null, "", "#dashboard");
    }
    return route();
  }
  enterDemo();
}
function enterDemo() {
  if (!demoEntry) demoEntry = autoEnterDemo().finally(() => { demoEntry = null; });
}
async function autoEnterDemo() {
  try {
    const res = await fetch("/api/auth/demo", { method: "POST", credentials: "same-origin",
      headers: { Accept: "application/json", "Content-Type": "application/json" }, body: "{}" });
    document.documentElement.classList.remove("wp-deciding");
    if (res.status === 404) { landingOff = true; return signInCard(); }  // this server has no public demo
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { landingOff = true; return signInCard(); }  // busy or rate-limited: offer the sign-in card
    if (!location.hash || location.hash === "#live" || location.hash === "#signin") history.replaceState(null, "", "#dashboard");
    onLogin(data);
  } catch {
    document.documentElement.classList.remove("wp-deciding");
    landingOff = true;
    signInCard();
  }
}
function showConsole() {
  if (consoleOn) return;
  consoleOn = true;
  document.documentElement.classList.remove("wp-deciding");
  document.body.classList.add("authed");
  $("#rail").hidden = false; $("#strip").hidden = false; $("#who").hidden = false;
  setTabbar(true);
  refreshBanner();
  AgentStrip.refresh();
  Live.start();
}
function homeLinks() {
  for (const a of document.querySelectorAll(".brand-home")) a.href = "#dashboard";
}
// Signed out, the hash only picks between the live console (auto-entered) and the sign-in card.
function signedOutRoute() {
  if (landingOff) return;
  mfaStep(null);
  if (location.hash === "#signin") signInCard(); else showLanding();
}

async function boot() {
  const strip = $("#strip");
  if (window.ResizeObserver) {
    new ResizeObserver(() => {
      if (strip.offsetHeight) document.body.style.setProperty("--strip-height", `${strip.offsetHeight}px`);
    }).observe(strip);
  }
  $("#login-view").hidden = true;
  $("#login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    $("#login-error").textContent = "";
    try {
      const data = await api("/api/auth/login", { method: "POST", body: { username: f.get("username"), password: f.get("password") } });
      ev.target.reset();
      if (data.mfa_required) mfaStep(data.mfa_token); else onLogin(data);
    } catch (e) { $("#login-error").textContent = e.message; }
  });
  $("#landing-back").addEventListener("click", () => {
    mfaStep(null);
    $("#login-view").hidden = true;
    enterDemo();
  });
  $("#logout").addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST" }).catch(() => {});
    history.replaceState({ wp: "signin" }, "", "#signin");  // sign-out lands on the operator sign-in card
    showLogin();
  });
  document.querySelectorAll("#nav button").forEach((b) => b.addEventListener("click", () => {
    const menuOpen = $("#rail").classList.contains("menu-open");
    go(b.dataset.view);
    if (menuOpen) { setMenu(false); (phone.matches ? $("#tab-more") : $("#nav-toggle")).focus(); }  // the button just clicked is about to be hidden
  }));
  $("#nav-toggle").addEventListener("click", () => setMenu($("#nav-toggle").getAttribute("aria-expanded") !== "true"));
  $("#kbd-help").addEventListener("click", shortcutHelp);
  buildTabbar();
  $("#modal").addEventListener("close", () => {
    // Back to the trigger; if a re-render removed it, to <main>, so focus never stays in the closed dialog.
    const back = modalReturn && modalReturn.isConnected && modalReturn !== document.body ? modalReturn : $("#main");
    modalReturn = null;
    back.focus({ preventScroll: true });
  });
  document.addEventListener("keydown", onShortcut);
  window.addEventListener("hashchange", () => {
    if (!state.user) return signedOutRoute();
    const target = document.getElementById(location.hash.slice(1));
    if (target) target.scrollIntoView(); else route();
  });
  try { onLogin(await api("/api/auth/me")); } catch { showLogin(); }
  const form = $("#login-form");
  if (form.dataset.pendingSubmit) {
    delete form.dataset.pendingSubmit;
    if (!state.user) form.requestSubmit();
  }
}

// Second sign-in step for an account with an authenticator app enrolled. The token from the password step is
// short-lived and kept only in this closure; null removes the step and shows the password form again.
function mfaStep(mfaToken) {
  $("#mfa-form")?.remove();
  $("#login-form").hidden = Boolean(mfaToken);
  if (!mfaToken) return;
  const error = el("p", { class: "error", role: "alert" });
  const code = el("input", { id: "mfa-code", name: "code", inputmode: "numeric", autocomplete: "one-time-code", pattern: "[0-9]{6}", maxlength: 6, required: true });
  const form = el("form", { id: "mfa-form" },
    el("p", {}, "Enter the 6-digit code from your authenticator app."),
    el("label", {}, "Authentication code", code),
    el("button", { type: "submit" }, "Verify"),
    el("button", { type: "button", class: "ghost", onclick: () => mfaStep(null) }, "Back"),
    error);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    error.textContent = "";
    try {
      const data = await api("/api/auth/mfa", { method: "POST", body: { mfa_token: mfaToken, code: code.value.trim() } });
      mfaStep(null);
      onLogin(data);
    } catch (e) {
      error.textContent = e.message;
      code.value = "";
      // An expired or locked step cannot be retried: back to the password.
      if (e.status === 429 || /expired/.test(e.message)) { mfaStep(null); $("#login-error").textContent = e.message; }
    }
  });
  $("#login-form").after(form);
  code.focus();
}

function onLogin(data) {
  state.user = data.user; state.csrf = data.csrf_token;
  state.demoSession = data.demo_session === true;
  $("#login-view").hidden = true;
  const { username, role } = data.user;
  const name = role === "viewer" && username === "viewer" ? "Viewer" : username;
  $("#who-name").textContent = `${name} · ${role === "viewer" ? "read-only" : role}`;
  $("#masked-pill")?.remove();
  if (data.masked) $("#who-name").after(el("span", { class: "pill tag", id: "masked-pill", title: "Masked view: usernames and internal IP addresses are shown as consistent pseudonyms (user-…, internal-…). Public IPs are not masked. Filters and pivots on a pseudonym still work." }, "Masked view"));
  document.querySelectorAll("#nav [data-role]").forEach((b) => { b.hidden = !can(b.dataset.role); });
  $('#nav [data-view="account"]').hidden = state.demoSession;
  homeLinks();
  route();  // shows the console (the demo viewer lands on the dashboard like any other user)
}

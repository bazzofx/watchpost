// static/app/views/admin/admin.js
// ---------- admin ----------
// Most actions on the page redraw it, so the open tab is kept here.
let adminTab = "tokens";

// Admin user management: add an account with one of the existing roles, and set any account's password.
function setPasswordDialog(user, redraw) {
  const password = el("input", { name: "new_password", type: "password", required: true, minlength: 12, maxlength: 256, autocomplete: "new-password" });
  const form = el("form", { class: "row" }, el("label", {}, `New password for ${user.username}`, password), el("button", { type: "submit" }, "Set password"));
  const body = $("#modal-body");
  body.replaceChildren(el("h2", {}, "Change password"),
    el("p", { class: "muted" }, "At least 12 characters. Setting the password signs that account out of every active session."),
    form);
  openModal();
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    guarded(async () => {
      await api(`/api/users/${encodeURIComponent(user.username)}/password`, { method: "POST", body: { new_password: password.value } });
      $("#modal").close();
      toast(`Password changed for ${user.username}`);
      redraw();
    });
  });
  password.focus();
}

function usersCard(users, redraw) {
  const me = state.user?.username;
  const addOut = el("div");
  const addForm = el("form", { class: "row" },
    el("label", {}, "Username", el("input", { name: "username", required: true, minlength: 3, maxlength: 32, pattern: "[A-Za-z0-9_]+", autocomplete: "off", placeholder: "letters, digits, underscores" })),
    el("label", {}, "Role", el("select", { name: "role" },
      el("option", { value: "analyst" }, "Analyst"), el("option", { value: "viewer" }, "Viewer"), el("option", { value: "admin" }, "Admin"))),
    el("label", {}, "Password", el("input", { name: "password", type: "password", required: true, minlength: 12, maxlength: 256, autocomplete: "new-password" })),
    el("button", { type: "submit" }, "Create user"));
  addForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = new FormData(addForm);
    guarded(async () => {
      await api("/api/users", { method: "POST", body: { username: f.get("username").trim(), role: f.get("role"), password: f.get("password") } });
      toast(`User ${f.get("username").trim()} created`);
      addForm.reset();
      redraw();
    });
  });
  const rows = users.map((u) => ({ cells: [
    u.username,
    el("span", {}, u.role),
    u.disabled ? pill("disabled", "st-rejected") : pill("active", "st-ok"),
    u.created_at ? stamp(u.created_at) : "—",
    u.username === me ? el("span", { class: "muted" }, "your account")
      : el("button", { class: "ghost", onclick: () => confirm(`Set a new password for "${u.username}"? This signs that account out everywhere.`) && setPasswordDialog(u, redraw) }, "Change password")] }));
  return el("div", { class: "card" }, el("h2", {}, "Users"),
    el("p", { class: "muted" }, "Add an account with one of the existing roles (viewer, analyst, admin). Setting a password signs that account out of every session."),
    addForm,
    table(["Username", "Role", "Status", "Created", ""], rows));
}

async function admin() {
  if (viewerRedirect()) return;
  if (!can("admin")) return render(el("p", {}, "Admins only."), el("p", {}, el("a", { href: "#dashboard" }, "← Dashboard")));
  const result = await readView("admin", () => Promise.all([api("/api/tokens"), api("/api/audit"), api("/api/assets"), api("/api/audit/verify"), api("/api/sessions"), api("/api/retention"), api("/api/threat-intel"), api("/api/users"), api("/api/settings"),
    ...["/api/agents", "/api/live-feed/settings", "/api/theme/settings", "/api/trained-pool"].map((path) =>
      api(path).catch((e) => { if (e.status === 404) return null; throw e; }))]));  // 404: the server was not restarted after an update
  if (!result) return;
  const [tokens, audit, inventory, chain, sessions, kept, intel, users, settings, agents, feed, theme, trained] = result;
  const tokenOut = el("div");
  const tokenExpired = (t) => Boolean(t.expires_at) && new Date(t.expires_at) <= new Date();
  const tokenForm = el("form", { class: "row token-form" },
    el("label", {}, "Token name", el("input", { name: "name", required: true, maxlength: 64, placeholder: "e.g. web01-forwarder" })),
    el("label", {}, "Role", el("select", { name: "role" },
      el("option", { value: "analyst" }, "Analyst"), el("option", { value: "viewer" }, "Viewer"))),
    el("fieldset", { class: "token-caps" }, el("legend", {}, "Capabilities"),
      el("div", {}, ["read", "ingest", "triage", "agent"].map((name) => el("label", {}, el("input", { type: "checkbox", name: "capability", value: name, checked: name === "ingest" }), ` ${name}`)))),
    el("label", {}, "Expires after (days, optional)", el("input", { name: "expires", type: "number", min: 1, max: 365 })),
    el("button", { type: "submit" }, "Create token"));
  tokenForm.elements.role.addEventListener("change", () => {
    const viewer = tokenForm.elements.role.value === "viewer";
    for (const box of tokenForm.querySelectorAll('[name="capability"]')) {
      box.checked = viewer ? box.value === "read" : box.value === "ingest";
      box.disabled = viewer && box.value !== "read";
    }
  });
  tokenForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    guarded(async () => {
      const f = new FormData(tokenForm);
      const body = { name: f.get("name"), role: f.get("role"), capabilities: f.getAll("capability") };
      if (f.get("expires")) body.expires_in_days = Number(f.get("expires"));
      const r = await api("/api/tokens", { method: "POST", body });
      tokenOut.replaceChildren(el("div", { class: "explain" }, el("strong", {}, "Copy this now; it will not be shown again: "), el("code", {}, r.token)));
      tokenForm.reset();
      tokenForm.elements.role.dispatchEvent(new Event("change"));
    });
  });
  const resetForm = el("form", { class: "row" },
    el("label", {}, "Username", el("input", { name: "username", required: true, maxlength: 32, autocomplete: "off" })),
    el("button", { type: "submit", class: "danger" }, "Reset two-factor"));
  resetForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const username = new FormData(resetForm).get("username").trim();
    if (!confirm(`Turn off two-factor sign-in for "${username}"? They sign in with the password alone until they enroll again.`)) return;
    guarded(async () => { await api(`/api/users/${encodeURIComponent(username)}/mfa/reset`, { method: "POST" }); toast(`Two-factor reset for ${username}`); admin(); });
  });
  const demoOut = el("div");
  let inventoryCard = assetsCard(inventory);
  render(
    el("h1", {}, "Administration"),
    tabs([
      { id: "tokens", label: "API tokens", content: [
        el("div", { class: "card" }, el("h2", {}, "Role-scoped API tokens"),
          el("p", { class: "muted" }, "Viewer tokens are read-only. Analyst tokens receive only the checked capabilities; bearer tokens can never use admin endpoints."), tokenForm, tokenOut,
          table(["Name", "Role / capabilities", "Prefix", "Created", "Expires", "Last used", "Status", ""], tokens.map((t) => ({ cells: [t.name, `${t.role}: ${t.capabilities.join(", ")}`, el("code", {}, `${t.prefix}…`), `${fmtTime(t.created_at)} by ${t.created_by}`, fmtTime(t.expires_at), fmtTime(t.last_used_at),
            t.revoked_at ? pill("revoked", "st-rejected") : tokenExpired(t) ? pill("expired", "st-rejected") : pill("active", "st-ok"),
            t.revoked_at || tokenExpired(t)
              ? el("button", { "aria-label": `Remove token ${t.name} from the list`, onclick: () => confirm(`Remove token "${t.name}" from this list? It stays in the database and the audit log.`) && guarded(async () => { await api(`/api/tokens/${t.id}/remove`, { method: "POST" }); toast("Token removed from the list"); admin(); }) }, "Remove")
              : el("button", { class: "danger", onclick: () => confirm(`Revoke token "${t.name}"?`) && guarded(async () => { await api(`/api/tokens/${t.id}/revoke`, { method: "POST" }); admin(); }) }, "Revoke")] })))),
      ] },
      ...(agents ? [{ id: "installers", label: "Agent installers", content: [agentsCard(agents)] }] : []),
      { id: "assets", label: "Assets", content: [inventoryCard] },
      { id: "intel", label: "Threat Intel", content: threatCards(intel) },
      ...(trained ? [{ id: "trained", label: "Trained telemetry", content: trainedCards(trained) }] : []),
      { id: "access", label: "Access & audit", content: [
        usersCard(users, admin),
        securitySettingsCard(settings),
        el("div", { class: "card" }, el("h2", {}, "Sign-in sessions"),
          el("p", { class: "muted" }, "Revoking a session signs that browser out on its next request. Reset two-factor access if someone loses their authenticator."),
          sessionsTable(sessions, "/api/sessions", admin, true), resetForm),
        el("div", { class: "card" }, el("h2", {}, "Audit log"), chainBadge(chain),
          table(["When", "Actor", "Action", "Target", "Detail"], audit.map((a) => ({ cells: [fmtTime(a.created_at), a.actor, a.action, a.target ?? "", el("code", {}, a.detail ?? "")] }))))] },
      ...(feed || theme ? [{ id: "ui", label: "UI", content: [theme ? themeCard(theme) : null, feed ? liveFeedCard(feed) : null].filter(Boolean) }] : []),
      { id: "system", label: "System", content: [
        storyCard(),
        retentionCard(kept),
        clearLogsCard(),
        el("div", { class: "card" }, el("h2", {}, "Demo data"),
          el("p", {}, "Loads office activity and attack scenarios dated on the latest weekday. Filter by source ", el("code", {}, "demo:*"), "."),
          el("button", { onclick: () => guarded(async () => {
            let r;
            try { r = await api("/api/demo/load", { method: "POST", body: {} }); }
            catch (e) {
              if (e.status !== 409 || !confirm(`${e.message}. Load another copy?`)) throw e;
              r = await api("/api/demo/load", { method: "POST", body: { force: true } });
            }
            demoOut.replaceChildren(table(["Scenario", "Accepted", "Detection", "Alerts created"], Object.entries(r).map(([n, x]) => ({ cells: [n, { num: x.accepted }, x.detection.status, { num: x.detection.alerts_created ?? 0 }] }))));
            refreshBanner();
            // The load seeds the demo inventory: redraw the card in place so the results above stay visible.
            const fresh = assetsCard(await api("/api/assets"));
            inventoryCard.replaceWith(fresh);
            inventoryCard = fresh;
          }) }, "Load demo data"), demoOut)] },
    ], { active: adminTab, onSelect: (id) => { adminTab = id; }, label: "Administration sections", base: "admin-tab" }),
  );
}

// Runs scripts/clear_logs.py on the server.
function clearLogsCard() {
  const out = el("div");
  const button = el("button", { class: "danger", onclick: () => {
    if (!confirm("Clear all logs, alerts and incidents? A backup of the database is saved on the server first. Users, tokens, settings, rules and the audit log are kept.")) return;
    button.disabled = true;
    out.replaceChildren(el("p", { class: "muted" }, "Clearing…"));
    guarded(async () => {
      try {
        const r = await api("/api/logs/clear", { method: "POST", body: {} });
        out.replaceChildren(...r.summary.map((line) => el("p", {}, line)));
        toast("Logs cleared");
        refreshBanner();
      } catch (e) {
        out.replaceChildren();
        throw e;
      } finally {
        button.disabled = false;
      }
    });
  } }, "Clear logs");
  return el("div", { class: "card" }, el("h2", {}, "Clear logs"),
    el("p", { class: "muted" }, "Deletes the collected events, alerts, incidents, agent findings and error log. A backup of the database is saved next to it first. Users, tokens, settings, rules and the audit log are kept."),
    button, out);
}

// Changes to these are proposals an admin approves under Detection rules, Changes.
function securitySettingsCard(settings) {
  return el("div", { class: "card" }, el("h2", {}, "Security settings"),
    table(["Setting", "Value", "Allowed", "Last changed", ""], settings.map((s) => ({ cells: [
      el("span", {}, el("code", {}, s.key), el("div", { class: "muted" }, s.description)), s.value, `${s.min}–${s.max}`,
      `${fmtTime(s.updated_at)} by ${s.updated_by ?? "—"}`,
      el("button", { class: "ghost", onclick: () => settingDialog(s, admin) }, "Propose…")] }))));
}

// The console's colour theme, for every user.
function themeCard(current) {
  const card = el("div", { class: "card", id: "theme-card" });
  const pick = el("select", { name: "theme" }, ...current.themes.map((t) => el("option", { value: t.id }, t.name)));
  pick.value = current.theme;
  const form = el("form", { class: "row" }, el("label", {}, "Colour theme", pick), el("button", { type: "submit" }, "Save"));
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    guarded(async () => {
      const next = await api("/api/theme/settings", { method: "POST", body: { theme: pick.value } });
      globalThis.WPTheme?.(next.theme);
      card.replaceWith(themeCard(next));
      toast("Theme saved");
    });
  });
  card.append(el("h2", {}, "Colour theme"),
    el("p", { class: "muted" }, "Applies to every user. Others see it the next time they load the console."), form);
  return card;
}

// The dashboard globe: whether it turns, HQ's place, and the streams of log traffic that flow to it.
function liveFeedCard(feed) {
  const card = el("div", { class: "card", id: "live-feed-card" });
  const hq = el("select", { name: "hq" }, el("option", { value: "" }, `Demo site (${feed.default_hq})`),
    ...feed.countries.map((c) => el("option", { value: c.code }, c.name)));
  hq.value = feed.hq;
  const shown = el("select", { name: "enabled" }, el("option", { value: "on" }, "On"), el("option", { value: "off" }, "Off"));
  shown.value = feed.enabled ? "on" : "off";
  // Absent until the server has been restarted after the update.
  const spin = feed.spin_seconds === undefined ? null
    : el("input", { name: "spin_seconds", type: "number", required: true, min: 0, max: 1000, step: 1, value: feed.spin_seconds });
  const form = el("form", { class: "row" },
    spin ? el("label", {}, "Seconds per spin", spin) : null,
    el("label", {}, "HQ location", hq),
    el("label", {}, "Live Feed UI", shown),
    el("button", { type: "submit" }, "Save"));
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    guarded(async () => {
      const next = await api("/api/live-feed/settings", { method: "POST", body: { enabled: shown.value === "on", hq: hq.value, ...(spin ? { spin_seconds: Number(spin.value) } : {}) } });
      if (spin) globalThis.WPSpin = next.spin_seconds;
      card.replaceWith(liveFeedCard(next));
      toast("Globe settings saved");
    });
  });
  card.append(el("h2", {}, "Dashboard globe"),
    el("p", { class: "muted" }, "Seconds per spin is how long the globe takes to turn once (0 to 1000; 0 holds it still). It turns even on devices set to reduce motion. Live Feed UI shows logs received in the last hour as streams from each source country to HQ on the dashboard globe. Countries come from public source IPs."),
    form,
    el("p", {}, pill(feed.enabled ? "on" : "off", feed.enabled ? "st-ok" : "st-degraded"),
      ` Country lookup uses a list stored on this server, dated ${feed.data_date}. No address is sent anywhere.`));
  return card;
}

// How to make the CA certificate (ca.pem) and the server certificate that the installers need.
function caCertHelp(a, trigger) {
  const name = a.fqdn || "siem.example.internal";
  const commands = `mkdir -p ~/watchpost-tls && cd ~/watchpost-tls
export MSYS_NO_PATHCONV=1

# 1. The CA: ca.pem and its private key ca.key. Kept if ca.pem is already there.
[ -e ca.pem ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \\
  -subj "/CN=Watchpost CA" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout ca.key -out ca.pem

# 2. The server certificate, signed by that CA.
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \\
  -subj "/CN=${name}" -keyout server.key -out server.csr
printf '%s\\n' "basicConstraints=critical,CA:FALSE" "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid" \\
  "extendedKeyUsage=serverAuth" "subjectAltName=DNS:${name}" > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 \\
  -extfile server.ext -out server.pem

# 3. Check. It should print: server.pem: OK
openssl verify -CAfile ca.pem -verify_hostname ${name} server.pem`;
  $("#modal-body").replaceChildren(
    el("h2", {}, "Create ca.pem"),
    el("p", { class: "muted" }, "Run these on the Watchpost server, in Git Bash on Windows (it includes openssl) or in a Linux shell."
      + (a.fqdn ? "" : " Replace siem.example.internal with this server's fully qualified domain name.")),
    el("pre", {}, commands),
    el("h3", {}, "Where the files go"),
    el("p", { class: "muted" }, "The commands save them in the watchpost-tls folder of your home folder (on Windows, C:\\Users\\<you>\\watchpost-tls). start_live.ps1 -Shipper reads ca.pem, server.pem and server.key from there."),
    el("p", { class: "muted" }, `This server now looks for the CA certificate at ${a.ca_path}. Without start_live.ps1, put ca.pem there or set SIEM_AGENT_CA to its path.`),
    el("p", { class: "muted" }, "Then restart Watchpost with .\\start_live.ps1 -Shipper and reload this page."),
    el("h3", {}, "Keep in mind"),
    el("p", { class: "muted" }, "ca.key can sign certificates that your agents trust: keep it private and never copy it to an agent. The server certificate lasts 365 days; run the commands again to renew it. A new CA means downloading the installer again for every agent."),
    el("div", { class: "row" }, el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Close")));
  openModal(trigger, { closeOutside: true });
  $("#modal").scrollTop = 0;   // focus lands on Close, which would open it at the bottom
}

// The saved values go into install.sh. The API key never does: the installer asks for it.
function agentsCard(a) {
  const card = el("div", { class: "card" });
  const redraw = (next) => card.replaceWith(agentsCard(next));
  const names = a.check.names.join(", ");
  const [label, cls, note] = {
    ok: ["TLS ready", "st-ok", `The server certificate is from this CA and is valid for ${a.fqdn}.`],
    wrong_name: ["wrong name", "st-failing", `The server certificate is valid for ${names || "no name"}, not for ${a.fqdn}. If you made a new one, restart Watchpost to load it.`],
    untrusted: ["wrong CA", "st-failing", "The running server certificate was not signed by this CA. If you made new certificates, restart Watchpost to load them."],
    offline: ["not listening", "st-degraded", `Nothing answers over TLS on port ${a.port} of this server. Start Watchpost with start_live.ps1 -Shipper before installing agents.`],
    not_set_up: ["not set up", "st-degraded", a.ca_found ? "Enter the name in the server certificate to create the installers." : `No CA certificate was found at ${a.ca_path}.`],
  }[a.check.status];
  const form = el("form", { class: "row" },
    el("label", {}, "Fully qualified domain name", el("input", { name: "fqdn", required: true, maxlength: 253, size: 28, value: a.fqdn, placeholder: "siem.example.internal", autocomplete: "off", spellcheck: "false" })),
    el("label", {}, "TLS port", el("input", { name: "port", type: "number", required: true, min: 1, max: 65535, value: a.port })),
    el("label", {}, "Server IP (optional)", el("input", { name: "ip", maxlength: 45, size: 16, value: a.ip, placeholder: "192.168.1.10", autocomplete: "off" })),
    el("button", { type: "submit" }, "Save"));
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    guarded(async () => {
      redraw(await api("/api/agents/settings", { method: "POST", body: { fqdn: f.get("fqdn"), port: Number(f.get("port")), ip: f.get("ip") } }));
      toast("Agent settings saved");
    });
  });
  const ready = a.fqdn && a.ca_found && !["wrong_name", "untrusted"].includes(a.check.status);
  card.append(
    el("div", { class: "row cert-title" }, el("h2", {}, "Agent installers"),
      el("button", { type: "button", class: "cert-help", title: "How to create ca.pem", "aria-label": "How to create ca.pem",
        "aria-haspopup": "dialog", onclick: (ev) => caCertHelp(a, ev.currentTarget) }, "?")),
    el("p", { class: "muted" }, "Install the log shipper on a server in one step. The name must be the one in the server certificate. Agents whose DNS does not know that name use the server IP."),
    form,
    el("p", {}, pill(label, cls), " ", note),
    el("div", { class: "row" },
      ready ? el("a", { class: "button", href: "/api/agents/linux-installer", download: "" }, "Download installer for Linux")
        : el("button", { disabled: true }, "Download installer for Linux"),
      ready ? el("a", { class: "button", href: "/api/agents/linux-verbose-installer", download: "" }, "Download Verbose Agent")
        : el("button", { disabled: true }, "Download Verbose Agent"),
      el("button", { disabled: true }, "Windows (not available yet)")),
    ready ? el("div", {},
      el("p", { class: "muted" }, `The bundle for ${a.fqdn} holds shipper.py, the CA certificate, install.sh and the auditd rules, 99-watchpost.rules. Create a token with the ingest capability on the API tokens tab, copy the bundle to the Linux server, check the rules (they say what -audit watches), then install:`),
      copyBox("tar -xzf watchpost-agent-linux.tar.gz\ncd watchpost-agent\nnano 99-watchpost.rules\nsudo ./install.sh -auth -web -firewall -kernel -egress -audit"),
      el("p", { class: "muted" }, "Keep only the log types you want: -auth (logins, SSH, sudo), -web (nginx, Apache, Traefik, lighttpd), -firewall (UFW, iptables), -kernel, -egress (new outbound connections to public addresses), -audit (changes to watched files and kernel modules). Add -execve to also record every command run; it is very noisy. The options of the last run are the ones in force."),
      el("p", { class: "muted" }, "The installer sets up rsyslog and auditd when they are needed. If you added /etc/audit/rules.d/99-watchpost-test.rules by hand, remove it first. If it cannot read audit.log, set log_group = adm in /etc/audit/auditd.conf, restart auditd and run it again."),
      el("p", { class: "muted" }, "Verbose Agent: the standard agent plus an eBPF sensor, for proxy and GLIBC_TUNABLES variables, activity inside containers, and (-k8s-audit PATH) the Kubernetes API audit log. It takes the same options and always loads the auditd rules in 99-watchpost.rules. Try it on one server first; it needs BCC and the kernel headers, and records much more."),
      copyBox("tar -xzf watchpost-agent-verbose-linux.tar.gz\ncd watchpost-agent-verbose\nnano 99-watchpost.rules\nsudo ./install.sh -auth -web -firewall -egress -audit -execve -docker"),
      el("p", { class: "muted" }, "To go back, from the same folder: sudo ./install.sh -rollback followed by your standard options.")) : "");
  return card;
}

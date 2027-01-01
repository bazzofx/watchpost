// static/app/views/rules/noise-lab.js
// ---------- noise lab ----------
const VERDICT_CLASS = { quiet: "st-ok", noisy: "st-degraded", blind: "st-failing", disabled: "st-rejected", untested: "st-rejected" };

function ruleLabPill(mark) {
  if (!mark) return null;
  return el("span", {
    class: `pill rule-lab ${VERDICT_CLASS[mark.verdict] || "st-rejected"}`,
    title: mark.summary || null,
    "aria-label": `Noise lab ${mark.verdict}`,
  }, mark.verdict);
}

function tokenList(list) {
  if (!list.length) return el("span", { class: "muted" }, "none");
  return el("span", { class: "tokens" }, list.map((n) => el("code", {}, n)));
}

// Line drawings for the Noise lab. `el` builds HTML elements only, so SVG needs its own namespace.
function noiseSvg(cls, viewBox, paths) {
  const ns = "http://www.w3.org/2000/svg";
  const node = document.createElementNS(ns, "svg");
  for (const [k, v] of Object.entries({ class: cls, viewBox, fill: "none", "aria-hidden": "true", focusable: "false" })) node.setAttribute(k, v);
  for (const [d, tone] of paths) {
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", d);
    if (tone) path.setAttribute("class", tone);
    node.append(path);
  }
  return node;
}

// Three counts and a pass/fail word. Null when the payload has no strip, so the page still renders.
function noiseStripFacts(strip) {
  if (!strip || typeof strip.scenarios !== "number" || typeof strip.detected_attacks !== "number"
      || typeof strip.false_positives !== "number") return null;
  const pass = strip.verdict === "pass";
  const detected = Number.isInteger(strip.attacks) && strip.attacks > 0
    ? `${strip.detected_attacks} of ${strip.attacks}`
    : String(strip.detected_attacks);
  return {
    verdict: pass ? "pass" : "fail",
    scenarios: String(strip.scenarios),
    detected,
    falsePositives: String(strip.false_positives),
    missed: Array.isArray(strip.missed) ? strip.missed : [],
    fired: Array.isArray(strip.false_positive_scenarios) ? strip.false_positive_scenarios : [],
  };
}

function noiseStripStat(label, value, title, ...extra) {
  return el("div", { class: "lab-fig", title: title || null }, el("b", {}, value), el("span", {}, label), ...extra);
}

function noiseBar(part, whole, tone) {
  const share = whole > 0 ? Math.min(100, Math.round((part / whole) * 100)) : 0;
  return el("div", { class: `lab-bar ${tone}`, "aria-hidden": "true" }, el("i", { style: { width: `${share}%` } }));
}

// The summary banner: title, three figures, a signal drawing and what the figures mean.
function noiseStrip(strip) {
  const facts = noiseStripFacts(strip);
  if (!facts) return null;
  const pass = facts.verdict === "pass";
  const attacks = strip.attacks || 0;
  const recall = attacks ? pct(strip.detected_attacks / attacks) : "—";
  return el("div", { id: "noise-strip", class: `lab-strip ${pass ? "lab-pass" : "lab-fail"}`, role: "status" },
    el("div", { class: "lab-title" },
      el("h2", {}, "Noise Lab Summary"),
      el("p", {}, "Continuous tuning & look-alike testing environment"),
      pill(facts.verdict, pass ? "st-ok" : "st-failing")),
    el("div", { class: "lab-figs" },
      noiseStripStat("Scenarios", facts.scenarios, "Scenarios in this run",
        el("small", {}, "Total test scenarios run"),
        noiseSvg("lab-pulse", "0 0 64 36", [["M2 18H10L14 10L18 26L23 6L28 30L33 12L38 22L43 16L47 20H62"]])),
      noiseStripStat("Detected attacks", facts.detected,
        facts.missed.length ? `Missed: ${facts.missed.join(", ")}` : "Every labeled attack was detected",
        el("div", { class: "lab-rate" }, el("b", {}, recall), el("span", {}, "Recall")),
        noiseBar(strip.detected_attacks, attacks, "lab-bar-ok")),
      noiseStripStat("False positives", facts.falsePositives,
        facts.fired.length ? facts.fired.join(", ") : "No benign scenario fired",
        noiseSvg("lab-warn", "0 0 24 24", [["M12 9v3.75m0 3.75h.008M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"]]),
        noiseBar(strip.false_positives, strip.scenarios - attacks, "lab-bar-warn"))),
    noiseSvg("lab-wave", "0 0 220 72", [
      ["M0 36H220", "axis"],
      ["M0 36Q14 28 28 36T56 36T84 22T112 48T140 24T168 42T196 34T220 36", "noise"],
      ["M0 36H36L46 31L54 42L64 25L74 47L84 18L94 56L104 8L114 64L124 14L134 52L144 26L154 44L164 32L174 39L184 36H220", "signal"]]));
}

// Malicious scenario names each rule is expected to prove. Built once per view from the
// labelled scenarios (their `expected_rules` map a rule id to the scenario that must fire it).
function noiseProves(lab) {
  const proves = new Map();
  for (const s of lab.scenarios) {
    if (!s.malicious) continue;
    for (const rid of s.expected_rules || []) {
      if (!proves.has(rid)) proves.set(rid, []);
      proves.get(rid).push(s.name);
    }
  }
  return proves;
}

// The scenario names to replay to smoke-test one rule: the attacks it should catch, then the
// benign look-alikes that should stay quiet (or that fired, matching the verdict shown).
function noiseSmokePackage(rule, lab) {
  const attacks = (noiseProves(lab).get(rule.rule_id) || []).filter((n) => !n.startsWith("labeled sample:"));
  const lookalikes = (rule.lookalikes_tested || []).filter((n) => !n.startsWith("labeled sample:"));
  return { attacks, lookalikes };
}

// Full-width "How to reproduce" disclosure under a rule: CLI commands that replay its labelled
// attack and benign look-alike scenarios, plus the detection-verdict file references.
function noiseRepro(rule, lab) {
  const { attacks, lookalikes } = noiseSmokePackage(rule, lab);
  const host = location.origin || `http://${location.host}`;
  const cmds = [];
  for (const name of attacks) {
    cmds.push(el("li", {}, el("code", {}, name), ": replay the labelled attack that should fire this rule.",
      el("pre", {}, `python3 -m watchpost.simulate --scenario ${name} --token "$SIEM_INGEST_TOKEN" --url ${host}`)));
  }
  for (const name of lookalikes) {
    cmds.push(el("li", {}, el("code", {}, name), ": replay the benign look-alike, expected to stay quiet (someone who can is shown a fired verdict).",
      el("pre", {}, `python3 -m watchpost.simulate --scenario ${name} --token "$SIEM_INGEST_TOKEN" --url ${host}`)));
  }
  return el("details", { class: "nr-repro" },
    el("summary", {}, "How to reproduce"),
    el("p", {}, "Replay the labelled scenarios below into this instance; then read ",
      el("code", {}, "GET /api/noise-lab"), " (or the Alert queue) to re-check this rule's verdict against fresh events."),
    cmds.length ? el("ul", {}, cmds) : el("p", { class: "muted" }, "No labelled scenario proves this rule (it may be an imported Sigma rule or a promoted saved search)."),
    el("p", { class: "muted" }, "Detection function: ", el("code", {}, `watchpost/rules.py`),
      el("span", { class: "nr-exception" }, rule.rule_id === "log_source_silent" ? " (watchpost/sources.py)"
        : rule.rule_id.startsWith("runtime_") ? " (watchpost/runtime_rules.py or falco_rules.py)" : ""),
      " · verdict logic: ", el("code", {}, "watchpost/improve.py::evaluate & _verdict"),
      " · scenario builders: ", el("code", {}, "watchpost/simulate.py::SCENARIOS")));
}

// One rule's live "Smoke test" button (analyst+): replays its labelled attack and benign
// look-alikes through /api/demo/simulate using the current session, then refreshes the view so
// the verdicts reflect the fresh events. Lower roles get the read-only reproduction above.
function noiseSmokeButton(rule, lab) {
  const { attacks, lookalikes } = noiseSmokePackage(rule, lab);
  const names = attacks.concat(lookalikes);
  const out = el("div", { class: "nr-smoke-out" });
  if (!names.length) {
    return el("span", { class: "muted" }, "No labelled scenario to smoke-test.");
  }
  const button = el("button", { class: "ghost", type: "button", disabled: !can("analyst"),
    title: can("analyst") ? "Replay this rule's labelled scenarios and re-evaluate" : "Analyst role required" },
    can("analyst") ? `Smoke test (${names.length})` : "Smoke test (analyst only)");
  button.addEventListener("click", () => guarded(async () => {
    button.disabled = true;
    out.replaceChildren(el("p", { class: "muted" }, "Replaying…"));
    try {
      for (const name of names) {
        const r = await api("/api/demo/simulate", { method: "POST", body: { scenario: name } });
        out.append(noiseSmokeRow(name, r));
      }
      toast("Smoke test replayed its scenarios");
      refreshBanner();
      noisePage();
    } catch (e) {
      out.append(el("p", { class: "error", role: "alert" }, e.message));
      button.disabled = !can("analyst");
    }
  }));
  return el("div", { class: "nr-smoke" }, button, out);
}

function noiseSmokeRow(name, r) {
  const d = r.detection || {};
  const alerts = (d.alerts_created ?? 0) + (d.alerts_updated ?? 0);
  return el("div", { class: `nr-smoke-row ${alerts ? "nr-smoke-hit" : "nr-smoke-quiet"}` },
    el("code", {}, name),
    el("span", {}, `accepted ${r.accepted}, rejected ${r.rejected} · alerts ${alerts} · detection ${d.status}${d.error ? ` (${d.error})` : ""}`));
}

// ATT&CK ids of a scenario, each a link to its technique panel. `attack` is absent until the server restarts.
function attackLinks(scenario) {
  const list = scenario.attack || [];
  if (!list.length) return el("span", { class: "muted" }, "none");
  return el("span", { class: "tokens" }, list.map((t) => el("a", { href: `#matrix/${t.id}`, title: `${t.name} (${t.tactic})` },
    el("code", {}, t.id))));
}

// Replays the named scenarios one by one and lists what each raised. An attack should raise alerts.
function smokeRunner(names, label) {
  const out = el("div", { class: "nr-smoke-out", "aria-live": "polite" });
  const button = el("button", { class: "ghost", type: "button", disabled: !can("analyst"),
    title: can("analyst") ? "Replay into this instance as synthetic events and run detection" : "Analyst role required" },
    label);
  button.addEventListener("click", () => guarded(async () => {
    button.disabled = true;
    out.replaceChildren();
    try {
      for (const name of names) {
        out.append(noiseSmokeRow(name, await api("/api/demo/simulate", { method: "POST", body: { scenario: name } })));
      }
      refreshBanner();
    } catch (e) {
      out.append(el("p", { class: "error", role: "alert" }, e.message));
    } finally {
      button.disabled = !can("analyst");
    }
  }));
  return el("div", { class: "nr-smoke" }, button, out);
}

const scenarioKind = (s) => (s.malicious ? "Attack" : s.lookalike_of ? "Look-alike" : "Normal activity");

// ---------- the rule wheel ----------
// The twelve groups on the wheel: id, name, label lines, description, then the rules of each. A rule that is not
// listed here (OWASP CRS, Sigma, a promoted search) is placed by noiseGroupId.
const NOISE_GROUPS = [
  ["signin", "Sign-in and accounts", ["Sign-in and", "accounts"], "Brute force, password spray, impossible travel, new accounts",
    "brute_force_ip password_spray account_repeated_failures success_after_failures off_hours_privileged_login impossible_geo_login admin_action_from_new_source local_account_created privilege_escalation_after_login web_login_bruteforce"],
  ["web", "Web attacks", ["Web", "attacks"], "Injection, scanning, web shells, SSRF and the OWASP CRS categories",
    "web_scanner web_enumeration web_enumeration_hit web_id_enumeration web_flood web_command_injection web_shell_access web_ssrf_attempt web_sensitive_path_hit web_nosql_injection web_graphql_introspection web_metadata_ssrf web_open_redirect web_upload_webshell runtime_directory_traversal_read"],
  ["network", "Network and data leaving", ["Network &", "data leaving"], "Port sweeps, new destinations, large transfers, mining pools",
    "firewall_port_sweep data_exfil_volume server_egress_new_dest runtime_miner_pool_port runtime_interpreter_outbound runtime_system_program_network runtime_ssh_nonstandard_port runtime_unexpected_inbound runtime_interpreter_inbound"],
  ["cloud", "Cloud", ["Cloud"], "IAM changes, logging disabled, unapproved services",
    "cloud_iam_change_by_new_principal unsanctioned_cloud_service cloud_logging_disabled"],
  ["programs", "Suspicious programs", ["Suspicious", "programs"], "Reverse shells, shells from web or database services, miners",
    "runtime_service_shell runtime_service_tool runtime_proxy_environment runtime_temp_execution runtime_reverse_shell runtime_crypto_miner_stratum runtime_crypto_miner_process runtime_network_tool runtime_memfd_execution runtime_db_spawned_process runtime_web_server_shell runtime_interactive_recon"],
  ["privilege", "Privilege escalation", ["Privilege", "escalation"], "sudo and pkexec exploits, setuid, ptrace, kernel calls",
    "privileged_account_creation runtime_env_privilege_escalation runtime_service_sudo runtime_sudo_policy_change runtime_sudo_argument_escalation runtime_polkit_pkexec runtime_setuid_bit runtime_userfaultfd runtime_ptrace_attach runtime_ptrace_antidebug runtime_namespace_change runtime_setuid_nonroot runtime_bpf_load"],
  ["persistence", "Persistence", ["Persistence"], "SSH keys, cron, systemd, start-up files, kernel modules",
    "runtime_ssh_authorized_keys runtime_cron_change runtime_systemd_persistence runtime_kernel_module_load runtime_shell_config_change runtime_python_startup_change runtime_loader_preload runtime_identity_file_write runtime_package_repo_change runtime_backdoored_liblzma"],
  ["secrets", "Secrets and sensitive files", ["Secrets &", "sensitive files"], "Password and key reads, links over them",
    "runtime_search_secrets runtime_find_aws_credentials runtime_read_sensitive_untrusted runtime_read_sensitive_server runtime_read_ssh_info runtime_read_shell_config runtime_symlink_sensitive runtime_hardlink_sensitive runtime_auth_config_change"],
  ["files", "System file changes", ["System file", "changes"], "Writes under program and system folders",
    "runtime_dev_file_created runtime_binary_dir_write runtime_system_dir_write runtime_root_dir_write runtime_rpm_db_write runtime_binary_dir_tamper runtime_binary_dir_mkdir runtime_hidden_file"],
  ["tracks", "Covering tracks and damage", ["Covering tracks", "& damage"], "Log tampering, security tools stopped, data removal",
    "log_source_silent runtime_log_tampering runtime_security_tool_stopped runtime_bulk_data_removal"],
  ["setup", "Container setup", ["Container", "setup"], "Privileged, mounts, capabilities, images",
    "runtime_privileged_container runtime_capable_container runtime_sensitive_mount runtime_disallowed_image runtime_root_container runtime_container_device runtime_gpu_container"],
  ["inside", "Inside containers", ["Inside", "containers"], "Shells, downloads, tools, escapes",
    "runtime_container_shell runtime_container_package_manager runtime_container_network_tool runtime_container_remote_copy runtime_container_download runtime_container_k8s_client runtime_container_decode_payload runtime_container_netcat_shell runtime_container_npm_network runtime_container_gpu_tool runtime_container_mount runtime_container_debugfs runtime_container_read_environ runtime_container_cloud_metadata runtime_container_new_executable runtime_container_dropped_binary runtime_container_release_agent runtime_container_namespace runtime_container_host_path runtime_container_entrypoint runtime_container_drift_create runtime_container_packet_socket runtime_container_stream_redirect runtime_k8s_api_contact runtime_k8s_nodeport runtime_k8s_outside_subnet runtime_k8s_exfil_archive"],
].map(([id, name, lines, description, rules]) => ({ id, name, lines, description, rules: rules.split(" ") }));

// Where a rule that no group lists goes, by its first ATT&CK tactic.
const NOISE_TACTIC_GROUPS = {
  "Reconnaissance": "web", "Initial Access": "signin", "Credential Access": "signin", "Execution": "programs",
  "Persistence": "persistence", "Privilege Escalation": "privilege", "Defense Impairment": "tracks", "Stealth": "tracks",
  "Discovery": "network", "Command and Control": "network", "Collection": "network", "Exfiltration": "network", "Impact": "tracks",
};
const NOISE_LISTED = new Map(NOISE_GROUPS.flatMap((g) => g.rules.map((rid) => [rid, g.id])));

function noiseGroupId(ruleKey, techniqueList) {
  if (NOISE_LISTED.has(ruleKey)) return NOISE_LISTED.get(ruleKey);
  if (ruleKey.startsWith("crs_")) return "web";
  return NOISE_TACTIC_GROUPS[techniqueList?.[0]?.tactic] || "web";
}

// Every rule once, sorted into its group. The lab scores the rules that run; runtime and Docker rules of a
// collection that is off are not in it, so they are added here as off.
function noiseGroups(lab, list, collections) {
  const known = new Map(list.map((r) => [r.id, r]));
  const spare = collections.flatMap((c) => c?.rules || []);
  for (const r of spare) if (!known.has(r.id)) known.set(r.id, r);
  const scored = new Set(lab.rules.map((r) => r.rule_id));
  const items = lab.rules.map((row) => ({
    id: row.rule_id, name: row.name, row,
    state: row.verdict === "disabled" ? "off" : row.verdict,
  })).concat(spare.filter((r) => !scored.has(r.id)).map((r) => ({ id: r.id, name: r.name, row: null, state: "off" })));
  const order = ["noisy", "blind", "quiet", "untested", "off"];
  return NOISE_GROUPS.map((g) => {
    const rules = items.filter((i) => noiseGroupId(i.id, known.get(i.id)?.techniques) === g.id)
      .sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state));
    const count = (state) => rules.filter((i) => i.state === state).length;
    const [noisy, blind, off] = [count("noisy"), count("blind"), count("off")];
    const techniqueCounts = new Map();
    for (const i of rules) {
      for (const t of known.get(i.id)?.techniques || []) {
        const seen = techniqueCounts.get(t.id) || { ...t, n: 0 };
        seen.n += 1;
        techniqueCounts.set(t.id, seen);
      }
    }
    const top = [...techniqueCounts.values()].sort((a, b) => b.n - a.n).slice(0, 3);
    return { ...g, items: rules, total: rules.length, noisy, blind, off, quiet: rules.length - noisy - blind - off, techniques: top };
  });
}

// Kept across the re-render that follows a smoke test. `open` is null until the first render.
const noiseState = { group: null, filter: "all", q: "", open: null, runs: 0, folds: new Set() };

const noiseTone = (g) => (g.noisy ? "noisy" : g.blind ? "blind" : "quiet");
const noiseMatches = (g) => {
  if (noiseState.filter === "noisy" && !g.noisy) return false;
  if (noiseState.filter === "off" && !g.off) return false;
  const needle = noiseState.q.trim().toLowerCase();
  if (!needle) return true;
  return [g.name, g.description, ...g.techniques.map((t) => `${t.id} ${t.name}`),
    ...g.items.map((i) => `${i.name} ${i.id} ${i.state}`)].join(" ").toLowerCase().includes(needle);
};

// An SVG element with attributes and children. `el` builds HTML elements only.
function noiseNode(tag, attrs = {}, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== null && v !== undefined) node.setAttribute(k, v);
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}

const NOISE_CENTRE = 330;
function noisePoint(radius, degrees, centre = NOISE_CENTRE) {
  const rad = ((degrees - 90) * Math.PI) / 180;
  return [centre + radius * Math.cos(rad), centre + radius * Math.sin(rad)].map((v) => Number(v.toFixed(2)));
}

function noiseArc(inner, outer, from, to) {
  const large = to - from <= 180 ? 0 : 1;
  return `M ${noisePoint(outer, from)} A ${outer} ${outer} 0 ${large} 1 ${noisePoint(outer, to)}`
    + ` L ${noisePoint(inner, to)} A ${inner} ${inner} 0 ${large} 0 ${noisePoint(inner, from)} Z`;
}

// A burst of sparks and a puff of smoke over the page, at a point in the window.
function noiseFx() {
  const canvas = el("canvas", { class: "nw-fx", "aria-hidden": "true" });
  const still = globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  let parts = [];
  let running = false;
  const tick = () => {
    const ctx = canvas.getContext("2d");
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    parts = parts.filter((p) => p.life++ < p.max);
    for (const p of parts) {
      p.x += p.vx;
      p.y += p.vy;
      const fade = 1 - p.life / p.max;
      ctx.globalAlpha = p.smoke ? fade * 0.18 : fade;
      ctx.fillStyle = p.color;
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.smoke ? p.size + p.life * 0.25 : p.size, 0, Math.PI * 2);
      ctx.fill();
    }
    running = parts.length > 0 && canvas.isConnected;
    if (running) requestAnimationFrame(tick);
  };
  const burst = (x, y, tone, count = 22) => {
    if (still || !canvas.isConnected || !canvas.getContext) return;
    canvas.width = innerWidth;
    canvas.height = innerHeight;
    const color = tone === "quiet" ? "#10b981" : "#f59e0b";
    for (let i = 0; i < count; i += 1) {
      const angle = Math.random() * Math.PI * 2;
      const speed = 1 + Math.random() * 3.5;
      parts.push({ x, y, vx: Math.cos(angle) * speed, vy: Math.sin(angle) * speed - 0.6, life: 0, max: 38 + Math.random() * 40, size: 1.8, color });
    }
    for (let i = 0; i < 5; i += 1) {
      parts.push({ x, y, vx: Math.random() - 0.5, vy: -0.5 - Math.random() * 0.7, life: 0, max: 60 + Math.random() * 40, size: 10, color, smoke: true });
    }
    if (!running) { running = true; requestAnimationFrame(tick); }
  };
  return { canvas, burst };
}

// The centre readout: the totals, or one group's while the pointer is over it.
function noiseCentre(groups, group) {
  const sum = (key) => groups.reduce((n, g) => n + g[key], 0);
  const at = group || { total: sum("total"), noisy: sum("noisy"), blind: sum("blind"), quiet: sum("quiet"), off: sum("off") };
  const length = 2 * Math.PI * 84;
  let offset = 0;
  const rings = ["noisy", "blind", "quiet", "off"].map((state) => {
    const share = at.total ? (at[state] / at.total) * length : 0;
    const ring = noiseNode("circle", { class: `nw-ring nw-${state}`, cx: 330, cy: 330, r: 84, "stroke-dasharray": `${share} ${length - share}`,
      "stroke-dashoffset": -offset, transform: "rotate(-90 330 330)" });
    offset += share;
    return ring;
  });
  return [
    noiseNode("circle", { class: "nw-hub", cx: 330, cy: 330, r: 95 }),
    noiseNode("circle", { class: "nw-track", cx: 330, cy: 330, r: 84 }),
    ...rings,
    noiseNode("text", { class: "nw-number", x: 330, y: 321 }, String(at.total)),
    noiseNode("text", { class: "nw-label", x: 330, y: 343 }, group ? group.lines.join(" ").toUpperCase() : "TOTAL RULES"),
    noiseNode("text", { class: "nw-sub", x: 330, y: 364 }, `${at.noisy} Noisy · ${at.off} Off`),
  ];
}

function noiseSegment(group, index, count, selected) {
  const slice = 360 / count;
  const from = index * slice + 1.3;
  const to = (index + 1) * slice - 1.3;
  const middle = (from + to) / 2;
  const [inner, outer] = [118, 276];
  const tone = noiseTone(group);
  const segment = noiseNode("g", {
    class: `nw-seg nw-${tone}${selected ? " nw-selected" : ""}${noiseMatches(group) ? "" : " nw-dimmed"}`,
    role: "button", tabindex: 0, "data-group": group.id, "aria-pressed": String(selected),
    "aria-label": `${group.name}: ${group.total} rules, ${group.noisy} noisy, ${group.off} off`,
    transform: selected ? `translate(${noisePoint(11, middle, 0)})` : null,
  });
  segment.append(noiseNode("title", {}, `${group.name}: ${group.description}`),
    noiseNode("path", { class: "nw-shape", d: noiseArc(inner, outer, from, to) }));
  if (group.noisy) segment.append(noiseNode("path", { class: "nw-hatch", d: noiseArc(inner + 14, outer - 2, from, to), fill: "url(#nw-hazard)" }));
  let start = from;
  for (const state of ["noisy", "blind", "quiet", "off"]) {
    if (!group[state]) continue;
    const span = (group[state] / group.total) * (to - from);
    segment.append(noiseNode("path", { class: `nw-share nw-${state}`, d: noiseArc(inner + 4, inner + 12, start, start + span) }));
    start += span;
  }
  const [x, y] = noisePoint((inner + outer) / 2 + 12, middle);
  const label = noiseNode("text", { class: "nw-name", x, y: y - (group.lines.length === 2 ? 12 : 4) });
  group.lines.forEach((line, i) => label.append(noiseNode("tspan", { x, dy: i ? 12.5 : 0 }, line)));
  label.append(noiseNode("tspan", { class: "nw-count", x, dy: 14.5 }, `${group.total} rules`));
  const marks = [group.noisy ? `${group.noisy}n` : null, group.blind ? `${group.blind} blind` : null,
    group.off ? `${group.off} off` : null].filter(Boolean);
  if (marks.length) label.append(noiseNode("tspan", { class: "nw-marks", x, dy: 12.5 }, marks.join(" · ")));
  segment.append(label);
  return segment;
}

// One rule in the selected group: a row that opens onto its look-alikes, reading and test controls.
function noiseRuleRow(item, lab) {
  const r = item.row;
  const open = noiseState.open.has(item.id);
  const bodyId = `noise-rule-${item.id}`;
  const article = el("article", { class: `nw-rule nw-${item.state}${open ? " nw-open" : ""}` });
  const head = el("button", { type: "button", class: "nw-rule-head", "aria-expanded": String(open), "aria-controls": bodyId },
    noiseSvg("nw-chevron", "0 0 24 24", [["M9 5l7 7-7 7"]]),
    el("span", { class: "nw-rule-name" }, el("span", {}, item.name), el("code", {}, item.id)),
    el("span", { class: "nw-metrics" }, r && item.state !== "off"
      ? [el("span", {}, "Recall ", el("b", {}, pct(r.recall))), el("span", {}, "Precision ", el("b", {}, pct(r.precision)))]
      : el("b", {}, "—")),
    el("span", { class: "nw-tag" }, item.state));
  head.addEventListener("click", () => {
    const now = !noiseState.open.has(item.id);
    if (now) noiseState.open.add(item.id); else noiseState.open.delete(item.id);
    article.classList.toggle("nw-open", now);
    head.setAttribute("aria-expanded", String(now));
  });
  const detail = r ? [
    el("div", { class: "nr-boxes" },
      el("div", { class: "nr-field" }, el("span", {}, "Look-alikes tested"), tokenList(r.lookalikes_tested)),
      el("div", { class: "nr-field" }, el("span", {}, "Benign scenarios that fired"), tokenList(r.lookalikes_fired.concat(r.other_benign_fired)))),
    el("p", { class: "nr-read" }, r.summary),
    r.suppressed ? el("p", { class: "muted" }, `Findings covered by a reviewed exception: ${r.suppressed}`) : null,
    item.id === "data_exfil_volume" ? el("p", { class: "muted" }, "This rule uses flat thresholds, so the nightly backup fires here until a tuning exception for the backup server is approved; only then is that one principal compared with its own history.") : null,
    el("div", { class: "nr-test" }, noiseSmokeButton(r, lab), noiseRepro(r, lab)),
  ] : [
    el("p", { class: "nr-read" }, "Off: its detection collection is turned off, so the lab does not score it."),
    el("p", {}, el("a", { href: "#matrix/runtime" }, "Turn it on in Detection rules")),
  ];
  article.append(el("h3", {}, head),
    el("div", { class: "nw-rule-body", id: bodyId }, el("div", { class: "nr-clip" }, el("div", { class: "nr-detail" }, detail))));
  return article;
}

function noisePanel(group, lab) {
  const tone = noiseTone(group);
  const share = (n) => (group.total ? Math.round((n / group.total) * 100) : 0);
  const noisyShare = share(group.noisy);
  const offShare = share(group.off);
  const blindShare = share(group.blind);
  const quietShare = Math.max(0, 100 - noisyShare - offShare - blindShare);
  const bar = (state, width) => el("i", { class: `nw-${state}`, style: { width: `${width}%` } });
  return [
    el("div", { class: "nw-detail-head" },
      el("div", { class: "nw-title-row" }, el("h2", {}, group.name),
        el("span", { class: `nw-badge nw-${tone}` }, `${tone} sector`)),
      el("p", {}, group.description),
      group.techniques.length ? el("div", { class: "nw-signatures" }, el("span", {}, "ATT&CK signatures"),
        group.techniques.map((t) => el("a", { href: `#matrix/${t.id}`, title: `${t.name} (${t.tactic})` }, `${t.id} ${t.name}`))) : null,
      el("div", { class: "nw-ratio-row" },
        el("div", { class: "nw-chips" },
          el("span", {}, `${group.total} Rules`),
          el("span", { class: group.noisy ? "nw-noisy" : null }, `${group.noisy} Noisy`),
          group.blind ? el("span", { class: "nw-blind" }, `${group.blind} Blind`) : null,
          el("span", { class: group.off ? "nw-off" : null }, `${group.off} Off`)),
        el("div", { class: "nw-ratio" },
          el("div", {}, el("span", {}, "NOISE RATIO"),
            el("span", {}, el("b", { class: "nw-noisy" }, `${noisyShare}%`), " N · ",
              el("b", { class: "nw-quiet" }, `${quietShare}%`), " Q · ", el("b", { class: "nw-off" }, `${offShare}%`), " Off")),
          el("div", { class: "nw-bar", "aria-hidden": "true" }, bar("noisy", noisyShare), bar("blind", blindShare), bar("quiet", quietShare), bar("off", offShare))))),
    el("div", { class: "nw-list-head" }, el("span", {}, `Rules inside group (${group.total})`), el("span", {}, "CLICK ROW TO EXPAND")),
    el("div", { class: "nw-list" }, group.items.map((i) => noiseRuleRow(i, lab))),
  ];
}

// The toolbar, the wheel and the selected group's panel.
function noiseWheel(groups, lab) {
  if (!groups.some((g) => g.id === noiseState.group)) noiseState.group = groups[0].id;
  if (noiseState.open === null) {
    const first = groups.find((g) => g.id === noiseState.group).items[0];
    noiseState.open = new Set(first ? [first.id] : []);
  }
  const selected = () => groups.find((g) => g.id === noiseState.group);
  const fx = noiseFx();
  const runs = el("b", {}, String(noiseState.runs));
  const segments = noiseNode("g", {});
  const centre = noiseNode("g", {}, ...noiseCentre(groups, null));
  const showCentre = (group) => centre.replaceChildren(...noiseCentre(groups, group));
  const panel = el("aside", { class: "nw-detail", "aria-label": "Selected rule group" });

  const pick = (group, x, y) => {
    noiseState.group = group.id;
    fx.burst(x, y, noiseTone(group));
    draw();
    panel.replaceChildren(...noisePanel(group, lab));
    segments.querySelector(`[data-group="${group.id}"]`)?.focus?.({ preventScroll: true });
  };
  const draw = () => {
    segments.replaceChildren(...groups.map((group, i) => {
      const node = noiseSegment(group, i, groups.length, group.id === noiseState.group);
      node.addEventListener("click", (ev) => pick(group, ev.clientX, ev.clientY));
      node.addEventListener("keydown", (ev) => {
        if (ev.key !== "Enter" && ev.key !== " ") return;
        ev.preventDefault();
        const box = node.getBoundingClientRect();
        pick(group, box.left + box.width / 2, box.top + box.height / 2);
      });
      node.addEventListener("mouseenter", () => showCentre(group));
      node.addEventListener("mouseleave", () => showCentre(null));
      return node;
    }));
  };

  const ticks = Array.from({ length: 48 }, (_, i) => {
    const [x1, y1] = noisePoint(302, i * 7.5);
    const [x2, y2] = noisePoint(i % 4 ? 310 : 316, i * 7.5);
    return noiseNode("line", { class: i % 4 ? "nw-tick" : "nw-tick nw-major", x1, y1, x2, y2 });
  });
  const ring = (cls, r) => noiseNode("circle", { class: cls, cx: 330, cy: 330, r });
  const wheel = noiseNode("svg", { class: "nw-wheel", viewBox: "0 0 660 660", role: "group", "aria-label": "Rule groups" },
    noiseNode("defs", {}, noiseNode("pattern", { id: "nw-hazard", width: 12, height: 12, patternTransform: "rotate(45)", patternUnits: "userSpaceOnUse" },
      noiseNode("line", { class: "nw-stripe", x1: 0, y1: 0, x2: 0, y2: 12 }))),
    noiseNode("g", { class: "nw-spin" }, ring("nw-orbit", 306), ...ticks),
    noiseNode("g", { class: "nw-spin-back" }, ring("nw-orbit nw-orbit-inner", 286), ring("nw-orbit nw-orbit-core", 110)),
    segments, centre);

  const totals = (key) => groups.reduce((n, g) => n + g[key], 0);
  const pills = [["all", "All Groups", groups.length], ["noisy", "Noisy Only", groups.filter((g) => g.noisy).length],
    ["off", "Has Off Rules", groups.filter((g) => g.off).length]].map(([key, label, n]) => {
    const button = el("button", { type: "button", class: `nw-pill nw-pill-${key}`, "data-filter": key,
      "aria-pressed": String(noiseState.filter === key) }, label, el("span", {}, String(n)));
    button.addEventListener("click", () => {
      noiseState.filter = key;
      for (const other of pills) other.setAttribute("aria-pressed", String(other === button));
      follow();
    });
    return button;
  });
  // After a filter or search, move the selection to a group that still matches.
  const follow = () => {
    const match = noiseMatches(selected()) ? null : groups.find(noiseMatches);
    if (match) {
      noiseState.group = match.id;
      panel.replaceChildren(...noisePanel(match, lab));
    }
    draw();
  };
  const search = el("input", { type: "search", class: "nw-search", maxlength: 200, autocomplete: "off", spellcheck: "false",
    placeholder: "Search rules, techniques, groups…", "aria-label": "Search rules, techniques, or groups" });
  search.value = noiseState.q;
  search.addEventListener("input", () => { noiseState.q = search.value; follow(); });

  const detonate = el("button", { type: "button", class: "nw-detonate", disabled: !can("analyst"),
    title: can("analyst") ? "Replay every scenario of the selected group as synthetic events and run detection" : "Analyst role required" },
    "☢ Detonate Sector Smoke Test");
  detonate.addEventListener("click", () => guarded(async () => {
    const group = selected();
    const names = [...new Set(group.items.filter((i) => i.row).flatMap((i) => {
      const { attacks, lookalikes } = noiseSmokePackage(i.row, lab);
      return attacks.concat(lookalikes);
    }))];
    if (!names.length) { toast(`No labelled scenario to replay in ${group.name}`); return; }
    const box = wheel.getBoundingClientRect();
    fx.burst(box.left + box.width / 2, box.top + box.height / 2, noiseTone(group), 42);
    detonate.disabled = true;
    let alerts = 0;
    let done = 0;
    try {
      for (const name of names) {
        if (!detonate.isConnected) return;   // the page was left
        detonate.textContent = `Replaying ${done + 1} of ${names.length}…`;
        const r = await api("/api/demo/simulate", { method: "POST", body: { scenario: name } });
        alerts += (r.detection?.alerts_created ?? 0) + (r.detection?.alerts_updated ?? 0);
        done += 1;
        noiseState.runs += 1;
        runs.textContent = String(noiseState.runs);
      }
      toast(`${group.name}: ${done} scenarios replayed, ${alerts} alerts raised or updated`);
      refreshBanner();
      noisePage();
    } catch (e) {
      toast(`${group.name}: stopped after ${done} of ${names.length}. ${e.message}`, true);
      detonate.disabled = false;
      detonate.textContent = "☢ Detonate Sector Smoke Test";
    }
  }));

  draw();
  panel.replaceChildren(...noisePanel(selected(), lab));
  const legend = (state, text) => el("span", {}, el("i", { class: `nw-${state}` }), text);
  return [
    fx.canvas,
    el("div", { class: "nw-header" },
      el("div", {}, el("div", { class: "nw-eyebrow" }, "// Radial threat forge & look-alike diagnostics"),
        el("h1", {}, "Noise Lab", el("span", {}, "CVE & MALWARE FACTORY"))),
      detonate),
    el("div", { class: "nw-toolbar" },
      el("div", { class: "nw-pills", role: "group", "aria-label": "Rule group filters" }, pills),
      el("div", { class: "nw-toolbar-right" },
        el("span", { class: "nw-summary" }, el("b", {}, `${totals("total")} Total Rules`), " · ",
          el("b", { class: "nw-noisy" }, `${totals("noisy")} Noisy`), ` · ${totals("off")} Off`),
        search)),
    el("div", { class: "nw-split" },
      el("div", { class: "nw-wheel-card" },
        el("div", { class: "nw-hud" }, el("span", {}, "REACTOR_CORE: ", el("b", { class: "nw-core" }, `NOISE-FORGE-${groups.length}`)),
          el("span", { title: "Scenarios replayed from this page since it was loaded" }, "RUNS: ", runs)),
        wheel,
        el("div", { class: "nw-legend" }, legend("noisy", "Noisy Sector"), legend("quiet", "Quiet & Active"), legend("off", "Contains Off Rules"))),
      panel),
  ];
}

// A section under the wheel, closed until asked for. The open ones stay open across a re-render.
function noiseFold(key, title, node) {
  if (!node) return null;
  const fold = el("details", { class: "nw-fold", open: noiseState.folds.has(key) }, el("summary", {}, title), node);
  fold.addEventListener("toggle", () => { if (fold.open) noiseState.folds.add(key); else noiseState.folds.delete(key); });
  return fold;
}

// The body of the Noise Lab page, under the wheel.
function noiseLab(lab) {
  const linked = lab.scenarios.filter((s) => (s.attack || []).length).length;
  const banner = noiseStrip(lab.strip);
  banner?.append(el("p", { class: "lab-caption", title: `Scenario seed ${lab.seed}` },
    `Each rule runs against the attacks and ${lab.summary.lookalikes} benign look-alikes in isolation. ${lab.summary.noisy} of ${lab.summary.rules} rules fire on benign activity. Recall measures attacks caught. Precision measures the share of detections that are attacks. This run uses current rules and approved exceptions.`));
  return [
    banner,
    noiseFold("scenarios", "Scenarios and MITRE ATT&CK", el("div", { class: "card", id: "noise-scenarios" },
      el("p", {}, `${linked} of ${lab.scenarios.length} scenarios are linked to a technique. An attack shows its technique; a look-alike shows the one it resembles.`),
      table(["Scenario", "Kind", "ATT&CK", "Smoke test", "Written for", "What happens"], lab.scenarios.map((s) => ({ cells: [
        el("code", {}, s.name), scenarioKind(s), attackLinks(s), smokeRunner([s.name], "Smoke test"),
        s.lookalike_of ? el("code", {}, s.lookalike_of) : tokenList(s.expected_rules || []),
        s.description] }))))),
  ];
}

function evaluationCard(evals) {
  return el("div", { class: "card" },
    table(["When", "Trigger", "By", "Summary"], evals.map((e) => ({ cells: [fmtTime(e.created_at), e.trigger, e.created_by,
      Object.entries(e.results.rules).map(([id, r]) => `${id}: TP ${r.tp} FN ${r.fn} FP ${r.fp}`).join(" · ")] }))));
}

async function noisePage() {
  // The Noise Lab page. A smoke test calls this to reload it.
  const result = await readView("noise", () => Promise.all([api("/api/noise-lab"), api("/api/rules"), api("/api/evaluations"),
    api("/api/runtime-detection", { allow: [404] }), api("/api/runtime-detection?collection=docker", { allow: [404] })]));
  if (!result) return;
  const [lab, list, evals, runtime, dockers] = result;
  render(
    el("div", { class: "noise-view" },
      noiseWheel(noiseGroups(lab, list, [runtime, dockers]), lab),
      noiseLab(lab),
      noiseFold("runtime", "Runtime detection", runtimeCard(runtime)),
      noiseFold("docker", "Docker detection", runtimeCard(dockers)),
      noiseFold("history", "Evaluation history", evaluationCard(evals))));
}

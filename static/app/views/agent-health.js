// static/app/views/agent-health.js
// ---------- agent health ----------
// The Agent page's Health tab (watchpost/host_health.py): what this machine and Ollama are using now.
const AGENT_HEALTH_ICONS = {
  cpu: "M7 7h10v10H7zM10 10h4v4h-4zM9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3",
  ram: "M3 7h18v9H3zM7 10v3M12 10v3M17 10v3M6 16v3M10 16v3M14 16v3M18 16v3",
  gpu: "M2 6h20v11H2zM15 8.5a3 3 0 1 0 .01 0zM5 9h4M5 13h4M6 17v3h9v-3",
  ollama: "M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9",
  calls: "M4 5h16v11H9l-5 4zM8 9h8M8 12h5",
};

function agentHealthIcon(kind) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", class: "agent-health-icon", "aria-hidden": "true" })) svg.setAttribute(k, v);
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", AGENT_HEALTH_ICONS[kind]);
  svg.append(path);
  return svg;
}

const gigabytes = (bytes) => (bytes === null || bytes === undefined ? "—" : `${(bytes / 1024 ** 3).toFixed(1)} GB`);
const percent = (value) => (value === null || value === undefined ? "—" : `${Math.round(value)}%`);

// `share` (0-100) draws the bar; without one the tile has none.
function agentHealthTile(kind, name, value, detail, share) {
  const known = share !== null && share !== undefined && Number.isFinite(share);
  return el("div", { class: "card agent-health-tile" },
    el("div", { class: "agent-health-head" }, agentHealthIcon(kind), el("small", { class: "muted" }, name)),
    el("b", {}, value),
    known ? el("meter", { min: 0, max: 100, high: 85, optimum: 0, value: Math.min(100, share), "aria-label": name }) : null,
    el("small", { class: "muted" }, detail));
}

function agentHealthView(h) {
  const m = h.machine;
  const o = h.ollama;
  const a = h.agent;
  const ramShare = m.ram_total ? (100 * m.ram_used) / m.ram_total : null;
  const tiles = [
    agentHealthTile("cpu", "CPU", percent(m.cpu_percent), `${m.cpu_count} threads`, m.cpu_percent),
    agentHealthTile("ram", "RAM", percent(ramShare), `${gigabytes(m.ram_used)} of ${gigabytes(m.ram_total)}`, ramShare),
    ...(m.gpus.length ? m.gpus.map((g) => agentHealthTile("gpu", "GPU", percent(g.percent),
      `${g.name} · ${gigabytes(g.memory_used)} of ${gigabytes(g.memory_total)} · ${g.temperature ?? "—"} °C`, g.percent))
      : [agentHealthTile("gpu", "GPU", "—", "No NVIDIA GPU could be read")]),
  ];
  const held = o.models.map((model) => `${model.name}: ${gigabytes(model.size)}, ${percent(model.size ? (100 * model.size_vram) / model.size : null)} on the GPU`);
  const ollama = [
    agentHealthTile("ollama", "Ollama", o.running ? "Running" : "Not answering",
      o.running ? `version ${o.version}` : "Start Ollama; the agent retries by itself"),
    agentHealthTile("ram", "Model in memory", o.models.length ? gigabytes(o.models.reduce((n, model) => n + model.size, 0)) : "None",
      held.join("; ") || "Ollama unloads an idle model after a few minutes"),
    agentHealthTile("cpu", "Ollama CPU", percent(o.cpu_percent), `${o.processes} processes · ${gigabytes(o.ram_used)} RAM`, o.cpu_percent),
  ];
  const agent = [
    agentHealthTile("calls", "Model calls, last hour", String(a.hour.calls), `limit ${a.max_calls_per_hour} · ${a.day.calls} in 24h`,
      a.max_calls_per_hour ? (100 * a.hour.calls) / a.max_calls_per_hour : null),
    agentHealthTile("calls", "Tokens, 24h", a.day.tokens.toLocaleString(), `limit ${a.max_tokens_per_day.toLocaleString()}`,
      a.max_tokens_per_day ? (100 * a.day.tokens) / a.max_tokens_per_day : null),
    agentHealthTile("ollama", "Answer time", a.latency_ms === null ? "—" : `${(a.latency_ms / 1000).toFixed(1)} s`,
      `${a.model} · average of recent findings`),
  ];
  const group = (title, items) => [el("h3", {}, title), el("div", { class: "agent-health-grid" }, items)];
  return [group("This machine", tiles), group("Ollama", ollama), group("Agent use", agent),
    el("p", { class: "muted" }, "Measured on the computer Watchpost runs on. Ollama figures include anything else that uses it.")];
}

// Reads every 5 s, and only while the tab is the one shown.
function agentHealthPanel() {
  const root = el("div", { class: "agent-health" }, el("p", { class: "muted" }, "Reading…"));
  let loaded = false;
  const poll = async () => {
    if (!root.isConnected) return;
    if (agentView.tab === "health" && !document.hidden) {
      try {
        root.replaceChildren(...agentHealthView(await api("/api/agent/health")).flat());
        loaded = true;
      } catch (e) {
        if (e.message === "Session expired") return;
        // A server not yet restarted has no such route.
        const why = e.status === 404 ? "Restart Watchpost to use this tab." : `Could not read the figures: ${e.message}`;
        root.replaceChildren(el("p", { class: "error", role: "alert" }, why));
        loaded = false;
      }
    }
    setTimeout(poll, loaded ? 5000 : 1000);
  };
  setTimeout(poll, 0);
  return root;
}

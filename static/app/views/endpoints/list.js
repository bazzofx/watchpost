// static/app/views/endpoints/list.js
// ---------- endpoints ----------
// GET /api/endpoints: the machines that send logs, their learning stage, learning pool and learned exceptions.
const ENDPOINT_ICONS = {
  server: "M3 4h18v6H3zM3 14h18v6H3zM7 7h.01M7 17h.01M11 7h6M11 17h6",
  web: "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
  firewall: "M3 5h18v14H3zM3 10h18M3 14.500h18M9 5v5M15 5v5M12 10v4.500M8 14.500V19M16 14.500V19",
  windows: "M3 5h18v11H3zM8 20h8M12 16v4",
};
const STAGE_ICONS = {
  learning: "M12 7c-2-2-5-2.500-9-2v13c4-.5 7 0 9 2c2-2 5-2.500 9-2V5c-4-.5-7 0-9 2zM12 7v13",
  review: "M10 4a6 6 0 1 0 0 12a6 6 0 0 0 0-12M14.500 14.500L20 20",
  learned: "M12 3l8 3v6c0 5-3.500 8-8 9.500C7.500 20 4 17 4 12V6zM8.500 12l2.500 2.500l4.500-5",
};
const STAGE_TEXT = { monitoring: "Not learned", learning: "Learning", review: "Ready to review", ready: "Ready" };
const STAGE_PILL = { monitoring: "tag", learning: "st-pending", review: "st-pending", ready: "st-ok" };
const ENDPOINT_STATE = { reporting: "st-ok", new: "st-ok", late: "st-degraded", silent: "st-failing", offline: "st-failing" };
const CONDITION_LABELS = { src_ip: "Source IP", user: "Account", dest_ip: "Destination", dest_port: "Port" };
const lineIcon = (path, label) => svgEl("svg", { viewBox: "0 0 24 24", class: "line-icon", ...(label ? { role: "img", "aria-label": label } : { "aria-hidden": "true" }) },
  label ? svgEl("title", {}, label) : null, svgEl("path", { d: path }));
const endpointHash = (host) => `#endpoints/${encodeURIComponent(host)}`;
const learnedBadge = () => el("span", { class: "learned-badge", title: "This endpoint has been through learning" }, lineIcon(STAGE_ICONS.learned, "Learned"));
const conditionText = (c) => Object.entries(c).map(([k, v]) => `${CONDITION_LABELS[k] || k} ${v}`).join(", ");
const countText = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

function endpointStage(e) {
  const icon = e.stage === "ready" ? STAGE_ICONS.learned : STAGE_ICONS[e.stage];
  return el("span", { class: `pill endpoint-stage ${STAGE_PILL[e.stage]}` }, icon ? lineIcon(icon) : null,
    e.stage === "learning" ? `Learning until ${fmtTime(e.learning.end).slice(0, 16)}` : STAGE_TEXT[e.stage]);
}

function endpointCard(e) {
  return el("a", { class: `card endpoint is-${e.state} stage-${e.stage}`, href: endpointHash(e.host) },
    el("span", { class: "endpoint-head" },
      el("span", { class: "endpoint-icon" }, lineIcon(ENDPOINT_ICONS[e.kind] || ENDPOINT_ICONS.server)),
      el("span", { class: "endpoint-name" }, el("strong", {}, e.host), e.learned ? learnedBadge() : null,
        el("small", {}, pill(e.state, ENDPOINT_STATE[e.state]), e.synthetic ? pill("demo", "tag") : null, mutedPill(e), ` last log ${agoText(e.last_seen)}`))),
    el("span", { class: "endpoint-logs" }, e.sources.map((s) => el("span", { class: "endpoint-log", title: s.why },
      el("i", { class: `dot is-${s.state}`, "aria-hidden": "true" }), el("span", {}, s.source), el("b", {}, s.events_24h.toLocaleString())))),
    el("span", { class: "endpoint-foot" }, endpointStage(e),
      e.pool_pending ? el("span", {}, `${countText(e.pool_pending, "finding")} in pool`) : null,
      e.exceptions ? el("span", {}, countText(e.exceptions, "exception")) : null));
}

const BELL_ICON = "M6 16v-5a6 6 0 0 1 12 0v5l2 2H4zM10 21h4";
const BELL_OFF_ICON = `${BELL_ICON}M3 3l18 18`;

// Turns "Log source went silent" alerts off for a server that is switched off on purpose, and back on.
// The hover text says what a press does. `redraw` shows the page again afterwards.
function silenceButton(e, redraw) {
  // undefined: the running server is older than this page.
  if (e.silence_mute === undefined || !can("admin")) return null;
  const muted = Boolean(e.silence_mute);
  const label = muted
    ? `"Log source went silent" alerts are OFF for ${e.host} (since ${fmtTime(e.silence_mute.since)}, by ${e.silence_mute.by}). Click to turn them back on.`
    : `Suppress "Log source went silent" alerts for ${e.host}. Use it when the server is turned off on purpose. Logs are still collected and other rules still alert.`;
  return el("button", { type: "button", class: `ghost silence-toggle${muted ? " is-muted" : ""}`, title: label,
    "aria-label": label, "aria-pressed": String(muted), onclick: () => guarded(async () => {
      await api("/api/endpoints/silence-mute", { method: "POST", body: { host: e.host, muted: !muted } });
      toast(`Silent-log alerts ${muted ? "on" : "off"} for ${e.host}`);
      await redraw();
    }) }, lineIcon(muted ? BELL_OFF_ICON : BELL_ICON));
}
// A globe, crossed out while paused.
const GLOBE_ICON = ENDPOINT_ICONS.web;
const GLOBE_OFF_ICON = `${GLOBE_ICON}M3 3l18 18`;

// Pauses "Server reached a new external destination" alerts for one server, and turns them back on.
function egressButton(e, redraw) {
  // undefined: the running server is older than this page.
  if (e.egress_mute === undefined || !can("admin")) return null;
  const muted = Boolean(e.egress_mute);
  const label = muted
    ? `New external host alerts are OFF for ${e.host} (since ${fmtTime(e.egress_mute.since)}, by ${e.egress_mute.by}). Click to turn them back on.`
    : `Pause new external host alerts for ${e.host}. Logs are still collected and other rules still alert. Hosts first reached while paused do not alert later.`;
  return el("button", { type: "button", class: `ghost silence-toggle${muted ? " is-muted" : ""}`, title: label,
    "aria-label": label, "aria-pressed": String(muted), onclick: () => guarded(async () => {
      await api("/api/endpoints/egress-mute", { method: "POST", body: { host: e.host, muted: !muted } });
      toast(`New external host alerts ${muted ? "on" : "off"} for ${e.host}`);
      await redraw();
    }) }, lineIcon(muted ? GLOBE_OFF_ICON : GLOBE_ICON));
}
const mutedPill = (e) => [e.silence_mute ? pill("silent alerts off", "st-degraded") : null,
  e.egress_mute ? pill("new host alerts off", "st-degraded") : null];

// Replays one endpoint's events in the dashboard's Live event stream.
const replayButton = (host) => el("button", { type: "button", class: "ghost", "aria-label": `Play back ${host}`, onclick: () => {
  globalThis.Playback.playHost(host);
  location.hash = "#dashboard";
} }, "▶ Play back");

async function endpointList() {
  const data = await readView("endpoints", () => api("/api/endpoints").catch((e) => {
    if (e.status === 404) throw new Error("Restart Watchpost to use the Endpoints page: the running server is older than this page.");
    throw e;
  }));
  if (!data) return;
  const reporting = data.endpoints.filter((e) => e.state !== "silent" && e.state !== "offline").length;
  render(
    el("div", { class: "page-head row" }, el("h1", {}, "Endpoints"),
      el("button", { type: "button", class: "ghost", onclick: () => guarded(endpointList) }, "Refresh")),
    el("p", { class: "muted" }, `${reporting} of ${countText(data.endpoints.length, "endpoint")} sending logs. The number beside each log is events in the last 24 hours.`),
    data.endpoints.length ? el("div", { class: "endpoint-grid" }, data.endpoints.map((e) => el("div", { class: "endpoint-cell" }, endpointCard(e),
      el("div", { class: "endpoint-tools" }, replayButton(e.host), silenceButton(e, endpointList),
        egressButton(e, endpointList)))))
      : el("div", { class: "card" }, el("p", { class: "muted" }, "No endpoint has sent logs yet. Install an agent from the Admin page to add one.")),
    data.unassigned.length ? el("div", { class: "card" }, el("h2", {}, "Logs without an endpoint"),
      el("p", { class: "muted" }, "These logs name no host. Start the source name with the endpoint's name, sent with the same API key, to place them."),
      table(["Log", "Status", "Last log", "Events 24h"], data.unassigned.map((s) => ({ cells: [
        el("code", {}, s.source), pill(s.state, ENDPOINT_STATE[s.state]), agoText(s.last_seen), { num: s.events_24h }] })))) : null);
}

// Posts an endpoint change, then redraws the page from the server's answer.
const endpointAction = (host, path, body, done) => guarded(async () => {
  const result = await api(path, { method: "POST", body });
  toast(typeof done === "function" ? done(result) : done);
  await endpointDetail(host);
});

// Forgetting learned commands drops nothing from the logs; learning again brings them back.
const removeLearned = (host, body) => guarded(async () => {
  let result;
  try { result = await api("/api/endpoints/process/remove", { method: "POST", body: { host, ...body } }); } catch (err) {
    if (err.status === 404) throw new Error("Restart Watchpost first: the running server is older than this page.");
    throw err;
  }
  toast(result.removed ? `${countText(result.removed, "command")} removed from learning` : `${countText(result.groups, "group")} removed from learning`);
  await endpointDetail(host);
});

// A second press does it: one stray click must not empty a pool.
function twiceButton(label, run) {
  let armed = false;
  const button = el("button", { type: "button", class: "ghost", onclick: () => {
    if (armed) return run();
    armed = true;
    button.textContent = `Press again: ${label.toLowerCase()}`;
    setTimeout(() => { armed = false; button.textContent = label; }, 4000);
  } }, label);
  return button;
}

// Taking entries out of the pool adds no exception: the rule alerts if it fires again.
const removeFindings = (e, ids) => guarded(async () => {
  let result;
  try { result = await api("/api/endpoints/pool/remove", { method: "POST", body: { host: e.host, finding_ids: ids } }); } catch (err) {
    if (err.status === 404) throw new Error("Restart Watchpost first: the running server is older than this page.");
    throw err;
  }
  toast(`${countText(result.removed, "finding")} removed from the pool`);
  await endpointDetail(e.host);
});
// Deletes the endpoint's stored data. The next log it sends brings it back as a new endpoint.
const removeEndpoint = (e) => confirm(`Remove ${e.host}? This permanently deletes its ${e.events.toLocaleString()} events, their alerts, and its learning and exceptions. It comes back as a new endpoint if it sends logs again.`) && guarded(async () => {
  let result;
  try { result = await api("/api/endpoints/remove", { method: "POST", body: { host: e.host } }); } catch (err) {
    if (err.status === 404) throw new Error("Restart Watchpost first: the running server is older than this page.");
    throw err;
  }
  toast(`${result.host} removed: ${countText(result.events, "event")}, ${countText(result.alerts, "alert")}`);
  location.hash = "#endpoints";
});
const readyButton = (e, cls) => el("button", { type: "button", class: cls,
  onclick: () => endpointAction(e.host, `/api/endpoints/learning/${e.learning.id}/ready`, {},
    (r) => (r.undecided ? `${e.host} is ready. ${countText(r.undecided, "finding")} without a decision cleared from the pool` : `${e.host} is ready`)) }, "Mark as ready");

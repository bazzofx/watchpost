// static/app/shell/router.js
function go(view, id) { location.hash = id ? `${view}/${id}` : view; }

// Narrow screens fold the nav into a sheet opened by the tab bar's More button (and the Menu button it replaced).
const phone = matchMedia("(max-width: 760px)");
const CORE_VIEWS = ["dashboard", "graph", "incidents", "alerts"];
// Menu labels are short; the page titles they open are longer. Hovering or a screen reader gets the full title.
const PAGE_TITLES = { graph: "Investigation graph", overview: "Metrics overview",
  matrix: "Detection rules", behaviours: "Traffic summaries", endpoints: "Endpoints and learning", agent: "Agentic SOC findings", health: "System health", account: "Account security", admin: "Administration" };
let moreLabel = "More";
// The More tab takes the open tool's name; a few are too long for a fifth of a phone.
const TAB_SHORT = { matrix: "Rules" };
function setMenu(open) {
  const rail = $("#rail");
  const wasOpen = rail.classList.contains("menu-open");
  rail.classList.toggle("menu-open", open);
  $("#nav-toggle").setAttribute("aria-expanded", String(open));
  const more = $("#tab-more");
  if (!more) return;
  const sheet = open && phone.matches;
  $("#sheet-scrim").hidden = !sheet;
  $("#main").inert = sheet; $("#strip").inert = sheet;
  more.setAttribute("aria-expanded", String(open));
  more.querySelector(".tab-label").textContent = open ? "Close" : moreLabel;
  // Focus the current tool when it lives in the sheet (that also scrolls it into view), else the first one.
  if (sheet && !wasOpen) {
    const tools = [...rail.querySelectorAll("#nav button")].filter(button => button.getClientRects().length);
    (tools.find(button => button.hasAttribute("aria-current")) || tools[0])?.focus();
  }
  if (!open && wasOpen && rail.contains(document.activeElement)) more.focus();
}
function setTabbar(on) { $("#tabbar").hidden = !on; if (!on) setMenu(false); }

function buildTabbar() {
  const bar = $("#tabbar");
  const ns = "http://www.w3.org/2000/svg";
  const dots = document.createElementNS(ns, "svg");
  dots.setAttribute("viewBox", "0 0 16 16"); dots.setAttribute("aria-hidden", "true");
  for (const x of [3, 8, 13]) {
    const c = document.createElementNS(ns, "circle");
    for (const [k, v] of Object.entries({ cx: x, cy: 8, r: 1.3 })) c.setAttribute(k, v);
    dots.append(c);
  }
  for (const view of CORE_VIEWS) {
    const src = $(`#nav button[data-view="${view}"]`);
    const b = el("button", { type: "button", "data-view": view, onclick: () => { setMenu(false); go(view); } },
      src.querySelector("svg").cloneNode(true), el("span", { class: "tab-label" }, src.textContent.trim()));
    bar.append(b);
  }
  bar.append(el("button", { type: "button", id: "tab-more", "aria-controls": "rail", "aria-expanded": "false",
    onclick: () => setMenu(!$("#rail").classList.contains("menu-open")) },
  dots,
  el("span", { class: "tab-label" }, "More")));
  $("#sheet-scrim").addEventListener("click", () => setMenu(false));
  phone.addEventListener("change", () => setMenu(false));
  const strip = $("#strip"), toggle = $("#status-toggle");
  const expand = (on) => { strip.classList.toggle("expanded", on); toggle.setAttribute("aria-expanded", String(on)); };
  toggle.addEventListener("click", (ev) => { ev.stopPropagation(); expand(!strip.classList.contains("expanded")); });
  // The whole compact strip is a large tap target on a phone; the button is the accessible control.
  strip.addEventListener("click", (ev) => { if (phone.matches && !ev.target.closest("a, button")) expand(!strip.classList.contains("expanded")); });
  for (const [view, title] of Object.entries(PAGE_TITLES)) {
    const b = $(`#nav button[data-view="${view}"]`);
    if (b) b.title = title;
  }
}

function syncTabbar(view) {
  const core = CORE_VIEWS.includes(view);
  for (const b of document.querySelectorAll("#tabbar [data-view]")) {
    const on = b.dataset.view === view;
    b.classList.toggle("active", on);
    if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  }
  const more = $("#tab-more");
  if (!more) return;
  const inSheet = !core && $(`#nav button[data-view="${view}"]`);
  more.classList.toggle("active", !core);
  if (inSheet) more.setAttribute("aria-current", "page"); else more.removeAttribute("aria-current");
  moreLabel = inSheet ? TAB_SHORT[view] || navLabel(view) : "More";
  if (!$("#rail").classList.contains("menu-open")) more.querySelector(".tab-label").textContent = moreLabel;
}
// #events is the Hunt page with field filters, so it has no menu entry of its own.
const navView = (view) => (view === "events" ? "hunt" : view);
const navLabel = (view) => $(`#nav button[data-view="${navView(view)}"]`)?.textContent.trim() || "";

// Detail pages link back to where the analyst came from ("← Graph"), or to their list.
function backLink(fallbackHash, fallbackLabel) {
  const from = detailTrail.at(-2) || "";
  const [view, id] = from.slice(1).split("/");
  let label = "";
  if (from && from !== location.hash) {
    if (view === "incidents" && id) label = `Incident #${id}`;
    else if (view === "alerts" && id) label = `Alert #${id}`;
    else if (view === "entity") label = "Entity";
    else if (view !== state.view) label = navLabel(view);
  }
  return label ? el("a", { href: from }, `← ${label}`) : el("a", { href: fallbackHash }, fallbackLabel);
}

// The shared password-free session has no personal account settings.
function viewerRedirect() {
  if (!state.demoSession) return false;
  toast("Read-only demo: account and admin are hidden");
  setTimeout(() => { history.replaceState(null, "", "#dashboard"); route(); });
  return true;
}

function route() {
  if (!state.user) return;
  let raw = location.hash === "#main" ? "" : location.hash.slice(1);
  if (raw === "live" || raw === "signin") { history.replaceState(null, "", "#dashboard"); raw = "dashboard"; }
  if (raw === "rules" || raw.startsWith("rules/")) {  // the old Rules & review page is now part of Detection rules
    if (raw === "rules") rulesActiveTab = "changes";  // the bare link is "change #N" on an asset
    raw = `matrix${raw.slice(5)}`;
    history.replaceState(null, "", `#${raw}`);
  }
  if (raw === "coverage" || raw.startsWith("coverage/")) {  // old bookmarks of the removed Coverage page
    raw = `matrix${raw.slice(8) || "/coverage"}`;
    history.replaceState(null, "", `#${raw}`);
  }
  if (raw === "matrix/noise") {  // the Noise Lab was a tab of Detection rules
    raw = "noise";
    history.replaceState(null, "", `#${raw}`);
  }
  showConsole();
  homeLinks();
  const [view, id, ...rest] = (raw || "dashboard").split("/");
  viewRevision++;
  if (view !== "hunt" || id) state.focusSearch = false;  // / requests focus on the plain Hunt route
  const here = `#${[view, id, ...rest].filter((p) => p !== undefined).join("/")}`;
  if (detailTrail.at(-1) !== here) {
    if (detailTrail.length) window.scrollTo(0, 0);
    const ancestor = detailTrail.indexOf(here);
    if (ancestor >= 0) detailTrail.length = ancestor + 1;
    else if (id && ["incidents", "alerts", "entity", "endpoints"].includes(view)) detailTrail.push(here);
    else detailTrail.splice(0, detailTrail.length, here);
  }
  state.view = view;
  state.viewId = id;
  if (view !== "matrix") closeRuleDrawer(true);
  document.body.dataset.view = view;
  state.keys = null;  // per-view shortcut keys; the view that owns them sets them again
  setMenu(false);
  document.querySelectorAll("#nav button").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === navView(view));
    if (b.dataset.view === navView(view)) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  });
  syncTabbar(navView(view));
  graphModule?.unmount();
  if (view !== "dashboard") Dash.unmount();
  const loading = el("p", { class: "route-state muted", role: "status" }, view === "graph" ? "Loading investigation graph…" : `Loading ${navLabel(view) || "view"}…`);
  render(loading);
  const views = { dashboard: socDashboard, graph: () => id === "incident" ? openGraph(null, Number(rest[0])) : openGraph(id), incidents: () => id ? incidentDetail(Number(id)) : incidentList(),
    alerts: () => (id ? alertDetail(Number(id)) : alerts()), events, overview, ingest,
    behaviours: behaviourList, agent: agentPage, matrix: () => rules(id), noise: noisePage, health,
    endpoints: () => (id ? endpointDetail(decodeURIComponent([id, ...rest].join("/"))) : endpointList()), admin, account, hunt: () => huntView(huntQueryFromHash([id, ...rest].join("/"))),
    entity: () => entityDetail(id, decodeURIComponent(rest.join("/"))) };
  const load = views[view] || socDashboard;
  guarded(async () => {
    try { await load(); }
    catch (error) {
      if (loading.isConnected) {
        render(el("p", { class: "error", role: "alert" }, error.message),
          view === "graph" ? el("button", { type: "button", onclick: route }, "Retry graph") : null);
      }
      throw error;
    }
  });
}

async function refreshBanner() {
  try {
    const h = await api("/api/health", { allow: [503] });  // 503 = failing, still a valid report
    const b = $("#banner");
    const bad = Object.entries(h.checks).filter(([, s]) => s !== "ok");
    const text = `System ${h.status}: ${bad.map(([n, s]) => `${n} ${s}`).join(", ")}. `;
    b.hidden = h.status === "ok";
    b.className = `banner ${h.status === "failing" ? "bad" : ""}`;
    // The banner is a live region and health pushes arrive often: rewrite it only when it says something new.
    if (b.firstChild?.textContent !== text) b.replaceChildren(text, el("a", { href: "#health" }, "Open Health for details and recovery steps."));
  } catch {
    const b = $("#banner");
    const text = "Cannot reach the Watchpost health endpoint. The server may be down.";
    b.hidden = false;
    b.className = "banner bad";
    if (b.textContent !== text) b.textContent = text;
  }
}

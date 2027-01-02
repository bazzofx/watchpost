import { observeCanvasSize } from "./canvas-size.js";
import { galaxyGroups } from "./graph-galaxy.js";
import { createSpaceMap } from "./graph-space.js";
import { limitCenter } from "./graph-camera.js";

// An evidence graph is a snapshot. All geometry is local; ids and detail pivots come from the API.
const Graph = (() => {
  const types = {
    incident: { name: "Incident", plural: "Incidents", color: "#bb99ff" },
    alert: { name: "Alert", plural: "Alerts", color: "#ffbd66" },
    host: { name: "Host", plural: "Hosts", color: "#5ce3ee" },
    user: { name: "User", plural: "Users", color: "#72eab1" },
    src_ip: { name: "Source IP", plural: "Source IPs", color: "#75aaff" },
  };
  const about = { incident: "Root of correlated activity", alert: "Detection / rule hit",
    host: "Endpoint / server", user: "Identity / account", src_ip: "Network address" };
  // Line icons and node shapes on a 24 unit grid, drawn as one path each.
  const ring = (x, y, r) => `M${x - r} ${y}a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0`;
  const paths = {
    target: ring(12, 12, 8) + ring(12, 12, 3) + "M12 1v4m0 14v4M1 12h4m14 0h4",
    search: ring(10.5, 10.5, 6.5) + "M16 16l5 5",
    expand: "M8 16l-5 5m0-5v5h5m8-13l5-5m-5 0h5v5",
    graph: ring(5, 5, 2.5) + ring(19, 5, 2.5) + ring(12, 12, 2.5) + ring(5, 19, 2.5) + ring(19, 19, 2.5) +
      "M7 7l3 3m4 0l3-3m-7 7l-3 3m7-3l3 3",
    filter: "M3 4h18l-7 8v6l-4 2v-8Z",
    users: ring(12, 6.5, 3.5) + "M6 21v-3a6 6 0 0 1 12 0v3M3 18H1v-2a5 5 0 0 1 4-5m14 0a5 5 0 0 1 4 5v2h-2M5 9a2.5 2.5 0 0 0 0-5m14 5a2.5 2.5 0 0 0 0-5",
    incident: "M12 3l10 18H2ZM12 10v5m0 2.8h.01",
    alert: "M12 2l10 10-10 10L2 12Z",
    src_ip: "M4 4h16v16H4Z",
    user: ring(12, 12, 9),
    host: "M12 2l9 5v10l-9 5-9-5V7Z",
    bridge: "M1 12h19m-3-3l3 3-3 3",
  };
  function icon(name, cls = "graph-glyph") {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg"), path = document.createElementNS(ns, "path");
    for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", fill: "none", stroke: "currentColor",
      "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round" })) svg.setAttribute(k, v);
    path.setAttribute("d", paths[name]);
    svg.append(path);
    return el("span", { class: cls, "aria-hidden": "true" }, svg);
  }
  const shape = (type) => icon(type, `graph-shape shape-${type}`);
  const CAPTURE = 3300;  // how long a replayed capture takes on the animation clock
  const severityColor = { critical: "#ff806f", high: "#ffac61", medium: "#f5db78", low: "#93b9ff", info: "#afc1d5" };
  const TURN = Math.PI * 2 / 110000;  // one turn in just under two minutes
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const cap = (s) => s[0].toUpperCase() + s.slice(1);
  let dispose = null;

  async function open(before, { incident } = {}) {
    const request = new AbortController();
    dispose = () => request.abort();
    const url = before ? "/api/graph?before=" + encodeURIComponent(before) : "/api/graph";
    const data = await readView("graph", async () => {
      const page = await api(url, { signal: request.signal });
      if (!Array.isArray(page?.nodes) || !Array.isArray(page?.edges)) {
        throw new Error("The graph response was incomplete. Please try again.");
      }
      return page;
    });
    if (!data || request.signal.aborted) return;
    const nodes = data.nodes.map((n) => ({
      ...n, color: n.type === "alert" ? severityColor[n.severity] : types[n.type].color,
      caption: n.type === "incident" ? `Incident ${n.ref}` : n.type === "alert" ? (n.techniques?.[0] || `Alert ${n.ref}`) : n.label,
    }));
    const edges = data.edges.map((e) => ({ ...e, a: nodes[e.source], b: nodes[e.target] }));
    const groups = galaxyGroups(nodes, edges);
    const space = createSpaceMap(groups, edges);
    const cameraKey = "wp.graph.a";
    const alerts = nodes.filter((n) => n.type === "alert").sort((a, b) => b.ref - a.ref);
    const incidents = nodes.filter((n) => n.type === "incident").sort((a, b) => a.ref - b.ref);
    const homesOf = (n) => [...(space.owners.get(n) || [n.group])].filter((g) => g.root.type === "incident")
      .sort((a, b) => a.root.ref - b.root.ref);
    let activeGroups = [], focusStart = 0, incidentFilter = "all";
    let paused = false, bridges = true, capture = null, clock = 0, toastTimer = 0;
    const shownTypes = new Set(Object.keys(types));
    let severity = "all", visible = [], links = [], selected = null, neighborhood = new Set();
    let width = 0, height = 0, zoom = 1, scale = 1, bounds, cx = 0, cy = 0;
    let frame = 0, stopSizing, drag = null, holdTimer = 0;
    let onScreen = false, elapsed = 0, previous = null;
    let speed = 0, dirty = true, painted = 0;
    let lastTap = null, followingFit = true, flight = null, locked = null;
    const pointers = new Map(), controller = new AbortController(), signal = controller.signal;
    const mobile = matchMedia("(max-width: 760px)");
    // Tablets and touch laptops are wider than the phone layout but still have no hover click.
    const coarse = matchMedia("(hover: none), (pointer: coarse)");
    const canvas = el("canvas", { class: "graph-canvas", tabindex: "0", role: "group",
      "aria-description": "Tap or use arrow keys to inspect. Shift and arrow keys pan. Drag a node to pin it. Space toggles a pin. Double-click to unpin and fit.",
      "aria-label": "Investigation graph. Use the arrow keys to inspect nodes and Enter to open details." });
    const ctx = canvas.getContext("2d");
    const tip = el("div", { class: "graph-tip", hidden: true, role: "status" });
    const hover = el("div", { class: "graph-hover", hidden: true, "aria-hidden": "true" });
    const empty = el("div", { class: "graph-empty", hidden: true });
    const toast = el("div", { class: "graph-toast", hidden: true, role: "status" });
    const counts = el("div", { class: "graph-counts", "aria-live": "polite" });
    const motionText = el("span", { class: "graph-motion" });
    const zoomText = el("output", { "aria-label": "Zoom level" });
    const chip = (content, action, attrs = {}) => el("button", { type: "button", class: "graph-btn", onclick: action, ...attrs }, content);
    const zoomBy = (factor) => zoomAt(width / 2, height / 2, factor);
    const camera = el("div", { class: "graph-camera", role: "group", "aria-label": "Graph camera" },
      chip("\u2212", () => zoomBy(1 / 1.25), { "aria-label": "Zoom out" }), zoomText,
      chip("+", () => zoomBy(1.25), { "aria-label": "Zoom in" }));
    const limit = data.limited || before ? el("p", { class: "graph-limit" }, "Sample of alert evidence ",
      data.next_before ? el("a", { href: "#graph/" + data.next_before }, "Older alerts") : null,
      before ? [" ", el("a", { href: "#graph" }, "Latest alerts")] : null) : null;
    const stage = el("div", { class: "graph-stage" }, canvas, tip, hover, empty, toast,
      el("div", { class: "graph-overlay" },
        el("div", { class: "graph-status" }, el("i", { class: "graph-dot", "aria-hidden": "true" }), motionText, counts, limit),
        camera));

    // Paging is the only time choice the API offers: this page of alerts, or the one before it.
    function pageSelect(label) {
      const here = before ? "#graph/" + before : "#graph";
      const options = [["#graph", "Latest alerts"]];
      if (before) options.push([here, "Before alert " + before]);
      if (data.next_before) options.push(["#graph/" + data.next_before, "Older alerts"]);
      const select = el("select", { class: "graph-select", "aria-label": label, disabled: options.length < 2,
        onchange: () => { location.hash = select.value.slice(1); } },
      options.map(([value, text]) => el("option", { value, selected: value === here }, text)));
      return select;
    }

    const search = el("input", { type: "search", class: "graph-query", placeholder: "Search entities, IPs, users, hosts...",
      "aria-label": "Find a node", autocomplete: "off", oninput: searchNodes });
    const results = el("div", { class: "graph-results" });
    const linkButton = chip(icon("graph"), toggleBridges, { class: "graph-btn graph-icon graph-links",
      title: "Toggle shared evidence connections", "aria-label": "Toggle shared connections" });
    const expandButton = chip(icon("expand"), () => expand(!desk.classList.contains("expanded")),
      { class: "graph-btn graph-icon graph-expand", title: "Expand graph", "aria-label": "Expand graph", "aria-pressed": "false" });
    const head = el("header", { class: "graph-head" },
      el("div", { class: "graph-headline" }, el("h1", { id: "graph-title" }, "Investigation graph"),
        el("p", {}, "Explore the evidence connecting alerts, entities and incidents.")),
      el("div", { class: "graph-controls" },
        el("div", { class: "graph-search" }, el("label", { class: "graph-searchbox" }, icon("search"), search), results),
        chip(icon("target"), () => { locked = null; select(null); fit(); },
          { class: "graph-btn graph-icon graph-fit", title: "Fit graph", "aria-label": "Fit graph to screen" }),
        expandButton, linkButton,
        el("label", { class: "graph-range" }, el("span", {}, "Alert range"), pageSelect("Alert range"))));

    const pauseButton = chip("", () => { paused = !paused; showMotion(); wake(); }, { class: "graph-btn graph-pause" });
    const footer = el("footer", { class: "graph-footer" },
      el("span", { class: "graph-hint" }, el("i", { class: "graph-dot", "aria-hidden": "true" }), el("b", {}, "Evidence snapshot"),
        mobile.matches ? " \u00b7 Tap to inspect \u00b7 Pinch to zoom" : " \u00b7 Drag to pan \u00b7 Scroll to zoom \u00b7 Click an incident to open it"),
      el("div", { class: "graph-actions" }, pauseButton, chip("Reset", reset, { title: "Reset filters, pins and camera" }),
        chip([icon("alert"), "Replay capture"], replay, { class: "graph-btn graph-capture", title: "Replay the capture of the newest alert" })));

    const option = (value, text) => el("option", { value }, text);
    const incidentSelect = el("select", { class: "graph-select", onchange: () => { incidentFilter = incidentSelect.value; update(); } },
      option("all", "All incidents"), incidents.map((n) => option(String(n.ref), `INC-${n.ref} \u00b7 ${n.label}`)));
    const typeSelect = el("select", { class: "graph-select", onchange: () => {
      shownTypes.clear();
      const chosen = typeSelect.value;
      for (const t of chosen === "all" ? Object.keys(types) : [chosen, "incident"]) shownTypes.add(t);
      update(); typeSelect.value = chosen;
    } }, option("all", "All types"), Object.entries(types).map(([key, t]) => option(key, t.name)),
    el("option", { value: "custom", hidden: true }, "Custom"));
    const severities = ["all", ...Object.keys(severityColor)];
    const severitySelect = el("select", { class: "graph-select", onchange: () => { severity = severitySelect.value; update(); } },
      severities.map((s) => option(s, s === "all" ? "All severities" : cap(s))));
    const row = (text, control) => el("label", {}, el("span", {}, text), control);
    const legendText = (name, note) => el("span", { class: "graph-legend-text" }, name, el("small", {}, note));
    const typeButtons = Object.entries(types).map(([key, t]) => {
      const count = nodes.filter((n) => n.type === key).length;
      return chip([shape(key), legendText(t.name, `${about[key]} (${count})`)], () => {
        if (shownTypes.has(key)) shownTypes.delete(key); else shownTypes.add(key);
        update();
      }, { class: "graph-btn graph-type", "data-type": key, "aria-label": t.plural });
    });
    const bridgeKey = chip([shape("bridge"), legendText("Shared evidence (cross-incident)", "Entity present in multiple incidents")],
      toggleBridges, { class: "graph-btn graph-bridge-key" });
    const filterState = el("small", { class: "graph-filter-state" });
    const panel = (cls, glyph, title, body, open, extra) => el("details", { class: "graph-panel " + cls, open },
      el("summary", {}, icon(glyph), title, extra), body);
    const key = panel("graph-key", "filter", el("span", {}, "Filters & Legend"),
      el("div", { class: "graph-key-body" },
        el("div", { class: "graph-form" }, row("Alert range", pageSelect("Alert page")), row("Incident", incidentSelect),
          row("Entity type", typeSelect), row("Severity", severitySelect)),
        el("div", { class: "graph-legend" }, typeButtons, bridgeKey)), !mobile.matches, filterState);
    const sharedTitle = el("span", {}, "Shared entities");
    const sharedList = el("div", { class: "space-bridges" });
    const detailTitle = el("span", {}, "Selected evidence");
    const detailHint = el("p", { class: "graph-hint-text" }, "Select an incident or an evidence node to reveal details.");
    const detailBody = el("div", { class: "graph-selected-body" }, detailHint);
    const timeline = el("div", { class: "graph-timeline" }, alerts.slice(0, 8).map((n) =>
      chip([n.title || n.label, el("small", {}, [`Alert ${n.ref}`, n.severity, n.rule].filter(Boolean).join(" \u00b7 "))],
        () => { if (!visible.includes(n)) reset(); reveal(n); }, { class: "graph-btn graph-event" })));
    if (!alerts.length) timeline.append(el("p", { class: "graph-hint-text" }, "No alerts yet."));
    const inspector = el("aside", { class: "graph-inspector", tabindex: "-1", "aria-label": "Graph inspector" }, key,
      panel("graph-shared", "users", sharedTitle, sharedList, true),
      panel("graph-selected", "alert", detailTitle, detailBody, true),
      panel("graph-activity", "graph", el("span", {}, "Activity"), timeline, false));
    const desk = el("section", { class: "graph-desk graph-space", "aria-labelledby": "graph-title",
      onkeydown: (ev) => { if (ev.key === "Escape" && desk.classList.contains("expanded")) expand(false); } },
    el("div", { class: "graph-column" }, head, el("div", { class: "graph-map" }, stage), footer), inspector);
    render(desk);

    function expand(on) {
      desk.classList.toggle("expanded", on);
      expandButton.setAttribute("aria-pressed", String(on));
    }
    function showMotion() {
      const text = Motion.reduced.matches ? "Animation off (reduced motion)" : paused ? "Animation paused" : "Animation active";
      if (motionText.textContent !== text) motionText.textContent = text;
      pauseButton.textContent = paused ? "\u25b6 Resume animation" : "\u2161 Pause animation";
      pauseButton.disabled = Motion.reduced.matches;
    }
    function showBridges() {
      for (const b of [linkButton, bridgeKey]) b.setAttribute("aria-pressed", String(bridges));
    }
    function toggleBridges() { bridges = !bridges; showBridges(); requestDraw(); }
    function announce(title, note) {
      clearTimeout(toastTimer);
      toast.replaceChildren(icon("graph"), el("div", {}, el("b", {}, title), el("small", {}, note)));
      toast.hidden = false;
      toastTimer = setTimeout(() => { toast.hidden = true; }, 3200);
    }
    function reveal(n) {
      if (mobile.matches) key.open = false;
      stage.scrollIntoView({ block: "nearest" });
      resize(); focusNode(n, coarse.matches);
    }
    function focusIncident(root) {
      if (!visible.includes(root)) {
        incidentFilter = "all"; severity = "all"; shownTypes.add("incident"); update();
      }
      reveal(root);
    }
    // Draws the newest real alert arriving again. Nothing is added to the evidence.
    function replay() {
      const n = alerts.find((a) => visible.includes(a));
      if (!n) { announce("No alert to replay", "Change the filters to show alerts."); return; }
      paused = false; showMotion(); locked = null; select(null);
      announce("Replaying capture \u00b7 Alert " + n.ref, n.title || n.label);
      if (Motion.reduced.matches) { reveal(n); return; }
      fit(); capture = { node: n, start: clock }; wake();
    }
    function reset() {
      for (const t of Object.keys(types)) shownTypes.add(t);
      severity = "all"; incidentFilter = "all"; search.value = "";
      for (const n of nodes) n.pinned = false;
      capture = null; paused = false; bridges = true; toast.hidden = true;
      showMotion(); showBridges(); update(); wake();
    }

    let labelOrder = [];
    function update() {
      const matches = new Set(nodes.filter((n) => n.severity === severity));
      // Entities have no severity of their own. Keep the evidence of matching alerts.
      if (severity !== "all") {
        for (const e of edges) if (e.type === "evidence" && matches.has(e.a)) matches.add(e.b);
      }
      const home = incidents.find((n) => String(n.ref) === incidentFilter)?.group;
      if (!home) incidentFilter = "all";
      visible = nodes.filter((n) => shownTypes.has(n.type) && (severity === "all" || matches.has(n)) &&
        (!home || n.group === home || space.owners.get(n)?.has(home)));
      const included = new Set(visible);
      links = edges.filter((e) => included.has(e.a) && included.has(e.b));
      activeGroups = groups.filter(group => {
        group.shown = group.members.filter(n => included.has(n));
        return group.shown.length;
      });
      space.layout(activeGroups, width, height);
      const shared = space.shared.filter(([n]) => included.has(n));
      sharedTitle.textContent = `Shared entities (${shared.length})`;
      sharedList.replaceChildren(...shared.map(([n]) => chip([shape(n.type), el("strong", {}, n.label),
        el("small", {}, `(${homesOf(n).map((g) => "INC-" + g.root.ref).join(", ")})`)],
      () => reveal(n), { class: "graph-btn graph-shared-item" })));
      if (!shared.length) sharedList.append(el("p", { class: "graph-hint-text" }, "No shared entities in view."));

      for (const n of visible) n.degree = 0;
      for (const e of links) { e.a.degree++; e.b.degree++; }
      // Prefer identifiable entities and incident hubs as labels compete for space.
      labelOrder = [...visible].sort((a, b) => (b.type === "incident") - (a.type === "incident") ||
        (a.type === "alert") - (b.type === "alert") || b.degree - a.degree);
      for (const b of typeButtons) b.setAttribute("aria-pressed", String(shownTypes.has(b.dataset.type)));
      severitySelect.value = severity; incidentSelect.value = incidentFilter;
      const others = [...shownTypes].filter((t) => t !== "incident");
      typeSelect.value = shownTypes.size === typeButtons.length ? "all" : shownTypes.has("incident") && others.length < 2
        ? others[0] || "incident" : "custom";
      if (capture && !included.has(capture.node)) capture = null;
      const count = (v, singular) => el("span", {}, el("b", {}, v), ` ${singular}${v === 1 ? "" : "s"}`);
      counts.replaceChildren(count(visible.length, "node"), count(links.length, "link"));
      const filters = [];
      if (incidentFilter !== "all") filters.push("INC-" + incidentFilter);
      if (severity !== "all") filters.push(cap(severity));
      if (shownTypes.size !== typeButtons.length) filters.push(`${shownTypes.size}/${typeButtons.length} types`);
      filterState.textContent = filters.join(" · ");
      empty.hidden = !!visible.length;
      empty.textContent = nodes.length ? "No matching nodes. Try another filter or turn on more node types." : "No alerts yet. Detected alerts and their evidence will appear here.";
      locked = null;
      select(null);
      searchNodes(); fit();
    }

    function searchNodes() {
      const query = search.value.trim().toLowerCase();
      results.replaceChildren();
      if (!query) return;
      const matches = labelOrder.filter(n => [n.label, n.title, n.caption, n.ref, n.rule]
        .some(value => value != null && String(value).toLowerCase().includes(query)));
      for (const n of matches.slice(0, 8)) {
        results.append(chip([el("small", {}, types[n.type].name, n.ref ? ` #${n.ref}` : ""),
          n.title || n.label], (ev) => {
          if (mobile.matches) key.open = false;
          canvas.focus({ preventScroll: true }); stage.scrollIntoView({ block: "nearest" });
          resize(); focusNode(n, ev.pointerType === "touch");
        }, { class: "graph-btn graph-result" }));
      }
      if (!matches.length) results.append(el("small", { role: "status" }, "No matching nodes."));
    }

    function focusNode(n, viaTouch) {
      locked = n; select(n, viaTouch); followingFit = false;
      flight = { n, x: cx, y: cy, zoom, start: elapsed, endZoom: Math.min(bounds.maxZoom, Math.max(zoom, 2)) };
      requestDraw();
    }

    function setZoom(value) {
      zoom = value;
      const label = `${Math.round(zoom * 100)}%`;
      if (zoomText.textContent !== label) zoomText.textContent = label;
    }

    function fit() {
      flight = null; followingFit = true;
      bounds = { left: 0, right: width, top: 0, bottom: height, scale: 1, maxZoom: 8 };
      scale = bounds.scale;
      cx = (bounds.left + bounds.right) / 2; cy = (bounds.top + bounds.bottom) / 2;
      setZoom(1); requestDraw();
    }

    function constrain() {
      const center = limitCenter(bounds, visible, width, height, zoom, cx, cy);
      cx = center.x; cy = center.y;
    }

    function pan(dx, dy) {
      followingFit = false; flight = null;
      cx -= dx / (scale * zoom); cy -= dy / (scale * zoom);
      constrain(); requestDraw();
    }

    function resize(w = stage.clientWidth, h = stage.clientHeight, dpr = Math.min(window.devicePixelRatio || 1, 2)) {
      if (!w || !h) return;
      const layoutChanged = width !== w || height !== h;
      if (!layoutChanged && canvas.width === Math.round(w * dpr) && canvas.height === Math.round(h * dpr)) return;
      width = w; height = h;
      canvas.width = Math.round(width * dpr); canvas.height = Math.round(height * dpr);
      ctx.setTransform(canvas.width / width, 0, 0, canvas.height / height, 0, 0);
      if (!layoutChanged) { requestDraw(); return; }
      space.layout(activeGroups, width, height);
      fit();
    }

    function zoomAt(x, y, factor) {
      followingFit = false; flight = null;
      const next = clamp(zoom * factor, 1, bounds.maxZoom);
      cx += (x - width / 2) / scale * (1 / zoom - 1 / next);
      cy += (y - height / 2) / scale * (1 / zoom - 1 / next);
      setZoom(next); constrain(); requestDraw();
    }

    // A hover pointer reads the selection in the inspector. Phones and touch screens keep it on the map.
    function placeTip() {
      const floating = mobile.matches || coarse.matches;
      if (floating && tip.parentNode !== stage) canvas.after(tip);
      else if (!floating && tip.parentNode !== detailBody) detailBody.append(tip);
      if (!floating) { tip.style.left = ""; tip.style.top = "auto"; }
      detailHint.hidden = !!selected && !floating;
    }

    function select(n, viaTouch = false) {
      const needsTouchAction = n && viaTouch && !tip.querySelector("button.graph-investigate");
      if (n === selected && !needsTouchAction) return;
      selected = n;
      if (n) focusStart = performance.now();
      neighborhood = new Set([n]);
      detailTitle.textContent = n ? "Selected " + (n.type === "src_ip" ? "source IP" : types[n.type].name.toLowerCase()) : "Selected evidence";
      if (n) {
        for (const e of links) {
          if (e.a === n) neighborhood.add(e.b);
          if (e.b === n) neighborhood.add(e.a);
        }
        const homes = homesOf(n);
        const name = types[n.type].name + (n.ref != null ? " #" + n.ref : "");
        const meta = [name, n.severity, ...homes.filter(g => g.root !== n).map(g => g.root.caption)];
        const neighbors = [...neighborhood].filter(v => v !== n);
        const badge = n.severity ? el("span", { class: `graph-badge sev-${n.severity}` }, cap(n.severity)) : null;
        const info = el("div", { class: "graph-tip-info" },
          el("div", { class: "graph-tip-head" }, shape(n.type), el("strong", {}, n.title || n.label), badge),
          el("small", { class: "graph-tip-meta" }, meta.filter(Boolean).join(" \u00b7 ")));
        const field = (label, value) => value && el("div", { class: "graph-field" }, el("span", {}, label), el("span", {}, value));
        const tags = homes.map((g) => chip("INC-" + g.root.ref, () => focusIncident(g.root),
          { class: "graph-btn graph-tag", title: g.root.label }));
        const related = neighbors.slice(0, 4).map(v => v.type === "alert" ? "Alert " + v.ref : v.caption).join(", ") +
          (neighbors.length > 4 ? ` +${neighbors.length - 4} more` : "");
        info.append(...[field("Type", name), n.title ? field("Detector", n.label) : field("Value", n.label),
          field("Rule", n.rule), field("Techniques", n.techniques?.join(", ")),
          tags.length ? el("div", { class: "graph-field graph-seen" }, el("span", {}, "Seen in"),
            el("span", { class: "graph-tags" }, tags)) : null,
          field("Related", related)].filter(Boolean));
        if (!homes.length && n.type !== "incident") info.append(el("span", { class: "graph-tip-note" }, "Unassigned evidence"));
        if (n.rule) info.append(el("span", { class: "graph-tip-rule" }, [n.rule, ...(n.techniques || [])].join(" \u00b7 ")));
        const list = (title, items) => el("details", { class: "space-list", ontoggle: requestDraw },
          el("summary", {}, title), el("ul", {}, items.map(v => el("li", {},
            v.type === "alert" ? `Alert ${v.ref} \u00b7 ${v.title || v.label}` : v.caption))));
        if (n.type === "incident") {
          const members = visible.filter(v => space.owners.get(v)?.has(n.group));
          if (members.length) info.append(list(members.length === 1 ? "1 entity" : `${members.length} entities`, members));
        }
        info.append(list(`${neighbors.length} connection${neighbors.length === 1 ? "" : "s"}`, neighbors));
        const action = mobile.matches || coarse.matches || viaTouch
          ? chip("Investigate", () => detail(n), { class: "graph-btn graph-investigate" })
          : el("a", { class: "graph-detail", href: detailPath(n) }, "Investigate");
        const clear = chip("\u00d7", () => { locked = null; select(null); }, { class: "graph-btn graph-clear",
          title: "Clear selection", "aria-label": "Clear selection" });
        tip.replaceChildren(action, clear, info);
        hover.hidden = true;
      }
      tip.hidden = !n;
      placeTip();
      canvas.classList.toggle("over-node", !!n);
      requestDraw();
    }

    // The discs turn like the dashboard globe, and hold still while someone is inspecting.
    function drifting() {
      return !paused && !Motion.reduced.matches && !selected && !drag && !flight && zoom <= 1.4 && visible.length > 0;
    }

    function draw(time) {
      frame = 0;
      if (!width || !height || !onScreen || document.hidden) return;
      // Slow motion reads the same at 30 frames a second and costs half as much.
      if (!dirty && time - painted < 30) { requestDraw(true); return; }
      dirty = false; painted = time;
      const dt = previous === null ? 0 : time - previous;
      previous = time; elapsed += dt;
      const reduced = Motion.reduced.matches;
      if (pauseButton.disabled !== reduced) showMotion();
      if (flight) {
        const t = reduced ? 1 : clamp((elapsed - flight.start) / 460, 0, 1);
        const k = t * t * (3 - 2 * t);
        cx = flight.x + (flight.n.x - flight.x) * k; cy = flight.y + (flight.n.y - flight.y) * k;
        setZoom(clamp(flight.zoom + (flight.endZoom - flight.zoom) * k, 1, bounds.maxZoom));
        constrain(); if (t === 1) flight = null;
      }

      const step = Math.min(dt, 60);
      if (!reduced && !paused) clock += step;
      speed = reduced || paused ? 0 : speed + ((drifting() ? 1 : 0) - speed) * Math.min(1, step / 180);
      if (speed > .01) space.turn(space.angle - speed * step * TURN, width, height);
      if (capture && (reduced || clock - capture.start >= CAPTURE)) {
        const n = capture.node;
        capture = null;
        if (!selected && !drag) { locked = n; select(n); }
      }

      ctx.clearRect(0, 0, width, height);
      const focus = selected && !reduced ? clamp((time - focusStart) / 160, 0, 1) : 1;
      space.draw(ctx, { active: activeGroups, visible, links, selected, neighborhood, width, height, zoom, cx, cy, focus,
        time: reduced ? 0 : clock, spiders: true, bridges, capture });
      if (selected && tip.parentNode === stage) {
        const w = tip.offsetWidth, h = tip.offsetHeight;
        tip.style.left = (mobile.matches ? 8 : selected.px < width / 2 ? width - w - 12 : 12) + "px";
        tip.style.top = (selected.py < height / 2 ? Math.max(6, height - h - 9) : 9) + "px";
      }
      if (flight || focus < 1) requestDraw();
      else if (!reduced && !paused) requestDraw(true);
      else previous = null;  // the loop rests; the next frame starts from where this one stopped
    }

    function requestDraw(drift) {
      if (drift !== true) dirty = true;
      if (!frame && onScreen && !document.hidden) frame = requestAnimationFrame(draw);
    }
    function hit(p) {
      let closest = null, dist = Infinity;
      for (const n of visible) {
        const d = Math.hypot(n.px - p.x, n.py - p.y);
        if (d < dist && d <= Math.max(n.r + 4, mobile.matches ? 15 : 10)) { closest = n; dist = d; }
      }
      return closest;
    }
    function point(ev) {
      const r = canvas.getBoundingClientRect();
      return { x: ev.clientX - r.left, y: ev.clientY - r.top };
    }
    function detailPath(n) {
      return n.type === "alert" || n.type === "incident" ? "#" + n.type + "s/" + n.ref
        : "#entity/" + n.type + "/" + encodeURIComponent(n.label);
    }
    function detail(n) {
      location.hash = detailPath(n);
    }
    function pinch() {
      const [a, b] = pointers.values();
      return { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, distance: Math.max(1, Math.hypot(a.x - b.x, a.y - b.y)) };
    }
    canvas.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0) return;
      canvas.classList.add("pointer-focus");
      flight = null; hover.hidden = true;
      canvas.setPointerCapture(ev.pointerId);
      const p = point(ev); pointers.set(ev.pointerId, p);
      clearTimeout(holdTimer);
      if (pointers.size === 1) {
        drag = { start: p, node: hit(p), moved: false };
        if (ev.pointerType === "touch" && drag.node) holdTimer = setTimeout(() => {
          drag.inspected = true; select(drag.node, true);
        }, 420);
      }
      if (pointers.size === 2) { lastTap = null; drag = { pinch: pinch(), moved: true }; }
      locked = null; select(null);
    });
    canvas.addEventListener("pointermove", (ev) => {
      const p = point(ev), prev = pointers.get(ev.pointerId);
      if (!prev) {
        if (ev.pointerType === "touch") return;
        const under = hit(p);
        select(locked || under);
        // A second look at another node while one stays selected.
        hover.hidden = !under || under === selected || coarse.matches;
        if (!hover.hidden) {
          hover.replaceChildren(el("b", {}, under.title || under.label),
            el("span", {}, [types[under.type].name, under.severity].filter(Boolean).join(" \u00b7 ")));
          hover.style.left = clamp(p.x + 13, 5, Math.max(5, width - 246)) + "px";
          hover.style.top = Math.max(5, p.y - 55) + "px";
        }
        return;
      }
      pointers.set(ev.pointerId, p);
      if (pointers.size === 2) {
        const next = pinch(), old = drag.pinch;
        if (old) {
          pan(next.x - old.x, next.y - old.y);
          zoomAt(next.x, next.y, next.distance / old.distance);
        }
        drag.pinch = next; return;
      }
      if (pointers.size !== 1) return;
      if (!drag.moved && Math.hypot(p.x - drag.start.x, p.y - drag.start.y) < 4) return;
      clearTimeout(holdTimer); select(null);
      const from = drag.moved ? prev : drag.start;
      drag.moved = true;
      if (drag.node) {
        const x = clamp(p.x, 0, width), y = clamp(p.y, 0, height);
        drag.node.pinned = true; followingFit = false;
        drag.node.x = clamp(cx + (x - width / 2) / (scale * zoom), 6, width - 6);
        drag.node.y = clamp(cy + (y - height / 2) / (scale * zoom), 6, height - 6);
        drag.node.pinX = drag.node.x / width; drag.node.pinY = drag.node.y / height;
        requestDraw();
      } else pan(p.x - from.x, p.y - from.y);
    });
    function release(ev) {
      if (!pointers.delete(ev.pointerId)) return;
      clearTimeout(holdTimer);
      const releasedInPlace = ev.type === "pointerup" && !drag.moved;
      if (releasedInPlace && drag.inspected) locked = drag.node;
      const tap = releasedInPlace && !drag.inspected;
      const n = drag.node;
      drag = pointers.size ? { moved: true, pinch: pointers.size === 2 ? pinch() : null } : null;
      if (tap && ev.pointerType === "touch") {
        const p = point(ev);
        if (lastTap && n === lastTap.n && ev.timeStamp - lastTap.time < 400 &&
            Math.hypot(p.x - lastTap.x, p.y - lastTap.y) < 16) resetNode(n);
        else { lastTap = { ...p, n, time: ev.timeStamp }; locked = n; select(n, true); }
      } else if (tap && n) {
        // A click on an incident hub opens its case. Hovering has already shown its details;
        // touch screens have no hover, so there a tap keeps showing them with Investigate.
        if (n.type === "incident") { detail(n); return; }
        locked = n;
        select(n);
      } else { lastTap = null; requestDraw(); }
    }
    function resetNode(n) {
      lastTap = null;
      if (n?.pinned) { n.pinned = false; space.layout(activeGroups, width, height); }
      locked = null; select(null); fit();
    }
    canvas.addEventListener("pointerup", release); canvas.addEventListener("pointercancel", release);
    canvas.addEventListener("lostpointercapture", release);
    canvas.addEventListener("dblclick", ev => resetNode(hit(point(ev))));
    canvas.addEventListener("pointerleave", () => { hover.hidden = true; if (!drag && !mobile.matches) select(locked); });
    canvas.addEventListener("wheel", (ev) => {
      ev.preventDefault(); locked = null; select(null); hover.hidden = true;
      const p = point(ev); zoomAt(p.x, p.y, Math.exp(-clamp(ev.deltaY, -200, 200) * 0.0025));
    }, { passive: false });
    canvas.addEventListener("keydown", (ev) => {
      canvas.classList.remove("pointer-focus");
      if (!visible.length) return;
      if (ev.key === "Enter" && selected) detail(selected);
      else if (ev.key === "Escape") { locked = null; select(null); }
      else if (ev.key === " " && selected) {
        selected.pinX = selected.x / width; selected.pinY = selected.y / height;
        selected.pinned = !selected.pinned;
        space.layout(activeGroups, width, height); requestDraw();
      } else if (["ArrowRight", "ArrowDown", "ArrowLeft", "ArrowUp"].includes(ev.key)) {
        if (ev.shiftKey) {
          pan(({ ArrowRight: -60, ArrowLeft: 60 })[ev.key] || 0, ({ ArrowDown: -60, ArrowUp: 60 })[ev.key] || 0);
          ev.preventDefault(); return;
        }
        const forward = ["ArrowRight", "ArrowDown"].includes(ev.key), i = visible.indexOf(selected);
        const next = visible[i < 0 ? 0 : (i + (forward ? 1 : -1) + visible.length) % visible.length];
        if (next.px < 20 || next.px > width - 20 || next.py < 20 || next.py > height - 20) fit();
        locked = next; select(next);
      } else return;
      ev.preventDefault();
    });
    canvas.addEventListener("blur", ev => {
      canvas.classList.remove("pointer-focus");
      // Moving to the inspector or the toolbar keeps the selection that they describe.
      if (!desk.contains(ev.relatedTarget)) { locked = null; select(null); }
    });
    mobile.addEventListener("change", () => { key.open = !mobile.matches; placeTip(); }, { signal });
    coarse.addEventListener("change", placeTip, { signal });
    function wake() {
      previous = null;
      cancelAnimationFrame(frame); frame = 0; showMotion(); requestDraw();
    }
    Motion.reduced.addEventListener("change", wake, { signal });
    document.addEventListener("visibilitychange", wake, { signal });
    const intersection = new IntersectionObserver(([entry]) => { onScreen = entry.isIntersecting; wake(); });
    intersection.observe(stage);
    stopSizing = observeCanvasSize(stage, resize);
    dispose = () => {
      saveCamera(cameraKey, { scale: scale * zoom, cx, cy, fit: followingFit, severity, types: [...shownTypes],
        incident: incidentFilter });
      onScreen = false; controller.abort(); stopSizing(); intersection.disconnect(); clearTimeout(toastTimer);
      clearTimeout(holdTimer); cancelAnimationFrame(frame);
    };
    // "← Graph" from a detail page comes back to the same filters and camera (this tab only).
    const saved = readCamera(cameraKey) || { ...readCamera("wp.graph"), fit: true };
    if (saved) {
      if (severities.includes(saved.severity)) severity = saved.severity;
      if (typeof saved.incident === "string") incidentFilter = saved.incident;
      if (Array.isArray(saved.types)) for (const t of Object.keys(types)) if (!saved.types.includes(t)) shownTypes.delete(t);
    }
    // "Open full graph" from the dashboard names an incident: show it even if a saved filter hid it.
    const target = incident == null ? null : nodes.find(n => n.type === "incident" && n.ref === incident);
    if (target) {
      incidentFilter = "all";
      if (severity !== "all" && target.severity !== severity) severity = "all";
      shownTypes.add("incident");
    }
    showMotion(); showBridges();
    update(); resize();
    if (target && bounds) focusNode(target);
    else if (saved && !saved.fit && bounds && [saved.scale, saved.cx, saved.cy].every(Number.isFinite)) {
      followingFit = false;
      cx = saved.cx; cy = saved.cy;
      setZoom(clamp(saved.scale / scale, 1, bounds.maxZoom)); constrain(); requestDraw();
    }
  }
  function readCamera(key) {
    try { return JSON.parse(sessionStorage.getItem(key) || "null"); } catch { return null; }
  }
  function saveCamera(key, value) {
    try { sessionStorage.setItem(key, JSON.stringify(value)); } catch { /* storage off: nothing to restore */ }
  }

  return { open, unmount() { if (dispose) dispose(); dispose = null; } };
})();

export const { open, unmount } = Graph;

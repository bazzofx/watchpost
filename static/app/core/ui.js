// static/app/core/ui.js
// Toasts go into two live regions that exist from page load (index.html), so screen readers announce them:
// #toast-status (polite) for confirmations, #toast-alert (assertive) for errors.
function toast(msg, isError = false) {
  const t = el("div", { class: `toast${isError ? " toast-error" : ""}` }, msg);
  $(isError ? "#toast-alert" : "#toast-status").append(t);
  setTimeout(() => t.remove(), isError ? 7000 : 4000);
}

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); }
  catch {
    // Over plain http there is no clipboard API.
    const box = el("textarea", { "aria-hidden": "true", "aria-label": "Text to copy" });
    box.value = text;
    document.body.append(box);
    box.select();
    const done = document.execCommand("copy");
    box.remove();
    if (!done) return toast("The browser would not copy", true);
  }
  toast("Copied");
}

// Commands that copy themselves on a click, Enter or Space. Selecting part of the text still works.
function copyBox(text) {
  const copy = () => { if (!String(getSelection())) copyText(text); };
  return el("pre", { class: "copy-box", role: "button", tabindex: "0", title: "Click to copy", onclick: copy,
    onkeydown: (ev) => {
      if (ev.key !== "Enter" && ev.key !== " ") return;
      ev.preventDefault();
      copyText(text);
    } }, text);
}

async function api(path, { method = "GET", body, raw, contentType, allow = [], signal } = {}) {
  const headers = {};
  if (method !== "GET" && state.csrf) headers["X-CSRF-Token"] = state.csrf;
  let payload;
  if (raw !== undefined) { payload = raw; headers["Content-Type"] = contentType || "text/plain"; }
  else if (body !== undefined) { payload = JSON.stringify(body); headers["Content-Type"] = "application/json"; }
  const res = await fetch(path, { method, headers, body: payload, signal, credentials: "same-origin" });
  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (res.status === 401 && path !== "/api/auth/me" && path !== "/api/auth/login" && path !== "/api/auth/mfa") { showLogin(); throw new Error("Session expired"); }
  if (!res.ok && res.status !== 207 && !allow.includes(res.status)) {
    const err = new Error((data && data.error) || `HTTP ${res.status}`);
    err.status = res.status; err.data = data;
    throw err;
  }
  return data;
}

// Clickable rows are focusable and open with Enter or Space, so the mouse is never required.
function table(headers, rows, onClick, wrapClass, emptyMessage) {
  if (!rows.length && emptyMessage) return el("p", { class: "table-empty muted" }, emptyMessage);
  const onKey = (r) => (ev) => {
    if (ev.target !== ev.currentTarget || (ev.key !== "Enter" && ev.key !== " ")) return;
    ev.preventDefault();
    onClick(r, ev.currentTarget);
  };
  return el("div", { class: wrapClass ? `table-wrap ${wrapClass}` : "table-wrap" },
    el("table", {},
      el("thead", {}, el("tr", {}, headers.map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", {}, rows.length ? rows.map((r) => {
        const row = el("tr", { class: [onClick ? "clickable" : "", r.cls || ""].join(" "), onclick: onClick ? (ev) => onClick(r, ev.currentTarget) : null,
          tabindex: onClick ? "0" : null, onkeydown: onClick ? onKey(r) : null, "data-id": onClick && r.id !== undefined ? r.id : null },
          r.cells.map((c) => (c && c.num !== undefined ? el("td", { class: "num" }, c.num) : el("td", {}, c))));
        if (r.menu) globalThis.Radial?.attach(row, r.menu);
        return row;
      })
        : el("tr", {}, el("td", { colspan: headers.length, class: "muted" }, "Nothing to show.")))));
}

// Only the newest panel read can commit. Live strip/stream reads have a separate lifetime.
let viewRevision = 0;
async function readView(view, read) {
  if (!state.user || state.view !== view) return;
  const revision = ++viewRevision;
  try {
    const data = await read();
    if (revision === viewRevision) return data;
  } catch (error) {
    if (revision === viewRevision) throw error;
  }
}

let graphModule;
async function openGraph(before, incident) {
  // A late module fetch follows the same navigation guard as a late API read.
  const graph = await readView("graph", () => import("./graph.js"));
  if (graph) {
    graphModule = graph;
    await graph.open(before, { incident });
  }
}

function render(...nodes) {
  const view = $("#view");
  view.replaceChildren(...nodes.flat().filter((n) => n !== null && n !== undefined && n !== false));
  Motion.reveal(view);
  const intro = view.querySelector(".view-bar, .page-head, h1");
  if (intro) Motion.intro(intro);
  if (location.hash === "#main") $("#main").scrollIntoView();
}

// Tab bar that splits one view into panels; only the active panel is shown. The view is rebuilt
// from scratch on every render (see render() above), so the caller passes the current active id
// and an onSelect callback to remember the choice across a same-view re-render. Panels are hidden
// with the [hidden] attribute, so tab content stays in the DOM (insensitive) while in the background.
function tabs(items, { active = items[0]?.id, onSelect, label = "Sections", base = "tab" } = {}) {
  const buttons = new Map();
  const panels = new Map();
  const select = (id) => {
    for (const [bid, b] of buttons) {
      const on = bid === id;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
      panels.get(bid).hidden = !on;
    }
  };
  for (const it of items) {
    const on = it.id === active;
    panels.set(it.id, el("div", { class: "tab-panel", role: "tabpanel", id: `${base}-panel-${it.id}`,
      "aria-labelledby": `${base}-btn-${it.id}`, "data-tab-id": it.id, hidden: !on }, it.content));
    buttons.set(it.id, el("button", { type: "button", id: `${base}-btn-${it.id}`, role: "tab", "data-tab-id": it.id, class: on ? "active" : null,
      "aria-selected": String(on), "aria-controls": `${base}-panel-${it.id}`,
      onclick: () => { select(it.id); onSelect?.(it.id); } }, it.label));
  }
  return el("div", { class: "tabs-wrap" },
    el("div", { class: "tabs", role: "tablist", "aria-label": label }, [...buttons.values()]),
    ...panels.values());
}

async function guarded(fn) {
  try { await fn(); } catch (e) { if (e.message !== "Session expired") toast(e.message, true); }
}

// One <dialog> serves every modal: showModal() makes the page behind it inert (the browser traps focus)
// and Esc closes it. This names it after its heading and hands focus back to the trigger on close.
let modalReturn = null;
// closeOutside is for read-only dialogs: a stray click must not discard what was typed into a form.
function openModal(trigger = document.activeElement, { closeOutside = false } = {}) {
  const m = $("#modal");
  // A click on the backdrop targets the dialog itself, as one on its padding does, so check the box too.
  const outside = (ev) => {
    const box = m.getBoundingClientRect();
    return ev.target === m && (ev.clientX < box.left || ev.clientX > box.right || ev.clientY < box.top || ev.clientY > box.bottom);
  };
  let pressedOutside = false;  // a text selection dragged out of the dialog is not a click outside it
  m.onpointerdown = (ev) => { pressedOutside = outside(ev); };
  m.onclick = (ev) => { if (closeOutside && pressedOutside && outside(ev)) m.close(); };
  const h = $("#modal-body").querySelector("h2");
  if (h) { h.id = "modal-title"; m.setAttribute("aria-labelledby", "modal-title"); } else m.removeAttribute("aria-labelledby");
  if (!m.open) modalReturn = trigger;
  m.showModal();
}

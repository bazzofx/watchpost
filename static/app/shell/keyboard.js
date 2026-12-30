// static/app/shell/keyboard.js
// ---------- keyboard triage ----------
// j/k move the selection through the list marked data-kbd-list (Alerts, Incidents); Enter opens it
// (rows handle Enter themselves, board cards are links). / focuses the view's search box or opens Hunt,
// ? shows the help. Views add their own keys in state.keys (alert detail: a, r, Esc). Nothing fires
// while typing in a field, while a dialog is open, or with Ctrl/Alt/Cmd held.
const KBD_ITEMS = "[data-kbd-list] tr.clickable, [data-kbd-list] a.bcard";
const isTyping = (t) => !!t && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName));

function shortcutsAllowed(ev) {
  const m = $("#modal");
  // A field inside the just-closed dialog can hold focus until its close event runs: that is not typing.
  return !!state.user && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !m.open && !globalThis.Radial?.isOpen() && (!isTyping(ev.target) || m.contains(ev.target));
}

function selectItem(node) {
  document.querySelectorAll(".kbd-selected").forEach((n) => n.classList.remove("kbd-selected"));
  node.classList.add("kbd-selected");
  node.focus({ preventScroll: true });
  node.scrollIntoView({ block: "nearest" });
}

function moveSelection(step) {
  const items = [...document.querySelectorAll(KBD_ITEMS)];
  if (!items.length) return;
  let cur = items.indexOf(document.activeElement);
  if (cur === -1) cur = items.findIndex((n) => n.classList.contains("kbd-selected"));
  selectItem(items[cur === -1 ? (step > 0 ? 0 : items.length - 1) : Math.min(items.length - 1, Math.max(0, cur + step))]);
}

// After Esc from a detail page, put the selection back on the item it came from.
function restoreSelection(selector) {
  if (state.restore === null) return;
  state.restore = null;
  const node = document.querySelector(selector);
  if (node) selectItem(node);
}

function focusSearch() {
  const box = document.querySelector("#view [data-search]");
  if (box) { box.focus(); box.select(); return; }
  state.focusSearch = true;
  go("hunt");
}

function shortcutHelp() {
  const rows = [["j / k", "Next / previous alert or incident in the list"], ["Enter", "Open the selected alert or incident"],
    ["Esc", "Alert or incident page: back to the list. In a dialog: close it"]];
  if (can("analyst")) rows.push(["a", "Alert or incident page: start investigating"], ["r", "Alert page: open the resolve dialog"]);
  rows.push(["Shift+F10", "Actions for the focused row (also: right-click a row)"]);
  rows.push(["/", "Focus the search box (opens Hunt when the view has none)"], ["?", "Show this help"]);
  $("#modal-body").replaceChildren(el("h2", {}, "Keyboard shortcuts"),
    table(["Key", "Action"], rows.map(([k, a]) => ({ cells: [el("kbd", {}, k), a] }))),
    el("p", { class: "muted" }, "Shortcuts do nothing while you type in a field or while a dialog is open.",
      can("analyst") ? "" : " This account is read-only, so it can move and open but has no action keys."),
    el("p", {}, el("button", { onclick: () => $("#modal").close() }, "Close")));
  openModal();
}

function onShortcut(ev) {
  if (!shortcutsAllowed(ev)) return;
  if ($("#rail").classList.contains("menu-open")) {
    if (ev.key === "Escape") {
      ev.preventDefault();
      setMenu(false);
      $("#tab-more").focus();
    }
    return;
  }
  const keys = { j: () => moveSelection(1), k: () => moveSelection(-1), "/": focusSearch, "?": shortcutHelp, ...(state.keys || {}) };
  const action = Object.hasOwn(keys, ev.key) ? keys[ev.key] : null;
  if (!action) return;
  ev.preventDefault();
  action();
}

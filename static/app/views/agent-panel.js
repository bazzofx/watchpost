// static/app/views/agent-panel.js
// ---------- agent: why was this raised ----------
// The panel that slides in from the right for an item of the Today list: the reason, the rows that were
// counted and a chat with the agent (watchpost/agent_chat.py). Log text and model answers are drawn as text.
const AgentPanel = (() => {
  const chats = new Map();   // key -> [{role, content}]; kept until the page is reloaded
  const ASK = ["Why was this raised?", "Is this dangerous?", "What should I check next?"];
  let panel = null, scrim = null, opener = null;

  function close(now = false) {
    if (!panel) return;
    const gone = [panel, scrim];
    panel = scrim = null;
    for (const node of [$("#main"), $("#rail")]) node.inert = false;
    for (const node of gone) { node.classList.remove("open"); node.removeAttribute("id"); }
    if (now) gone.forEach((node) => node.remove());
    else setTimeout(() => gone.forEach((node) => node.remove()), 250);
    if (opener?.isConnected) opener.focus();
  }

  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape" || $("#modal").open || !panel) return;
    ev.preventDefault();
    close();
  });
  window.addEventListener("hashchange", () => close(true));

  function facts(item) {
    if (!item.rows.length) return null;
    const rows = item.rows.map((row) => el("li", {},
      el("dl", {}, row.cells.flatMap((value, i) => (value === "" ? [] : [
        el("dt", {}, item.columns[i]), el("dd", {}, value)]))),
      row.link ? el("a", { href: row.link }, "Open") : null));
    const more = item.total - item.rows.length;
    return el("details", { class: "agent-proof", open: true },
      el("summary", {}, `What I counted (${item.total})`),
      el("ul", {}, rows),
      more > 0 ? el("p", { class: "muted" }, `${more} more are not listed here.`) : null);
  }

  function open(item, onDismiss) {
    close(true);
    opener = document.activeElement;
    const history = chats.get(item.key) || [];
    chats.set(item.key, history);
    const log = el("div", { class: "agent-chat", role: "log", "aria-live": "polite" });
    const bubble = (role, text) => el("div", { class: `agent-bubble ${role}` }, text);
    const input = el("textarea", { rows: 2, maxlength: 1000, "aria-label": "Ask the agent about this",
      placeholder: "Ask about this alert…" });
    const send = el("button", { type: "submit" }, "Send");
    const chips = el("div", { class: "agent-chips" }, ASK.map((text) =>
      el("button", { type: "button", class: "ghost", onclick: () => ask(text) }, text)));
    let busy = false;
    const body = el("div", { class: "agent-panel-body" },
      bubble("assistant", [el("p", {}, item.why), item.detail ? el("p", { class: "muted" }, item.detail) : null,
        item.link ? el("p", {}, el("a", { href: item.link }, "Open the full view")) : null]),
      facts(item), log);
    const toEnd = () => { body.scrollTop = body.scrollHeight; };
    log.replaceChildren(...history.map((m) => bubble(m.role, m.content)));

    async function ask(text) {
      const question = text.trim();
      if (busy || !question) return;
      busy = true;
      send.disabled = true;
      input.value = "";
      const waiting = bubble("assistant waiting", "Thinking… a local model can take a minute.");
      log.append(bubble("user", question), waiting);
      toEnd();
      try {
        const reply = await api("/api/agent/chat", { method: "POST",
          body: { key: item.key, question, history } });
        history.push({ role: "user", content: question }, { role: "assistant", content: reply.answer });
        waiting.replaceWith(bubble("assistant", reply.answer));
      } catch (e) {
        if (e.message === "Session expired") return close(true);
        waiting.replaceWith(el("div", { class: "agent-bubble assistant error", role: "alert" }, e.message));
        input.value = question;
      } finally {
        busy = false;
        send.disabled = false;
        toEnd();
      }
    }

    const form = el("form", { class: "agent-ask", onsubmit: (ev) => { ev.preventDefault(); ask(input.value); } },
      chips, el("div", {}, input, send));
    input.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey) { ev.preventDefault(); ask(input.value); }
    });

    scrim = el("div", { id: "agent-scrim", class: "rule-scrim", onclick: () => close() });
    panel = el("aside", { id: "agent-panel", class: "rule-drawer agent-panel", role: "dialog", "aria-modal": "true",
      "aria-label": item.title, tabindex: "-1" },
      el("header", { class: "agent-panel-head" },
        AgentBanner.portrait(),
        el("div", {}, el("small", { class: "muted" }, `SOC agent · ${item.area}`), el("h2", {}, item.title),
          el("div", { class: "row" }, sev(item.severity),
            onDismiss ? el("button", { type: "button", class: "ghost", onclick: () => guarded(async () => {
              await onDismiss();
              close();
            }) }, "Dismiss") : null)),
        el("button", { type: "button", class: "ghost agent-panel-close", "aria-label": "Close",
          onclick: () => close() }, "✕")),
      body, form);
    document.body.append(scrim, panel);
    panel.getBoundingClientRect();  // lay out off screen first, so the slide runs
    scrim.classList.add("open");
    panel.classList.add("open");
    for (const node of [$("#main"), $("#rail")]) node.inert = true;
    panel.focus({ preventScroll: true });
    if (history.length) toEnd();
  }

  return { open, close };
})();

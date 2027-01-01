// static/app/views/agent-learning.js
// ---------- agent: today, notebook, memory, activity ----------
// The Agent page's learning side (watchpost/agent_memory.py, agent_notes.py, briefing.py). Reasons, commands
// and log lines are drawn as text.
const AGENT_VERDICTS = [["true_positive", "True positive"], ["false_positive", "False positive"], ["benign", "Expected"]];
const AGENT_VERDICT_TEXT = Object.fromEntries(AGENT_VERDICTS);
const AGENT_ACTIONS = {
  posted: "Raised a finding", analysed: "Asked the model", remembered: "Not raised: remembered", excepted: "Not raised: exception",
  has_alert: "Not raised: already an alert", closed: "Model not asked: you closed it", cycle: "Check finished", model_error: "Model error", model_unavailable: "Model not reachable",
  no_events: "Model not asked: no events left", refused: "Finding refused", reset: "Started over", cycle_failed: "Check failed", alert_check_unavailable: "Alert check unavailable",
};

// A panel that reads its data when built, and again when it redraws itself.
function agentPanel(path, draw) {
  const root = el("div", {}, el("p", { class: "muted" }, "Reading…"));
  const load = async () => {
    try {
      root.replaceChildren(...[draw(await api(path), load)].flat(3).filter(Boolean));
    } catch (e) {
      if (e.message === "Session expired") return;
      // A server not yet restarted has no such route.
      const why = e.status === 404 ? "Restart Watchpost to use this tab." : `Could not read this: ${e.message}`;
      root.replaceChildren(el("p", { class: "error", role: "alert" }, why));
    }
  };
  load();
  return root;
}

function agentToday() {
  return agentPanel("/api/agent/briefing", (data, reload) => {
    const change = async (path, body, done) => {
      await api(path, { method: "POST", body });
      toast(done);
      await reload();
    };
    const dismiss = (item) => () => change("/api/agent/briefing/dismiss", { key: item.key, mark: item.mark },
      "Dismissed. It returns if something new joins it.");
    // A server not yet restarted sends items without a key: they stay plain links.
    const what = (item, onDismiss) => (item.key
      ? el("button", { type: "button", class: "agent-item", title: "Why this was raised",
        onclick: () => AgentPanel.open(item, onDismiss) }, item.title)
      : item.link ? el("a", { href: item.link }, item.title) : item.title);
    const hidden = data.dismissed || [];
    return [
      el("div", { class: "row" }, el("small", { class: "muted" }, `As of ${fmtTime(data.checked_at)}. Demo data is left out.`),
        el("button", { type: "button", class: "ghost", onclick: reload }, "Refresh")),
      data.items.length
        ? table(["Priority", "Area", "What", "Detail", ""], data.items.map((i) => ({ cells: [
          sev(i.severity), i.area, what(i, dismiss(i)), i.detail,
          i.key ? el("button", { type: "button", class: "ghost", "aria-label": `Dismiss: ${i.title}`,
            onclick: () => guarded(dismiss(i)) }, "Dismiss") : null] })), null, "agent-today")
        : el("p", { class: "table-empty muted" }, "Nothing needs you right now."),
      hidden.length ? el("details", { class: "agent-dismissed" }, el("summary", {}, `Dismissed (${hidden.length})`),
        table(["Priority", "Area", "What", "Dismissed by", ""], hidden.map((i) => ({ cells: [
          sev(i.severity), i.area, what(i, null), `${i.dismissed_by}, ${fmtTime(i.dismissed_at)}`,
          el("button", { type: "button", class: "ghost", "aria-label": `Restore: ${i.title}`,
            onclick: () => guarded(() => change("/api/agent/briefing/restore", { key: i.key }, "Restored")) },
          "Restore")] })), null, "agent-today")) : null,
    ];
  });
}

function agentNotes() {
  return agentPanel("/api/agent/observations", (data, reload) => {
    const card = (note) => {
      const act = (action, text, title) => el("button", { type: "button", class: "ghost", title,
        "aria-label": `${text}: ${note.title}`, onclick: () => guarded(async () => {
          await api(`/api/agent/observations/${note.id}`, { method: "POST", body: { action } });
          toast(action === "worry" ? "Added to Findings" : action === "normal" ? "Remembered as normal" : "Ignored");
          await reload();
        }) }, text);
      return el("div", { class: "card" },
        el("b", {}, note.title), el("span", { class: "muted" }, ` · seen ${note.count}× · ${fmtTime(note.updated_at)}`),
        el("p", {}, el("code", { class: "agent-evidence" }, note.detail)),
        can("analyst") ? el("div", { class: "row" },
          act("worry", "Worry", "Make it a finding"),
          act("normal", "Normal", "Remember it, and do not raise it again for 30 days"),
          act("ignore", "Ignore", "Hide this note")) : null);
    };
    return [
      el("p", { class: "muted" }, "Too weak to be findings, but worth a glance: first-time programs, minor model remarks and new kinds of log line."),
      data.observations.length ? data.observations.map(card) : el("p", { class: "table-empty muted" }, "Nothing noted."),
    ];
  });
}

// Typed notes: checked by the server, live once saved, removed but never edited (watchpost/agent_remarks.py).
function agentRemarks() {
  const box = el("textarea", { name: "text", rows: 3, maxlength: 2000, required: true, "aria-label": "Note for the agent",
    placeholder: "e.g. We patch web01 on Saturday 22:00 to 23:00, expect restarts and apt running" });
  const button = el("button", { type: "submit" }, "Add to memory");
  const status = el("p", { class: "muted", role: "status" });
  let reloadList = async () => {};
  const list = agentPanel("/api/agent/remarks", (data, reload) => {
    reloadList = reload;
    return data.remarks.length ? table(["Note", "Added", ""], data.remarks.map((n) => ({ cells: [
      n.text, `${n.created_by}, ${fmtTime(n.created_at)}`,
      can("analyst") ? el("button", { type: "button", class: "ghost", "aria-label": `Remove note ${n.id}`, onclick: () => guarded(async () => {
        await api(`/api/agent/remarks/${n.id}/remove`, { method: "POST", body: {} });
        toast("Note removed");
        await reload();
      }) }, "Remove") : null] })))
      : el("p", { class: "table-empty muted" }, "No notes yet.");
  });
  const form = el("form", { class: "agent-remark", onsubmit: async (ev) => {
    ev.preventDefault();
    button.disabled = true;
    status.className = "muted";
    status.textContent = "Checking with the local model. This can take a minute.";
    try {
      const saved = await api("/api/agent/remarks", { method: "POST", body: { text: box.value } });
      box.value = "";
      status.textContent = `Saved: ${saved.text}`;
      await reloadList();
    } catch (e) {
      // What was typed stays in the box, so it can be reworded.
      status.className = "error";
      status.textContent = e.message;
    } finally {
      button.disabled = false;
    }
  } }, box, el("div", { class: "row" }, button), status);
  return el("section", { class: "card agent-finding" }, el("h3", {}, "Tell the agent something"),
    el("p", { class: "muted" }, "Planned work or an edge case. It is checked, kept as one line and used from the next check. Notes can be removed, not edited."),
    can("analyst") ? form : null, list);
}

function agentMemoryList() {
  return agentPanel("/api/agent/memories", (data, reload) => {
    const change = (memory, body, done) => guarded(async () => {
      await api(`/api/agent/memories/${memory.id}`, { method: "POST", body });
      toast(done);
      await reload();
    });
    const card = (m) => {
      const field = (name, text) => el("label", {}, text, el("input", { name, maxlength: 500, value: m[name] }));
      const form = el("form", { "aria-label": `Edit memory ${m.id}`, onsubmit: (ev) => {
        ev.preventDefault();
        const f = new FormData(form);
        const body = Object.fromEntries(["reason", "host", "program", "command", "file_path", "address"].map((k) => [k, f.get(k)]));
        if (m.verdict !== "true_positive") body.suppress = f.has("suppress");
        if (f.get("expires_days") !== "") body.expires_days = Number(f.get("expires_days"));
        change(m, body, "Memory saved");
      } },
        field("reason", "Reason"), field("host", "Server (blank: every server)"), field("program", "Program"),
        field("command", "Command (* matches any text)"), field("file_path", "File (* matches any text)"), field("address", "Address"),
        m.verdict === "true_positive" ? null : el("label", { class: "agent-check" },
          el("input", { type: "checkbox", name: "suppress", checked: m.suppress }), " Don't raise again"),
        el("label", {}, "Expires in days (0: never; blank: unchanged)", el("input", { name: "expires_days", type: "number", min: 0, max: 3650 })),
        el("div", { class: "row" }, el("button", { type: "submit" }, "Save"),
          el("button", { type: "button", class: "ghost", onclick: () => change(m, { revoke: true }, "Forgotten") }, "Forget")));
      return el("details", { class: "card agent-finding" },
        el("summary", {}, pill(AGENT_VERDICT_TEXT[m.verdict], m.verdict === "true_positive" ? "st-failing" : "st-ok"), " ",
          el("b", {}, m.reason), el("span", { class: "muted" },
            ` · ${m.host || "every server"} · matched ${m.hits}×${m.suppress ? " · not raised again" : ""}${m.active ? "" : " · expired"}`)),
        el("p", { class: "muted" }, `From “${m.title}”, by ${m.created_by} at ${fmtTime(m.created_at)}. `,
          m.expires_at ? `Expires ${fmtTime(m.expires_at)}.` : "Does not expire."),
        can("analyst") ? form : null);
    };
    return [
      el("p", { class: "muted" }, "What your verdicts taught the agent. It reads changes at its next check."),
      data.memories.length ? data.memories.map(card) : el("p", { class: "table-empty muted" }, "Nothing yet: give a finding a verdict."),
    ];
  });
}

function agentActivity() {
  return agentPanel("/api/agent/activity", (data, reload) => [
    el("div", { class: "row" }, el("small", { class: "muted" }, "What the agent did and chose not to raise, newest first."),
      el("button", { type: "button", class: "ghost", onclick: reload }, "Refresh")),
    data.activity.length
      ? table(["Time", "What", "Detail"], data.activity.map((a) => ({ cells: [
        fmtTime(a.ts), AGENT_ACTIONS[a.action] || a.action, el("span", { class: "agent-evidence" }, a.detail)] })))
      : el("p", { class: "table-empty muted" }, "No activity reported yet. Restart the agent if it has been running since before this tab."),
  ]);
}

function agentScorecard(scores) {
  if (!scores?.length) return null;
  return el("details", { class: "card agent-finding" }, el("summary", {}, el("b", {}, "Power scorecard")),
    el("p", { class: "muted" }, "How your verdicts came out per power. Many false positives mean that one is noisy."),
    table(["Power", "Findings", "True", "False", "Expected or normal"], scores.map((s) => ({ cells: [
      AGENT_POWERS[s.detector]?.[0] || s.detector, String(s.findings), String(s.true_positive), String(s.false_positive), String(s.benign)] }))));
}

// What a finding is about, used to fill in the two forms below. Older findings carry no file name of their own.
function agentAbout(f) {
  const about = f.subjects?.[0] || {};
  const file = about.file_path || f.evidence.find((e) => e.file_path)?.file_path || "";
  return { host: f.host, program: about.program || "", command: about.command || "", file_path: file, address: about.address || "" };
}

function agentMatchFields(f) {
  const about = agentAbout(f);
  const field = (name, text) => el("label", {}, text, el("input", { name, maxlength: 500, value: about[name] || "" }));
  return [field("host", "Server (blank: every server)"), field("program", "Program"),
    field("command", "Command (* matches any text)"), field("file_path", "File (* matches any text)"), field("address", "Address")];
}

const AGENT_MATCH = ["host", "program", "command", "file_path", "address"];

// A pop-up form about one finding. It is not closed by a stray click, which would lose what was typed.
function agentFindingDialog(trigger, title, parts, submit, send, done) {
  const form = el("form", { class: "agent-dialog", "aria-label": title, onsubmit: (ev) => {
    ev.preventDefault();
    const data = new FormData(form);
    guarded(async () => {
      await send(data);
      $("#modal").close();
      await done();
    });
  } }, el("h2", {}, title), parts,
    el("div", { class: "row" }, el("button", { type: "submit" }, submit),
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  $("#modal-body").replaceChildren(form);
  openModal(trigger);
  $("#modal").scrollTop = 0;
}

// Resolve: a verdict and, if ticked, a memory the model is told about next time.
function agentResolveDialog(f, trigger, done) {
  const verdict = el("select", { name: "verdict" }, AGENT_VERDICTS.map(([value, text]) =>
    el("option", { value, selected: value === f.disposition }, text)));
  const remember = el("input", { type: "checkbox", name: "remember" });
  // Something done on purpose, such as a penetration test, must not be taken as expected once it is over.
  const usual = () => { remember.checked = verdict.value !== "benign"; };
  verdict.addEventListener("change", usual);
  usual();
  agentFindingDialog(trigger, "Resolve finding", [
    el("p", { class: "muted" }, f.title),
    el("label", {}, "Verdict", verdict),
    el("label", {}, "Why", el("input", { name: "reason", maxlength: 500, required: true, placeholder: "e.g. penetration test on Friday" })),
    el("label", { class: "agent-check" }, remember, " Remember for similar activity:"),
    agentMatchFields(f),
  ], "Resolve", async (data) => {
    const body = Object.fromEntries(["verdict", "reason", ...AGENT_MATCH].map((k) => [k, data.get(k)]));
    body.remember = data.has("remember");
    const result = await api(`/api/agent/findings/${f.id}/verdict`, { method: "POST", body });
    toast(result.memory_id ? "Resolved and remembered" : "Resolved");
  }, done);
}

// Normal behaviour: never raised again, and the model is not asked. Shows exactly what will be hidden.
function agentNormalDialog(f, trigger, done) {
  const preview = el("p", { class: "agent-recall", role: "status" });
  const fields = el("div", {}, agentMatchFields(f));
  const update = () => {
    const value = (name) => fields.querySelector(`[name="${name}"]`).value.trim();
    const parts = [["program", "program"], ["command", "command"], ["file_path", "file"], ["address", "address"]]
      .filter(([name]) => value(name)).map(([name, text]) => `${text} ${value(name)}`);
    preview.textContent = parts.length
      ? `Will never be raised again on ${value("host") || "EVERY server"}: ${parts.join(", and ")}.`
      : "Fill in a program, command, file or address to recognise it by.";
  };
  fields.addEventListener("input", update);
  update();
  agentFindingDialog(trigger, "Mark as normal behaviour", [
    el("p", { class: "muted" }, f.title),
    el("label", {}, "Why", el("input", { name: "reason", maxlength: 500, required: true, value: "Normal system behavior" })),
    fields, preview,
  ], "Never raise this", async (data) => {
    const body = Object.fromEntries(["reason", ...AGENT_MATCH].map((k) => [k, data.get(k)]));
    await api(`/api/agent/findings/${f.id}/normal`, { method: "POST", body });
    toast("Marked as normal behaviour");
  }, done);
}

// ---------- Skip rules tab ----------
const AGENT_MEMORY_SENT = 200;   // watchpost/agent_memory.py ACTIVE_LIMIT: the agent is sent the newest this many

// Logs -> detectors -> skip rules -> model. Drawn here so it needs no image file.
function agentSkipDiagram() {
  const NS = "http://www.w3.org/2000/svg";
  const node = (name, attrs, text) => {
    const n = document.createElementNS(NS, name);
    for (const [key, value] of Object.entries(attrs)) n.setAttribute(key, value);
    if (text) n.textContent = text;
    return n;
  };
  const svg = node("svg", { viewBox: "0 0 880 200", class: "agent-flow", role: "img",
    "aria-label": "Logs come in, detectors flag what looks suspicious, then skip rules are checked. A match is skipped without the model. No match goes to the model, which leads to a finding." });
  const head = node("marker", { id: "agent-flow-head", viewBox: "0 0 10 10", refX: "9", refY: "5",
    markerWidth: "7", markerHeight: "7", orient: "auto" });
  head.append(node("path", { d: "M0,0 L10,5 L0,10 z", class: "head" }));
  const defs = node("defs", {});
  defs.append(head);
  svg.append(defs);
  const box = (x, y, title, note, kind = "") => {
    svg.append(node("rect", { x, y, width: 140, height: 56, rx: 10, class: `box ${kind}` }),
      node("text", { x: x + 70, y: y + 24, class: "title" }, title),
      node("text", { x: x + 70, y: y + 42, class: "note" }, note));
  };
  const arrow = (d, text, x, y) => {
    svg.append(node("path", { d, class: "line", "marker-end": "url(#agent-flow-head)" }));
    if (text) svg.append(node("text", { x, y, class: "note" }, text));
  };
  box(5, 30, "Logs", "arrive");
  box(185, 30, "Detectors", "flag suspicious ones");
  box(365, 30, "Skip rules", "and exceptions", "rules");
  box(555, 30, "Model", "analyses it", "model");
  box(735, 30, "Finding", "for you to review");
  box(365, 138, "Skipped", "model not used", "skipped");
  arrow("M145,58 H183");
  arrow("M325,58 H363");
  arrow("M505,58 H553", "no match", 529, 48);
  arrow("M695,58 H733");
  arrow("M435,86 V136", "match", 462, 116);
  return svg;
}

function agentSkipRules() {
  return agentPanel("/api/agent/memories", (data, reload) => {
    const active = data.memories.filter((m) => m.active);
    const notSent = new Set(active.slice(AGENT_MEMORY_SENT).map((m) => m.id));
    const rules = data.memories.filter((m) => m.suppress);
    const working = rules.filter((m) => m.active && !notSent.has(m.id));
    const fact = (name, value) => el("div", {}, el("small", { class: "muted" }, name), el("div", {}, String(value)));
    const match = (m) => [["Program", m.program], ["Command", m.command], ["File", m.file_path], ["Address", m.address]]
      .filter(([, value]) => value).map(([name, value]) => el("div", {}, el("small", { class: "muted" }, `${name} `),
        el("code", { class: "agent-evidence" }, value)));
    const status = (m) => (!m.active ? pill("expired", "st-pending")
      : notSent.has(m.id) ? pill("over the limit", "st-failing") : pill("in use", "st-ok"));
    const remove = (m) => (can("analyst") ? el("button", { type: "button", class: "ghost",
      "aria-label": `Stop skipping: ${m.title}`, onclick: () => guarded(async () => {
        await api(`/api/agent/memories/${m.id}`, { method: "POST", body: { revoke: true } });
        toast("It will be raised again");
        await reload();
      }) }, "Stop skipping") : null);
    const list = table(["Rule", "What is matched (all must match)", "Why", "Skipped", "Expires"],
      rules.map((m) => ({ cells: [
        el("div", {}, status(m), el("div", {}, el("b", {}, m.host || "every server")),
          el("div", { class: "muted" }, m.detectors.map((d) => AGENT_POWERS[d]?.[0] || d).join(", "))),
        match(m),
        el("div", {}, m.reason, el("div", { class: "muted" },
          `${m.finding_id ? `Finding #${m.finding_id}` : "Notes tab"} · ${m.created_by}, ${fmtTime(m.created_at)}`)),
        el("div", {}, `${m.hits}×`, m.last_hit_at ? el("div", { class: "muted" }, fmtTime(m.last_hit_at)) : null),
        el("div", {}, m.expires_at ? fmtTime(m.expires_at) : "Never", el("div", {}, remove(m)))] })),
      null, "agent-skips", "No skip rules yet: mark a finding or a note as normal behaviour.");
    const search = el("input", { type: "search", class: "agent-skip-search", placeholder: "Filter by server, program, command, file…",
      "aria-label": "Filter skip rules", oninput: (ev) => {
        const wanted = ev.target.value.trim().toLowerCase();
        list.querySelectorAll("tbody tr").forEach((row) => { row.hidden = !row.textContent.toLowerCase().includes(wanted); });
      } });
    return [
      el("div", { class: "card" }, el("h2", {}, "Where skip rules run"), agentSkipDiagram(),
        el("p", { class: "muted" }, "Skip rules are checked by the agent itself, before the model. A threat-listed item is never skipped. "
          + "Low-scoring leads do not reach the model either: they are listed under Notes.")),
      el("div", { class: "card" }, el("div", { class: "agent-facts" },
        fact("Rules in use", working.length),
        fact("Times skipped", rules.reduce((sum, m) => sum + m.hits, 0)),
        fact("Rules that never matched", working.filter((m) => !m.hits).length),
        fact("Never expire", working.filter((m) => !m.expires_at).length),
        fact("Expire within 7 days", working.filter((m) => m.expires_at && Date.parse(m.expires_at) - Date.now() < 7 * 864e5).length),
        fact("Memories sent to the agent", `${Math.min(active.length, AGENT_MEMORY_SENT)} of ${AGENT_MEMORY_SENT}`)),
        notSent.size ? el("p", { class: "error", role: "alert" },
          `${notSent.size} older memories are over the limit and are not applied.`) : null,
        el("p", { class: "muted" }, "The limit counts every memory, including verdicts that label and do not skip.")),
      el("h2", {}, "Rules"), search, list,
      el("h2", {}, "Recently skipped"),
      agentPanel("/api/agent/activity", (log) => {
        const skipped = log.activity.filter((a) => a.action === "remembered" || a.action === "excepted").slice(0, 50);
        return skipped.length
          ? table(["Time", "Why", "Detail"], skipped.map((a) => ({ cells: [
            fmtTime(a.ts), AGENT_ACTIONS[a.action], el("span", { class: "agent-evidence" }, a.detail)] })))
          : el("p", { class: "table-empty muted" }, "Nothing skipped in the agent's recent activity.");
      }),
    ];
  });
}

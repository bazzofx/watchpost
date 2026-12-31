// static/app/views/agent-learning.js
// ---------- agent: today, notebook, memory, activity ----------
// The Agent page's learning side (watchpost/agent_memory.py, agent_notes.py, briefing.py). Reasons, commands
// and log lines are drawn as text.
const AGENT_VERDICTS = [["false_positive", "False positive"], ["benign", "Benign (expected)"], ["true_positive", "True positive"]];
const AGENT_VERDICT_TEXT = Object.fromEntries(AGENT_VERDICTS);
const AGENT_ACTIONS = {
  posted: "Raised a finding", analysed: "Asked the model", remembered: "Not raised: remembered", excepted: "Not raised: exception",
  has_alert: "Not raised: already an alert", cycle: "Check finished", model_error: "Model error", model_unavailable: "Model not reachable",
  refused: "Finding refused", reset: "Started over", cycle_failed: "Check failed", alert_check_unavailable: "Alert check unavailable",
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
        const body = Object.fromEntries(["reason", "host", "program", "command", "address"].map((k) => [k, f.get(k)]));
        if (m.verdict !== "true_positive") body.suppress = f.has("suppress");
        if (f.get("expires_days") !== "") body.expires_days = Number(f.get("expires_days"));
        change(m, body, "Memory saved");
      } },
        field("reason", "Reason"), field("host", "Server (blank: every server)"), field("program", "Program"),
        field("command", "Command (* matches any text)"), field("address", "Address"),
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
  return el("details", { class: "card agent-finding" }, el("summary", {}, el("b", {}, "Detector scorecard")),
    el("p", { class: "muted" }, "How your verdicts came out per detector. Many false positives mean that one is noisy."),
    table(["Detector", "Findings", "True", "False", "Benign"], scores.map((s) => ({ cells: [
      AGENT_DETECTORS[s.detector] || s.detector, String(s.findings), String(s.true_positive), String(s.false_positive), String(s.benign)] }))));
}

// Under a finding: give a verdict and, unless unticked, have the agent remember it.
function agentVerdictForm(f, done) {
  const about = f.subjects?.[0] || {};
  const field = (name, text, value) => el("label", {}, text, el("input", { name, maxlength: 500, value: value || "" }));
  const verdict = el("select", { name: "verdict" }, AGENT_VERDICTS.map(([value, text]) => el("option", { value }, text)));
  const suppress = el("label", { class: "agent-check" }, el("input", { type: "checkbox", name: "suppress" }),
    " Don't raise this again for 30 days");
  verdict.addEventListener("change", () => { suppress.hidden = verdict.value === "true_positive"; });
  const form = el("form", { "aria-label": `Verdict: ${f.title}`, onsubmit: (ev) => {
    ev.preventDefault();
    const data = new FormData(form);
    const body = Object.fromEntries(["verdict", "reason", "host", "program", "command", "address"].map((k) => [k, data.get(k)]));
    body.remember = data.has("remember");
    body.suppress = body.verdict !== "true_positive" && data.has("suppress");
    guarded(async () => {
      const result = await api(`/api/agent/findings/${f.id}/verdict`, { method: "POST", body });
      toast(result.memory_id ? "Verdict saved and remembered" : "Verdict saved");
      await done();
    });
  } },
    el("label", {}, "Verdict", verdict),
    el("label", {}, "Why", el("input", { name: "reason", maxlength: 500, required: true, placeholder: "e.g. nightly backup job" })),
    el("label", { class: "agent-check" }, el("input", { type: "checkbox", name: "remember", checked: true }), " Remember for similar activity:"),
    field("host", "Server (blank: every server)", f.host), field("program", "Program", about.program),
    field("command", "Command (* matches any text)", about.command), field("address", "Address", about.address),
    suppress, el("button", { type: "submit" }, "Save verdict"));
  return el("details", { class: "agent-verdict" }, el("summary", {}, f.disposition ? "Change verdict" : "Give a verdict"), form);
}

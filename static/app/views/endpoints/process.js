// static/app/views/endpoints/process.js
// Process behaviour (GET /api/endpoints/process): executions learned from the audit log, and the approved ones
// that are dropped before they are stored.
const PROCESS_STATE = { active: "st-ok", disabled: "st-pending", "not applied": "st-pending", expired: "tag", removed: "tag" };
const ADVICE_PILL = { Keep: "st-failing", Review: "st-pending", Candidate: "st-ok" };
const commandText = (args) => args.map((a) => (a === "" || /\s/.test(a) ? JSON.stringify(a) : a)).join(" ");
const userText = (c) => ["uid", "euid", "auid"].filter((k) => c[k] !== undefined && c[k] !== null)
  .map((k) => `${k} ${c[k] === 4294967295 ? "unset" : c[k]}`).join(", ");
const matchText = (c) => [`program ${c.exe}`, c.any_args ? "any arguments, every successful run" : `arguments ${JSON.stringify(c.args)}`, userText(c),
  "cwd" in c ? `folder ${c.cwd}` : "", c.parent ? `started by ${c.parent}` : "", "subject" in c ? `security label ${c.subject ?? "none"}` : "", c.comm ? `name ${c.comm}` : "",
  c.task_dir ? `container runtime folder ${c.task_dir}` : "", c.normalised ? "any value where one changes every run" : "",
  c.outcome ? `result ${c.outcome}` : "", c.override ? "excluded although the advice is to keep it" : ""]
  .filter(Boolean).join("; ");
// Asked when the advice is against excluding, the command runs other code, or its values change every run.
const confirmExclusion = () => el("label", { class: "check-line process-confirm", hidden: true },
  el("input", { type: "checkbox", name: "confirmed" }), "Excluded events are never stored and cannot be recovered. I have read the warnings and want to exclude this.");

function manualProcessDialog(e, limits) {
  const confirmBox = confirmExclusion();
  const error = el("p", { class: "error", role: "alert" });
  const argsBox = el("textarea", { name: "args", class: "mono", rows: 4, required: true });
  const anyArgs = el("input", { type: "checkbox", name: "any_args" });
  anyArgs.addEventListener("change", () => {
    argsBox.disabled = anyArgs.checked;
    argsBox.required = !anyArgs.checked;
    confirmBox.hidden = !anyArgs.checked;
    confirmBox.firstChild.required = anyArgs.checked;
    if (!anyArgs.checked) confirmBox.firstChild.checked = false;
  });
  const form = el("form", {},
    el("h2", {}, `Add process log exclusion: ${e.host}`),
    el("p", { class: "muted" }, "Executions with exactly this program and these arguments are dropped from the logs and not saved. Failed ones are still kept. You are asked to confirm when the advice is to keep the command."),
    el("label", {}, "Program (full path)", el("input", { name: "exe", class: "mono", required: true, placeholder: "/usr/bin/pg_isready" })),
    el("label", { class: "check-line" }, anyArgs, "Any arguments: exclude every run of this program"),
    el("label", {}, "Arguments, one per line, the program name first", argsBox),
    el("label", {}, "User number (uid, optional)", el("input", { name: "uid", type: "number", min: 0 })),
    el("label", { class: "check-line" }, el("input", { type: "checkbox", name: "global" }), "Apply to every server, not only this one"),
    el("label", {}, "Reason (kept in the audit log)", el("input", { name: "reason", required: true, minlength: 5, maxlength: 2000 })),
    expiryField(limits),
    confirmBox, error,
    el("div", { class: "row" }, el("button", { type: "submit" }, "Add exclusion"),
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    const conditions = anyArgs.checked ? { exe: f.get("exe").trim(), any_args: true }
      : { exe: f.get("exe").trim(), args: f.get("args").replace(/\r/g, "").replace(/\n+$/, "").split("\n") };
    if (f.get("uid") !== "") conditions.uid = Number(f.get("uid"));
    try {
      await api("/api/endpoints/process/exceptions", { method: "POST", body: { host: e.host, scope: f.get("global") ? "global" : "host",
        conditions, reason: f.get("reason"), days: Number(f.get("days") || 0), acknowledge_interpreter: confirmBox.firstChild.checked } });
      $("#modal").close(); toast("Exclusion added"); guarded(() => endpointDetail(e.host));
    } catch (err) {
      error.textContent = err.message;
      if (err.status === 409 && /confirm it/.test(err.message)) confirmBox.hidden = false;
    }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

const GROUP_PART = { executable: "program", operation: "operation", runtime: "runtime folder", flags: "options",
  user: "user", arguments: "arguments", parent: "parent program", security: "security context" };
const tagPills = (r) => (r?.tags || []).flatMap((t) => [" ", pill(t, "tag")]);
// What a recognised health check is an exception to, and whether anything is being dropped.
const contextLines = (r) => (r?.global_rule
  ? el("small", { class: "muted" }, `Global rule: ${r.global_rule}. This context: recognised health check, ${r.decision}.`) : null);
const suppressionText = (decision, approved) => (approved ? "Enabled: matching executions are not stored"
  : decision === "Keep" ? "Not enabled: advised to keep, an administrator can still exclude it" : "Not enabled: administrator approval required");
const groupTitle = (g) => (g.operation ? `${g.name} ${g.operation}` : g.name);
// The values that were replaced to make the group are marked in each original command.
const markedCommand = (o) => el("code", {}, o.args.flatMap((a, i) => [i ? " " : "",
  o.changed.includes(i) ? el("mark", {}, commandText([a])) : commandText([a])]));

function processGroup(g, host) {
  const variable = Object.entries(g.variables);
  const fact = (name, value) => [el("dt", {}, name), el("dd", {}, value)];
  return el("details", { class: "process-group" },
    el("summary", {}, el("strong", {}, groupTitle(g)), " ", pill(g.recommendation.decision, ADVICE_PILL[g.recommendation.decision]),
      tagPills(g.recommendation),
      el("span", { class: "muted" }, ` ${countText(g.count, "observation")} on ${countText(g.servers, "server")}, last ${fmtTime(g.last_seen).slice(0, 16)}`)),
    el("p", { class: "muted" }, `${g.recommendation.reason}. Match confidence ${g.similarity}%.`),
    el("div", { class: "process-command" }, contextLines(g.recommendation),
      el("small", { class: "muted" }, `Suppression: ${suppressionText(g.recommendation.decision, g.statuses.approved)}.`)),
    el("div", { class: "process-command" }, el("code", {}, commandText(g.args))),
    el("dl", {},
      fact("Program", g.exe),
      fact("Operation", g.operation || "none"),
      fact("User", userText(g) || "not recorded"),
      fact("Parent program", g.parent_exe || "not recorded"),
      fact("Container runtime folder", g.task_dir || "not a container command"),
      fact("Security label", g.subject || "none"),
      fact("Run from", g.terminal ? "a terminal" : "the background"),
      fact("Result", g.outcome || "not recorded"),
      fact("First seen", fmtTime(g.first_seen).slice(0, 16)),
      fact("Last seen", fmtTime(g.last_seen).slice(0, 16))),
    can("admin") && !(g.statuses.approved && !g.statuses.pending && !g.statuses.rejected)
      ? el("div", { class: "row" }, twiceButton("Remove group from learning", () => removeLearned(host, { group_ids: [g.id] }))) : null,
    g.related ? el("p", { class: "concerns" }, `Near miss, kept apart: a ${g.related.match} match (${g.related.score}%) differs in ${g.related.differs.map((d) => GROUP_PART[d] || d).join(", ")}.`) : null,
    el("h4", {}, "What changes between runs"),
    variable.length ? table(["Value", "Seen"], variable.map(([name, v]) => ({ cells: [name,
      el("div", { class: "process-command" }, v.values.slice(0, 5).map((x) => el("code", {}, x)),
        v.values.length > 5 || v.more ? el("small", { class: "muted" }, v.more ? `More than ${v.values.length} different values` : `${v.values.length} different values`) : null)] })))
      : el("p", { class: "muted" }, "Nothing: every run had the same command."),
    el("h4", {}, "Observations"),
    table(["Original command", "Runs", "Last seen"], g.observations.map((o) => ({ cells: [
      el("div", { class: "process-command" }, markedCommand(o)), { num: o.count.toLocaleString() }, fmtTime(o.last_seen).slice(0, 16)] })),
    null, null, "No original command was kept for this group."));
}

// A server older than this page sends no groups.
function processGroups(p) {
  if (!p.groups?.items.length) return null;
  return [el("h3", {}, `Behaviour groups (${p.groups.total.toLocaleString()})`),
    el("p", { class: "muted" }, "Executions that differ only in generated names count as one. Grouping never drops or approves anything."),
    ...p.groups.items.map((g) => processGroup(g, p.host))];
}

// What an exception dropped, never part of the observations. A server older than this page sends neither.
const dropText = (x) => (x.dropped === undefined ? "" : `, logs dropped: ${x.dropped > 9999 ? "9999+" : x.dropped.toLocaleString()}, last drop: ${x.last_dropped ? fmtTime(x.last_dropped).slice(0, 16) : "never"}`);

// Approving redraws the page, so the open tabs are kept here.
let processTab = "Candidate";
let processSection = "discovered";

// One command from its row. Same request as the bulk form below the list.
// Reason is always required; an approval may be permanent (blank/0 days) or expire after up to the limit.
const expiryField = (limits) => el("label", {}, `Expires after (days, 1–${limits.exception_days}). Blank or 0 never expires.`,
  el("input", { name: "days", type: "number", min: 0, max: limits.exception_days, value: "" }));
const processApprovalTail = (limits) => [
  el("label", {}, "Reason (kept in the audit log)", el("input", { name: "reason", required: true, minlength: 5, maxlength: 2000 })),
  expiryField(limits)];

function approveProcessDialog(e, p, x) {
  const confirmBox = confirmExclusion();
  confirmBox.hidden = !x.confirm;
  confirmBox.firstChild.required = !!x.confirm;
  const error = el("p", { class: "error", role: "alert" });
  const form = el("form", {},
    el("h2", {}, `Approve and stop storing: ${e.host}`),
    el("p", {}, el("code", {}, commandText(x.args))),
    el("p", { class: "muted" }, "Matching executions are dropped from the logs and not saved. To keep saving them, cancel and choose Reject."),
    x.concerns.length ? el("ul", { class: "concerns" }, x.concerns.map((c) => el("li", {}, c))) : null,
    processApprovalTail(p.limits), confirmBox, error,
    el("div", { class: "row" }, el("button", { type: "submit" }, "Approve and stop storing"),
      el("button", { type: "button", class: "ghost", onclick: () => $("#modal").close() }, "Cancel")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    try {
      const r = await api("/api/endpoints/process/approve", { method: "POST", body: { host: e.host, pattern_ids: [x.id], reason: f.get("reason"),
        days: Number(f.get("days") || 0), acknowledge_interpreter: confirmBox.firstChild.checked } });
      $("#modal").close(); toast(`${countText(r.created.length, "exclusion")} active`); guarded(() => endpointDetail(e.host));
    } catch (err) {
      error.textContent = err.message;
      if (err.status === 409 && /confirm it/.test(err.message)) confirmBox.hidden = false;
    }
  });
  $("#modal-body").replaceChildren(form);
  openModal();
}

// Analyze with AI: answers are kept here by server and pattern, so redraws do not lose them.
const AI_BATCH = 8;   // the server takes no more at a time (process_ai.BATCH)
const aiResults = new Map();
const aiKey = (host, id) => `${host.toLowerCase()}|${id}`;
function aiVerdict(r) {
  if (!r) return null;
  if (r.confidence === null) return [pill("AI: no answer", "tag"), el("small", { class: "muted" }, " Analyze it again.")];
  return [pill(`AI: ${r.confidence}% safe to exclude`, r.confidence >= 80 ? "st-ok" : r.confidence >= 50 ? "st-pending" : "st-failing"),
    el("small", { class: "muted" }, ` ${r.reason} (${r.model})`)];
}

// Sends the ticked commands of all tabs to the local model, a few at a time. Advice only.
function aiAnalyzer(e, lists) {
  const status = el("p", { class: "muted proc-ai-status", "aria-live": "polite" });
  const button = el("button", { type: "button", class: "ghost proc-ai-button" }, "Analyze with AI");
  button.addEventListener("click", async () => {
    const ids = [...lists.querySelectorAll(".proc-row input:checked")].map((b) => Number(b.closest(".proc-row").dataset.pattern));
    status.classList.remove("error");
    if (!ids.length) { status.textContent = "Tick the commands to analyze first."; return; }
    button.disabled = true;
    try {
      for (let i = 0; i < ids.length; i += AI_BATCH) {
        status.textContent = `Asking the local model about ${countText(ids.length, "command")}, ${i} done. This can take a few minutes.`;
        const r = await api("/api/endpoints/process/analyze", { method: "POST", body: { host: e.host, pattern_ids: ids.slice(i, i + AI_BATCH) } });
        for (const x of r.results) {
          const result = { ...x, model: r.model };
          aiResults.set(aiKey(e.host, x.id), result);
          // Filled in place, so what is ticked stays ticked.
          document.querySelector(`.proc-row[data-pattern="${x.id}"] .proc-ai`)?.replaceChildren(...aiVerdict(result));
        }
      }
      status.textContent = `Analyzed ${countText(ids.length, "command")}. This is advice: nothing is excluded until you approve it.`;
    } catch (err) {
      status.classList.add("error");
      status.textContent = err.status === 404 ? "Restart Watchpost to use this: the running server is older than this page." : err.message;
    }
    button.disabled = false;
  });
  return { button, status };
}

// One tab per advice, in the advice's colour. The advice never limits what can be chosen.
function processLists(e, p) {
  if (!p.patterns.length) return el("p", { class: "muted" }, p.learning ? "No process execution has been seen yet." : "Start learning to see which processes this server runs.");
  // A server older than this page sends no advice.
  if (!p.advice) return processPatterns(e, p, p.patterns);
  // Open on a tab that has something, when the remembered one is empty.
  const active = p.advice[processTab] ? processTab : Object.keys(ADVICE_PILL).reverse().find((name) => p.advice[name]);
  const lists = tabs(Object.keys(ADVICE_PILL).reverse().map((name) => ({ id: name,
    label: pill(`${name} (${p.advice[name].toLocaleString()})`, ADVICE_PILL[name]),
    content: processPatterns(e, p, p.patterns.filter((x) => x.recommendation.decision === name)) })),
  { active, onSelect: (id) => { processTab = id; }, label: "Recommendation", base: "process-tab" });
  if (!can("admin")) return lists;
  // Beside the tabs, not in them: a tab list holds only tabs.
  const ai = aiAnalyzer(e, lists);
  const bar = lists.querySelector(".tabs");
  const top = el("div", { class: "proc-tabs" });
  bar.replaceWith(top);
  top.append(bar, ai.button);
  top.after(ai.status);
  return lists;
}

function processPatterns(e, p, listed) {
  if (!listed.length) return el("p", { class: "muted" }, "No command here.");
  const admin = can("admin");
  // Rows are approved in bulk only while learning runs; ticking them also chooses what Analyze with AI reads.
  const picking = admin && p.stage === "learning";
  const boxes = listed.map((x) => (admin && x.status !== "approved"
    ? el("input", { type: "checkbox", "aria-label": `Select ${commandText(x.args)}` }) : null));
  // A server older than this page sends no advice.
  const advice = (x) => (x.recommendation ? [el("span", {}, pill(x.recommendation.decision, ADVICE_PILL[x.recommendation.decision]),
    tagPills(x.recommendation), el("small", { class: "muted" }, ` ${x.recommendation.reason}`)), contextLines(x.recommendation),
    el("small", { class: "muted" }, `Suppression: ${suppressionText(x.recommendation.decision, x.status === "approved")}.`)] : null);
  const chosen = () => listed.filter((_, i) => boxes[i]?.checked);
  // A row can stand for several patterns that differ only in generated values.
  const chosenIds = () => chosen().flatMap((x) => x.ids || [x.id]);
  const confirmBox = confirmExclusion();
  const approve = el("button", { type: "submit" }, "Approve and stop storing");
  const reject = el("button", { type: "button", class: "ghost", onclick: () => endpointAction(e.host, "/api/endpoints/process/reject",
    { host: e.host, pattern_ids: chosenIds() }, (r) => `${countText(r.rejected, "pattern")} rejected`) }, "Reject");
  const all = el("button", { type: "button", class: "ghost", onclick: () => {
    const tick = !boxes.every((b) => !b || b.checked);
    boxes.forEach((b) => { if (b) b.checked = tick; });
    sync();
  } });
  const sync = () => {
    const picked = chosen();
    if (bulk) bulk.hidden = !picked.length;
    all.textContent = picked.length && boxes.every((b) => !b || b.checked) ? "Clear selection" : "Select all";
    approve.disabled = reject.disabled = !picked.length;
    const risky = picked.some((x) => x.confirm);
    confirmBox.hidden = !risky;
    confirmBox.firstChild.required = risky;
  };
  let bulk = null;   // the reason and buttons for ticked rows, shown once a row is ticked
  boxes.forEach((b) => b?.addEventListener("change", sync));
  const decision = (x) => (pill(x.status === "pending" ? "not decided" : x.status, x.status === "approved" ? "st-ok" : x.status === "pending" ? "st-pending" : "tag"));
  const menu = (node, x) => { globalThis.Radial?.attach(node, () => RadialMenus.command(e, p, x, node)); return node; };
  const row = (x, i) => menu(el("li", { class: "proc-row", "data-pattern": x.id },
    admin ? boxes[i] || el("span", {}) : null,
    el("details", { class: "learn-item-body" },
      el("summary", {}, el("code", { class: "proc-name" }, commandText(x.args)), " ",
        x.recommendation ? pill(x.recommendation.decision, ADVICE_PILL[x.recommendation.decision]) : null, ...tagPills(x.recommendation),
        el("small", { class: "muted" }, `${countText(x.count, "observation")}, last received ${fmtTime(x.last_seen).slice(0, 16)}${dropText(x)}`),
        el("span", { class: "proc-ai" }, aiVerdict(aiResults.get(aiKey(e.host, x.id))))),
      el("div", { class: "process-command" }, el("code", {}, commandText(x.args)), advice(x),
        el("small", { class: "muted" }, `${x.exe}${x.parent_exe ? `, started by ${x.parent_exe}` : ""}`),
        el("small", { class: "muted" }, `${userText(x)}. Seen ${fmtTime(x.first_seen).slice(0, 16)} to ${fmtTime(x.last_seen).slice(0, 16)}`),
        x.concerns.length ? el("ul", { class: "concerns" }, x.concerns.map((c) => el("li", {}, c))) : null,
        el("details", {}, el("summary", {}, "What would have to match"), el("p", { class: "muted" }, matchText(x.conditions))))),
    decision(x),
    el("span", { class: "row" },
      admin && x.status !== "approved" ? el("button", { type: "button", class: "ghost", "aria-label": `Approve and stop storing ${commandText(x.args)}`,
        onclick: () => approveProcessDialog(e, p, x) }, "Approve") : null,
      admin && x.status !== "approved" ? el("button", { type: "button", class: "ghost", "aria-label": `Reject: keep storing ${commandText(x.args)}`,
        onclick: () => endpointAction(e.host, "/api/endpoints/process/reject", { host: e.host, pattern_ids: x.ids || [x.id] },
          (r) => `${countText(r.rejected, "pattern")} rejected`) }, "Reject") : null)), x);
  bulk = picking ? el("div", { class: "proc-bulk" },
    el("div", { class: "row" }, ...processApprovalTail(p.limits)),
    confirmBox,
    el("div", { class: "row suggestion-actions" }, approve, reject)) : null;
  sync();
  const form = el("form", {}, boxes.some(Boolean) ? el("div", { class: "row proc-all" }, all) : null,
    el("ul", { class: "learn-items learn-scroll" }, listed.map(row)), bulk);
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = new FormData(form);
    endpointAction(e.host, "/api/endpoints/process/approve", { host: e.host, pattern_ids: chosen().map((x) => x.id), reason: f.get("reason"),
      days: Number(f.get("days") || 0), acknowledge_interpreter: confirmBox.firstChild.checked }, (r) => `${countText(r.created.length, "exclusion")} active`);
  });
  return form;
}

// Opens the tab that holds a found command and scrolls to its row.
function showProcessRow(card, decision, id) {
  card.querySelector('[data-tab-id="discovered"]').click();
  card.querySelector(`[data-tab-id="${decision}"]`)?.click();
  const row = card.querySelector(`[data-pattern="${id}"]`);
  if (!row) return toast("That command is past the end of the list shown");
  row.querySelector("details").open = true;
  row.scrollIntoView({ block: "center" });
}

const STATUS_TEXT = { pending: "not decided", approved: "approved", rejected: "rejected" };

function processSearchResult(card, r) {
  const stored = r.stored.events ? `${countText(r.stored.events, "stored event")}, last ${fmtTime(r.stored.last).slice(0, 16)}.`
    : "No stored event matches.";
  const found = r.exceptions.length || r.patterns.length;
  return [el("p", {}, pill(r.excluded ? "excluded" : "not excluded", r.excluded ? "st-ok" : "st-pending"), " ", stored,
    found || r.stored.events ? "" : " It is not in the learning pool or the exclusions of this endpoint."),
  r.exceptions.length ? [el("h4", {}, `Process log exclusions (${r.found.exceptions})`), el("ul", { class: "learn-items" },
    r.exceptions.map((x) => el("li", {}, el("div", { class: "learn-item-body process-command" },
      el("code", {}, commandText(x.args)), el("small", { class: "muted" }, `${x.exe}. Exclusion #${x.id}: ${x.reason}`),
      x.differs.length ? el("small", { class: "muted" }, `Does not cover the newest stored run: ${x.differs.join(", ")} differs.`) : null),
    pill(x.scope === "host" ? "Endpoint only" : "Every server", "tag"), pill(x.state, PROCESS_STATE[x.state]))))] : null,
  r.patterns.length ? [el("h4", {}, `Discovered processes (${r.found.patterns})`), el("ul", { class: "learn-items" },
    r.patterns.map((x) => el("li", {}, el("div", { class: "learn-item-body process-command" },
      el("code", {}, commandText(x.args)),
      el("small", { class: "muted" }, `${x.exe}. In the ${x.decision} tab, ${STATUS_TEXT[x.status] || x.status}, ${countText(x.count, "observation")}. Folder ${x.cwd}`)),
    pill(x.decision, ADVICE_PILL[x.decision]),
    el("button", { type: "button", class: "ghost", onclick: () => showProcessRow(card(), x.decision, x.id) }, "Show"))))] : null];
}

// Kept across redraws, so approving something does not lose what was searched for.
let processQuery = { host: "", text: "" };

function processSearch(e) {
  const input = el("input", { type: "search", name: "q", class: "mono", minlength: 2, maxlength: 4000, required: true,
    placeholder: "Paste a log line, a command or a program path", "aria-label": "Search process log exclusions",
    value: processQuery.host === e.host ? processQuery.text : "" });
  const out = el("div", { class: "proc-found", "aria-live": "polite" });
  const form = el("form", { class: "row proc-search", role: "search" }, input, el("button", { type: "submit", class: "ghost" }, "Search"));
  const card = () => form.closest("section");
  input.addEventListener("input", () => { if (!input.value) { processQuery = { host: "", text: "" }; out.replaceChildren(); } });
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const text = input.value.trim();
    processQuery = { host: e.host, text };
    try {
      const r = await api(`/api/endpoints/process/search?host=${encodeURIComponent(e.host)}&q=${encodeURIComponent(text)}`);
      out.replaceChildren(...processSearchResult(card, r).flat().filter(Boolean));
    } catch (err) {
      out.replaceChildren(el("p", { class: "error" }, err.status === 404 ? "Restart Watchpost to use this: the running server is older than this page." : err.message));
    }
  });
  return [form, out];
}

const PROCESS_ICON = "M3 4h18v16H3zM7 9l3 3l-3 3M13 15h4";

function processSectionCard(e, p) {
  const section = (parts) => exceptionSectionCard({ id: "endpoint-processes", title: "Process Log Exclusion", icon: PROCESS_ICON,
    about: "Excluded processes are dropped from the logs and not saved. They cannot be searched or recovered later.", ...parts });
  if (!p) return section({ leftPanel: el("div", { class: "exc-panel" }, el("h3", {}, "Learning Pool"),
    el("p", { class: "muted" }, "Restart Watchpost to use process learning.")) });
  const admin = can("admin");
  const about = {
    monitoring: "Learn which processes this server runs all the time, then drop the ones you approve from the logs, so they are not saved. Needs the audit log with process executions.",
    learning: `Learning until ${fmtTime(p.learning?.end)}. Every log is still stored unless you approve its command, which you can do now.`,
    review: "Learning has ended. Approve what is routine: from then on it is dropped from the logs and not saved.",
    ready: "Learning is complete.",
  }[p.stage];
  const stats = p.statistics;
  const change = (x, action) => el("button", { type: "button", class: "ghost", "aria-label": `${action} exclusion for ${commandText(x.conditions.args)}`,
    onclick: () => endpointAction(e.host, `/api/endpoints/process/exceptions/${x.id}/${action}`, {}, `Exclusion ${action}d`) },
  { disable: "Disable", enable: "Enable", revoke: "Remove" }[action]);
  const groups = processGroups(p);
  const discovered = (p.advice ? p.advice.Candidate + p.advice.Review + p.advice.Keep : p.patterns.length);
  const approved = p.exceptions.filter((x) => x.state === "active");
  const activeCount = approved.length;
  const exceptions = p.exceptions.length ? el("ul", { class: "learn-items learn-scroll" }, p.exceptions.map((x) => el("li", {},
    el("div", { class: "learn-item-body process-command" }, el("code", {}, commandText(x.conditions.args)),
      el("small", { class: "muted" }, `${x.origin}, ${x.reason}, by ${x.created_by}, ${x.expires_at ? `expires ${fmtTime(x.expires_at).slice(0, 10)}` : "never expires"}. ${countText(x.suppressed, "event")} suppressed here.`),
      x.first_matched ? el("small", { class: "muted" }, `Matched ${fmtTime(x.first_matched).slice(0, 16)} to ${fmtTime(x.last_matched).slice(0, 16)}`) : null,
      el("details", {}, el("summary", {}, "Matching conditions"), el("p", { class: "muted" }, matchText(x.conditions)))),
    pill(x.host ? "Endpoint scope" : "Every server", "tag"), pill(x.state, PROCESS_STATE[x.state]),
    el("span", { class: "row" }, admin && x.state !== "removed"
      ? [x.state === "disabled" ? change(x, "enable") : change(x, "disable"), change(x, "revoke")] : null))))
    : el("p", { class: "muted" }, "No process log exclusions.");
  const sections = [
    { id: "groups", label: `Behaviour groups (${(p.groups?.total || 0).toLocaleString()})`,
      content: groups ? el("div", { class: "learn-scroll" }, groups.slice(1)) : el("p", { class: "muted" }, "No behaviour groups yet.") },
    { id: "discovered", label: `Discovered processes (${discovered.toLocaleString()})`, content: [
      el("p", { class: "muted" }, "The colour is a recommendation. Any command can be excluded."),
      processLists(e, p),
      p.held.length ? [el("h3", {}, "Findings held while learning"),
        el("p", { class: "muted" }, "A detection rule matched these executions during learning, so they did not raise alerts."),
        el("div", { class: "learn-scroll" }, table(["Severity", "Finding", "Rule", "Events", "Last seen", ""], p.held.map((h) => ({ cells: [sev(h.severity), h.title, h.rule_name || h.rule_id,
          { num: h.event_count }, stamp(h.last_seen),
          el("span", { class: "row" }, can("admin") ? el("button", { type: "button", class: "ghost", "aria-label": `Remove ${h.title} from the pool`,
            onclick: () => removeFindings(e, [h.id]) }, "Remove") : null,
          can("analyst") ? el("button", { type: "button", class: "ghost", "aria-label": `Raise as alert: ${h.title}`,
            onclick: () => endpointAction(e.host, `/api/endpoints/pool/${h.id}/alert`, {}, (r) => `Alert #${r.alert_id} raised`) }, "Alert") : null)] }))))] : null] },
    { id: "exceptions", label: `Process log exclusions (${activeCount.toLocaleString()} active)`, content: exceptions },
  ];
  const approvedPanel = el("div", { class: "exc-panel", id: "approved-commands" },
    el("div", { class: "row card-head" }, el("h3", {}, `Excluded commands (${activeCount.toLocaleString()})`),
      admin ? el("button", { type: "button", class: "ghost", onclick: () => manualProcessDialog(e, p.limits) }, "+ Add command") : null),
    activeCount ? el("ul", { class: "learn-items learn-scroll" }, approved.map((x) => el("li", {},
      el("div", { class: "learn-item-body" }, el("code", {}, commandText(x.conditions.args)),
        el("small", { class: "muted" }, `${x.reason}. Added by ${x.created_by}, ${x.expires_at ? `expires ${fmtTime(x.expires_at).slice(0, 10)}` : "never expires"}`)),
      pill(x.host ? "Endpoint only" : "Every server", "tag"),
      admin ? change(x, "revoke") : null)))
      : el("div", { class: "learn-empty" }, lineIcon(PROCESS_ICON),
        el("p", {}, "No excluded commands yet. Commands you approve in the learning pool appear here.")));
  const actions = admin
    ? p.stage === "learning"
      ? el("button", { type: "button", onclick: () => endpointAction(e.host, `/api/endpoints/learning/${p.learning.id}/finish`, {}, "Learning finished") }, "Finish process learning")
      : el("button", { type: "button", onclick: () => endpointAction(e.host, "/api/endpoints/learning",
        { host: e.host, days: p.limits.learning_default, category: "process" }, `Learning processes for ${p.limits.learning_default} days`) },
      p.learning ? "Learn processes again" : "Start process learning")
    : null;
  // Once learning is over the two learned lists are greyed out. They still open.
  const views = tabs(sections, { active: processSection, onSelect: (id) => { processSection = id; }, label: "Process behaviour", base: "process-section" });
  if (p.learning && p.stage !== "learning") {
    views.querySelectorAll('[data-tab-id="groups"], [data-tab-id="discovered"]').forEach((n) => n.classList.add("is-muted"));
  }
  const poolSide = el("div", { class: "exc-panel" }, el("h3", {}, "Learning Pool"),
    el("p", { class: "muted" }, about, ` ${countText(stats.suppressed, "event")} suppressed in total by ${countText(stats.active_exceptions, "active exclusion")}.`,
      stats.servers.length ? ` By server: ${stats.servers.map((s) => `${s.host} ${s.suppressed.toLocaleString()}`).join(", ")}.` : ""),
    processSearch(e),
    views,
    p.guide ? el("details", { class: "guide" }, el("summary", {}, "Recommendation guide: which processes are safe to exclude"),
      el("p", { class: "muted" }, "Keep, Review and Candidate are advice, and you can exclude any command. Keep means excluding it hides something worth seeing; Review needs a closer look; Candidate is usually routine if its user, arguments and origin are what you expect. A program not listed is Review, and anything run from a terminal or a user-writable folder, or that failed to start, is Keep. Tags only describe. Nothing is excluded automatically, and events that match a detection rule or a threat list are still stored."),
      el("p", { class: "muted" }, "A PostgreSQL health check (pg_isready) run by a Docker healthcheck, with its shell and Perl wrapper, in that exact form, counts as Candidate. The audit log cannot show whether the check succeeded, which container ran it or its environment."),
      el("div", { class: "learn-scroll" }, table(["Advice", "Kind", "Tags", "Programs"], p.guide.map((r) => ({ cells: [pill(r.decision, ADVICE_PILL[r.decision]), r.category,
        el("span", {}, tagPills(r)), el("div", { class: "process-command" }, el("code", {}, r.processes.join(", ")))] }))))) : null,
    admin && (p.groups?.total || p.patterns.length) ? el("div", { class: "row" },
      twiceButton("Remove everything learned", () => removeLearned(e.host, { everything: true }))) : null);
  return section({ actions, leftPanel: poolSide, rightPanel: approvedPanel });
}

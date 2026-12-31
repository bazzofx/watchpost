"use strict";
// Replay: the real stored events of a time window, played in the dashboard's Live event stream with their
// alerts and incidents, while the globe draws each address's country (GET /api/playback). Read-only.
// Times are typed and shown in UTC, like the rest of the console.
globalThis.Playback = (() => {
  const RANGES = [["1h", "1 hour", 1], ["12h", "12 hours", 12], ["24h", "24 hours", 24],
    ["3d", "3 days", 72], ["7d", "7 days", 168], ["30d", "30 days", 720]];
  const LENGTHS = [[30, "30 s"], [60, "1 min"], [120, "2 min"], [300, "5 min"]];
  const TICK_MS = 200;
  const chosen = { range: "24h", seconds: 60 };   // kept while the console is open
  let pendingHost = null;                         // endpoint to replay as soon as the dashboard draws
  let current = null;                             // the mounted dashboard's replay

  const inputValue = (ms) => new Date(ms).toISOString().slice(0, 16);
  const readInput = (value) => Date.parse(`${value}:00Z`);

  function create() {
    let host = pendingHost, data = null, timeline = [], places = new Map(), from = 0, to = 0, at = 0, next = 0;
    let unknown = 0, timer = null, ui = null, request = 0;
    pendingHost = null;

    const range = el("select", { "aria-label": "Replay range" },
      ...RANGES.map(([value, label]) => el("option", { value }, `Last ${label}`)),
      el("option", { value: "custom" }, "Custom"));
    const start = el("input", { type: "datetime-local", "aria-label": "From (UTC)", title: "From (UTC)" });
    const end = el("input", { type: "datetime-local", "aria-label": "To (UTC)", title: "To (UTC)" });
    const fill = () => {
      const picked = RANGES.find(([value]) => value === range.value);
      if (!picked) return;
      // Up to the next whole minute, so the newest events are inside the window.
      const now = Math.ceil(Date.now() / 60000) * 60000;
      start.value = inputValue(now - picked[2] * 3600000);
      end.value = inputValue(now);
    };
    range.value = chosen.range === "custom" ? "24h" : chosen.range;
    fill();
    range.addEventListener("change", () => { chosen.range = range.value; fill(); });
    for (const input of [start, end]) input.addEventListener("input", () => { range.value = "custom"; });
    // The same range bounds the alerts, incidents and matching events listed in the live stream.
    for (const control of [range, start, end]) control.addEventListener("change", () => {
      if (!data) Dash.fillFeed(Live.summary?.recent_events);
    });
    const period = () => {
      const picked = RANGES.find(([value]) => value === range.value);
      return picked ? { start: Date.now() - picked[2] * 3600000, end: null }
        : { start: readInput(start.value) || 0, end: readInput(end.value) || null };
    };

    const only = el("button", { type: "button", class: "mini ghost", title: "Replay all endpoints instead",
      onclick: () => { host = null; only.hidden = true; if (data) load(); } });
    only.hidden = !host;
    only.textContent = `${host} ✕`;
    const replay = el("button", { type: "button", class: "mini", id: "feed-replay", onclick: () => load() }, "▶ Replay");
    const bar = el("div", { class: "pb-bar", hidden: true, "aria-live": "polite" });

    const say = (text, error) => {
      bar.hidden = false;
      bar.replaceChildren(el("div", { class: "pb-line" },
        el("span", { class: error ? "error" : "muted", role: error ? "alert" : null }, text),
        el("button", { type: "button", class: "mini ghost", onclick: live }, "Back to live")));
    };

    function load() {
      stop();
      fill();   // a preset means "up to now", not up to when the page was drawn
      from = readInput(start.value);
      to = readInput(end.value);
      if (!(to > from)) return say("“To” must be after “From”.", true);
      const query = new URLSearchParams({ start: new Date(from).toISOString(), end: new Date(to).toISOString() });
      if (host) query.set("host", host);
      const mine = ++request;
      say("Loading events…");
      guarded(async () => {
        let result;
        try { result = await api(`/api/playback?${query}`); }
        catch (e) {
          if (mine !== request || current !== self) return;
          return say(e.status === 404 && e.message === "not found"
            ? "Restart Watchpost to use replay: the running server is older than this page." : e.message, true);
        }
        if (mine !== request || current !== self) return;   // a newer replay, or the dashboard was left
        data = result;
        begin();
      });
    }

    function begin() {
      const hidden = data.synthetic_hidden ? ` ${data.synthetic_hidden.toLocaleString()} synthetic event(s) not shown.` : "";
      if (!data.total) return say(`No real events in this window.${hidden}`);
      // One stream, oldest first: each log, then the alerts and incidents that became true at that moment.
      timeline = [...data.events.map((item) => ({ kind: "event", t: Date.parse(item.ts), item })),
        ...data.alerts.map((item) => ({ kind: "alert", t: Date.parse(item.at), item })),
        ...data.incidents.map((item) => ({ kind: "incident", t: Date.parse(item.at), item }))]
        .sort((a, b) => a.t - b.t);
      // Play from the first thing that happened to the last: empty time at either end would show a blank stream.
      from = timeline[0].t;
      to = Math.max(timeline[timeline.length - 1].t, from + 1000);
      const seek = el("input", { type: "range", min: 0, max: 1000, value: 0, "aria-label": "Replay position" });
      seek.addEventListener("input", () => moveTo(from + ((to - from) * seek.value) / 1000));
      const length = el("select", { "aria-label": "Replay length" },
        ...LENGTHS.map(([value, label]) => el("option", { value }, `over ${label}`)));
      length.value = String(chosen.seconds);
      length.addEventListener("change", () => { chosen.seconds = Number(length.value); });
      ui = { seek, clock: el("strong"), count: el("span", { class: "muted" }),
        stages: data.stages.map((s) => el("li", { "data-stage": s.key }, s.name)) };
      const notes = [data.sampled ? `Busy window: ${data.events.length.toLocaleString()} of ${data.total.toLocaleString()} events, spread evenly; events behind alerts are kept.` : null,
        data.alert_total > data.alerts.length ? `First ${data.alerts.length} of ${data.alert_total} alerts.` : null,
        hidden.trim() || null].filter(Boolean);
      bar.hidden = false;
      bar.replaceChildren(...[
        el("div", { class: "pb-line" }, ui.clock, ui.count, length,
          el("button", { type: "button", class: "mini ghost", onclick: live }, "Back to live")),
        seek,
        el("ol", { class: "pb-stages", "aria-label": "Attack stages reached" }, ui.stages),
        notes.length ? el("p", { class: "pb-note" }, notes.join(" ")) : null].filter(Boolean));
      if (Dash.userPaused) Dash.togglePause();
      at = from;
      moveTo(from);
      let last = Date.now();
      timer = setInterval(() => {
        if (!bar.isConnected) return stop();
        const now = Date.now(), step = now - last;
        last = now;
        // Pause, and reading the stream with the pointer on it, hold the replay.
        if (Dash.paused || at >= to) return;
        moveTo(at + (step / (chosen.seconds * 1000)) * (to - from));
      }, TICK_MS);
    }

    function row({ kind, item }, fresh) {
      if (kind === "event") return Dash.feedRow(item, fresh);
      const s = sevOf(item.severity);
      return el("a", { class: `fr alert-row sev-${s}${fresh ? " new" : ""}`, href: `#${kind}s/${item.id}`, title: item.title },
        el("span", { class: "ft" }, clock(item.at)), sevTag(item.severity),
        el("span", { class: "fy" }, el("span", { class: "fn" }, item.title)),
        el("span", { class: "fd" }, el("span", { class: "fm" }, kind === "alert" ? `Alert · ${item.rule_id}` : `Incident #${item.id}`)));
    }

    // Adds one event's country link to the globe's rows.
    function link(e) {
      const place = data.countries[e.country];
      if (!place) { if (e.src_ip) unknown++; return null; }
      const sev = sevOf(e.severity);
      let item = places.get(e.country);
      if (!item) {
        item = { city: place.name, lat: place.lat, lon: place.lon, events: 0, ips: 0, sev, live: true,
          outbound: !!e.outbound, seen: new Set() };
        places.set(e.country, item);
      }
      item.events++;
      item.seen.add(e.outbound ? e.dest_ip : e.src_ip);
      item.ips = item.seen.size;
      item.sev = maxSev(item.sev, sev);
      return item;
    }

    // Shows the window as it stood at `when`. Forward steps add rows; a step back rebuilds them.
    function moveTo(when) {
      const feed = $("#feed");
      if (!feed) return;
      const back = when < at || when === from;
      at = Math.min(to, Math.max(from, when));
      if (back) { next = 0; unknown = 0; places = new Map(); feed.replaceChildren(); }
      let upto = next;
      while (upto < timeline.length && timeline[upto].t <= at) upto++;
      const fresh = new Set();
      for (let i = next; i < upto; i++) {
        if (timeline[i].kind === "event") { const item = link(timeline[i].item); if (item) fresh.add(item); }
      }
      const added = timeline.slice(Math.max(next, upto - FEED_MAX), upto);
      for (const entry of added) feed.prepend(row(entry, !back));
      if (!upto) feed.replaceChildren(el("p", { class: "empty-note" }, "No events yet at this point of the replay."));
      else feed.querySelector(".empty-note")?.remove();
      Dash.feedCount = Math.max(1, upto);
      Dash.applySeverity();
      Dash.trimFeed(feed);
      const moved = upto !== next;
      next = upto;

      const raised = timeline.slice(0, next).filter((x) => x.kind === "alert").map((x) => x.item);
      for (const node of ui.stages) {
        const hits = raised.filter((a) => a.stages.includes(node.dataset.stage)).length;
        node.classList.toggle("on", !!hits);
        node.title = hits ? `${hits} alert(s)` : "No alert yet";
      }
      ui.seek.value = String(Math.round(((at - from) / (to - from)) * 1000));
      ui.clock.textContent = fmtTime(new Date(at).toISOString());
      ui.count.textContent = `${next.toLocaleString()} of ${timeline.length.toLocaleString()}${at >= to ? " · finished" : ""}`;
      // The map is redrawn only when something arrived; a redraw each tick would restart its animation.
      if (moved || back) Dash.showReplay([...places.values()].sort((a, b) => b.events - a.events), unknown, back ? [] : [...fresh]);
    }

    function stop() {
      clearInterval(timer);
      timer = null;
      request++;
    }

    function live() {
      stop();
      data = null;
      bar.hidden = true;
      bar.replaceChildren();
      Dash.showReplay(null);
      Dash.queue.length = 0;
      Dash.feedCount = 0;
      $("#feed")?.replaceChildren();
      Dash.fillFeed(Live.summary?.recent_events);
      Live.refreshSummary().then(() => { if (current === self && !data) Dash.fillFeed(Live.summary?.recent_events); });
    }

    const self = { before: [only, range, start, end], after: [replay], bar, stop, load, window: period, auto: !!host };
    return self;
  }

  return {
    mount() {
      current = create();
      // The dashboard is not attached until this call returns.
      if (current.auto) {
        const mine = current;
        setTimeout(() => { if (current !== mine) return; $("#p-feed")?.scrollIntoView({ block: "nearest" }); mine.load(); }, 0);
      }
      return current;
    },
    unmount() { current?.stop(); current = null; },
    playHost: (host) => { pendingHost = host; },
  };
})();

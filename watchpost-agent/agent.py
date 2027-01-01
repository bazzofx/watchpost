"""One cycle: read settings, pull events, detect, take in alerts, analyse, post findings, report."""

import hashlib
import logging
import re
from datetime import timedelta

import detectors
import findings
from client import WatchpostError
from detectors.common import is_exec, sudo_command
from exceptions import DETECTOR_RULES, Exceptions
from llm import SEVERITIES, ModelError, ModelUnavailable
from memory import Memories, about
from state import iso, now, parse

log = logging.getLogger("agent")
PAGE, MAX_PAGES = 2000, 50
MAX_SHAPES = 10
MAX_ATTEMPTS = 3
BATCH = 5   # model calls a pass, so new events are still read while findings wait


class Agent:
    cache_days = 7

    def __init__(self, state, watchpost, model):
        self.state, self.watchpost, self.model = state, watchpost, model
        self.memory_hits, self.notes = {}, []

    def pull(self, synthetic):
        pulled = 0
        for _ in range(MAX_PAGES):
            page = self.watchpost.events(self.state.cursor, PAGE, synthetic)
            if page["latest_id"] < self.state.cursor:
                self.state.reset_events()
                continue
            self.state.store_events(page["events"])
            pulled += len(page["events"])
            if not page["more"]:
                break
        return pulled

    def history(self, candidate, settings):
        """Past verdicts to tell the model: matching memories, then this server's alerts of the same rule."""
        memories = Memories(settings.get("memories"))
        out = [{"verdict": m.verdict, "reason": m.reason}
               for m in (memories.by_id.get(i) for i in candidate.get("memory", [])) if m][:3]
        rules = {d[6:] for d in candidate["detectors"] if d.startswith("alert:")}
        rules |= {DETECTOR_RULES[d] for d in candidate["detectors"] if d in DETECTOR_RULES}
        host = candidate["host"].lower()
        out += [{"verdict": a["disposition"], "reason": f"an analyst closed the alert: {a['title']}"[:200]}
                for a in settings.get("alert_verdicts") or ()
                if a["rule_id"] in rules and (a.get("host") or "").lower() == host][:3]
        return out

    @staticmethod
    def remarks(settings):
        """The notes people typed, newest first, bounded so they cannot crowd out the events."""
        out, room = [], 2000
        for line in settings.get("remarks") or ():
            room -= len(str(line))
            if room < 0:
                break
            out.append(str(line))
        return out

    def recall(self, hits, events, settings):
        """Attach what is remembered to each lead, and drop the ones set to not be raised again."""
        memories, by_id = Memories(settings.get("memories")), {e["id"]: e for e in events}
        kept = []
        for lead in hits:
            matched = memories.match(lead, by_id)
            for memory in matched:
                if self.state.once(f"hit:{memory.id}:{lead['alert_subject']}"):
                    self.memory_hits[memory.id] = self.memory_hits.get(memory.id, 0) + 1
            quiet = next((m for m in matched if m.suppress), None)
            if quiet and not any(by_id[i].get("threat") for i in lead["event_ids"] if i in by_id):
                if self.state.once(f"remembered:{lead['detector']}:{lead['alert_subject']}"):
                    self.state.log("remembered", f"not raised on {lead['host']} ({quiet.verdict}: {quiet.reason}):"
                                                 f" {lead['reason']}")
                continue
            lead["about"], lead["memory"] = about(lead, by_id), [m.id for m in matched]
            kept.append(lead)
        return kept

    def new_log_shapes(self, window):
        """Lines Watchpost could not classify, in a shape this server has not sent before."""
        found = 0
        for event in window:
            if event.get("event_type") != "other" or event.get("exe") or event.get("operation") \
                    or event.get("file_path") or not event.get("message"):
                continue
            shape = re.sub(r"0x[0-9a-fA-F]+|\d+", "#", event["message"])[:200]
            key = "shape:" + hashlib.sha1(f"{event['host']}|{shape}".encode()).hexdigest()[:24]
            if self.state.noted(key) or any(key == k for k, _ in self.notes):
                continue
            # While the host is still being learned, or past the cap, a shape is only remembered.
            if not self.state.baseline_ready(event["host"]) or found >= MAX_SHAPES:
                self.state.once(key)
                continue
            found += 1
            self.notes.append((key, {
                "fingerprint": key.replace("shape:", "log:"), "kind": "new_log", "host": event["host"],
                "title": f"New kind of log line on {event['host']}", "detail": event["message"][:500],
                "evidence": [event]}))

    def weak_leads(self, settings):
        """Leads too weak to be findings. They are told once, and again when they gain a new kind of evidence."""
        for candidate in self.state.pending():
            if candidate["kind"] != "telemetry" or candidate["score"] >= settings["score_threshold"]:
                continue
            key = f"weak:{candidate['fingerprint']}:{len(candidate['signatures'])}"
            if self.state.noted(key):
                continue
            detector = max(candidate["scores"], key=candidate["scores"].get)
            self.notes.append((key, {
                "fingerprint": candidate["fingerprint"], "kind": "weak_lead", "host": candidate["host"],
                "title": f"{findings.LABELS.get(detector, detector)} on {candidate['host'] or 'an unnamed host'}",
                "detail": candidate["reasons"][-1], "subjects": candidate.get("subjects", []),
                "evidence": findings.evidence_events(self.state, candidate)[-10:]}))

    def post_notes(self, run):
        notes, self.notes = self.notes, []
        try:
            for start in range(0, len(notes), 50):
                part = notes[start:start + 50]
                self.watchpost.post_observations([note for _, note in part])
                for key, _ in part:
                    self.state.once(key)
        except WatchpostError as exc:
            # Unsent ones are not marked, so they are offered again.
            if exc.status != 404:
                run["errors"].append(str(exc))

    def alerted(self, event_ids):
        """Which of these events Watchpost has already raised an alert for."""
        ids, found = sorted(set(event_ids)), set()
        for start in range(0, len(ids), PAGE):
            try:
                found.update(self.watchpost.alerted(ids[start:start + PAGE])["event_ids"])
            except WatchpostError as exc:
                if exc.status != 404:
                    raise
                # A Watchpost that was not restarted since it gained this check: a repeat beats silence.
                self.state.log("alert_check_unavailable", exc)
                return set()
        return found

    def take_alerts(self, settings):
        minimum = SEVERITIES.index(settings["alert_min_severity"])
        # An alert already old when first seen is history, not something to investigate now.
        oldest = iso(now() - timedelta(minutes=max(60, settings["lookback_minutes"])))
        allowed = Exceptions(settings.get("exceptions"), settings.get("whitelist"))
        for alert in self.watchpost.alerts(SEVERITIES[minimum:]):
            if settings["alert_rules"] and alert["rule_id"] not in settings["alert_rules"]:
                continue
            if alert.get("synthetic") and not settings["include_synthetic"]:
                continue
            seen = self.state.alert_count(alert["id"])
            if seen == alert["event_count"] or (seen is None and alert["updated_at"] < oldest):
                continue
            detail = self.watchpost.alert(alert["id"])
            events = self.state.by_ids([e["id"] for e in detail["evidence"]][-200:])
            have = {e["id"] for e in events}
            events += [{**e, "host": e.get("host") or e.get("source") or ""}
                       for e in detail["evidence"][-200:] if e["id"] not in have]
            if allowed and allowed.alert(events, alert["rule_id"]):
                self.state.mark_alert(alert["id"], alert["event_count"])
                self.state.log("excepted", f"alert {alert['id']}")
                continue
            with self.state.transaction():
                candidate = findings.alert_candidate(self.state, detail, events, settings)
                candidate["evidence"] = events[-findings.EVIDENCE_LIMIT:]
                self.state.save_candidate(candidate)
                self.state.mark_alert(alert["id"], alert["event_count"])

    def waiting(self, settings):
        """Findings the model has not been asked about yet."""
        return [c for c in self.state.pending() if c["status"] in ("queued", "retry_pending", "investigating")
                and c["score"] >= settings["score_threshold"]]

    def tell_queue(self, settings, analysing):
        """So the Agent page can show how many wait and when the next pass is. Only for show: failures pass."""
        try:
            self.watchpost.post_queue({"waiting": len(self.waiting(settings)),
                                       "next_seconds": settings["fast_poll_seconds"], "analysing": analysing})
        except WatchpostError:
            pass

    def _no_events(self, candidate, run):
        """Nothing is left to show the model, so it is not asked, now or after a restart."""
        candidate["status"], candidate["needs_post"] = "unanalysable", False
        self.state.save_candidate(candidate)
        self.state.log("no_events", f"{candidate['host']}: {candidate['reasons'][-1]}")
        try:
            self.watchpost.post_unanalysable(candidate["fingerprint"])
        except WatchpostError as exc:
            if exc.status != 404:
                run["errors"].append(str(exc))

    def _post(self, candidate, settings, run):
        try:
            sent = findings.finding(self.state, candidate, settings["model"])
            self.watchpost.post_finding(sent)
            candidate["needs_post"] = False
            run["findings"] += 1
            self.state.log("posted", f"{sent['severity']}: {sent['title']}")
        except WatchpostError as exc:
            run["errors"].append(str(exc))
            if exc.status != 400:
                self.state.save_candidate(candidate)
                raise
            candidate["needs_post"] = False   # refused for what it holds: sending it again cannot help
            self.state.log("refused", f"{candidate['fingerprint']}: {exc}")

    def _analyse(self, candidate, settings, run):
        candidate["status"] = "investigating"
        self.state.save_candidate(candidate)
        try:
            answer, usage = self.model.analyse(settings["model"], findings.bundle(
                self.state, candidate, self.history(candidate, settings), self.remarks(settings)))
        except ModelUnavailable as exc:
            # Not an attempt: nothing was asked, so it waits however long that takes and costs no budget.
            candidate["status"], candidate["next_attempt"] = "retry_pending", findings.backoff(0)
            self.state.log("model_unavailable", exc)
            run["errors"].append(str(exc))
            return False
        except ModelError as exc:
            self._count(run, getattr(exc, "usage", None))
            candidate["attempts"] += 1
            candidate["status"] = "failed" if candidate["attempts"] >= MAX_ATTEMPTS else "retry_pending"
            candidate["next_attempt"] = findings.backoff(candidate["attempts"])
            self.state.log("model_error", f"{candidate['fingerprint']}: {exc}")
            run["errors"].append(str(exc))
            return True
        self._count(run, usage)
        candidate["analysis"] = {**answer, **usage, "signatures": len(candidate["signatures"])}
        candidate["status"], candidate["needs_post"] = "completed", True
        self.state.log("analysed", f"{candidate['host']}: rated {answer['severity']}, confidence"
                                   f" {answer['confidence']:.0%}. {answer['summary'][:200]}")
        return True

    def _count(self, run, usage):
        tokens = (usage or {}).get("prompt_tokens", 0) + (usage or {}).get("output_tokens", 0)
        self.state.spend(tokens)
        run["model_calls"] += 1
        run["tokens"] += tokens

    def investigate(self, settings, run):
        """Post what is new, then ask the model about a few waiting findings, the most severe first."""
        due, unsent = [], []
        closed = settings.get("closed") or {}
        for candidate in self.state.pending():
            if candidate["score"] < settings["score_threshold"]:
                continue
            top = closed.get(candidate["fingerprint"])
            if top is not None and max(candidate["event_ids"], default=0) <= top:
                # A person closed it and nothing was added since: the model is not asked, and it is not posted.
                if candidate["status"] in ("queued", "retry_pending"):
                    candidate["cancelled"] = True
                    self.state.log("closed", f"{candidate['host']}: {candidate['reasons'][-1]}")
                candidate["status"], candidate["needs_post"] = "completed", False
                self.state.save_candidate(candidate)
                continue
            if candidate["kind"] == "alert" and not settings["alerts_enabled"]:
                # Queued while alert investigation was on: the alert itself already says it.
                candidate["status"], candidate["needs_post"] = "completed", False
                self.state.save_candidate(candidate)
                continue
            wants = candidate["status"] in ("queued", "retry_pending")
            if wants and not settings["llm_enabled"]:
                candidate["status"] = "completed"
            elif wants and not findings.evidence_events(self.state, candidate):
                self._no_events(candidate, run)
                continue
            elif wants and candidate["next_attempt"] <= iso(now()):
                due.append(candidate)
            unsent.append(candidate)
        batch = sorted(due, key=lambda c: (-c["score"], c["last_seen"]))[:BATCH]
        chosen = {c["fingerprint"] for c in batch}
        # What has to wait is posted first, so it is on the page while the model works.
        for candidate in unsent:
            if candidate["fingerprint"] not in chosen:
                if candidate["needs_post"]:
                    self._post(candidate, settings, run)
                self.state.save_candidate(candidate)
        model_down = False
        for candidate in batch:
            if not model_down:
                self.tell_queue(settings, True)
                model_down = not self._analyse(candidate, settings, run)
            if candidate["needs_post"]:
                self._post(candidate, settings, run)
            self.state.save_candidate(candidate)

    def review_window(self, settings, run, window):
        """Ask the model about each host's notable events, for things no detector looks for."""
        allowed = Exceptions(settings.get("exceptions"), settings.get("whitelist"))
        memories = Memories(settings.get("memories"))
        window = [e for e in window if not allowed.event(e) and not memories.quiet_event(e)]
        for host in sorted({e["host"] for e in window}):
            events = [e for e in window if e["host"] == host and (
                (is_exec(e) and self.state.first_seen(host, "exe", e["exe"]) == e["id"])
                or sudo_command(e) or e.get("operation") == "Outbound Connection"
                or str(e.get("event_type", "")).startswith("auth_") or e.get("file_path"))][-60:]
            # What has an alert is already raised; the review is for the rest.
            known = self.alerted([e["id"] for e in events])
            events = [e for e in events if e["id"] not in known]
            if not events:
                continue
            digest = hashlib.sha1(",".join(str(e["id"]) for e in events).encode()).hexdigest()
            if self.state.get(f"review:{host}") == digest:
                continue
            bundle = {"host": host, "why_selected": ["a routine review of recent notable activity"],
                      "events": [findings.compact(e) for e in events]}
            if self.remarks(settings):
                bundle["analyst_notes"] = self.remarks(settings)
            try:
                answer, usage = self.model.analyse(settings["model"], bundle)
            except ModelError as exc:
                if not isinstance(exc, ModelUnavailable):
                    self._count(run, getattr(exc, "usage", None))
                run["errors"].append(str(exc))
                return
            self._count(run, usage)
            self.state.put(f"review:{host}", digest)
            if SEVERITIES.index(answer["severity"]) < 2 or answer["confidence"] < 0.5:
                if SEVERITIES.index(answer["severity"]) >= 1:
                    cited = [e for e in events if e["id"] in answer["supporting_event_ids"]]
                    self.notes.append((f"review:{host}:{digest}", {
                        "fingerprint": f"rev:{digest[:24]}", "kind": "review", "host": host,
                        "title": f"Model review: something minor on {host}", "detail": answer["summary"][:500],
                        "subjects": [s for s in (about({"detector": "window_review", "event_ids": [e["id"]],
                                                        "subject_id": e["id"]}, {e["id"]: e}) for e in cited[:3]) if s],
                        "evidence": cited[-10:]}))
                continue
            cited = [e for e in events if e["id"] in answer["supporting_event_ids"]]
            findings.merge(self.state, [{
                "detector": "window_review", "host": host, "score": max(settings["score_threshold"], 50),
                "reason": answer["summary"][:500], "event_ids": [e["id"] for e in cited],
                "signature": "window_review", "group": "window", "user": "",
                "first_seen": min(e["ts"] for e in cited), "last_seen": max(e["ts"] for e in cited)}], settings)
            for candidate in self.state.candidates_for(host):
                if candidate["group"] == "window" and candidate["status"] == "queued":
                    candidate["analysis"] = {**answer, **usage, "signatures": len(candidate["signatures"])}
                    candidate["status"] = "completed"
                    self.state.save_candidate(candidate)

    def cycle(self, settings, full=True):
        """Every cycle analyses a few waiting findings; a full one also does the window review and weak leads."""
        run = {"started_at": iso(now()), "events_pulled": 0, "candidates": 0, "model_calls": 0, "tokens": 0,
               "findings": 0, "errors": []}
        run["events_pulled"] = self.pull(settings["include_synthetic"])
        since = iso(now() - timedelta(minutes=settings["lookback_minutes"]))
        window = self.state.window(since)
        if settings["telemetry_enabled"] and window:
            hits = detectors.run(window, self.state, settings["detectors"], settings["suppressions"])
            allowed = Exceptions(settings.get("exceptions"), settings.get("whitelist"))
            by_id = {e["id"]: e for e in window}
            excepted = [h for h in hits if allowed and allowed.hit(h, by_id)]
            for lead in excepted:
                if self.state.once(f"excepted:{lead['detector']}:{lead['alert_subject']}"):
                    self.state.log("excepted", f"{lead['host']}: {lead['reason']}")
            hits = [h for h in hits if h not in excepted]
            # A lead about an event that already has an alert would be a second alert for the same thing.
            known = self.alerted([h["alert_subject"] for h in hits])
            for lead in hits:
                if lead["alert_subject"] in known and self.state.once(
                        f"alerted:{lead['detector']}:{lead['alert_subject']}"):
                    self.state.log("has_alert", f"{lead['host']}: {lead['reason']}")
            hits = self.recall([h for h in hits if h["alert_subject"] not in known], window, settings)
            findings.merge(self.state, hits, settings)
        if settings["telemetry_enabled"]:
            self.new_log_shapes(window)
        if settings["alerts_enabled"]:
            self.take_alerts(settings)
        if full and settings["window_review"] and settings["llm_enabled"] and settings["telemetry_enabled"]:
            self.review_window(settings, run, window)
        run["candidates"] = sum(1 for c in self.state.pending() if c["score"] >= settings["score_threshold"])
        self.investigate(settings, run)
        if full and settings["telemetry_enabled"]:
            self.weak_leads(settings)
        self.post_notes(run)
        return run

    def report(self, run, status=None):
        newest = self.state.conn.execute("SELECT MAX(ingested_at) FROM events").fetchone()[0]
        lag = max(0, int((now() - parse(newest)).total_seconds())) if newest else 0
        errors = run.pop("errors")
        if "events_pulled" in run and (run["events_pulled"] or run.get("findings")):
            self.state.log("cycle", f"read {run['events_pulled']} events, {run['candidates']} open leads,"
                                    f" {run['model_calls']} model calls, {run['findings']} findings posted")
        activity, marker = self.state.unsent()
        self.watchpost.post_run({**run, "cursor": self.state.cursor, "lag_seconds": lag,
                                 "status": status or ("partial" if errors else "ok"),
                                 "error": "; ".join(dict.fromkeys(errors))[:900],
                                 "activity": activity, "memory_hits": self.memory_hits})
        self.memory_hits = {}
        if marker:
            self.state.put("activity_sent", marker)

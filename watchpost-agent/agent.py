"""One cycle: read settings, pull events, detect, take in alerts, analyse, post findings, report."""

import hashlib
import logging
from datetime import timedelta

import detectors
import findings
from client import WatchpostError
from detectors.common import is_exec, sudo_command
from exceptions import Exceptions
from llm import SEVERITIES, ModelError, ModelUnavailable
from state import iso, now, parse

log = logging.getLogger("agent")
PAGE, MAX_PAGES = 2000, 50
MAX_ATTEMPTS = 3


class Agent:
    cache_days = 7

    def __init__(self, state, watchpost, model):
        self.state, self.watchpost, self.model = state, watchpost, model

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

    def _budget_left(self, settings):
        calls, _ = self.state.spent(1)
        _, tokens = self.state.spent(24)
        return calls < settings["max_model_calls_per_hour"] and tokens < settings["max_tokens_per_day"]

    def _analyse(self, candidate, settings, run):
        candidate["status"] = "investigating"
        self.state.save_candidate(candidate)
        try:
            answer, usage = self.model.analyse(settings["model"], findings.bundle(self.state, candidate))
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
        self.state.log("analysed", f"{candidate['fingerprint']} {answer['severity']} {answer['confidence']}")
        return True

    def _count(self, run, usage):
        tokens = (usage or {}).get("prompt_tokens", 0) + (usage or {}).get("output_tokens", 0)
        self.state.spend(tokens)
        run["model_calls"] += 1
        run["tokens"] += tokens

    def investigate(self, settings, run, minimum):
        model_down = False
        for candidate in self.state.pending():
            if candidate["score"] < minimum:
                continue
            wants = candidate["status"] in ("queued", "retry_pending") and candidate["next_attempt"] <= iso(now())
            if wants and not settings["llm_enabled"]:
                candidate["status"] = "completed"
            elif wants and not model_down and self._budget_left(settings):
                model_down = not self._analyse(candidate, settings, run)
            if candidate["needs_post"]:
                try:
                    self.watchpost.post_finding(findings.finding(self.state, candidate, settings["model"]))
                    candidate["needs_post"] = False
                    run["findings"] += 1
                    self.state.log("posted", candidate["fingerprint"])
                except WatchpostError as exc:
                    run["errors"].append(str(exc))
                    if exc.status != 400:
                        self.state.save_candidate(candidate)
                        raise
                    candidate["needs_post"] = False   # refused for what it holds: sending it again cannot help
                    self.state.log("refused", f"{candidate['fingerprint']}: {exc}")
            self.state.save_candidate(candidate)

    def review_window(self, settings, run, window):
        """Ask the model about each host's notable events, for things no detector looks for."""
        allowed = Exceptions(settings.get("exceptions"), settings.get("whitelist"))
        window = [e for e in window if not allowed.event(e)]
        for host in sorted({e["host"] for e in window}):
            events = [e for e in window if e["host"] == host and (
                (is_exec(e) and self.state.first_seen(host, "exe", e["exe"]) == e["id"])
                or sudo_command(e) or e.get("operation") == "Outbound Connection"
                or str(e.get("event_type", "")).startswith("auth_") or e.get("file_path"))][-60:]
            if not events or not self._budget_left(settings):
                continue
            digest = hashlib.sha1(",".join(str(e["id"]) for e in events).encode()).hexdigest()
            if self.state.get(f"review:{host}") == digest:
                continue
            bundle = {"host": host, "why_selected": ["a routine review of recent notable activity"],
                      "events": [findings.compact(e) for e in events]}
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
        """A full cycle handles every candidate over the threshold; a quick one only urgent ones and alerts."""
        run = {"started_at": iso(now()), "events_pulled": 0, "candidates": 0, "model_calls": 0, "tokens": 0,
               "findings": 0, "errors": []}
        run["events_pulled"] = self.pull(settings["include_synthetic"])
        since = iso(now() - timedelta(minutes=settings["lookback_minutes"]))
        window = self.state.window(since)
        if settings["telemetry_enabled"] and window:
            hits = detectors.run(window, self.state, settings["detectors"], settings["suppressions"],
                                 Exceptions(settings.get("exceptions"), settings.get("whitelist")))
            findings.merge(self.state, hits, settings)
        if settings["alerts_enabled"]:
            self.take_alerts(settings)
        if full and settings["window_review"] and settings["llm_enabled"] and settings["telemetry_enabled"]:
            self.review_window(settings, run, window)
        run["candidates"] = sum(1 for c in self.state.pending() if c["score"] >= settings["score_threshold"])
        # A quick pass takes what cannot wait: high scores, which include high and critical alerts.
        minimum = settings["score_threshold"] if full else settings["immediate_score"]
        self.investigate(settings, run, minimum)
        return run

    def report(self, run, status=None):
        newest = self.state.conn.execute("SELECT MAX(ingested_at) FROM events").fetchone()[0]
        lag = max(0, int((now() - parse(newest)).total_seconds())) if newest else 0
        errors = run.pop("errors")
        self.watchpost.post_run({**run, "cursor": self.state.cursor, "lag_seconds": lag,
                                 "status": status or ("partial" if errors else "ok"),
                                 "error": "; ".join(dict.fromkeys(errors))[:900]})

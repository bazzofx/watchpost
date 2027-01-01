import unittest

from tests.helpers import ServerTestCase
from watchpost.db import now_iso

FINDING = {
    "fingerprint": "tel:0123456789abcdef", "kind": "telemetry", "host": "web01", "title": "Web server started a shell",
    "severity": "high", "confidence": 0.7, "analysed": True, "event_ids": [1], "alert_ids": [],
    "detectors": ["service_shell"], "reasons": ["nginx started sh"],
    "evidence": [{"id": 1, "cmdline": "sh -c id", "password_hash": "not a column"}],
    "first_seen": "2026-12-31T00:00:00.000Z", "last_seen": "2026-12-31T00:01:00.000Z",
}


class AgentApiTests(ServerTestCase):
    def test_the_queue_and_findings_with_no_events_are_reported_by_the_agent_only(self):
        agent, bot = self.token("soc", ["read", "agent"]), self.client()
        report = {"waiting": 7, "next_seconds": 30, "analysing": False}
        for path in ("/api/agent/queue", "/api/agent/findings/unanalysable"):
            self.assertEqual(self.client("admin").post(path, report)[0], 403, path)
        self.assertEqual(bot.post("/api/agent/queue", {**report, "waiting": -1}, headers=agent)[0], 400)
        self.assertEqual(bot.post("/api/agent/queue", report, headers=agent)[0], 200)
        queue = self.client("analyst").get("/api/agent/status")[1]["queue"]
        self.assertEqual([queue["waiting"], queue["analysing"]], [7, False])
        self.assertTrue(0 < queue["next_in"] <= 30)

        mark = {"fingerprint": FINDING["fingerprint"]}
        self.assertEqual(bot.post("/api/agent/findings/unanalysable", mark, headers=agent)[1], {"marked": False})
        bot.post("/api/agent/findings", {**FINDING, "analysed": False}, headers=agent)
        self.assertEqual(bot.post("/api/agent/findings/unanalysable", mark, headers=agent)[1], {"marked": True})
        listed = lambda: self.client("analyst").get("/api/agent/findings")[1]["findings"]
        self.assertEqual([f["unanalysable"] for f in listed()], [1])
        bot.post("/api/agent/findings", FINDING, headers=agent)   # posted again with its events
        self.assertEqual([f["unanalysable"] for f in listed()], [0])

    def token(self, name, capabilities, role="analyst"):
        status, data, _ = self.client("admin").post(
            "/api/tokens", {"name": name, "role": role, "capabilities": capabilities})
        self.assertEqual(status, 201, data)
        return {"Authorization": f"Bearer {data['token']}"}

    def ingest(self, count, synthetic=False):
        events = [{"ts": now_iso(), "event_type": "auth_failure", "user": "alice", "src_ip": "10.0.0.5", "host": "web01"}] * count
        status, data, _ = self.client("admin").post("/api/ingest", {"events": events, "synthetic": synthetic})
        self.assertLess(status, 300, data)

    def test_feed_pages_oldest_first_and_leaves_synthetic_out(self):
        self.ingest(5)
        self.ingest(2, synthetic=True)
        agent, bot = self.token("soc", ["read", "agent"]), self.client()
        page = bot.get("/api/agent/events?limit=3", headers=agent)[1]
        self.assertEqual([len(page["events"]), page["more"], page["latest_id"]], [3, True, 7])
        ids = [e["id"] for e in page["events"]]
        self.assertEqual(ids, sorted(ids))
        self.assertIn("cmdline", page["events"][0])
        self.assertNotIn("raw", page["events"][0])
        rest = bot.get(f"/api/agent/events?after_id={ids[-1]}", headers=agent)[1]
        self.assertEqual([len(rest["events"]), rest["more"]], [2, False])
        self.assertEqual(len(bot.get("/api/agent/events?synthetic=1", headers=agent)[1]["events"]), 7)
        self.assertEqual(bot.get("/api/agent/events?limit=0", headers=agent)[0], 400)
        self.assertEqual(bot.get("/api/agent/events")[0], 401)

    def test_only_an_agent_token_writes_findings_and_it_writes_nothing_else(self):
        bot = self.client()
        for name, capabilities in (("reader", ["read"]), ("triager", ["read", "triage"]), ("sender", ["ingest"])):
            headers = self.token(name, capabilities)
            self.assertEqual(bot.post("/api/agent/findings", FINDING, headers=headers)[0], 403, name)
            self.assertEqual(bot.post("/api/agent/runs", {}, headers=headers)[0], 403, name)
        for user in ("admin", "analyst"):
            self.assertEqual(self.client(user).post("/api/agent/findings", FINDING)[0], 403, user)
        agent = self.token("soc", ["read", "agent"])
        self.assertEqual(bot.post("/api/agent/findings", FINDING, headers=agent)[0], 201)
        for path in ("/api/ingest", "/api/alerts/1/notes", "/api/alerts/1/status", "/api/agent/settings",
                     "/api/agent/findings/1/status", "/api/agent/run-now"):
            self.assertEqual(bot.post(path, {}, headers=agent)[0], 403, path)
        self.assertEqual(bot.get("/api/agent/settings", headers=agent)[0], 403)

    def test_the_agent_learns_which_events_already_have_an_alert(self):
        self.ingest(12)   # enough failed logins from one address for an alert
        agent, bot = self.token("soc", ["read", "agent"]), self.client()
        status, data, _ = bot.post("/api/agent/alerted", {"event_ids": [1, 2, 999]}, headers=agent)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["event_ids"], [1, 2])
        self.assertTrue(data["alert_ids"])
        self.assertEqual(bot.post("/api/agent/alerted", {"event_ids": ["1"]}, headers=agent)[0], 400)
        reader = self.token("reader", ["read"])
        self.assertEqual(bot.post("/api/agent/alerted", {"event_ids": [1]}, headers=reader)[0], 403)

    def test_same_fingerprint_updates_and_keeps_the_operator_status(self):
        agent, bot = self.token("soc", ["read", "agent"]), self.client()
        analyst = self.client("analyst")

        def send(**changes):
            return bot.post("/api/agent/findings", {**FINDING, **changes}, headers=agent)[1]

        self.client("admin").post("/api/agent/settings", {"alerts_enabled": True})
        first = send()
        self.assertEqual(analyst.post(f"/api/agent/findings/{first['id']}/status", {"status": "resolved"})[0], 200)
        self.assertEqual(send()["status"], "resolved")          # nothing new
        self.assertEqual(send(event_ids=[1, 2])["status"], "open")
        analyst.post(f"/api/agent/findings/{first['id']}/status", {"status": "dismissed"})
        self.assertEqual(send(event_ids=[1, 2], alert_ids=[9])["status"], "dismissed")   # nothing new
        self.assertEqual(analyst.get("/api/agent/findings")[1]["findings"], [])          # off the page
        self.assertEqual(send(event_ids=[1, 2, 3], alert_ids=[9])["status"], "open")
        data = analyst.get("/api/agent/findings")[1]
        self.assertEqual([len(data["findings"]), data["findings"][0]["alert_ids"]], [1, [9]])
        self.assertNotIn("password_hash", data["findings"][0]["evidence"][0])
        self.assertEqual(data["counts"], {"open": 1})
        for refused in ("acknowledged", "normal"):
            status = analyst.post(f"/api/agent/findings/{first['id']}/status", {"status": refused})[0]
            self.assertEqual(status, 400, refused)

    def test_what_has_an_alert_is_listed_only_while_alert_investigation_is_on(self):
        agent, bot, admin = self.token("soc", ["read", "agent"]), self.client(), self.client("admin")
        for changes in ({"fingerprint": "alert:00000001", "kind": "alert", "alert_ids": [1]},
                        {"fingerprint": "tel:linked000", "alert_ids": [1]}, {"fingerprint": "tel:own000000"}):
            self.assertEqual(bot.post("/api/agent/findings", {**FINDING, **changes}, headers=agent)[0], 201)
        data = admin.get("/api/agent/findings")[1]
        self.assertEqual([[f["fingerprint"] for f in data["findings"]], data["counts"], data["omitted"]],
                         [["tel:own000000"], {"open": 1}, 0])
        self.assertEqual(len(admin.get("/api/agent/findings?status=open")[1]["findings"]), 1)
        admin.post("/api/agent/settings", {"alerts_enabled": True})
        self.assertEqual(len(admin.get("/api/agent/findings")[1]["findings"]), 3)

    def test_status_reports_the_switch_and_the_last_run(self):
        agent, bot = self.token("soc", ["read", "agent"]), self.client()
        viewer = self.client("viewer")
        self.assertEqual(viewer.get("/api/agent/status")[1],
                         {"enabled": True, "interval_minutes": 5, "last_run": None, "running": None, "queue": None})
        run = {"started_at": "2026-01-01T00:00:00Z", "status": "partial", "error": "Ollama is not running"}
        self.assertEqual(bot.post("/api/agent/runs", run, headers=agent)[0], 201)
        last = viewer.get("/api/agent/status")[1]["last_run"]
        self.assertEqual([last["status"], last["error"]], ["partial", "Ollama is not running"])
        self.assertLess(abs(last["age_seconds"]), 60)

    def test_health_is_for_admins_and_adds_up_the_runs(self):
        agent, bot, admin = self.token("soc", ["read", "agent"]), self.client(), self.client("admin")
        run = {"started_at": "2026-01-01T00:00:00Z", "status": "ok", "model_calls": 2, "tokens": 900}
        self.assertEqual(bot.post("/api/agent/runs", run, headers=agent)[0], 201)
        self.assertEqual(self.client("analyst").get("/api/agent/health")[0], 403)
        status, data = admin.get("/api/agent/health")[:2]
        self.assertEqual(status, 200)
        self.assertEqual(data["agent"]["day"], {"calls": 2, "tokens": 900})
        self.assertGreater(data["machine"]["ram_total"], 0)
        self.assertIn("running", data["ollama"])

    def test_bad_findings_are_refused(self):
        agent, bot = self.token("soc", ["read", "agent"]), self.client()
        for changes in ({"fingerprint": "x"}, {"severity": "urgent"}, {"confidence": 2}, {"kind": "other"},
                        {"title": ""}, {"event_ids": ["1"]}, {"evidence": [{}] * 61}):
            status = bot.post("/api/agent/findings", {**FINDING, **changes}, headers=agent)[0]
            self.assertEqual(status, 400, changes)

    def test_settings_are_admin_only_checked_and_audited(self):
        admin = self.client("admin")
        self.assertEqual(self.client("analyst").get("/api/agent/settings")[0], 403)
        self.assertEqual(admin.get("/api/agent/settings")[1]["settings"]["lookback_minutes"], 30)
        status, data, _ = admin.post("/api/agent/settings",
                                     {"lookback_minutes": 60, "detectors": {"rare_program": False}})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["settings"]["lookback_minutes"], 60)
        self.assertFalse(data["settings"]["detectors"]["rare_program"])
        self.assertTrue(data["settings"]["detectors"]["service_shell"])
        for bad in ({"lookback_minutes": 1}, {"enabled": "yes"}, {"model": "a b"}, {"response": True}, {}):
            self.assertEqual(admin.post("/api/agent/settings", bad)[0], 400, bad)
        agent = self.token("soc", ["read", "agent"])
        self.assertEqual(self.client().get("/api/agent/config", headers=agent)[1]["settings"]["lookback_minutes"], 60)
        self.assertIn("agent_settings_changed", [r["action"] for r in admin.get("/api/audit")[1]])
        self.assertEqual(self.client("analyst").post("/api/agent/run-now")[0], 200)
        self.assertIsNotNone(self.client().get("/api/agent/config", headers=agent)[1]["run_now_at"])

    def test_runs_are_recorded(self):
        agent, bot = self.token("soc", ["read", "agent"]), self.client()
        run = {"started_at": "2026-12-31T00:00:00.000Z", "status": "ok", "events_pulled": 4, "model_calls": 1,
               "tokens": 900}
        self.assertEqual(bot.post("/api/agent/runs", run, headers=agent)[0], 201)
        data = self.client("viewer").get("/api/agent/findings")[1]
        self.assertEqual(data["runs"][0]["events_pulled"], 4)
        self.assertEqual(data["usage_24h"], {"calls": 1, "tokens": 900})


if __name__ == "__main__":
    unittest.main()

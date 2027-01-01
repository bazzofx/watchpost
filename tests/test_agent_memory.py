import unittest

from tests.helpers import ServerTestCase
from tests.test_agent_api import FINDING
from watchpost.db import connect, init_schema, now_iso

RUN_EVENT = {"id": 1, "ts": "2026-12-31T00:00:00.000Z", "exe": "/usr/bin/uname", "cmdline": "uname -a"}
FOUND = {**FINDING, "evidence": [RUN_EVENT]}
VERDICT = {"verdict": "false_positive", "reason": "health check", "host": "web01",
           "program": "/usr/bin/uname", "command": "uname -a"}


class AgentMemoryTests(ServerTestCase):
    def agent(self):
        status, data, _ = self.client("admin").post(
            "/api/tokens", {"name": "soc", "role": "analyst", "capabilities": ["read", "agent"]})
        self.assertEqual(status, 201, data)
        return {"Authorization": f"Bearer {data['token']}"}

    def setUp(self):
        super().setUp()
        self.headers, self.bot, self.analyst = self.agent(), self.client(), self.client("analyst")
        self.finding = self.bot.post("/api/agent/findings", FOUND, headers=self.headers)[1]["id"]

    def verdict(self, **changes):
        return self.analyst.post(f"/api/agent/findings/{self.finding}/verdict", {**VERDICT, **changes})

    def agent_config(self):
        return self.bot.get("/api/agent/config", headers=self.headers)[1]["settings"]

    def listed(self):
        return self.analyst.get("/api/agent/findings")[1]

    def test_a_verdict_closes_the_finding_and_the_agent_reads_the_memory(self):
        status, data, _ = self.verdict()
        self.assertEqual([status, data["status"]], [200, "resolved"], data)
        memory = self.agent_config()["memories"]
        self.assertEqual([[m["verdict"], m["program"], m["host"], m["suppress"], m["detectors"]] for m in memory],
                         [["false_positive", "/usr/bin/uname", "web01", False, ["service_shell"]]])
        found = self.listed()
        self.assertEqual(found["findings"][0]["disposition_reason"], "health check")
        self.assertEqual(found["scorecard"][0]["false_positive"], 1)

    def test_what_a_finding_is_about_is_read_from_its_evidence(self):
        self.assertEqual(self.listed()["findings"][0]["subjects"],
                         [{"detector": "service_shell", "program": "/usr/bin/uname", "command": "uname -a"}])

    def test_reopening_forgets_and_a_second_verdict_replaces_the_first(self):
        self.verdict()
        self.verdict(verdict="benign")
        self.assertEqual([m["verdict"] for m in self.agent_config()["memories"]], ["benign"])
        self.analyst.post(f"/api/agent/findings/{self.finding}/status", {"status": "open"})
        self.assertEqual(self.agent_config()["memories"], [])
        self.assertIsNone(self.listed()["findings"][0]["disposition"])

    def test_refused_verdicts(self):
        for changes in ({"verdict": "maybe"}, {"reason": " "}, {"program": "*"},
                        {"verdict": "true_positive", "suppress": True}, {"suppress": True, "expires_days": -1}):
            self.assertEqual(self.verdict(**changes)[0], 400, changes)
        self.assertEqual(self.agent_config()["memories"], [])
        self.assertEqual(self.listed()["findings"][0]["status"], "open")

    def normal(self, **changes):
        body = {"reason": "nightly job", "host": "web01", "command": "uname -a", **changes}
        return self.analyst.post(f"/api/agent/findings/{self.finding}/normal", body)

    def test_normal_behaviour_is_never_raised_again_until_reopened(self):
        status, data, _ = self.normal()
        self.assertEqual([status, data["status"]], [200, "normal"], data)
        memory = self.analyst.get("/api/agent/memories")[1]["memories"][0]
        self.assertEqual([memory["suppress"], memory["expires_at"], memory["command"]], [1, None, "uname -a"])
        self.assertEqual(len(self.listed()["findings"]), 1)
        self.analyst.post(f"/api/agent/findings/{self.finding}/status", {"status": "open"})
        self.assertEqual(self.agent_config()["memories"], [])

    def test_normal_behaviour_needs_a_reason_and_something_to_recognise(self):
        for changes in ({"reason": " "}, {"command": ""}, {"command": "*"}):
            self.assertEqual(self.normal(**changes)[0], 400, changes)
        self.assertEqual(self.listed()["findings"][0]["status"], "open")

    def test_a_file_is_enough_to_recognise_it(self):
        self.assertEqual(self.normal(command="", file_path="/etc/sudoers")[0], 200)
        self.assertEqual(self.agent_config()["memories"][0]["file_path"], "/etc/sudoers")

    def test_the_agent_is_told_what_is_closed(self):
        self.assertEqual(self.agent_config()["closed"], {})
        self.verdict()
        self.assertEqual(list(self.agent_config()["closed"]), [FOUND["fingerprint"]])

    def test_old_statuses_are_moved_at_startup(self):
        conn = connect(self.db_path)
        try:
            for status, disposition, expected in (("acknowledged", None, "open"), ("dismissed", "benign", "resolved"),
                                                  ("dismissed", None, "dismissed")):
                conn.execute("UPDATE agent_findings SET status = ?, disposition = ?", (status, disposition))
                conn.commit()
                init_schema(conn)
                self.assertEqual(conn.execute("SELECT status FROM agent_findings").fetchone()[0], expected)
        finally:
            conn.close()   # Windows cannot remove the temp folder while it is open

    def test_only_a_person_teaches_the_agent(self):
        path = f"/api/agent/findings/{self.finding}/verdict"
        self.assertEqual(self.bot.post(path, VERDICT, headers=self.headers)[0], 403)
        self.assertEqual(self.client("viewer").post(path, VERDICT)[0], 403)
        self.assertEqual(self.bot.post("/api/agent/memories/1", {"revoke": True}, headers=self.headers)[0], 403)

    def test_dont_raise_again_expires_and_can_be_removed(self):
        self.verdict(suppress=True)
        memory = self.analyst.get("/api/agent/memories")[1]["memories"][0]
        self.assertTrue(memory["suppress"] and memory["expires_at"] and memory["active"])
        self.assertEqual(self.analyst.post(f"/api/agent/memories/{memory['id']}", {"expires_days": 0})[0], 200)
        self.assertIsNone(self.analyst.get("/api/agent/memories")[1]["memories"][0]["expires_at"])
        self.assertEqual(self.analyst.post(f"/api/agent/memories/{memory['id']}", {"revoke": True})[0], 200)
        self.assertEqual(self.agent_config()["memories"], [])

    def test_a_run_report_counts_hits_and_keeps_activity(self):
        memory = self.verdict()[1]["memory_id"]
        run = {"started_at": now_iso(), "status": "ok", "memory_hits": {str(memory): 2},
               "activity": [{"ts": now_iso(), "action": "remembered", "detail": "uname"}, {"action": "Bad Action"}]}
        self.assertEqual(self.bot.post("/api/agent/runs", run, headers=self.headers)[0], 201)
        self.assertEqual(self.analyst.get("/api/agent/memories")[1]["memories"][0]["hits"], 2)
        self.assertEqual([a["action"] for a in self.analyst.get("/api/agent/activity")[1]["activity"]],
                         ["remembered"])

    def test_notes_are_kept_once_and_a_person_decides(self):
        note = {"fingerprint": "tel:note000001", "kind": "weak_lead", "host": "web01", "title": "New program",
                "detail": "first run", "subjects": [{"detector": "rare_program", "program": "/tmp/x1"}],
                "evidence": [RUN_EVENT]}
        other = {**note, "fingerprint": "tel:note000002", "title": "Another"}
        for _ in range(2):
            status, data, _ = self.bot.post("/api/agent/observations", {"observations": [note, other]},
                                            headers=self.headers)
            self.assertEqual(status, 200, data)
        self.assertEqual(self.analyst.post("/api/agent/observations", {"observations": [note]})[0], 403)
        rows = {n["title"]: n for n in self.analyst.get("/api/agent/observations")[1]["observations"]}
        self.assertEqual([len(rows), rows["New program"]["count"]], [2, 2])
        path = "/api/agent/observations/{}".format
        status, data, _ = self.analyst.post(path(rows["New program"]["id"]), {"action": "normal"})
        self.assertEqual([status, len(data["memories"])], [200, 1], data)
        status, data, _ = self.analyst.post(path(rows["Another"]["id"]), {"action": "worry"})
        self.assertEqual(status, 200, data)
        self.assertIn(data["finding_id"], [f["id"] for f in self.listed()["findings"]])
        self.assertEqual(self.analyst.get("/api/agent/observations")[1]["open"], 0)

    def test_briefing_lists_what_needs_a_person(self):
        status, data, _ = self.analyst.get("/api/agent/briefing")
        self.assertEqual(status, 200, data)
        titles = " | ".join(i["title"] for i in data["items"])
        self.assertIn("agent finding", titles)
        self.assertIn("never reported", titles)
        self.assertEqual(self.client("viewer").get("/api/agent/briefing")[0], 403)


if __name__ == "__main__":
    unittest.main()

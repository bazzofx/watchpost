"""The Agent page's global exceptions setting."""

import sqlite3

from tests.helpers import ServerTestCase


class AgentExceptionSettingTests(ServerTestCase):
    def setUp(self):
        super().setUp()
        self.admin = self.client("admin")   # one login: many in a row are rate limited

    def save(self, exceptions):
        return self.admin.post("/api/agent/settings", {"exceptions": exceptions})

    def test_the_agent_is_given_the_whitelist_entries_in_force(self):
        conn = sqlite3.connect(self.db_path)
        conn.executemany(
            "INSERT INTO endpoint_exceptions(host, rule_id, conditions, reason, origin, created_at, created_by,"
            " expires_at, revoked_at) VALUES ('web01', ?, '{\"dest_port\": 443}', 'r', 'manual', '2026-01-01', 'admin',"
            " ?, ?)", [("kept", None, None), ("expired", "2000-01-01", None), ("revoked", None, "2026-01-01")])
        conn.commit()
        conn.close()
        settings = self.admin.get("/api/agent/config")[1]["settings"]
        self.assertEqual(settings["whitelist"],
                         [{"host": "web01", "rule_id": "kept", "conditions": {"dest_port": 443}}])

    def test_entries_are_cleaned_and_stored(self):
        status, data, _ = self.save({"ips": [" 192.168.8.20/32 ", "10.0.0.0/8", "172.16.0.0/12", "192.168.*", ""],
                                     "programs": ["uname", "uname"], "commands": ["apt-get update*"]})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["settings"]["exceptions"], {
            "ips": ["192.168.8.20", "10.0.0.0/8", "172.16.0.0/12", "192.168.*"],
            "programs": ["uname"], "commands": ["apt-get update*"]})

    def test_entries_that_would_hide_everything_are_refused(self):
        for kind, value in (("ips", "*"), ("ips", "*.*.*.*"), ("ips", "0.0.0.0/0"), ("ips", "8.0.0.0/8"),
                            ("ips", "10.1"), ("ips", "10.1*"), ("ips", "300.*"), ("ips", "example.com"),
                            ("programs", "*"), ("programs", "/*"), ("commands", "* *"), ("commands", "*a*")):
            self.assertEqual(self.save({kind: [value]})[0], 400, (kind, value))
        self.assertEqual(self.save({"hosts": []})[0], 400)
        self.assertEqual(self.save(["10.*"])[0], 400)

"""An unresolved alert takes an identical detection instead of a second alert being opened."""

import unittest
from datetime import timedelta

from watchpost import assets, engine
from watchpost.db import connect, init_schema, iso, utcnow


class RepeatAlerts(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")
        self.addCleanup(self.conn.close)
        init_schema(self.conn)

    def apply(self, rule_id, group_key, minutes_ago, **fields):
        """Store one event and apply a finding on it, as a detection run does."""
        ts = iso(utcnow() - timedelta(minutes=minutes_ago))
        row = {"ts": ts, "ingested_at": ts, "source": "kali-kernel", "host": "kali", "event_type": "auth_failure",
               "severity": "info", "message": f"line at {ts}", **fields}
        event_id = self.conn.execute(
            f"INSERT INTO events({','.join(row)}) VALUES ({','.join('?' for _ in row)})",
            list(row.values())).lastrowid
        finding = {"group_key": group_key, "event_ids": [event_id], "first_seen": ts, "last_seen": ts,
                   "title": "t", "explanation": "e"}
        rule = {"id": rule_id, "version": 1, "severity": "medium", "params": {}, "grouping": []}
        return engine._apply_finding(self.conn, rule, finding, False, assets.load_index(self.conn))

    def alerts(self):
        return [dict(r) for r in self.conn.execute("SELECT * FROM alerts ORDER BY id")]

    def test_silence_of_the_same_source_is_counted_not_raised_again(self):
        self.assertEqual(self.apply("log_source_silent", "kali-kernel|kali", 600, src_ip="10.0.0.1"), "created")
        self.assertIsNone(self.alerts()[0]["last_triggered_at"])
        # Hours later, with a different last line before the silence; then again within the hour.
        self.assertEqual(self.apply("log_source_silent", "kali-kernel|kali", 300, src_ip="10.0.0.2"), "updated")
        self.assertEqual(self.apply("log_source_silent", "kali-kernel|kali", 290), "updated")
        [alert] = self.alerts()
        self.assertEqual(alert["trigger_count"], 3)
        self.assertIsNotNone(alert["last_triggered_at"])
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM alert_activity WHERE action = 'triggered_again'").fetchone()[0], 2)

    def test_identical_evidence_hours_later_is_counted(self):
        same = {"src_ip": "10.0.0.1", "user": "root"}
        self.apply("brute_force_ip", "10.0.0.1", 600, **same)
        self.assertEqual(self.apply("brute_force_ip", "10.0.0.1", 60, **same), "updated")
        [alert] = self.alerts()
        self.assertEqual((alert["trigger_count"], alert["event_count"]), (2, 2))

    def test_anything_different_raises_a_new_alert(self):
        base = {"src_ip": "10.0.0.1", "user": "root", "message": "x COMMAND=/usr/bin/id"}
        self.apply("brute_force_ip", "10.0.0.1", 900, **base)
        for n, change in enumerate(({"user": "admin"}, {"host": "other"}, {"dest_port": 22},
                                    {"message": "x COMMAND=/usr/bin/whoami"})):
            self.assertEqual(self.apply("brute_force_ip", "10.0.0.1", 700 - n * 120, **{**base, **change}),
                             "created", change)

    def test_a_resolved_alert_is_not_reused(self):
        self.apply("log_source_silent", "kali-kernel|kali", 600)
        self.conn.execute("UPDATE alerts SET status = 'resolved'")
        self.assertEqual(self.apply("log_source_silent", "kali-kernel|kali", 60), "created")
        self.assertEqual([a["trigger_count"] for a in self.alerts()], [1, 1])

    def test_a_burst_that_goes_on_is_one_trigger(self):
        self.apply("brute_force_ip", "10.0.0.1", 30, src_ip="10.0.0.1")
        self.assertEqual(self.apply("brute_force_ip", "10.0.0.1", 20, src_ip="10.0.0.1"), "updated")
        self.assertEqual(self.alerts()[0]["trigger_count"], 1)


if __name__ == "__main__":
    unittest.main()

"""The Alerts page summary: window and previous window counts, buckets, time to investigate, sources."""
import unittest
from datetime import datetime, timedelta, timezone

from watchpost.db import connect, init_schema, iso
from watchpost.queries import QueryError, alert_summary

NOW = datetime(2026, 3, 10, 12, 0, tzinfo=timezone.utc)


class AlertSummaryTests(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")
        init_schema(self.conn)
        self.addCleanup(self.conn.close)

    def add_alert(self, alert_id, severity, age, ack_after=None, hosts=()):
        created = NOW - age
        self.conn.execute(
            "INSERT INTO alerts(id, rule_id, rule_version, group_key, severity, title, explanation,"
            " first_seen, last_seen, event_count, created_at, updated_at, acknowledged_at)"
            " VALUES (?,'synthetic_rule',1,?,?,'synthetic alert','synthetic',?,?,?,?,?,?)",
            (alert_id, f"g{alert_id}", severity, iso(created), iso(created), len(hosts), iso(created), iso(created),
             iso(created + ack_after) if ack_after else None))
        for host, src_ip in hosts:
            cursor = self.conn.execute(
                "INSERT INTO events(ts, event_type, host, src_ip, source, message, severity, ingested_at)"
                " VALUES (?,'other',?,?,'test','synthetic','info',?)", (iso(created), host, src_ip, iso(created)))
            self.conn.execute("INSERT INTO alert_events(alert_id, event_id) VALUES (?,?)", (alert_id, cursor.lastrowid))

    def summary(self, **params):
        return alert_summary(self.conn, params, now=NOW)

    def test_an_empty_store_has_zero_counts_and_no_invented_duration(self):
        result = self.summary()
        self.assertEqual(sum(result["current"].values()), 0)
        self.assertEqual(sum(result["previous"].values()), 0)
        self.assertIsNone(result["investigate_seconds"])
        self.assertEqual((result["sources"], result["other_sources"]), ([], 0))
        self.assertEqual(len(result["buckets"]), 24)

    def test_the_previous_window_has_the_same_length(self):
        self.add_alert(1, "critical", timedelta(minutes=10))
        self.add_alert(2, "high", timedelta(minutes=59))
        self.add_alert(3, "high", timedelta(minutes=90))
        self.add_alert(4, "low", timedelta(hours=3))
        result = self.summary(range="1h")
        self.assertEqual((result["current"]["critical"], result["current"]["high"]), (1, 1))
        self.assertEqual(result["previous"]["high"], 1)
        self.assertEqual(sum(result["previous"].values()), 1)
        self.assertEqual(len(result["buckets"]), 12)
        self.assertEqual(result["buckets"][0]["high"], 1)
        self.assertEqual(result["buckets"][10]["critical"], 1)

    def test_time_to_investigate_counts_only_acknowledged_alerts(self):
        self.add_alert(1, "high", timedelta(minutes=30), ack_after=timedelta(seconds=60))
        self.add_alert(2, "high", timedelta(minutes=20), ack_after=timedelta(seconds=120))
        self.add_alert(3, "high", timedelta(minutes=10))
        result = self.summary(range="1h")
        self.assertEqual(result["investigate_seconds"], 90.0)
        self.assertIsNone(result["previous_investigate_seconds"])

    def test_each_alert_counts_once_under_its_commonest_host_or_address(self):
        self.add_alert(1, "high", timedelta(minutes=5), hosts=[("web01", None), ("web01", None), ("db01", None)])
        self.add_alert(2, "high", timedelta(minutes=5), hosts=[(None, "203.0.113.9")])
        self.add_alert(3, "high", timedelta(minutes=5), hosts=[("web01", "203.0.113.9")])
        self.add_alert(4, "high", timedelta(minutes=5), hosts=[(None, None)])
        result = self.summary()
        self.assertEqual(result["sources"], [{"name": "web01", "count": 2}, {"name": "203.0.113.9", "count": 1}])
        self.assertEqual(result["other_sources"], 1)

    def test_a_custom_window_picks_a_bucket_size(self):
        result = self.summary(since="2026-03-01T00:00:00Z", until="2026-03-09T00:00:00Z")
        self.assertEqual(result["bucket_seconds"], 21600)
        self.assertEqual(len(result["buckets"]), 32)

    def test_bad_ranges_are_refused(self):
        for params in ({"range": "2h"}, {"since": "yesterday"}, {"until": "2026-03-01T00:00:00Z"},
                       {"since": "2026-03-02T00:00:00Z", "until": "2026-03-01T00:00:00Z"},
                       {"since": "2020-01-01T00:00:00Z", "until": "2026-01-01T00:00:00Z"}):
            with self.subTest(params=params), self.assertRaises(QueryError):
                self.summary(**params)


if __name__ == "__main__":
    unittest.main()

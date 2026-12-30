"""Playback: the real events of a time window, for every endpoint or one, without writing anything."""

import json
import unittest
from datetime import timedelta
from urllib.parse import urlencode

from tests.helpers import ServerTestCase
from watchpost import engine, playback
from watchpost.db import iso, utcnow
from watchpost.normalize import parse_payload


class PlaybackTests(ServerTestCase):
    def setUp(self):
        super().setUp()
        self.now = utcnow()
        self.conn = self.app.conn()

    def tearDown(self):
        self.conn.close()   # before the temporary database is deleted
        super().tearDown()

    def add(self, minutes_ago, host="web01", synthetic=False, event_type="auth_success", user="dana", ip="10.0.0.5"):
        event = {"ts": iso(self.now - timedelta(minutes=minutes_ago)), "host": host, "event_type": event_type,
                 "user": user, "src_ip": ip, "message": f"{event_type} {user}"}
        normalized, rejections = parse_payload(json.dumps([event]), "json", f"{host}-auth")
        engine.ingest(self.conn, normalized, rejections, f"{host}-auth", "json", "test", synthetic=synthetic)

    def get(self, minutes=60, host=None, client=None):
        query = {"start": iso(self.now - timedelta(minutes=minutes)), "end": iso(self.now)}
        if host:
            query["host"] = host
        return (client or self.client("viewer")).get(f"/api/playback?{urlencode(query)}")

    def test_window_returns_events_oldest_first(self):
        self.add(5)
        self.add(40)
        self.add(600)
        status, data = self.get()[:2]
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 2)
        times = [e["ts"] for e in data["events"]]
        self.assertEqual(times, sorted(times))
        self.assertEqual(sum(b["events"] for b in data["buckets"]), 2)
        self.assertFalse(data["sampled"])

    def test_one_endpoint_only(self):
        self.add(5, host="web01")
        self.add(6, host="db01")
        data = self.get(host="DB01")[1]
        self.assertEqual([e["host"] for e in data["events"]], ["db01"])
        self.assertEqual(data["host"], "db01")

    def test_synthetic_events_are_left_out_and_counted(self):
        self.add(5)
        self.add(6, synthetic=True)
        data = self.get()[1]
        self.assertEqual((data["total"], data["synthetic_hidden"]), (1, 1))

    def test_alerts_light_their_stage(self):
        for i in range(12):
            self.add(30 - i * 0.1, event_type="auth_failure", ip="203.0.113.9")
        data = self.get()[1]
        self.assertTrue(data["alerts"])
        self.assertIn("credential_attack", {s for a in data["alerts"] for s in a["stages"]})
        self.assertEqual(data["alert_total"], len(data["alerts"]))

    def test_an_alert_is_placed_at_its_last_evidence(self):
        for i in range(12):
            self.add(30 - i, event_type="auth_failure", ip="203.0.113.9")
        data = self.get()[1]
        first = data["events"][0]["ts"]
        self.assertTrue(all(a["at"] > first for a in data["alerts"]))

    def test_a_busy_window_is_sampled_but_keeps_alert_evidence(self):
        for i in range(12):
            self.add(30 - i * 0.1, event_type="auth_failure", ip="203.0.113.9")
        for i in range(20):
            self.add(20 - i * 0.1)
        limit, playback.MAX_EVENTS = playback.MAX_EVENTS, 5
        self.addCleanup(setattr, playback, "MAX_EVENTS", limit)
        data = self.get()[1]
        self.assertEqual(data["total"], 32)
        self.assertTrue(data["sampled"])
        self.assertGreaterEqual(sum(e["event_type"] == "auth_failure" for e in data["events"]), 10)

    def test_public_addresses_get_a_country(self):
        self.add(5, ip="8.8.8.8")
        self.add(6, ip="10.0.0.5")
        data = self.get()[1]
        linked = [e for e in data["events"] if e.get("country")]
        self.assertEqual([(e["src_ip"], e["outbound"]) for e in linked], [("8.8.8.8", False)])
        self.assertEqual(set(data["countries"]), {linked[0]["country"]})

    def test_incidents_are_in_the_window(self):
        for i in range(12):
            self.add(30 - i * 0.1, event_type="auth_failure", ip="203.0.113.9")
        self.add(28, ip="203.0.113.9")
        data = self.get()[1]
        self.assertTrue(data["incidents"])
        self.assertIn(data["incidents"][0]["at"], {a["at"] for a in data["alerts"]})

    def test_bad_requests(self):
        client = self.client("viewer")
        self.assertEqual(client.get("/api/playback")[0], 400)
        same = iso(self.now)
        self.assertEqual(client.get(f"/api/playback?{urlencode({'start': same, 'end': same})}")[0], 400)
        self.assertEqual(self.get(host="nothing", client=client)[0], 404)
        self.assertEqual(self.get(client=self.client())[0], 401)

    def test_playing_back_writes_nothing(self):
        self.add(5)
        count = "SELECT (SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM alerts)"
        before = tuple(self.conn.execute(count).fetchone())
        self.get()
        self.assertEqual(tuple(self.conn.execute(count).fetchone()), before)


if __name__ == "__main__":
    unittest.main()

"""Turning off "Log source went silent" alerts for an endpoint that is switched off on purpose."""

import unittest
from datetime import timedelta

from watchpost import endpoint_removal, endpoints, engine
from watchpost.db import iso, utcnow
from watchpost.normalize import normalize_record

from .test_endpoints import Base

RULE = "log_source_silent"


class SilenceMuteTests(Base):
    def heartbeat(self, host="web01", source=None, quiet_hours=8):
        """40 logs, one every 5 minutes, ending `quiet_hours` ago. Detection has not run yet."""
        start = utcnow() - timedelta(hours=quiet_hours, minutes=200)
        source = source or f"{host}-kernel"
        record = {"type": "other", "message": "tick", **({"host": host} if host else {})}
        for i in range(40):
            events = [normalize_record({"ts": iso(start + timedelta(minutes=5 * i)), **record}, source)]
            engine.store_batch(self.conn, events, [], source, "json", "token:web01")
        self.conn.execute("UPDATE events SET ingested_at = ts")

    def mute(self, muted=True, host="web01"):
        return endpoints.set_silence_mute(self.conn, host, muted, "admin")

    def muted_since(self, hours):
        self.mute()
        self.conn.execute("UPDATE endpoint_silence_mutes SET started_at = ?", (iso(utcnow() - timedelta(hours=hours)),))

    def silent_hosts(self):
        engine.run_detection(self.conn)
        return sorted(a["group_key"] for a in self.alerts(RULE))

    def test_only_the_muted_endpoint_stops_alerting(self):
        self.heartbeat()
        self.heartbeat(host="db01")
        self.muted_since(9)
        self.assertEqual(self.silent_hosts(), ["db01-kernel|db01"])

    def test_a_source_without_a_host_is_covered_with_its_endpoint(self):
        self.heartbeat()
        self.heartbeat(host=None, source="web01-nginx")
        self.muted_since(9)
        self.assertEqual(self.silent_hosts(), [])

    def test_turning_alerts_back_on_does_not_alert_for_the_shutdown(self):
        self.heartbeat()
        self.muted_since(9)
        self.mute(False)
        self.assertEqual(self.silent_hosts(), [])

    def test_a_server_that_went_silent_long_before_the_mute_still_alerts(self):
        self.heartbeat()
        self.muted_since(1)
        self.assertEqual(self.silent_hosts(), ["web01-kernel|web01"])

    def test_the_endpoint_reports_the_switch_and_still_shows_silent(self):
        self.heartbeat()
        self.mute()
        found = endpoints.detail(self.conn, "WEB01")
        self.assertEqual((found["silence_mute"]["by"], found["state"]), ("admin", "silent"))
        self.assertTrue(endpoints.overview(self.conn)["endpoints"][0]["silence_mute"])
        self.mute(False)
        self.assertIsNone(endpoints.detail(self.conn, "web01")["silence_mute"])

    def test_bad_requests_are_refused(self):
        self.heartbeat()
        for host, muted, status in (("web01", "yes", 400), ("web01", False, 409), ("nope", True, 404)):
            with self.assertRaises(endpoints.EndpointError) as caught:
                self.mute(muted, host)
            self.assertEqual(caught.exception.status, status)

    def test_removing_the_endpoint_forgets_the_switch(self):
        self.heartbeat()
        self.mute()
        endpoint_removal.remove_endpoint(self.conn, "web01", "admin")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM endpoint_silence_mutes").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()

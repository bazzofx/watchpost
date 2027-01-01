"""Pausing "Server reached a new external destination" alerts for one endpoint."""

import unittest
from datetime import timedelta

from watchpost import endpoint_removal, endpoints, engine
from watchpost.db import iso, utcnow
from watchpost.normalize import normalize_record

from .test_endpoints import Base

RULE = "server_egress_new_dest"


class EgressMuteTests(Base):
    def connect(self, dest_ip, minutes_ago, host="web01", source=None):
        source = source or f"{host}-firewall"
        record = {"ts": iso(utcnow() - timedelta(minutes=minutes_ago)), "type": "fw_allow",
                  "src_ip": "10.0.0.5", "dest_ip": dest_ip, "dest_port": 443, "message": "allow",
                  **({"host": host} if host else {})}
        engine.store_batch(self.conn, [normalize_record(record, source)], [], source, "json", "token:web01")

    def baseline(self, host="web01", source=None):
        for minutes in (600, 590, 580, 570):
            self.connect("93.184.216.34", minutes, host, source)

    def mute(self, muted=True, host="web01", minutes_ago=60):
        endpoints.set_egress_mute(self.conn, host, muted, "admin")
        column = "started_at" if muted else "ended_at"
        self.conn.execute(f"UPDATE endpoint_egress_mutes SET {column} = ? WHERE id = (SELECT MAX(id)"
                          " FROM endpoint_egress_mutes)", (iso(utcnow() - timedelta(minutes=minutes_ago)),))

    def alerted(self):
        engine.run_detection(self.conn)
        return sorted(a["group_key"] for a in self.alerts(RULE))

    def test_only_the_paused_endpoint_stops_alerting(self):
        for host in ("web01", "db01"):
            self.baseline(host)
        self.mute()
        for host in ("web01", "db01"):
            self.connect("45.33.32.156", 30, host)
        self.assertEqual(self.alerted(), ["db01|45.33.32.156"])

    def test_resuming_alerts_for_later_hosts_only(self):
        self.baseline()
        self.mute()
        self.connect("45.33.32.156", 30)
        self.mute(False, minutes_ago=20)
        self.connect("45.33.32.156", 10)   # first reached while paused
        self.connect("198.51.100.7", 5)    # first reached after
        self.assertEqual(self.alerted(), ["web01|198.51.100.7"])

    def test_a_host_reached_before_the_pause_still_alerts(self):
        self.baseline()
        self.connect("45.33.32.156", 90)
        self.mute()
        self.assertEqual(self.alerted(), ["web01|45.33.32.156"])

    def test_the_endpoint_reports_the_switch_apart_from_the_silent_one(self):
        self.baseline()
        self.mute()
        found = endpoints.detail(self.conn, "WEB01")
        self.assertEqual((found["egress_mute"]["by"], found["silence_mute"]), ("admin", None))
        self.assertTrue(endpoints.overview(self.conn)["endpoints"][0]["egress_mute"])
        self.mute(False, minutes_ago=0)
        self.assertIsNone(endpoints.detail(self.conn, "web01")["egress_mute"])

    def test_bad_requests_are_refused(self):
        self.baseline()
        for host, muted, status in (("web01", "yes", 400), ("web01", False, 409), ("nope", True, 404)):
            with self.assertRaises(endpoints.EndpointError) as caught:
                endpoints.set_egress_mute(self.conn, host, muted, "admin")
            self.assertEqual(caught.exception.status, status)

    def test_removing_the_endpoint_forgets_the_switch(self):
        self.baseline()
        self.mute()
        endpoint_removal.remove_endpoint(self.conn, "web01", "admin")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM endpoint_egress_mutes").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()

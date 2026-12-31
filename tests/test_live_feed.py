"""The Live Feed UI, the HQ location and the local IP-to-country table (live_feed.py, geocountry.py)."""

import ipaddress
import sqlite3
import unittest
from array import array
from unittest import mock

from tests.helpers import ServerTestCase
from watchpost import geo, geocountry, live_feed

JAPAN, JAPAN_2, US = "133.11.0.1", "133.11.0.2", "8.8.8.8"


class CountryTableTests(unittest.TestCase):
    def test_known_addresses(self):
        for ip, code in ((JAPAN, "JP"), (f"::ffff:{JAPAN}", "JP"), (f" {JAPAN}\n", "JP"), ("2001:200::1", "JP"),
                         (US, "US"), ("2001:4860:4860::8888", "US")):
            with self.subTest(ip=ip):
                self.assertEqual(geocountry.country(ip), code)

    def test_addresses_that_are_not_public_have_no_country(self):
        for ip in ("10.0.0.1", "192.168.1.1", "127.0.0.1", "203.0.113.45", "169.254.1.1", "224.0.0.1", "0.0.0.0",
                   "255.255.255.255", "::", "::1", "fe80::1", "fc00::1", "ff02::1", "2001:db8::1", "", "web01", "1.2.3"):
            with self.subTest(ip=ip):
                self.assertIsNone(geocountry.country(ip))

    def test_the_stored_table_is_ordered_and_every_code_has_a_place(self):
        data = geocountry._load()
        self.assertRegex(data["date"], r"^\d{4}-\d\d-\d\d$")
        for version in (4, 6):
            starts, codes = data[version]
            self.assertEqual(len(starts), len(codes))
            self.assertEqual(starts[0], 0)
            self.assertTrue(all(a < b for a, b in zip(starts, starts[1:])))
            self.assertLessEqual(max(codes), len(data["codes"]))
        self.assertLessEqual(set(data["codes"]), set(geocountry.COUNTRIES))
        for place in geocountry.COUNTRIES.values():
            self.assertTrue(-90 <= place["lat"] <= 90 and -180 <= place["lon"] <= 180 and place["name"], place)

    def test_range_edges(self):
        start = int(ipaddress.ip_address("8.8.8.0"))
        table = {"date": "2026-01-01", "codes": ["JP"], 4: (array("I", [0, start, start + 256]), bytes([0, 1, 0])),
                 6: (array("Q", [0]), bytes([0]))}
        with mock.patch.object(geocountry, "_table", table):
            lookup = geocountry.country.__wrapped__
            self.assertEqual([lookup(ip) for ip in ("8.8.7.255", "8.8.8.0", "8.8.8.255", "8.8.9.0")],
                             [None, "JP", "JP", None])


class LiveFeedTests(ServerTestCase):
    def setUp(self):
        super().setUp()
        live_feed.clear_cache()
        self.admin, self.analyst, self.viewer = (self.client(role) for role in ("admin", "analyst", "viewer"))

    def save(self, enabled=True, hq="", client=None):
        return (client or self.admin).post("/api/live-feed/settings", {"enabled": enabled, "hq": hq})

    def logs(self, *ips):
        lines = "\n".join(f"Dec 29 10:00:{i % 60:02d} web01 sshd[1]: Failed password for root from {ip} port 22 ssh2"
                          for i, ip in enumerate(ips))
        status, data, _ = self.analyst.request("POST", "/api/ingest/upload?source=test&format=auto&year=2026",
                                               raw=lines.encode(), headers={"Content-Type": "text/plain"})
        self.assertIn(status, (200, 201), data)
        live_feed.clear_cache()

    def feed(self, client=None):
        status, data, _ = (client or self.viewer).get("/api/live-feed")
        self.assertEqual(status, 200)
        return data

    def test_off_by_default_with_the_demo_site_as_hq(self):
        self.logs(JAPAN)
        feed = self.feed()
        self.assertFalse(feed["enabled"])
        self.assertEqual(feed["countries"], [])
        self.assertEqual((feed["hq"]["name"], feed["hq"]["code"]), ("Riverton HQ", ""))

    def test_public_sources_are_counted_per_country(self):
        self.assertEqual(self.save()[0], 200)
        self.logs(JAPAN, JAPAN, JAPAN_2, US, "10.0.0.5", "203.0.113.45")
        feed = self.feed()
        self.assertTrue(feed["enabled"])
        self.assertEqual([(c["code"], c["name"], c["events"], c["ips"]) for c in feed["countries"]],
                         [("JP", "Japan", 3, 2), ("US", "United States", 1, 1)])
        self.assertEqual(feed["events_unknown"], 0)
        self.assertNotIn("133.11", str(feed))
        before = feed["countries"][1]["last_id"]
        self.logs(US)
        self.assertGreater(next(c for c in self.feed()["countries"] if c["code"] == "US")["last_id"], before)

    def test_old_events_leave_the_window(self):
        self.save()
        self.logs(JAPAN)
        conn = self.app.conn()
        conn.execute("UPDATE events SET ingested_at = '2020-01-01T00:00:00.000Z'")
        conn.close()
        live_feed.clear_cache()
        self.assertEqual(self.feed()["countries"], [])

    def test_the_streams_are_limited_and_the_rest_counted(self):
        self.save()
        self.logs(JAPAN, JAPAN, US)
        with mock.patch.object(live_feed, "COUNTRY_LIMIT", 1):
            live_feed.clear_cache()
            feed = self.feed()
        self.assertEqual(([c["code"] for c in feed["countries"]], feed["countries_omitted"]), (["JP"], 1))

    def test_hq_moves_on_the_globe_but_not_in_detection(self):
        demo = geo.locate("10.0.0.10")
        self.assertEqual(self.save(enabled=False, hq="JP")[0], 200)
        japan = geocountry.COUNTRIES["JP"]
        want = {"name": "HQ, Japan", "lat": japan["lat"], "lon": japan["lon"]}
        investigation = self.viewer.get("/api/dashboard/investigation")[1]
        self.assertEqual(set(investigation), {"arcs", "hq", "graph"})
        self.assertEqual(investigation["hq"], want)
        self.assertEqual(self.feed()["hq"], {**want, "code": "JP"})
        self.assertEqual(geo.locate("10.0.0.10"), demo)
        self.save(enabled=False)
        self.assertEqual(self.viewer.get("/api/dashboard/investigation")[1]["hq"],
                         {"name": demo["city"], "lat": demo["lat"], "lon": demo["lon"]})

    def spin(self, seconds):
        return self.admin.post("/api/live-feed/settings", {"enabled": False, "hq": "", "spin_seconds": seconds})

    def test_globe_spin_seconds_are_saved_and_survive_a_save_without_them(self):
        self.assertEqual(self.feed()["spin_seconds"], 72)
        for seconds in (0, 1000, 30):
            status, saved, _ = self.spin(seconds)
            self.assertEqual((status, saved["spin_seconds"]), (200, seconds))
        self.assertEqual(self.save(hq="DE")[1]["spin_seconds"], 30)
        self.assertEqual(self.feed()["spin_seconds"], 30)
        for bad in (-1, 1001, 1.5, "30", True, None):
            with self.subTest(bad=bad):
                self.assertEqual(self.spin(bad)[0], 400)
        self.assertEqual(self.feed()["spin_seconds"], 30)

    def test_a_globe_turned_off_before_the_seconds_setting_stays_still(self):
        conn = sqlite3.connect(self.db_path)
        with conn:
            conn.execute("INSERT INTO settings(key, value, updated_at, updated_by) VALUES ('globe_spin', '0', '', '')")
        conn.close()
        self.assertEqual(self.feed()["spin_seconds"], 0)

    def test_only_admins_change_the_settings_and_changes_are_audited(self):
        for client in (self.analyst, self.viewer):
            self.assertEqual(self.save(client=client)[0], 403)
            self.assertEqual(client.get("/api/live-feed/settings")[0], 403)
        self.assertEqual(self.client().get("/api/live-feed")[0], 401)
        status, saved, _ = self.save(hq="DE")
        self.assertEqual((status, saved["enabled"], saved["hq"]), (200, True, "DE"))
        self.assertEqual(self.admin.get("/api/live-feed/settings")[1], saved)
        entry = self.admin.get("/api/audit")[1][0]
        self.assertEqual((entry["action"], entry["target"]), ("live_feed_settings_updated", "DE"))

    def test_bad_settings_are_refused_and_change_nothing(self):
        self.save(hq="DE")
        for body in ({}, {"enabled": True}, {"enabled": 1, "hq": ""}, {"enabled": True, "hq": "ZZ"},
                     {"enabled": True, "hq": None}, {"enabled": True, "hq": ["JP"]}, {"enabled": True, "hq": "", "x": 1}):
            with self.subTest(body=body):
                self.assertEqual(self.admin.post("/api/live-feed/settings", body)[0], 400)
        saved = self.admin.get("/api/live-feed/settings")[1]
        self.assertEqual((saved["enabled"], saved["hq"]), (True, "DE"))


if __name__ == "__main__":
    unittest.main()

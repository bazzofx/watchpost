"""OWASP CRS at ingest: off by default, flood limits, time budget, per-server switch and cleanup."""

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from watchpost import crs_detect, db, engine, rules as rules_mod
from watchpost.normalize import parse_payload

SQLI = "/p?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--%20"
SCANNER = "Fuzz Faster U Fool v2.1.0-dev"


def lines(paths, agent="curl/8.0", ip="203.0.113.5"):
    stamp = (datetime.now(timezone.utc) - timedelta(minutes=5)).replace(second=0)
    stamp = stamp.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return "\n".join(f'{ip} - - [{stamp}] "GET {p} HTTP/1.1" 404 162 "-" "{agent}"' for p in paths)


class CrsIngestTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.conn = db.connect(os.path.join(folder.name, "t.db"))
        self.addCleanup(self.conn.close)
        db.init_schema(self.conn)
        engine.seed_rules(self.conn)

    def on(self, **change):
        crs_detect.save_settings(self.conn, "test", {"enabled": True, **change})

    def ingest(self, text, source="web1"):
        events = parse_payload(text, "weblog", source)[0]
        return engine.ingest(self.conn, events, [], source, "weblog", "test")

    def count(self, sql, *args):
        return self.conn.execute(sql, args).fetchone()[0]

    def test_paranoia_lookup_counts_the_extra_rules_over_level_1(self):
        self.on()
        self.assertEqual(self.count("SELECT COUNT(*) FROM owasp_paranoia_lookup_difference"), 44)
        self.assertEqual(crs_detect.extra_rules(self.conn)["crs_xss"], 0)
        self.on(paranoia=2)
        self.assertEqual(crs_detect.extra_rules(self.conn)["crs_xss"], 6)
        shown = {c["rule_id"]: c["extra"] for c in crs_detect.overview(self.conn)["categories"]}
        self.assertEqual((shown["crs_sqli"], shown["crs_session"]), (30, 0))

    def test_paranoia_lookup_is_rebuilt_for_another_crs_version(self):
        self.on()
        self.conn.execute("UPDATE owasp_paranoia_lookup_difference SET crs_version = 'old', extra = 99")
        self.assertEqual(crs_detect.paranoia_lookup(self.conn)["xss"][2], (31, 6))
        self.assertEqual(self.count("SELECT COUNT(*) FROM owasp_paranoia_lookup_difference WHERE crs_version = 'old'"), 0)

    def crs_alerts(self):
        return [r[0] for r in self.conn.execute("SELECT rule_id FROM alerts WHERE rule_id LIKE 'crs%' ORDER BY rule_id")]

    def test_off_by_default(self):
        self.ingest(lines([SQLI]))
        self.assertEqual(self.count("SELECT COUNT(*) FROM crs_matches"), 0)
        self.assertEqual(self.count("SELECT COUNT(*) FROM rules WHERE id LIKE 'crs%'"), 0)

    def test_attack_raises_an_alert_and_leaves_the_event_alone(self):
        self.ingest(lines([SQLI]), "before")
        columns = ", ".join(engine.EVENT_COLUMNS[1:])
        self.on()
        self.ingest(lines([SQLI]), "after")
        stored = [tuple(r) for r in self.conn.execute(f"SELECT {columns} FROM events ORDER BY id")]
        same = [c for c in engine.EVENT_COLUMNS[1:] if c not in ("source", "raw", "dedup_key")]
        rows = [dict(zip(engine.EVENT_COLUMNS[1:], r)) for r in stored]
        self.assertEqual([rows[0][c] for c in same], [rows[1][c] for c in same])
        self.assertIn("crs_sqli", self.crs_alerts())
        explanation = self.count("SELECT explanation FROM alerts WHERE rule_id = 'crs_sqli'")
        self.assertIn("942190", explanation)

    def test_flood_is_bounded_and_weak_matches_cannot_crowd_out_a_strong_one(self):
        self.on()
        for aggregate in ("0", "1"):
            with mock.patch.dict(os.environ, {"SIEM_AGGREGATE": aggregate}):
                ip = f"198.51.100.{aggregate}"
                self.ingest(lines([f"/x{i}" for i in range(300)], SCANNER, ip))
                self.ingest(lines([f"/x{i}" for i in range(300, 600)], SCANNER, ip))
            held = self.count("SELECT COUNT(*) FROM crs_matches WHERE src_ip = ?", ip)
            self.assertEqual(held, crs_detect.EVIDENCE)
            self.assertEqual(self.count("SELECT SUM(total) FROM crs_counts WHERE crs_id = 913100 AND src_ip = ?", ip),
                             600)
        self.ingest(lines([SQLI], SCANNER, "198.51.100.1"))
        self.assertIn("crs_sqli", self.crs_alerts())

    def test_time_budget_counts_what_was_not_checked(self):
        self.on()
        with mock.patch.dict(os.environ, {"SIEM_CRS_SECONDS": "0"}):
            result = self.ingest(lines([SQLI, "/about"]))
        self.assertEqual(result["crs_skipped"], 2)
        self.assertEqual(self.count("SELECT crs_skipped FROM ingest_batches"), 2)
        self.assertEqual(self.count("SELECT COUNT(*) FROM events"), 2)

    def test_scan_checks_what_was_skipped(self):
        self.on()
        with mock.patch.dict(os.environ, {"SIEM_CRS_SECONDS": "0"}):
            self.ingest(lines([SQLI]))
        self.assertEqual(crs_detect.scan(self.conn), {"checked": 1, "skipped": 0, "matched": 1})
        engine.run_detection(self.conn)
        self.assertIn("crs_sqli", self.crs_alerts())

    def test_off_for_a_server(self):
        self.on(off_for=["Web1"])
        self.ingest(lines([SQLI]), "web1")
        self.assertEqual(self.count("SELECT COUNT(*) FROM crs_matches"), 0)
        self.ingest(lines([SQLI]), "web2")
        self.assertGreater(self.count("SELECT COUNT(*) FROM crs_matches"), 0)

    def test_only_web_log_sources_are_listed(self):
        self.ingest(lines([SQLI]), "web1")
        auth = "Jan  5 10:00:00 host1 sshd[1]: Failed password for root from 203.0.113.5 port 4000 ssh2"
        engine.ingest(self.conn, parse_payload(auth, "authlog", "auth1")[0], [], "auth1", "authlog", "test")
        self.assertEqual(crs_detect.overview(self.conn)["servers"], ["web1"])
        self.on(off_for=["gone"])
        self.assertEqual(crs_detect.overview(self.conn)["servers"], ["gone", "web1"])

    def test_disabled_rule_no_longer_matches(self):
        self.on()
        self.conn.execute("UPDATE rules SET params = ? WHERE id = 'crs_sqli'",
                          (json.dumps({**crs_detect.PARAMS, "disabled_ids": [942190]}),))
        self.ingest(lines([SQLI]))
        self.assertEqual(self.count("SELECT COUNT(*) FROM crs_counts WHERE crs_id = 942190"), 0)

    def test_matches_go_with_their_event(self):
        self.on()
        self.ingest(lines([SQLI]))
        self.conn.execute("DELETE FROM alert_events")
        self.conn.execute("DELETE FROM events")
        self.assertEqual(self.count("SELECT COUNT(*) FROM crs_matches"), 0)

    def test_settings_and_params_are_checked(self):
        for bad in ({"paranoia": 5}, {"enabled": 1}, {"off_for": "web1"}, {"other": True}):
            with self.assertRaises(ValueError):
                crs_detect.save_settings(self.conn, "test", bad)
        with self.assertRaises(rules_mod.RuleConfigError):
            rules_mod.validate_params("crs_sqli", {"disabled_ids": ["942190"]})
        self.assertEqual(rules_mod.validate_params("crs_sqli", {}), crs_detect.PARAMS)

    def test_every_mapped_technique_is_known_and_unmapped_rules_say_why(self):
        overview = crs_detect.overview(self.conn)
        self.assertEqual(len(overview["rules"]), 289)
        for rule in overview["rules"]:
            self.assertTrue(rule["rationale"], rule["id"])
            self.assertEqual(bool(rule["techniques"]), rule["confidence"] is not None, rule["id"])


if __name__ == "__main__":
    unittest.main()

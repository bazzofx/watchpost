import gzip
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from watchpost import aggregation, engine, rules, web_rules
from watchpost.db import connect, init_schema
from watchpost.normalize import parse_payload

SOURCE = "web01-nginx"


def line(path, status=404, ip="192.0.2.10", method="GET", agent="ffuf", sec=0):
    minute, second = divmod(sec, 60)
    return (f'{ip} - - [30/Dec/2026:23:{10 + minute:02d}:{second:02d} +0000] "{method} {path} HTTP/1.1" '
            f'{status} 162 "-" "{agent}"')


class AggregationCase(unittest.TestCase):
    on = True

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        patch = mock.patch.dict(os.environ, {"SIEM_AGGREGATE": "1" if self.on else ""})
        patch.start()
        self.addCleanup(patch.stop)
        self.conn = connect(self.folder / "watchpost.db")
        self.addCleanup(self.conn.close)
        init_schema(self.conn)
        engine.seed_rules(self.conn)

    def ingest(self, lines, fmt="weblog", source=SOURCE, synthetic=False):
        events, rejections = parse_payload("\n".join(lines), fmt, source)
        self.assertEqual(rejections, [])
        result = engine.ingest(self.conn, events, rejections, source, fmt, "test", synthetic)
        self.assertEqual(result["detection"]["status"], "ok", result["detection"])
        return result

    def count(self, sql="SELECT COUNT(*) FROM events", *args):
        return self.conn.execute(sql, args).fetchone()[0]

    def alerted(self):
        return {r[0] for r in self.conn.execute("SELECT rule_id FROM alerts")}

    def archived(self):
        out = []
        for path in sorted(self.folder.glob("aggregated/*.jsonl.gz")):
            with gzip.open(path, "rt", encoding="utf-8") as handle:
                out.extend(json.loads(row) for row in handle)
        return out


class StorageTests(AggregationCase):
    def test_a_flood_of_one_request_keeps_the_budget_and_counts_the_rest(self):
        result = self.ingest([line("/", 200) for _ in range(1000)])
        self.assertEqual((result["accepted"], result["aggregated"]), (1000, 970))
        self.assertEqual(self.count(), 30)
        self.assertEqual(len(self.archived()), 970)
        record = aggregation.list_records(self.conn)[0]
        self.assertEqual((record["total"], record["stored"], record["aggregated"]), (1000, 30, 970))
        self.assertEqual(self.count("SELECT aggregated FROM ingest_batches"), 970)
        self.assertIn("web_flood", self.alerted())  # 600 a minute, counted although only 30 are stored

    def test_later_batches_share_the_budget_and_the_record(self):
        for _ in range(5):
            self.ingest([line("/", 200) for _ in range(20)])
        self.assertEqual((self.count(), len(self.archived())), (30, 70))
        self.assertEqual(len(aggregation.list_records(self.conn)), 1)

    def test_every_stored_and_archived_line_adds_up(self):
        lines = [line(f"/item{i}", sec=i // 20) for i in range(600)]
        self.ingest(lines)
        self.assertEqual(self.count() + len(self.archived()), 600)
        self.assertIn("web_enumeration", self.alerted())
        self.assertIn(" 404 ", self.archived()[0]["raw"])

    def test_a_find_inside_an_enumeration_is_stored_and_alerted(self):
        lines = [line(f"/item{i}") for i in range(300)] + [line("/.env", 200), line("/exports", 200)]
        self.ingest(lines)
        stored = {r[0].split()[1] for r in self.conn.execute("SELECT message FROM events")}
        self.assertLessEqual({"/.env", "/exports"}, stored)
        self.assertLessEqual({"web_enumeration_hit", "web_sensitive_path_hit"}, self.alerted())

    def test_single_request_attacks_survive_a_flood(self):
        attacks = ["/x?f=a;whoami", "/shell.php?cmd=id", "/fetch?url=http://127.0.0.1/status"]
        self.ingest([line("/", 200) for _ in range(500)] + [line(path) for path in attacks])
        self.assertLessEqual({"web_command_injection", "web_shell_access", "web_ssrf_attempt"}, self.alerted())

    def test_newer_single_request_attacks_survive_a_flood(self):
        attacks = [
            line("/api/search?filter[$ne]=x", 200),
            line("/upload/avatar.php", 200, method="POST"),
            line("/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D", 200),
            line("/fetch?url=http://169.254.169.254/latest/meta-data/", 200),
            line("/login?next=https://evil.example.com/phish", 302),
        ]
        self.ingest([line("/", 200) for _ in range(500)] + attacks)
        self.assertLessEqual({"web_nosql_injection", "web_upload_webshell", "web_graphql_introspection",
                              "web_metadata_ssrf", "web_open_redirect"}, self.alerted())

    def test_repeating_one_attack_cannot_fill_the_database(self):
        self.ingest([line("/shell.php?cmd=id") for _ in range(2000)])
        self.assertLessEqual(self.count(), 40)

    def test_failed_logins_keep_every_new_account_name(self):
        lines = [f"Dec 30 23:10:00 web01 sshd[1]: Failed password for user{i % 40} from 192.0.2.20 port 22 ssh2"
                 for i in range(800)]
        self.ingest(lines, fmt="authlog", source="web01-auth")
        self.assertEqual(self.count("SELECT COUNT(DISTINCT user) FROM events"), 40)
        self.assertLess(self.count(), 120)
        self.assertLessEqual({"brute_force_ip", "password_spray"}, self.alerted())

    def test_a_higher_rule_threshold_raises_the_budget(self):
        self.conn.execute("UPDATE rules SET params = json_set(params, '$.threshold', 200) WHERE id = 'brute_force_ip'")
        lines = ["Dec 30 23:10:00 web01 sshd[1]: Failed password for root from 192.0.2.21 port 22 ssh2"] * 500
        self.ingest(lines, fmt="authlog", source="web01-auth")
        self.assertEqual(self.count(), 205)
        self.assertIn("brute_force_ip", self.alerted())

    def test_synthetic_data_is_never_aggregated(self):
        self.ingest([line("/", 200) for _ in range(100)], synthetic=True)
        self.assertEqual(self.count(), 100)

    def test_nothing_is_dropped_when_the_archive_cannot_be_written(self):
        (self.folder / "aggregated").write_text("a file where the folder should be")
        self.ingest([line("/", 200) for _ in range(100)])
        self.assertEqual(self.count(), 100)
        record = aggregation.list_records(self.conn)[0]
        self.assertEqual((record["total"], record["stored"]), (100, 100))


class OffByDefaultTests(AggregationCase):
    on = False

    def test_every_event_is_stored_without_the_setting(self):
        result = self.ingest([line("/", 200) for _ in range(100)])
        self.assertEqual(self.count(), 100)
        self.assertNotIn("aggregated", result)
        self.assertEqual(self.count("SELECT COUNT(*) FROM behaviours"), 0)


class LargeFindingTests(AggregationCase):
    on = False

    def test_more_events_than_sqlite_takes_in_one_statement_still_alert(self):
        for start in (0, 16500):  # the second batch joins the first into one finding
            self.ingest([line(f"/.env?{i}", sec=i // 200) for i in range(start, start + 16500)])
        self.assertIn("web_scanner", self.alerted())
        self.assertEqual(self.count("SELECT COUNT(*) FROM alert_events ae JOIN alerts a ON a.id = ae.alert_id"
                                    " WHERE a.rule_id = 'web_scanner'"), 33000)


class EditableListTests(unittest.TestCase):
    """The patterns are rule settings, so they are changed on the Rules page without code."""

    def params(self, rule_id, **changed):
        return rules.validate_params(rule_id, changed)

    def event(self, path, status=200, method="GET"):
        return {"id": 1, "ts": "2026-12-30T23:10:00.000Z", "event_type": "web_request", "src_ip": "192.0.2.10",
                "message": f"{method} {path} -> {status}"}

    def test_an_added_pattern_fires(self):
        event = self.event("/a?x=;netcat")
        self.assertEqual(rules.RULE_FUNCTIONS["web_command_injection"](
            [dict(event)], self.params("web_command_injection")), [])
        found = rules.RULE_FUNCTIONS["web_command_injection"](
            [dict(event)], self.params("web_command_injection", patterns=[";netcat"]))
        self.assertEqual(len(found), 1)

    def test_removing_an_entry_is_seen_as_hiding_that_activity(self):
        self.assertEqual(rules.HIDING_EDITS["patterns"], "removed")
        self.assertTrue(rules.covers("patterns", {";id"}, self.event("/a?x=;id")))
        self.assertFalse(rules.covers("patterns", {";ls"}, self.event("/a?x=;id")))
        self.assertTrue(rules.covers("shell_params", {"cmd"}, self.event("/s.php?cmd=1")))
        self.assertTrue(rules.covers("sensitive_paths", {"/.git"}, self.event("/app/.git/config")))
        self.assertTrue(rules.covers("ignore_params", {"page"}, self.event("/a?page=2")))

    def test_near_misses_stay_quiet(self):
        for rule_id, path in (("web_command_injection", "/s?q=cats;identity"),
                              ("web_sensitive_path_hit", "/docs/config/a.html"),
                              ("web_sensitive_path_hit", "/administrator"),
                              ("web_ssrf_attempt", "/out?url=https://example.org/")):
            with self.subTest(path=path):
                self.assertIsNone(web_rules.MATCHERS[rule_id](
                    web_rules.parse(self.event(path)), self.params(rule_id)))


if __name__ == "__main__":
    unittest.main()

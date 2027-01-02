"""Endpoints: which machine sent a log, the learning pool, suggested and manual exceptions, the ready stage."""

import json
import os
import tempfile
import unittest
from datetime import timedelta
from urllib.parse import quote

from watchpost import backtest, endpoint_removal, endpoints, engine, retention
from watchpost.db import connect, init_schema, iso, utcnow
from watchpost.normalize import normalize_record

from .helpers import ServerTestCase

EGRESS = "server_egress_new_dest"
KNOWN = ("203.0.113.1", "203.0.113.2", "203.0.113.3")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(os.path.join(self.tmp.name, "t.db"))
        init_schema(self.conn)
        engine.seed_rules(self.conn)
        self.now = utcnow() - timedelta(minutes=30)
        self.step = 0

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def ingest(self, records, source="web01-kernel", by="token:web01"):
        events = []
        for r in records:
            self.step += 1
            events.append(normalize_record({"ts": iso(self.now + timedelta(milliseconds=500 * self.step)), **r}, source))
        return engine.ingest(self.conn, events, [], source, "json", by)["detection"]

    def egress(self, *dests, host="web01", port=443, by=None, **extra):
        return self.ingest([{"host": host, "type": "fw_allow", "src_ip": "10.0.0.5", "dest_ip": d, "dest_port": port,
                             "message": "out", **extra} for d in dests],
                           source=f"{host}-kernel", by=by or f"token:{host}")

    def brute(self, host="web01", ip="10.0.0.9", count=12, user="deploy", source=None, by=None):
        record = {"type": "auth_failure", "src_ip": ip, "user": user, "message": "failed"}
        if host:
            record["host"] = host
        return self.ingest([record] * count, source=source or f"{host}-auth", by=by or f"token:{host}")

    def alerts(self, rule=None):
        rows = [dict(r) for r in self.conn.execute("SELECT * FROM alerts ORDER BY id")]
        return [r for r in rows if rule in (None, r["rule_id"])]

    def pool(self, status=None):
        rows = [dict(r) for r in self.conn.execute("SELECT * FROM learning_findings ORDER BY id")]
        return [r for r in rows if status in (None, r["status"])]

    def start(self, host="web01", days=7):
        return endpoints.start_learning(self.conn, host, days, "admin")["id"]

    def finish(self, learning_id):
        return endpoints.finish_learning(self.conn, learning_id, "admin")

    def accept(self, conditions, rule=EGRESS, host="web01", **kw):
        return endpoints.add_exceptions(self.conn, host, [{"rule_id": rule, "conditions": conditions}],
                                        "known and expected", None, "manual", "admin", **kw)


class LearningTests(Base):
    def test_a_learning_endpoint_fills_the_pool_and_others_still_alert(self):
        self.egress(*KNOWN)
        self.egress(*KNOWN, host="db01")
        self.start()
        run = self.egress("198.51.100.7")
        self.assertEqual((run["status"], run["alerts_created"], run["findings_learned"]), ("ok", 0, 1))
        self.assertEqual([p["rule_id"] for p in self.pool()], [EGRESS])
        self.assertEqual(self.egress("198.51.100.7", host="db01")["alerts_created"], 1)
        self.assertEqual([a["group_key"] for a in self.alerts(EGRESS)], ["db01|198.51.100.7"])

    def test_every_behaviour_rule_is_held_not_only_egress(self):
        self.egress(*KNOWN)
        self.start()
        self.brute()
        self.assertEqual(self.alerts(), [])
        self.assertIn("brute_force_ip", {p["rule_id"] for p in self.pool()})

    def test_pool_entries_grow_like_alerts_and_rescans_change_nothing(self):
        self.egress(*KNOWN)
        self.start()
        self.egress("198.51.100.7")
        self.egress("198.51.100.7")
        self.assertEqual([(p["event_count"]) for p in self.pool()], [2])
        before = self.pool()
        self.assertEqual(engine.run_detection(self.conn)["findings_learned"], 0)
        self.assertEqual((self.pool(), self.alerts()), (before, []))

    def test_an_attack_that_also_touches_an_endpoint_not_learning_is_an_alert(self):
        self.egress(*KNOWN)
        self.egress(*KNOWN, host="db01")
        self.start()
        self.brute(count=6)
        self.brute(host="db01", count=6)
        self.assertEqual({a["rule_id"] for a in self.alerts()} & {"brute_force_ip"}, {"brute_force_ip"})
        # The same attack on two endpoints that are both learning is held.
        self.start("db01")
        self.brute(ip="10.0.0.77", count=6)
        self.brute(host="db01", ip="10.0.0.77", count=6)
        self.assertNotIn("10.0.0.77", {a["group_key"] for a in self.alerts()})
        self.assertIn("10.0.0.77", {p["group_key"] for p in self.pool()})

    def test_finishing_releases_no_old_findings_but_new_activity_alerts(self):
        self.egress(*KNOWN)
        learning = self.start()
        self.egress("198.51.100.7", "198.51.100.8")
        self.finish(learning)
        self.egress(*KNOWN)                       # a rescan over the same hours
        engine.run_detection(self.conn)
        self.assertEqual(self.alerts(), [])
        self.egress("192.0.2.50")
        self.assertEqual([a["group_key"] for a in self.alerts()], ["web01|192.0.2.50"])

    def test_alerts_from_before_learning_stay_alerts(self):
        self.egress(*KNOWN, "198.51.100.7")
        self.assertEqual(len(self.alerts(EGRESS)), 1)
        self.start()
        engine.run_detection(self.conn)
        self.assertEqual((len(self.alerts(EGRESS)), self.pool()), (1, []))

    def test_learning_ends_by_itself(self):
        self.egress(*KNOWN)
        learning = self.start(days=1)
        self.conn.execute("UPDATE endpoint_learning SET started_at = ?, ends_at = ?",
                          (iso(utcnow() - timedelta(days=2)), iso(utcnow() - timedelta(days=1))))
        self.assertEqual(endpoints.detail(self.conn, "web01")["stage"], "review")
        self.assertEqual(self.egress("198.51.100.7")["alerts_created"], 1)
        self.assertEqual(endpoints.mark_ready(self.conn, learning, "admin")["stage"], "ready")

    def test_a_source_that_goes_silent_alerts_while_learning(self):
        start = utcnow() - timedelta(hours=30)
        for i in range(40):
            events = [normalize_record({"ts": iso(start + timedelta(minutes=5 * i)), "host": "web01", "type": "other",
                                        "message": "tick"}, "web01-kernel")]
            engine.store_batch(self.conn, events, [], "web01-kernel", "json", "token:web01")
            self.conn.execute("UPDATE events SET ingested_at = ts")
        self.start()
        self.conn.execute("UPDATE endpoint_learning SET started_at = ?", (iso(start),))
        engine.run_detection(self.conn)
        self.assertEqual([a["rule_id"] for a in self.alerts()], ["log_source_silent"])

    def test_without_learning_or_exceptions_nothing_is_added_to_a_run(self):
        self.assertFalse(endpoints.Gate(self.conn).active)
        self.assertNotIn("findings_learned", self.egress(*KNOWN))
        self.assertEqual(self.egress("198.51.100.7")["alerts_created"], 1)


class HostlessSourceTests(Base):
    def test_a_source_without_a_host_joins_the_endpoint_with_its_name_and_sender(self):
        self.egress(*KNOWN)
        self.egress(*KNOWN, host="web01-b")
        self.ingest([{"type": "web_request", "src_ip": "10.0.0.9", "message": "GET /"}], source="web01-nginx-shop")
        self.ingest([{"type": "web_request", "src_ip": "10.0.0.9", "message": "GET /"}], source="web01-b-nginx",
                    by="token:web01-b")
        self.ingest([{"type": "web_request", "src_ip": "10.0.0.9", "message": "GET /"}], source="web01-copy",
                    by="token:someone-else")
        self.assertEqual(endpoints.source_owner(self.conn, "web01-nginx-shop"), "web01")
        self.assertEqual(endpoints.source_owner(self.conn, "WEB01-nginx-shop"), "web01")
        self.assertEqual(endpoints.source_owner(self.conn, "web01-b-nginx"), "web01-b")
        self.assertIsNone(endpoints.source_owner(self.conn, "web01-copy"))
        self.assertIsNone(endpoints.source_owner(self.conn, "unrelated"))
        view = endpoints.overview(self.conn)
        by_host = {e["host"]: [s["source"] for s in e["sources"]] for e in view["endpoints"]}
        self.assertEqual(by_host, {"web01": ["web01-kernel", "web01-nginx-shop"], "web01-b": ["web01-b-kernel", "web01-b-nginx"]})
        self.assertEqual([s["source"] for s in view["unassigned"]], ["web01-copy"])
        self.assertEqual({e["host"]: e["kind"] for e in view["endpoints"]}, {"web01": "web", "web01-b": "web"})

    def test_its_findings_are_held_with_the_endpoint(self):
        self.egress(*KNOWN)
        self.brute(host=None, source="web01-nginx-shop", by="token:web01", count=1)
        self.start()
        self.brute(host=None, source="web01-nginx-shop", by="token:web01")
        self.assertEqual(self.alerts(), [])
        self.assertEqual({p["host"] for p in self.pool()}, {"web01"})


class ExceptionTests(Base):
    def test_an_accepted_destination_is_quiet_and_an_attacker_still_alerts(self):
        self.egress(*KNOWN)
        learning = self.start()
        self.egress("198.51.100.7", "198.51.100.8")
        self.finish(learning)
        self.accept({"dest_ip": "198.51.100.0/24", "dest_port": 443})
        self.assertEqual([p["status"] for p in self.pool()], ["excepted", "excepted"])
        self.assertEqual(self.egress("198.51.100.99")["alerts_suppressed"], 3)   # with the two rescanned ones
        self.assertEqual(self.alerts(), [])
        self.assertEqual(self.egress("198.51.100.98", port=4444)["alerts_created"], 1)   # another port
        self.assertEqual(self.egress("192.0.2.66")["alerts_created"], 1)                 # another network

    def test_excepted_traffic_still_builds_the_baseline(self):
        # Every normal destination is excepted. ignore_dest would leave the rule without history, and silent.
        self.egress("198.51.100.1", "198.51.100.2", "198.51.100.3")
        self.accept({"dest_ip": "198.51.100.0/24"})
        self.egress("198.51.100.4")
        self.assertEqual(self.alerts(), [])
        self.assertEqual(self.egress("192.0.2.66")["alerts_created"], 1)

    def test_an_exception_belongs_to_one_endpoint_and_one_rule(self):
        self.egress(*KNOWN)
        self.egress(*KNOWN, host="db01")
        self.accept({"dest_ip": "198.51.100.7"})
        self.assertEqual(self.egress("198.51.100.7")["alerts_created"], 0)
        self.assertEqual(self.egress("198.51.100.7", host="db01")["alerts_created"], 1)
        self.accept({"src_ip": "10.0.0.9"}, rule="account_repeated_failures")
        self.brute()
        self.assertIn("brute_force_ip", {a["rule_id"] for a in self.alerts()})

    def test_a_threat_listed_address_is_never_hidden(self):
        self.egress(*KNOWN)
        self.accept({"dest_ip": "198.51.100.7"})
        self.assertEqual(self.egress("198.51.100.7")["alerts_created"], 0)
        self.conn.execute("UPDATE events SET threat = 'feed: c2' WHERE dest_ip = '198.51.100.7'")
        self.assertEqual(engine.run_detection(self.conn)["alerts_created"], 1)

    def test_a_true_positive_needs_confirmation(self):
        self.egress(*KNOWN, "198.51.100.7")
        self.conn.execute("UPDATE alerts SET status = 'resolved', disposition = 'true_positive'")
        with self.assertRaisesRegex(endpoints.EndpointError, "true positive") as caught:
            self.accept({"dest_ip": "198.51.100.0/24"})
        self.assertEqual(caught.exception.status, 409)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM endpoint_exceptions").fetchone()[0], 0)
        self.accept({"dest_ip": "198.51.100.0/24"}, acknowledge=True)
        detail = json.loads(self.conn.execute(
            "SELECT detail FROM audit_log WHERE action = 'endpoint_exception_added'").fetchone()[0])
        self.assertEqual(detail["true_positives"], [1])

    def test_removing_one_returns_its_pool_entries_and_alerts_again(self):
        self.egress(*KNOWN)
        learning = self.start()
        self.egress("198.51.100.7")
        self.finish(learning)
        created = self.accept({"dest_ip": "198.51.100.0/24"})["created"][0]
        endpoints.revoke_exception(self.conn, created, "admin")
        self.assertEqual([p["status"] for p in self.pool()], ["pending"])
        self.assertEqual(self.egress("198.51.100.8")["alerts_created"], 1)
        with self.assertRaises(endpoints.EndpointError):
            endpoints.revoke_exception(self.conn, created, "admin")

    def test_an_expired_exception_stops_applying(self):
        self.egress(*KNOWN)
        self.accept({"dest_ip": "198.51.100.7"})
        self.conn.execute("UPDATE endpoint_exceptions SET expires_at = ?", (iso(utcnow() - timedelta(seconds=1)),))
        self.assertEqual(self.egress("198.51.100.7")["alerts_created"], 1)

    def test_an_exception_with_no_expiry_days_never_expires(self):
        self.egress(*KNOWN)
        for days, dest in ((None, "198.51.100.7"), (0, "198.51.100.8")):
            made = endpoints.add_exceptions(self.conn, "web01", [{"rule_id": EGRESS, "conditions": {"dest_ip": dest}}],
                                            "known and expected", days, "manual", "admin")
            self.assertIsNone(made["expires_at"])
        self.assertEqual(self.egress("198.51.100.7", "198.51.100.8")["alerts_created"], 0)
        with self.assertRaisesRegex(endpoints.EndpointError, "already has"):
            self.accept({"dest_ip": "198.51.100.7"})
        for bad in (-1, 91, True, "30"):
            with self.subTest(days=bad), self.assertRaisesRegex(endpoints.EndpointError, "expiry in days"):
                endpoints.add_exceptions(self.conn, "web01", [{"rule_id": EGRESS, "conditions": {"user": "x"}}],
                                         "known and expected", bad, "manual", "admin")

    def test_an_older_database_is_upgraded_to_allow_no_expiry(self):
        self.egress(*KNOWN)
        endpoints.add_exceptions(self.conn, "web01", [{"rule_id": EGRESS, "conditions": {"user": "x"}}],
                                 "dated, kept by the upgrade", 30, "manual", "admin")
        before = [dict(r) for r in self.conn.execute("SELECT * FROM endpoint_exceptions")]
        sql = self.conn.execute("SELECT sql FROM sqlite_master WHERE name = 'endpoint_exceptions'").fetchone()[0]
        self.conn.execute("ALTER TABLE endpoint_exceptions RENAME TO old_exceptions")
        self.conn.execute(sql.replace("expires_at TEXT,", "expires_at TEXT NOT NULL,"))
        self.conn.execute("INSERT INTO endpoint_exceptions SELECT * FROM old_exceptions")
        self.conn.execute("DROP TABLE old_exceptions")
        init_schema(self.conn)
        self.assertEqual([dict(r) for r in self.conn.execute("SELECT * FROM endpoint_exceptions")], before)
        self.assertIsNone(self.accept({"dest_ip": "198.51.100.7"})["expires_at"])

    def test_bad_exceptions_are_refused(self):
        self.egress(*KNOWN)
        for conditions, rule, message in [
                ({}, EGRESS, "at least one condition"), ({"dest_ip": "0.0.0.0/0"}, EGRESS, "too wide"),
                ({"dest_ip": "10.0.0.0/15"}, EGRESS, "too wide"), ({"dest_ip": "example.com"}, EGRESS, "address"),
                ({"dest_port": 70000}, EGRESS, "dest_port"), ({"dest_port": True}, EGRESS, "dest_port"),
                ({"message": "x"}, EGRESS, "conditions"), ({"user": " "}, EGRESS, "user"), ([], EGRESS, "conditions"),
                ({"user": "x"}, "nope", "unknown rule"), ({"user": "x"}, "log_source_silent", "maintenance"),
                ({"user": "x"}, "data_exfil_volume", "Rules page")]:
            with self.subTest(conditions=conditions, rule=rule), self.assertRaisesRegex(endpoints.EndpointError, message):
                self.accept(conditions, rule=rule)
        self.accept({"dest_ip": "198.51.100.7"})
        with self.assertRaisesRegex(endpoints.EndpointError, "already has"):
            self.accept({"dest_ip": "198.51.100.7"})
        with self.assertRaisesRegex(endpoints.EndpointError, "reason"):
            endpoints.add_exceptions(self.conn, "web01", [{"rule_id": EGRESS, "conditions": {"user": "x"}}], "no",
                                     None, "manual", "admin")

    def test_a_rule_backtest_hides_what_detection_hides(self):
        self.egress(*KNOWN, "198.51.100.7")
        params = json.loads(self.conn.execute("SELECT params FROM rules WHERE id = ?", (EGRESS,)).fetchone()[0])
        self.assertEqual(backtest.backtest(self.conn, EGRESS, params)["counts"]["kept"], 1)
        self.accept({"dest_ip": "198.51.100.7"})
        result = backtest.backtest(self.conn, EGRESS, params)
        self.assertEqual((result["counts"]["kept"], result["suppressed"]["today"]), (0, 1))


class SuggestionTests(Base):
    def suggestions(self):
        return endpoints.detail(self.conn, "web01")["suggestions"]

    def test_nothing_is_suggested_until_learning_ends(self):
        self.egress(*KNOWN)
        learning = self.start()
        self.egress("198.51.100.7", "198.51.100.8", "198.51.100.8")
        self.assertEqual(self.suggestions(), [])
        self.finish(learning)
        self.assertEqual(len(self.suggestions()), 1)

    def test_rotating_addresses_become_one_network_per_port(self):
        self.egress(*KNOWN)
        learning = self.start()
        self.egress("198.51.100.7", "198.51.100.8", "198.51.100.9")
        self.egress(*["192.0.2.10"] * 9, port=8080)      # one burst is not a routine
        self.finish(learning)
        found = {json.dumps(s["conditions"], sort_keys=True): s for s in self.suggestions()}
        network = found['{"dest_ip": "198.51.100.0/24", "dest_port": 443}']
        self.assertEqual((network["findings"], network["events"], network["verdict"]), (3, 3, "suggested"))
        self.assertEqual(network["addresses"], ["198.51.100.7", "198.51.100.8", "198.51.100.9"])
        single = found['{"dest_ip": "192.0.2.10", "dest_port": 8080}']
        self.assertEqual((single["verdict"], len(single["concerns"])), ("check", 1))
        self.assertEqual(len(found), 2)
        # Accepting it settles all three entries and the suggestion is gone.
        endpoints.add_exceptions(self.conn, "web01", [network], "package mirrors", 30, "suggested", "admin")
        self.assertEqual(endpoints.detail(self.conn, "web01")["pool_counts"], {"pending": 1, "excepted": 3, "alerted": 0, "removed": 0})
        self.assertEqual(len(self.suggestions()), 1)

    def test_risky_activity_is_marked_check(self):
        self.egress(*KNOWN, "198.51.100.77")
        self.conn.execute("UPDATE alerts SET status = 'resolved', disposition = 'true_positive'")
        learning = self.start()
        self.egress("198.51.100.7", "198.51.100.8", "198.51.100.9", "192.0.2.10", "192.0.2.10", "192.0.2.10")
        self.brute(ip="45.33.32.156", count=30)
        self.conn.execute("UPDATE events SET threat = 'feed: c2' WHERE dest_ip = '192.0.2.10'")
        self.finish(learning)
        reasons = {s["conditions"].get("dest_ip") or s["conditions"]["src_ip"]: (s["verdict"], " ".join(s["concerns"]))
                   for s in self.suggestions() if s["rule_id"] in (EGRESS, "brute_force_ip")}
        self.assertEqual({v for v, _ in reasons.values()}, {"check"})
        self.assertIn("threat list", reasons["192.0.2.10"][1])
        self.assertIn("true positive", reasons["198.51.100.0/24"][1])
        self.assertIn("internet", reasons["45.33.32.156"][1])


class StageTests(Base):
    def test_the_stages_and_their_order(self):
        self.egress(*KNOWN)
        stage = lambda: endpoints.overview(self.conn)["endpoints"][0]["stage"]  # noqa: E731
        self.assertEqual(stage(), "monitoring")
        learning = self.start("WEB01")   # spelled as stored, whatever the request's case
        self.assertEqual(self.conn.execute("SELECT host FROM endpoint_learning").fetchone()[0], "web01")
        self.assertEqual(stage(), "learning")
        for bad in (lambda: self.start(), lambda: endpoints.mark_ready(self.conn, learning, "admin")):
            with self.assertRaises(endpoints.EndpointError) as caught:
                bad()
            self.assertEqual(caught.exception.status, 409)
        self.egress("198.51.100.7")
        self.finish(learning)
        self.assertEqual(stage(), "review")
        self.assertEqual(endpoints.mark_ready(self.conn, learning, "admin")["undecided"], 1)
        row = endpoints.overview(self.conn)["endpoints"][0]
        self.assertEqual((row["stage"], row["learned"]), ("ready", True))
        again = self.start()
        row = endpoints.overview(self.conn)["endpoints"][0]
        self.assertEqual((row["stage"], row["learned"], row["pool_pending"]), ("learning", True, 0))
        self.finish(again)
        with self.assertRaises(endpoints.EndpointError):
            self.finish(again)
        actions = [r[0] for r in self.conn.execute("SELECT action FROM audit_log WHERE action LIKE 'endpoint%' ORDER BY id")]
        self.assertEqual(actions, ["endpoint_learning_started", "endpoint_learning_finished", "endpoint_ready",
                                   "endpoint_learning_started", "endpoint_learning_finished"])

    def test_a_pool_entry_can_be_raised_as_an_alert(self):
        self.egress(*KNOWN)
        self.start()
        self.egress("198.51.100.7")
        entry = self.pool()[0]
        raised = engine.raise_learned(self.conn, entry["id"], "analyst")
        alert = self.alerts()[0]
        self.assertEqual((alert["id"], alert["rule_id"], alert["event_count"]), (raised["alert_id"], EGRESS, 1))
        with self.assertRaises(endpoints.EndpointError):
            engine.raise_learned(self.conn, entry["id"], "analyst")
        self.egress("198.51.100.7")     # its new evidence joins the alert, not the pool
        self.assertEqual([(a["id"], a["event_count"]) for a in self.alerts()], [(alert["id"], 2)])
        self.assertEqual([p["status"] for p in self.pool()], ["alerted"])

    def test_ready_needs_no_decisions_and_empties_the_pool_but_keeps_the_exceptions(self):
        self.egress(*KNOWN)
        learning = self.start()
        self.egress("198.51.100.7", "192.0.2.10")
        self.finish(learning)
        self.accept({"dest_ip": "198.51.100.7"})
        self.assertEqual(endpoints.mark_ready(self.conn, learning, "admin")["undecided"], 1)
        view = endpoints.detail(self.conn, "web01")
        self.assertEqual((view["pool"], view["suggestions"], view["pool_omitted"]), ([], [], 0))
        self.assertEqual([x["conditions"] for x in view["exceptions"] if x["active"]], [{"dest_ip": "198.51.100.7"}])
        self.assertEqual(endpoints.overview(self.conn)["endpoints"][0]["pool_pending"], 0)
        engine.run_detection(self.conn)              # a rescan neither refills the pool nor alerts
        self.assertEqual((self.alerts(), self.pool("pending")), ([], []))
        self.assertEqual(self.egress("198.51.100.7")["alerts_created"], 0)
        self.assertEqual(self.egress("192.0.2.77")["alerts_created"], 1)

    def test_entries_can_be_removed_from_the_pool_without_an_exception(self):
        self.egress(*KNOWN)
        learning = self.start()
        self.egress("198.51.100.7", "192.0.2.10")
        ids = {p["group_key"].split("|")[1]: p["id"] for p in self.pool()}
        remove = lambda *i, host="web01": endpoints.remove_findings(self.conn, host, list(i), "admin")  # noqa: E731
        self.assertEqual(remove(ids["192.0.2.10"])["removed"], 1)
        self.egress("192.0.2.10")                    # more of the same while learning does not bring it back
        engine.run_detection(self.conn)
        view = endpoints.detail(self.conn, "web01")
        self.assertEqual([p["id"] for p in view["pool"]], [ids["198.51.100.7"]])
        self.assertEqual(self.alerts(), [])
        self.finish(learning)
        self.assertEqual([s["conditions"]["dest_ip"] for s in endpoints.detail(self.conn, "web01")["suggestions"]], ["198.51.100.7"])
        self.egress(*KNOWN, host="db01")
        for bad, status in ((lambda: remove(ids["192.0.2.10"]), 409), (lambda: remove(ids["198.51.100.7"], host="db01"), 409),
                            (lambda: remove(), 400), (lambda: remove(True), 400), (lambda: remove("1"), 400),
                            (lambda: engine.raise_learned(self.conn, ids["192.0.2.10"], "admin"), 409)):
            with self.assertRaises(endpoints.EndpointError) as caught:
                bad()
            self.assertEqual(caught.exception.status, status)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM endpoint_exceptions").fetchone()[0], 0)

    def test_more_evidence_than_one_statement_can_name(self):
        self.egress(*KNOWN)
        self.start()
        self.brute(count=endpoints.SQL_CHUNK * 2 + 7)
        entry = next(p for p in self.pool() if p["rule_id"] == "brute_force_ip")
        self.assertEqual(entry["event_count"], endpoints.SQL_CHUNK * 2 + 7)

    def test_retention_keeps_the_evidence_of_the_pool(self):
        self.egress(*KNOWN)
        self.start()
        self.egress("198.51.100.7")
        old = iso(utcnow() - timedelta(days=60))
        self.conn.execute("UPDATE events SET ingested_at = ?, ts = ?", (old, old))
        policy = retention.Policy(10, 100, 200, retention.Path(self.tmp.name) / "warm", None)
        policy.archive_dir.mkdir()
        retention.run(self.conn, policy)
        self.assertEqual([r[0] for r in self.conn.execute("SELECT dest_ip FROM events")], ["198.51.100.7"])


class OfflineTests(Base):
    def age(self, days=30):
        old = iso(utcnow() - timedelta(days=days))
        self.conn.execute("UPDATE events SET ingested_at = ?, ts = ?", (old, old))

    def retain(self):
        policy = retention.Policy(3, None, None, retention.Path(self.tmp.name) / "warm", None)
        retention.run(self.conn, policy)
        return policy

    def rows(self):
        return endpoints.overview(self.conn)["endpoints"]

    def test_an_endpoint_whose_events_aged_out_is_offline_until_it_sends_again(self):
        self.egress(*KNOWN)
        self.brute(host=None, source="web01-nginx", by="token:web01", count=1)
        self.age()
        self.retain()
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
        (row,) = self.rows()
        self.assertEqual((row["host"], row["state"], row["events"], row["events_24h"]), ("web01", "offline", 0, 0))
        self.assertEqual([s["source"] for s in row["sources"]], ["web01-kernel", "web01-nginx"])
        self.assertEqual(endpoints.detail(self.conn, "WEB01")["recent_events"], [])
        self.assertEqual(endpoints.source_owner(self.conn, "web01-nginx"), "web01")
        self.egress(*KNOWN)
        (row,) = self.rows()
        self.assertEqual((row["state"], row["events"]), ("new", 3))

    def test_only_old_evidence_left_is_offline_not_new(self):
        self.egress(*KNOWN)
        self.start()
        self.egress("198.51.100.7")
        self.age()
        self.retain()
        self.assertTrue(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        self.assertEqual(self.rows()[0]["state"], "offline")

    def test_endpoints_already_gone_are_recovered_from_the_archives_once(self):
        self.egress(*KNOWN)
        self.egress(*KNOWN, host="db01")
        self.age()
        policy = self.retain()
        # As an installation looks that archived before the history was kept.
        self.conn.execute("DELETE FROM endpoint_history")
        self.conn.execute("DELETE FROM meta WHERE key = 'endpoint_history_backfilled'")
        self.assertEqual(self.rows(), [])
        retention.run(self.conn, policy)
        self.assertEqual([(r["host"], r["state"]) for r in self.rows()], [("db01", "offline"), ("web01", "offline")])

    def test_a_removed_endpoint_is_not_brought_back(self):
        self.egress(*KNOWN)
        self.age()
        policy = self.retain()
        endpoint_removal.remove_endpoint(self.conn, "web01", "admin")
        self.assertEqual(self.rows(), [])
        self.conn.execute("DELETE FROM meta WHERE key = 'endpoint_history_backfilled'")
        retention.run(self.conn, policy)
        self.assertEqual(self.rows(), [])


class RemovalTests(Base):
    def rows(self, table):
        return self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    def remove(self, host="web01"):
        return endpoint_removal.remove_endpoint(self.conn, host, "admin")

    def test_everything_of_the_endpoint_goes_and_it_comes_back_as_new(self):
        self.egress(*KNOWN)
        self.egress(*KNOWN, host="db01")
        self.egress("198.51.100.7", host="db01")
        self.egress("198.51.100.8")
        self.brute()
        self.start()
        self.egress("198.51.100.9")
        self.accept({"dest_ip": "198.51.100.50"})
        kept = [a["id"] for a in self.alerts() if a["group_key"].startswith("db01")]
        result = self.remove("WEB01")
        self.assertEqual((result["host"], result["events"] > 0, result["alerts"] >= 2), ("web01", True, True))
        self.assertEqual([a["id"] for a in self.alerts()], kept)
        self.assertEqual([r[0] for r in self.conn.execute("SELECT DISTINCT host FROM events")], ["db01"])
        self.assertEqual([self.rows(t) for t in ("endpoint_learning", "learning_findings", "learning_finding_events",
                                                 "endpoint_exceptions")], [0, 0, 0, 0])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM alert_events WHERE event_id NOT IN"
                                           " (SELECT id FROM events)").fetchone()[0], 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM ingest_batches WHERE id NOT IN"
                                           " (SELECT batch_id FROM events)").fetchone()[0], 0)
        engine.run_detection(self.conn)
        self.assertEqual([a["id"] for a in self.alerts()], kept)
        self.egress(*KNOWN)
        view = endpoints.detail(self.conn, "web01")
        self.assertEqual((view["stage"], view["events"], view["exceptions"]), ("monitoring", 3, []))

    def test_an_alert_shared_with_another_endpoint_stays_with_less_evidence(self):
        self.brute(count=6)
        self.brute(host="db01", count=6)
        before = self.alerts()
        self.assertTrue(before)
        result = self.remove()
        self.assertEqual((result["alerts"], result["alerts_trimmed"]), (0, len(before)))
        for alert in self.alerts():
            self.assertEqual(alert["event_count"], 6)
        self.assertEqual(self.rows("incidents"), self.conn.execute(
            "SELECT COUNT(DISTINCT incident_id) FROM incident_alerts").fetchone()[0])

    def test_sources_without_a_host_that_belong_to_it_go_too(self):
        self.egress(*KNOWN)
        self.brute(host=None, source="web01-nginx", by="token:web01")
        self.brute(host=None, source="other-nginx", by="token:web01")
        self.remove()
        self.assertEqual([r[0] for r in self.conn.execute("SELECT DISTINCT source FROM events")], ["other-nginx"])

    def test_an_unknown_endpoint_is_refused(self):
        with self.assertRaises(endpoints.EndpointError) as raised:
            self.remove("nope")
        self.assertEqual(raised.exception.status, 404)


class ApiTests(ServerTestCase):
    def send(self, client, *dests):
        self.sent = getattr(self, "sent", 0) + 1
        stamp = utcnow() - timedelta(minutes=30 - self.sent)
        self.assertEqual(client.post("/api/ingest", {"source": "web01-kernel", "events": [
            {"ts": iso(stamp + timedelta(seconds=i)), "host": "web01", "type": "fw_allow", "src_ip": "10.0.0.5",
             "dest_ip": d, "dest_port": 443, "user": "deploy"} for i, d in enumerate(dests)]})[0], 201)

    def test_the_whole_flow(self):
        admin, analyst, viewer = self.client("admin"), self.client("analyst"), self.client("viewer")
        self.send(analyst, *KNOWN)
        self.assertEqual(analyst.post("/api/endpoints/learning", {"host": "web01"})[0], 403)
        self.assertEqual(admin.post("/api/endpoints/learning", {"host": "nope"})[0], 404)
        self.assertEqual(admin.post("/api/endpoints/learning", {"host": "web01", "days": 99})[0], 400)
        status, started, _ = admin.post("/api/endpoints/learning", {"host": "web01", "days": 3})
        self.assertEqual((status, started["stage"]), (201, "learning"))
        self.send(analyst, "198.51.100.7", "198.51.100.8", "198.51.100.9")
        self.assertEqual(viewer.get("/api/alerts")[1], [])
        self.assertEqual(viewer.get("/api/endpoints")[1]["endpoints"][0]["pool_pending"], 3)
        entry = viewer.get("/api/endpoints?host=web01")[1]["pool"][0]["id"]
        self.assertEqual(viewer.post(f"/api/endpoints/pool/{entry}/alert")[0], 403)
        self.assertEqual(admin.post(f"/api/endpoints/learning/{started['id']}/ready")[0], 409)
        self.assertEqual(admin.post(f"/api/endpoints/learning/{started['id']}/finish")[0], 200)
        view = admin.get("/api/endpoints?host=WEB01")[1]
        self.assertEqual((view["stage"], len(view["suggestions"])), ("review", 1))
        body = {"host": "web01", "origin": "suggested", "reason": "package mirrors",
                "exceptions": [{k: view["suggestions"][0][k] for k in ("rule_id", "conditions")}]}
        self.assertEqual(analyst.post("/api/endpoints/exceptions", body)[0], 403)
        self.assertEqual(admin.post("/api/endpoints/exceptions", body)[0], 201)
        self.assertEqual(admin.post(f"/api/endpoints/learning/{started['id']}/ready")[1]["undecided"], 0)
        view = viewer.get("/api/endpoints?host=web01")[1]
        self.assertEqual((view["stage"], view["learned"], view["pool"], len(view["exceptions"])), ("ready", True, [], 1))
        self.assertEqual(admin.post(f"/api/endpoints/exceptions/{view['exceptions'][0]['id']}/revoke")[0], 200)
        self.assertEqual(admin.get("/api/endpoints?host=" + quote("no such"))[0], 404)
        self.assertEqual(admin.get("/api/audit/verify")[1]["ok"], True)

    def test_only_an_admin_removes_an_endpoint(self):
        admin, analyst = self.client("admin"), self.client("analyst")
        self.send(admin, *KNOWN)
        self.assertEqual(analyst.post("/api/endpoints/remove", {"host": "web01"})[0], 403)
        status, result, _ = admin.post("/api/endpoints/remove", {"host": "web01"})
        self.assertEqual((status, result["events"]), (200, 3))
        self.assertEqual(admin.get("/api/endpoints")[1]["endpoints"], [])
        self.assertEqual(admin.post("/api/endpoints/remove", {"host": "web01"})[0], 404)
        self.assertEqual(admin.get("/api/audit/verify")[1]["ok"], True)

    def test_a_masked_viewer_sees_no_account_or_internal_address(self):
        admin, viewer = self.client("admin"), self.client("viewer")
        self.send(admin, *KNOWN)
        started = admin.post("/api/endpoints/learning", {"host": "web01"})[1]["id"]
        self.send(admin, "198.51.100.7")
        admin.post(f"/api/endpoints/learning/{started}/finish")
        admin.post("/api/endpoints/exceptions", {"host": "web01", "reason": "for deploy", "exceptions": [
            {"rule_id": "brute_force_ip", "conditions": {"src_ip": "10.0.0.5", "user": "deploy"}}]})
        conn = connect(self.db_path)
        conn.execute("UPDATE settings SET value = '1' WHERE key = 'viewer_masking'")
        conn.close()
        text = json.dumps(viewer.get("/api/endpoints?host=web01")[1])
        self.assertNotIn("deploy", text)
        self.assertNotIn("10.0.0.5", text)
        self.assertIn("198.51.100.7", text)


if __name__ == "__main__":
    unittest.main()

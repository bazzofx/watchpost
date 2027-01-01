"""Runtime detections on auditd events (watchpost/runtime_rules.py)."""

import json
import time
import unittest

from tests.helpers import ServerTestCase
from watchpost import attack, auditd, engine, improve, rules, runtime_rules, simulate
from watchpost.db import connect, init_schema
from watchpost.normalize import parse_payload

RULE_IDS = [r["id"] for r in runtime_rules.RULES]
HOST_IDS = [r["id"] for r in runtime_rules.RULES if r["collection"] == "host"]


def scenario(name):
    return [{"id": i, **e} for i, e in enumerate(simulate.build([name])[name], start=1)]


def params(rule_id, **changes):
    return rules.validate_params(rule_id, {**runtime_rules.BY_ID[rule_id]["params"], **changes})


def run(rule_id, events, **changes):
    return rules.rule_function(rule_id)(events, params(rule_id, **changes))


def ingest(conn, name):
    """A scenario through the real parser and engine, as a server's records would arrive."""
    fmt, text = simulate.wire(name, simulate.build([name])[name])
    normalized, rejections = parse_payload(text, fmt, f"demo:{name}")
    assert not rejections, rejections
    return engine.ingest(conn, normalized, rejections, f"demo:{name}", fmt, "test", synthetic=True)


def database(case, on=True):
    """Both collections on, with the noisy rules switched on too."""
    conn = connect(":memory:")
    case.addCleanup(conn.close)
    init_schema(conn)
    engine.seed_rules(conn)
    if on:
        for collection in runtime_rules.SETTINGS_KEYS:
            runtime_rules.set_enabled(conn, "test", True, collection)
        conn.execute("UPDATE rules SET enabled = 1 WHERE id LIKE 'runtime%'")
    return conn


def runtime_alerts(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM alerts WHERE rule_id LIKE 'runtime%' ORDER BY id")]


class EachRuleTests(unittest.TestCase):
    def test_positive_and_negative_for_every_rule(self):
        for rule_id in RULE_IDS:
            with self.subTest(rule=rule_id):
                events = scenario(f"{rule_id}_attack")
                findings = run(rule_id, events)
                expected = simulate.RUNTIME_SCENARIOS[f"{rule_id}_attack"]["expected"][rule_id]
                self.assertEqual([f["group_key"] for f in findings], [expected])
                self.assertEqual(run(rule_id, scenario(f"{rule_id}_lookalike")), [])

    def test_the_lab_agrees(self):
        results = improve.evaluate({r: params(r) for r in RULE_IDS})["rules"]
        for rule_id, r in results.items():
            with self.subTest(rule=rule_id):
                self.assertEqual((r["tp"], r["fn"], r["fp"]), (1, 0, 0))
                self.assertEqual(r["lookalikes"], [f"{rule_id}_lookalike"])

    def test_attribution_severity_and_mitre_of_the_alerts(self):
        for rule_id in RULE_IDS:
            with self.subTest(rule=rule_id):
                conn = database(self)
                ingest(conn, f"{rule_id}_attack")
                alert = next(a for a in runtime_alerts(conn) if a["rule_id"] == rule_id)
                self.assertEqual(alert["base_severity"], runtime_rules.BY_ID[rule_id]["severity"])
                ids = [r[0] for r in conn.execute("SELECT event_id FROM alert_events WHERE alert_id = ?",
                                                  (alert["id"],))]
                sources = {r[0] for r in conn.execute(
                    f"SELECT source FROM events WHERE id IN ({','.join('?' for _ in ids)})", ids)}
                self.assertEqual(sources, {f"demo:{rule_id}_attack"})
                self.assertIn(f"event #{min(ids)}", alert["explanation"])
                self.assertIn(rule_id, alert["explanation"])
                self.assertIn("Matched: ", alert["explanation"])
                stored = next(r for r in engine.load_rules(conn) if r["id"] == rule_id)
                for technique in stored["techniques"]:
                    self.assertEqual(attack.technique(technique["id"]), technique)

    def test_lookalikes_raise_no_alert_through_the_engine(self):
        conn = database(self)
        for rule_id in RULE_IDS:
            ingest(conn, f"{rule_id}_lookalike")
        self.assertEqual(runtime_alerts(conn), [])


class ScopeTests(unittest.TestCase):
    def test_only_auditd_events_are_read(self):
        web = [{**e, "audit_id": None} for e in scenario("runtime_reverse_shell_attack")]
        self.assertEqual(run("runtime_reverse_shell", web), [])
        request = {"id": 1, "ts": "2027-01-01T00:00:00.000Z", "event_type": "web_request", "user": "www-data",
                   "src_ip": "203.0.113.9", "audit_id": "1:1", "cmdline": "bash -c 'x >& /dev/tcp/1/2'",
                   "exe": "/bin/bash", "operation": "Process Executed", "auid": None}
        self.assertEqual(run("runtime_reverse_shell", [request]), [])

    def test_off_by_default_and_changes_nothing(self):
        conn = database(self, on=False)
        ingest(conn, "runtime_reverse_shell_attack")
        self.assertEqual(runtime_alerts(conn), [])
        self.assertFalse(any(runtime_rules.is_runtime(r["id"]) for r in engine.load_rules(conn, enabled_only=False)))
        self.assertEqual(len(attack.coverage(engine.load_rules(conn), {})["techniques"]), len(attack.TECHNIQUES))
        self.assertFalse(any("runtime" in s["name"] for s in improve.noise_lab(conn)["scenarios"]))

    def test_turning_off_disables_the_rules_and_keeps_them_disabled(self):
        conn = database(self)
        for collection in runtime_rules.SETTINGS_KEYS:
            runtime_rules.set_enabled(conn, "test", False, collection)
        ingest(conn, "runtime_reverse_shell_attack")
        self.assertEqual(runtime_alerts(conn), [])
        self.assertFalse(any(runtime_rules.is_runtime(r["id"]) for r in engine.load_rules(conn)))
        self.assertFalse(any("runtime" in r["rule_id"] for r in improve.noise_lab(conn)["rules"]))

    def test_turning_on_again_leaves_a_rule_someone_disabled(self):
        conn = database(self)
        conn.execute("UPDATE rules SET enabled = 0 WHERE id = 'runtime_cron_change'")
        runtime_rules.set_enabled(conn, "test", True)
        self.assertNotIn("runtime_cron_change", [r["id"] for r in engine.load_rules(conn)])

    def test_seeding_again_keeps_other_rules_as_they_were(self):
        conn = database(self)
        engine.seed_rules(conn)
        self.assertEqual(len(engine.load_rules(conn, enabled_only=False)),
                         len(rules.DEFAULT_RULES) + len(RULE_IDS))


class ConditionTests(unittest.TestCase):
    def test_multi_call_binaries_are_named_by_how_they_were_run(self):
        event = {"exe": "/usr/sbin/xtables-nft-multi", "cmdline": "iptables -F"}
        self.assertEqual(runtime_rules.program(event), "iptables")
        self.assertEqual(runtime_rules.program({"exe": "/usr/bin/python3.11"}), "python")

    def test_exceptions_hide_and_removing_from_a_match_list_hides(self):
        events = scenario("runtime_service_shell_attack")
        rule = "runtime_service_shell"
        self.assertEqual(run(rule, events, ignore_programs=["dash"]), [])
        self.assertEqual(run(rule, events, ignore_commands=["sh -c id"]), [])
        self.assertEqual(run(rule, events, ignore_users=["www-data"]), [])
        self.assertEqual(run(rule, events, service_accounts=["nginx"]), [])
        self.assertEqual(rules.HIDING_EDITS["ignore_commands"], "added")
        self.assertEqual(rules.HIDING_EDITS["service_accounts"], "removed")
        self.assertTrue(rules.covers("ignore_programs", {"dash"}, events[0]))
        self.assertTrue(rules.covers("service_accounts", {"www-data"}, events[0]))

    def test_why_an_event_did_not_match(self):
        admin, cron = scenario("runtime_service_shell_lookalike")
        _, failed = runtime_rules.explain("runtime_service_shell", admin, params("runtime_service_shell"))
        self.assertEqual(failed, "the account is not in `service_accounts`")
        _, failed = runtime_rules.explain("runtime_service_shell", cron, params("runtime_service_shell"))
        self.assertIn("login session", failed)

    def test_parent_process_is_named_when_it_was_recorded(self):
        parent = scenario("runtime_temp_execution_attack")[0]
        child = scenario("runtime_service_shell_attack")[0]
        child.update(id=2, ppid=parent["pid"], ts=parent["ts"])
        text = run("runtime_service_shell", [parent, child])[0]["explanation"]
        self.assertIn("Parent process: /tmp/.x/kworker (event #1)", text)

    def test_a_restarted_service_is_quiet_and_a_late_start_is_not(self):
        stop, start, _ = scenario("runtime_security_tool_stopped_lookalike")
        self.assertEqual(run("runtime_security_tool_stopped", [stop, start]), [])
        late = {k: v for k, v in start.items() if k != "_epoch"} | {"ts": "2099-01-01T00:00:00.000Z"}
        self.assertEqual(len(run("runtime_security_tool_stopped", [stop, late])), 1)

    def test_a_home_folder_key_file_is_watched(self):
        event = scenario("runtime_ssh_authorized_keys_attack")[0]
        for path, found in (("/home/a/.ssh/authorized_keys", 1), ("/root/.ssh/authorized_keys", 1),
                            ("/home/a/.ssh/config", 0), ("/tmp/home/a/.ssh/authorized_keys", 0)):
            with self.subTest(path=path):
                self.assertEqual(len(run("runtime_ssh_authorized_keys", [{**event, "file_path": path}])), found)

    def test_repeats_are_one_alert(self):
        conn = database(self)
        ingest(conn, "runtime_cron_change_attack")
        ingest(conn, "runtime_cron_change_attack")
        self.assertEqual(len(runtime_alerts(conn)), 1)


class CostTests(unittest.TestCase):
    def test_hostile_command_lines_do_not_stall_a_rule(self):
        event = scenario("runtime_reverse_shell_attack")[0]
        hostile = ["nc " + "-a" * 1000, "nc " * 660, "mkfifo " + "n" * 1990, '"' * 2000, "bash " + " -" * 990]
        started = time.perf_counter()
        for rule_id in RULE_IDS:
            run(rule_id, [{**event, "id": i, "cmdline": text} for i, text in enumerate(hostile, 1)])
        self.assertLess(time.perf_counter() - started, 2.0)

    def test_twenty_thousand_ordinary_events(self):
        base = scenario("runtime_service_shell_lookalike")[0]
        events = [{**base, "id": i} for i in range(1, 20001)]
        started = time.perf_counter()
        for rule_id in RULE_IDS:
            self.assertEqual(run(rule_id, [dict(e) for e in events]), [])
        # Well above what it takes, so a slow machine does not fail it; a quadratic rule would.
        self.assertLess(time.perf_counter() - started, 30.0)


def docker_record(**fields):
    return {"watchpost_docker": 1, "ts": time.time() - 60, "host": "web01", **fields}


class CatalogueTests(unittest.TestCase):
    def test_every_upstream_rule_is_covered_or_says_why_not(self):
        rows = [row for c in runtime_rules.SETTINGS_KEYS for row in runtime_rules.catalogue(c)]
        self.assertEqual(len({row["name"] for row in rows}), 96)
        for row in rows:
            with self.subTest(falco=row["name"]):
                self.assertTrue(row["rule_id"] in RULE_IDS if row["rule_id"] else row["why"], row)

    def test_rule_ids_are_unique(self):
        self.assertEqual(len(set(RULE_IDS)), len(RULE_IDS))


class CollectionTests(unittest.TestCase):
    def test_each_collection_is_switched_on_its_own(self):
        conn = database(self, on=False)
        runtime_rules.set_enabled(conn, "test", True, "docker")
        self.assertEqual((runtime_rules.is_on(conn, "docker"), runtime_rules.is_on(conn)), (True, False))
        enabled = {r["id"] for r in engine.load_rules(conn) if runtime_rules.is_runtime(r["id"])}
        self.assertEqual(enabled, {r["id"] for r in runtime_rules.RULES
                                   if r["collection"] == "docker" and r["default"]})
        with self.assertRaises(ValueError):
            runtime_rules.set_enabled(conn, "test", True, "kubernetes")

    def test_a_rule_added_by_an_update_reaches_a_collection_that_is_on(self):
        conn = database(self)
        conn.execute("DELETE FROM rules WHERE id = ?", (HOST_IDS[-1],))
        engine.seed_rules(conn)
        self.assertIn(HOST_IDS[-1], [r["id"] for r in engine.load_rules(conn, enabled_only=False)])


class DockerEventTests(unittest.TestCase):
    def parse(self, record):
        events, rejected = parse_payload(json.dumps(record), "auto", "docker:web01")
        return events, rejected

    def test_a_container_start_is_read_without_its_environment(self):
        record = docker_record(kind="container_start", container={"id": "abc123", "name": "web", "image": "nginx:1",
                                                        "privileged": True, "env": ["TOKEN=hunter2"]})
        events, rejected = self.parse(record)
        self.assertEqual(rejected, [])
        self.assertEqual([events[0]["event_type"], events[0]["operation"], events[0]["host"]],
                         ["other", "Container Started", "web01"])
        self.assertNotIn("hunter2", json.dumps(events[0]))

    def test_secrets_on_a_command_line_are_hidden(self):
        record = docker_record(kind="exec", container={"id": "abc123", "name": "db", "image": "mysql:8"},
                               process={"cmdline": "mysql --password=hunter2 -e status"})
        events, _ = self.parse(record)
        self.assertNotIn("hunter2", json.dumps(events[0]))

    def test_junk_is_rejected_and_not_raised(self):
        for record in ({"watchpost_docker": 1}, docker_record(kind="nonsense"),
                       docker_record(kind="container_start", container="x")):
            with self.subTest(record=record):
                events, rejected = self.parse(record)
                self.assertEqual((events, len(rejected)), ([], 1))


class NewRecordTests(unittest.TestCase):
    def test_a_connection_names_its_destination(self):
        # AF_INET, port 4444, 203.0.113.9
        self.assertEqual(auditd.socket_address("0200115CCB007109" + "00" * 8), ("203.0.113.9", 4444))
        self.assertEqual(auditd.socket_address("01002F746D7000"), (None, None))
        self.assertEqual(auditd.socket_address("zz"), (None, None))


class RuntimeApiTests(ServerTestCase):
    def test_turn_on_replay_and_test_stored_events(self):
        viewer, analyst, admin = (self.client(name) for name in ("viewer", "analyst", "admin"))
        status, off, _ = viewer.get("/api/runtime-detection")
        self.assertEqual((status, off["enabled"], len(off["rules"])), (200, False, len(HOST_IDS)))
        self.assertEqual({r["synthetic_test"] for r in off["rules"]}, {"passed"})
        self.assertEqual(self.client().get("/api/runtime-detection")[0], 401)
        self.assertEqual(analyst.post("/api/runtime-detection", {"enabled": True})[0], 403)
        self.assertEqual(admin.post("/api/runtime-detection", {"enabled": "yes"})[0], 400)
        self.assertTrue(admin.post("/api/runtime-detection", {"enabled": True})[1]["enabled"])

        for name in ("runtime_service_shell_attack", "runtime_service_shell_lookalike"):
            self.assertEqual(analyst.post("/api/demo/simulate", {"scenario": name})[0], 201)
        shells = [a for a in analyst.get("/api/alerts")[1] if a["rule_id"] == "runtime_service_shell"]
        self.assertEqual(len(shells), 1)
        shown = {r["id"]: r for r in analyst.get("/api/rules")[1]}["runtime_service_shell"]
        self.assertIn("falco_rules.yaml", shown["runtime"]["falco"])

        path = "/api/rules/runtime_service_shell/runtime-test"
        events = analyst.get("/api/events?source=demo:runtime_service_shell_attack")[1]
        events = events["events"] if isinstance(events, dict) else events
        status, result, _ = analyst.post(path, {"event_ids": [events[0]["id"], 999999], "days": 30})
        self.assertEqual((status, result["matches"]), (200, 1))
        self.assertEqual([e["matched"] for e in result["expected"]], [True, False])
        self.assertEqual(result["shown"][0]["matched"]["user"], "www-data")
        self.assertEqual(viewer.post(path, {})[0], 403)
        self.assertEqual(analyst.post(path, {"event_ids": ["1"]})[0], 400)
        self.assertEqual(analyst.post(path, {"days": 99})[0], 400)
        self.assertEqual(analyst.post("/api/rules/brute_force_ip/runtime-test", {})[0], 404)
        lab = analyst.get("/api/noise-lab")[1]
        row = {r["rule_id"]: r for r in lab["rules"]}["runtime_service_shell"]
        self.assertEqual((row["verdict"], row["missed"]), ("quiet", []))

    def test_every_rule_takes_exceptions_changes_and_windows(self):
        admin = self.client("admin")
        for collection in runtime_rules.SETTINGS_KEYS:
            admin.post("/api/runtime-detection", {"enabled": True, "collection": collection})
        for rule_id in RULE_IDS:
            with self.subTest(rule=rule_id):
                self.assertEqual(admin.get(f"/api/rules/{rule_id}/history")[0], 200)
        rule = "runtime_container_k8s_client"   # the id with a digit
        body = {"group_key": "build01|app:kubectl", "days": 1, "reason": "known job"}
        self.assertEqual(admin.post(f"/api/rules/{rule}/suppressions", body)[0], 201)
        self.assertEqual(admin.post(f"/api/rules/{rule}/proposals", {"enabled": False, "reason": "not needed"})[0], 201)

    def test_one_rule_is_switched_through_an_approved_change(self):
        """What the switches on Detection rules > Runtime send."""
        admin = self.client("admin")
        admin.post("/api/runtime-detection", {"enabled": True})
        rule = "runtime_service_shell"
        status, change, _ = admin.post(f"/api/rules/{rule}/proposals", {"enabled": False, "reason": "switched off"})
        self.assertEqual(status, 201)
        approve = {"decision": "approve", "evidence_digest": change["evidence_digest"]}
        path = f"/api/changes/{change['id']}/review"
        self.assertNotEqual(admin.post(path, approve)[0], 200)   # loses a labeled attack: must be acknowledged
        self.assertEqual(admin.post(path, {**approve, "acknowledge_detection_loss": True})[0], 200)
        states = {r["id"]: r["enabled"] for r in admin.get("/api/runtime-detection")[1]["rules"]}
        usual = sum(runtime_rules.BY_ID[i]["default"] for i in HOST_IDS)
        self.assertEqual((states[rule], sum(states.values())), (False, usual - 1))


if __name__ == "__main__":
    unittest.main()

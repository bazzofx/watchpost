"""Detection reads `outcome`: a failed or unknown operation does not count as one that succeeded.

Live ingest, a manual run, a backtest and the Noise Lab must all agree.
"""

import unittest

from watchpost import backtest, engine, improve, rules, runtime_rules, simulate
from watchpost.db import connect, init_schema
from watchpost.normalize import parse_payload

EXEC_RULE = "runtime_reverse_shell"


def database(case):
    conn = connect(":memory:")
    case.addCleanup(conn.close)
    init_schema(conn)
    engine.seed_rules(conn)
    for collection in runtime_rules.SETTINGS_KEYS:
        runtime_rules.set_enabled(conn, "test", True, collection)
    conn.execute("UPDATE rules SET enabled = 1 WHERE id LIKE 'runtime%'")
    return conn


def audit_text(name, outcome):
    """A runtime scenario's auditd records, rewritten to a failed or an unstated result."""
    fmt, text = simulate.wire(name, simulate.build([name])[name])
    assert fmt == "auditd" and "success=yes" in text, text
    if outcome == "failure":
        return fmt, text.replace("success=yes exit=0", "success=no exit=-13")
    if outcome is None:
        return fmt, text.replace("success=yes ", "")
    return fmt, text


def ingest(conn, fmt, text):
    normalized, rejections = parse_payload(text, fmt, "test")
    assert not rejections, rejections
    return engine.ingest(conn, normalized, rejections, "test", fmt, "test", synthetic=True)


def alerted(conn, rule_id):
    return conn.execute("SELECT COUNT(*) FROM alerts WHERE rule_id = ?", (rule_id,)).fetchone()[0]


class RuntimeOutcomeTests(unittest.TestCase):
    def check(self, outcome, expected):
        conn = database(self)
        ingest(conn, *audit_text(f"{EXEC_RULE}_attack", outcome))
        self.assertEqual({r[0] for r in conn.execute("SELECT outcome FROM events")}, {outcome})
        self.assertEqual(alerted(conn, EXEC_RULE), expected, "live")

        conn.execute("DELETE FROM alerts")
        engine.run_detection(conn, trigger="manual")
        self.assertEqual(alerted(conn, EXEC_RULE), expected, "manual")

        conn.execute("DELETE FROM alerts")
        current = runtime_rules.BY_ID[EXEC_RULE]["params"]
        result = backtest.backtest(conn, EXEC_RULE, current)
        self.assertEqual(result["counts"]["kept"], expected, "backtest")

    def test_success_alerts_live_manual_and_backtest(self):
        self.check("success", 1)

    def test_failure_does_not_alert(self):
        self.check("failure", 0)

    def test_unknown_outcome_does_not_alert(self):
        self.check(None, 0)

    def test_noise_lab_events_follow_the_same_rule(self):
        events = [{"id": i, **e} for i, e in enumerate(
            simulate.build([f"{EXEC_RULE}_attack"])[f"{EXEC_RULE}_attack"], start=1)]
        params = rules.validate_params(EXEC_RULE, runtime_rules.BY_ID[EXEC_RULE]["params"])
        run = rules.rule_function(EXEC_RULE)
        self.assertEqual(len(run(events, params)), 1)
        for outcome in ("failure", None):
            self.assertEqual(run([{**e, "outcome": outcome} for e in events], params), [], outcome)
        result = improve.evaluate({EXEC_RULE: params})["rules"][EXEC_RULE]
        self.assertEqual((result["tp"], result["fn"], result["fp"]), (1, 0, 0))

    def test_network_rules_still_see_an_attempt(self):
        events = [{"id": i, **e, "outcome": "failure"} for i, e in enumerate(
            simulate.build(["runtime_miner_pool_port_attack"])["runtime_miner_pool_port_attack"], start=1)]
        params = rules.validate_params("runtime_miner_pool_port",
                                       runtime_rules.BY_ID["runtime_miner_pool_port"]["params"])
        self.assertEqual(len(rules.rule_function("runtime_miner_pool_port")(events, params)), 1)

    def test_every_rule_that_needs_success_stays_quiet_on_failure(self):
        for rule in runtime_rules.RULES:
            rule_id = rule["id"]
            name = f"{rule_id}_attack"
            events = [{"id": i, **e} for i, e in enumerate(simulate.build([name])[name], start=1)]
            # Network rules alert on the attempt: a non-blocking connect reports failure and still connects.
            if events[-1]["operation"].startswith("Network "):
                continue
            params = rules.validate_params(rule_id, rule["params"])
            with self.subTest(rule=rule_id):
                for outcome in ("failure", None):
                    failed = [{**e, "outcome": outcome} for e in events]
                    self.assertEqual(rules.rule_function(rule_id)(failed, params), [], outcome)


def event(i, event_type, second, **extra):
    return {"id": i, "ts": f"2026-03-02T02:00:{second:02d}.000Z", "event_type": event_type, "user": "frank",
            "src_ip": "203.0.113.7", "host": "web01", "dest_ip": None, "dest_port": None, "bytes": None,
            "message": "", "source": "test", "synthetic": 1, **extra}


class LoginAndSudoOutcomeTests(unittest.TestCase):
    """Built-in rules: a log line without an outcome still counts, an explicit failure does not."""

    def findings(self, rule_id, events):
        rule = next(r for r in rules.DEFAULT_RULES if r["id"] == rule_id)
        return rules.rule_function(rule_id)(events, rule["params"])

    def attack(self, login_outcome, sudo_outcome):
        failures = [event(i, "auth_failure", i, outcome="failure") for i in range(1, 6)]
        return failures + [event(6, "vpn_login", 10, outcome=login_outcome),
                           event(7, "privilege_escalation", 20, outcome=sudo_outcome)]

    def test_failed_login_is_not_a_success_after_failures(self):
        self.assertTrue(self.findings("success_after_failures", self.attack("success", None)))
        self.assertTrue(self.findings("success_after_failures", self.attack(None, None)))
        self.assertEqual(self.findings("success_after_failures", self.attack("Failure", None)), [])

    def test_failed_sudo_is_not_an_escalation(self):
        rule_id = "privilege_escalation_after_login"
        self.assertTrue(self.findings(rule_id, self.attack("success", None)))
        self.assertEqual(self.findings(rule_id, self.attack("success", "failure")), [])
        self.assertEqual(self.findings(rule_id, self.attack("failure", None)), [])

    def test_rules_about_failures_still_fire(self):
        failures = [event(i, "auth_failure", i, outcome="failure") for i in range(1, 30)]
        self.assertTrue(self.findings("brute_force_ip", failures))


if __name__ == "__main__":
    unittest.main()

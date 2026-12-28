import unittest
from datetime import datetime, timedelta, timezone
<<<<<<< HEAD

from watchpost import rules
from watchpost.db import iso
from watchpost.improve import evaluate
=======
from pathlib import Path

from watchpost import rules
from watchpost.db import connect, init_schema, iso
from watchpost.engine import RULE_EVENT_FIELDS, seed_rules
from watchpost.improve import ChangeError, evaluate, propose_change
from watchpost.normalize import normalize_record
>>>>>>> upstream/main

BASE = datetime(2026, 9, 15, 14, 0, tzinfo=timezone.utc)  # a Tuesday


def params(rule_id, **overrides):
    return rules.validate_params(rule_id, overrides)


def make(events):
    return [{"id": i, **e} for i, e in enumerate(events, start=1)]


def fail(sec, user="admin", ip="203.0.113.1"):
    return {"ts": iso(BASE + timedelta(seconds=sec)), "event_type": "auth_failure", "user": user, "src_ip": ip}


def ok(sec, user="admin", ip="203.0.113.1", base=BASE):
    return {"ts": iso(base + timedelta(seconds=sec)), "event_type": "auth_success", "user": user, "src_ip": ip}


class BruteForceTests(unittest.TestCase):
    def test_threshold_boundary(self):
        p = params("brute_force_ip")
        self.assertEqual(rules.brute_force_ip(make([fail(i) for i in range(9)]), p), [])
        found = rules.brute_force_ip(make([fail(i) for i in range(10)]), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "203.0.113.1")
        self.assertEqual(len(found[0]["event_ids"]), 10)
        self.assertIn("threshold of 10", found[0]["explanation"])

    def test_events_outside_window_do_not_count(self):
        # 10 failures spread over 10 minutes: never 10 inside 300s.
        self.assertEqual(rules.brute_force_ip(make([fail(i * 60) for i in range(10)]), params("brute_force_ip")), [])

    def test_separate_bursts_make_separate_findings(self):
        events = [fail(i) for i in range(10)] + [fail(3600 + i) for i in range(10)]
        self.assertEqual(len(rules.brute_force_ip(make(events), params("brute_force_ip"))), 2)

    def test_ignore_ips_and_users(self):
        events = make([fail(i) for i in range(12)])
        self.assertEqual(rules.brute_force_ip(events, params("brute_force_ip", ignore_ips=["203.0.113.1"])), [])
        self.assertEqual(rules.brute_force_ip(events, params("brute_force_ip", ignore_users=["ADMIN"])), [])

<<<<<<< HEAD
=======
    def test_ignore_users_fold_ascii_case_only(self):
        events = make([fail(i, user="Alice") for i in range(10)])
        for entry in ("alice", "ALICE", "Alice"):
            with self.subTest(entry=entry):
                self.assertEqual(rules.list_entry("ignore_users", entry), "alice")
                self.assertEqual(
                    rules.brute_force_ip(events, params("brute_force_ip", ignore_users=[entry])), [])
        self.assertTrue(rules.covers(
            "ignore_users", {rules.list_entry("ignore_users", "Alice")}, {"user": "ALICE"}))
        # É does not fold, so an érin entry leaves the ÉRIN burst in place.
        accented = make([fail(i, user="ÉRIN") for i in range(10)])
        self.assertEqual(len(rules.brute_force_ip(
            accented, params("brute_force_ip", ignore_users=["érin"]))), 1)
        self.assertEqual(rules.brute_force_ip(
            accented, params("brute_force_ip", ignore_users=["ÉRIN"])), [])
        self.assertFalse(rules.covers(
            "ignore_users", {rules.list_entry("ignore_users", "érin")}, {"user": "ÉRIN"}))
        jose = make([fail(i, user="josé") for i in range(10)])
        self.assertEqual(rules.brute_force_ip(
            jose, params("brute_force_ip", ignore_users=["josé"])), [])
        self.assertTrue(rules.covers(
            "ignore_users", {rules.list_entry("ignore_users", "josé")}, {"user": "josé"}))
        # Those two lists are the only ones on the ASCII fold.
        self.assertEqual(rules.list_entry("sanctioned_services", ".ÉXAMPLE.com"), "éxample.com")
        self.assertEqual(rules.list_entry("logging_actions", "Éxport"), "éxport")
        self.assertTrue(rules.covers(
            "logging_actions", {rules.list_entry("logging_actions", "Éxport")},
            {"message": "Éxport on cloudtrail.amazonaws.com"}))

    def test_the_docs_name_the_ascii_fold(self):
        text = (Path(__file__).resolve().parent.parent / "docs" / "REFERENCE.md").read_text()
        self.assertIn("`Alice`, `alice`, and `ALICE` are one account", text)
        self.assertIn("`érin` does not match `ÉRIN`", text)
        self.assertIn("`josé` still matches `josé`", text)
        self.assertIn("Sanctioned service names and logging actions still fold the whole string", text)

    def test_ignore_ips_matches_stored_address_form(self):
        # Ingest stores str(ipaddress.ip_address), so a mixed-case or expanded entry must still ignore.
        events = make([fail(i, ip="2001:db8::1") for i in range(12)])
        for entry in ("2001:DB8::1", "2001:0db8:0000:0000:0000:0000:0000:0001"):
            with self.subTest(entry=entry):
                self.assertEqual(rules.list_entry("ignore_ips", entry), "2001:db8::1")
                self.assertEqual(
                    rules.brute_force_ip(events, params("brute_force_ip", ignore_ips=[entry])), [])
        self.assertEqual(len(rules.brute_force_ip(
            events, params("brute_force_ip", ignore_ips=["2001:db8::2"]))), 1)
        # An event that was not rewritten still matches the stored form.
        self.assertTrue(rules.covers(
            "ignore_ips", {rules.list_entry("ignore_ips", "2001:DB8::1")}, {"src_ip": "2001:DB8::1"}))

    def test_ignore_ip_prefix_or_non_address_does_not_match(self):
        event = {"src_ip": "2001:db8::1"}
        for raw in ("2001:db8::/32", "2001:db8::1/128", "not-an-ip", ""):
            with self.subTest(raw=raw):
                entry = rules.list_entry("ignore_ips", raw)
                self.assertEqual(entry, raw)
                self.assertFalse(rules.covers("ignore_ips", {entry}, event))
                self.assertFalse(rules.covers("ignore_ips", {entry}, {"src_ip": raw}))
                self.assertFalse(rules.covers("ignore_ips", {entry}, {"src_ip": None}))
        # A list that skipped validation does not raise, and the burst still alerts.
        p = params("brute_force_ip")
        p["ignore_ips"] = ["2001:DB8::/32", "not-an-ip"]
        events = make([fail(i, ip="2001:db8::1") for i in range(10)])
        self.assertEqual(len(rules.brute_force_ip(events, p)), 1)

>>>>>>> upstream/main
    def test_unordered_input_and_missing_ip(self):
        events = [fail(i) for i in reversed(range(10))] + [{**fail(1), "src_ip": None}]
        self.assertEqual(len(rules.brute_force_ip(make(events), params("brute_force_ip"))), 1)

<<<<<<< HEAD
=======
    def test_targeted_accounts_fold_case(self):
        # Alice (4) and alice (3) used to take two of the three named slots and drop carol.
        events = make(
            [fail(i, user="Alice") for i in range(4)]
            + [fail(4 + i, user="alice") for i in range(3)]
            + [fail(7 + i, user="bob") for i in range(2)]
            + [fail(9, user="carol")]
        )
        found = rules.brute_force_ip(events, params("brute_force_ip"))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "203.0.113.1")
        self.assertEqual(found[0]["event_ids"], list(range(1, 11)))
        self.assertIn("threshold of 10", found[0]["explanation"])
        self.assertIn("Most targeted accounts: alice (7), bob (2), carol (1).", found[0]["explanation"])
        self.assertNotIn("Alice", found[0]["explanation"])
        # Nine events still miss the threshold. The fold does not count accounts.
        short = make(
            [fail(i, user="Alice") for i in range(5)] + [fail(5 + i, user="alice") for i in range(4)]
        )
        self.assertEqual(rules.brute_force_ip(short, params("brute_force_ip")), [])

>>>>>>> upstream/main

class OtherRuleTests(unittest.TestCase):
    def test_password_spray(self):
        events = make([fail(i * 30, user=f"u{i}") for i in range(5)])
        self.assertEqual(len(rules.password_spray(events, params("password_spray"))), 1)
        same_user = make([fail(i * 30) for i in range(20)])
        self.assertEqual(rules.password_spray(same_user, params("password_spray")), [])

<<<<<<< HEAD
=======
    def test_password_spray_folds_account_case(self):
        # One account written two ways does not meet a threshold of 2.
        one = make([fail(0, user="Alice"), fail(30, user="alice")])
        self.assertEqual(rules.password_spray(one, params("password_spray", distinct_users=2)), [])
        # Five spellings of two accounts used to meet the default threshold of 5.
        inflated = make([
            fail(i * 20, user=name)
            for i, name in enumerate(["Alice", "alice", "ALICE", "Bob", "bob"])
        ])
        self.assertEqual(rules.password_spray(inflated, params("password_spray")), [])
        # Two accounts, each written twice, is one finding and the names are folded.
        two = make([
            fail(0, user="Alice"),
            fail(10, user="alice"),
            fail(20, user="Bob"),
            fail(30, user="BOB"),
        ])
        found = rules.password_spray(two, params("password_spray", distinct_users=2))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "203.0.113.1")
        self.assertEqual(found[0]["event_ids"], [1, 2, 3, 4])
        self.assertIn("2 accounts targeted", found[0]["title"])
        self.assertIn("2 different accounts (alice, bob)", found[0]["explanation"])
        self.assertNotIn("Alice", found[0]["explanation"])
        self.assertNotIn("Bob", found[0]["explanation"])

>>>>>>> upstream/main
    def test_account_repeated_failures_across_ips(self):
        events = make([fail(i * 10, ip=f"192.0.2.{i}") for i in range(8)])
        found = rules.account_repeated_failures(events, params("account_repeated_failures"))
        self.assertEqual(len(found), 1)
        self.assertIn("8 source IP", found[0]["explanation"])
        self.assertEqual(rules.brute_force_ip(events, params("brute_force_ip")), [])

<<<<<<< HEAD
=======
    def test_account_repeated_failures_merges_user_spellings(self):
        p = params("account_repeated_failures")
        # Four plus four: neither spelling reaches eight, so two groups stay quiet.
        split = make(
            [fail(i * 10, user="Alice", ip=f"192.0.2.{i}") for i in range(4)]
            + [fail(40 + i * 10, user="alice", ip=f"198.51.100.{i}") for i in range(4)]
        )
        found = rules.account_repeated_failures(split, p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "alice")
        self.assertEqual(found[0]["event_ids"], list(range(1, 9)))
        self.assertIn("8 failed", found[0]["explanation"])
        self.assertIn("8 source IP", found[0]["explanation"])
        # A spelling that already meets the threshold still keeps the other spelling's failures.
        both = make(
            [fail(i * 10, user="Alice") for i in range(8)]
            + [fail(80 + i * 10, user="alice") for i in range(2)]
        )
        found = rules.account_repeated_failures(both, p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "alice")
        self.assertEqual(found[0]["event_ids"], list(range(1, 11)))
        self.assertIn("10 failed", found[0]["explanation"])
        # Seven across both spellings stays under the threshold.
        short = make(
            [fail(i, user="Alice") for i in range(4)]
            + [fail(10 + i, user="alice") for i in range(3)]
        )
        self.assertEqual(rules.account_repeated_failures(short, p), [])

>>>>>>> upstream/main
    def test_success_after_failures(self):
        p = params("success_after_failures")
        events = make([fail(i * 10, user="dave") for i in range(5)] + [ok(60, user="Dave")])
        found = rules.success_after_failures(events, p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "dave|203.0.113.1")
        self.assertIn("same IP", found[0]["explanation"])
        # Four failures is below the threshold; a success long after is outside the window.
        self.assertEqual(rules.success_after_failures(make([fail(i, user="d") for i in range(4)] + [ok(9, user="d")]), p), [])
        self.assertEqual(rules.success_after_failures(make([fail(i, user="d") for i in range(5)] + [ok(7200, user="d")]), p), [])
        # A success *before* the failures is not "after failures".
        self.assertEqual(rules.success_after_failures(make([ok(0, user="d")] + [fail(10 + i, user="d") for i in range(5)]), p), [])

<<<<<<< HEAD
=======
    def test_success_after_failures_merges_user_spellings(self):
        p = params("success_after_failures")
        # Three plus two: neither spelling reaches five, so keeping one list misses the login.
        split = make(
            [fail(i * 10, user="Alice") for i in range(3)]
            + [fail(30 + i * 10, user="alice") for i in range(2)]
            + [ok(80, user="ALICE")]
        )
        found = rules.success_after_failures(split, p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "alice|203.0.113.1")
        self.assertEqual(found[0]["event_ids"], [1, 2, 3, 4, 5, 6])
        self.assertIn("5 failed", found[0]["explanation"])
        # A spelling that already meets the threshold still keeps the other spelling's failures.
        both = make(
            [fail(i * 10, user="Alice") for i in range(5)]
            + [fail(50 + i * 10, user="alice") for i in range(2)]
            + [ok(80, user="Alice")]
        )
        found = rules.success_after_failures(both, p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["event_ids"], list(range(1, 9)))
        self.assertIn("7 failed", found[0]["explanation"])
        # Four across both spellings stays under the threshold.
        short = make(
            [fail(i, user="Alice") for i in range(2)]
            + [fail(10 + i, user="alice") for i in range(2)]
            + [ok(20, user="alice")]
        )
        self.assertEqual(rules.success_after_failures(short, p), [])

>>>>>>> upstream/main
    def test_off_hours(self):
        p = params("off_hours_privileged_login")
        night = datetime(2026, 9, 15, 3, 0, tzinfo=timezone.utc)
        saturday = datetime(2026, 9, 19, 11, 0, tzinfo=timezone.utc)
        self.assertEqual(len(rules.off_hours_privileged_login(make([ok(0, "root", base=night)]), p)), 1)
        self.assertEqual(len(rules.off_hours_privileged_login(make([ok(0, "root", base=saturday)]), p)), 1)
        self.assertEqual(rules.off_hours_privileged_login(make([ok(0, "root")]), p), [])  # Tuesday 14:00
        self.assertEqual(rules.off_hours_privileged_login(make([ok(0, "alice", base=night)]), p), [])
<<<<<<< HEAD
=======
        # ROOT is the same account as root. The ASCII letters in ÉRIN fold, and érin stays apart.
        folded = params("off_hours_privileged_login", privileged_users=["ROOT", "érin"])
        self.assertEqual(rules.list_entry("privileged_users", "ROOT"), "root")
        self.assertEqual(rules.list_entry("privileged_users", "ÉRIN"), "Érin")
        self.assertEqual(len(rules.off_hours_privileged_login(make([ok(0, "root", base=night)]), folded)), 1)
        self.assertEqual(len(rules.off_hours_privileged_login(make([ok(0, "érin", base=night)]), folded)), 1)
        self.assertEqual(rules.off_hours_privileged_login(make([ok(0, "ÉRIN", base=night)]), folded), [])
        same = params("off_hours_privileged_login", privileged_users=["ÉRIN"])
        self.assertEqual(len(rules.off_hours_privileged_login(make([ok(0, "Érin", base=night)]), same)), 1)
        self.assertEqual(rules.off_hours_privileged_login(make([ok(0, "érin", base=night)]), same), [])
        self.assertTrue(rules.covers(
            "privileged_users", {rules.list_entry("privileged_users", "josé")}, {"user": "josé"}))
        self.assertFalse(rules.covers(
            "privileged_users", {rules.list_entry("privileged_users", "érin")}, {"user": "ÉRIN"}))
>>>>>>> upstream/main


def ev(sec, event_type, user=None, ip="203.0.113.1", **extra):
    return {"ts": iso(BASE + timedelta(seconds=sec)), "event_type": event_type, "user": user, "src_ip": ip, **extra}


class WebAndFirewallRuleTests(unittest.TestCase):
    def test_web_scanner(self):
        p = params("web_scanner")
        probes = [ev(i * 5, "web_scan", message=f"GET /probe{i} -> 404") for i in range(5)]
        found = rules.web_scanner(make(probes), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "203.0.113.1")
        self.assertIn("/probe0", found[0]["explanation"])
        self.assertEqual(rules.web_scanner(make(probes[:4]), p), [])
        # Ordinary requests never count, and spread-out probes stay under the window.
        self.assertEqual(rules.web_scanner(make([ev(i, "web_request") for i in range(20)]), p), [])
        self.assertEqual(rules.web_scanner(make([ev(i * 120, "web_scan") for i in range(5)]), p), [])

    def test_firewall_port_sweep(self):
        p = params("firewall_port_sweep")
        sweep = [ev(i, "fw_deny", dest_ip="10.0.0.10", dest_port=1000 + i) for i in range(10)]
        found = rules.firewall_port_sweep(make(sweep), p)
        self.assertEqual(len(found), 1)
        self.assertIn("10 distinct ports", found[0]["explanation"])
        same_port = [ev(i, "fw_deny", dest_port=22) for i in range(30)]
        self.assertEqual(rules.firewall_port_sweep(make(same_port), p), [])
        allowed = [ev(i, "fw_allow", dest_port=1000 + i) for i in range(30)]
        self.assertEqual(rules.firewall_port_sweep(make(allowed), p), [])
        no_port = [ev(i, "fw_deny") for i in range(30)]
        self.assertEqual(rules.firewall_port_sweep(make(no_port), p), [])


<<<<<<< HEAD
def web(sec, path, ip="203.0.113.1", outcome="failure", event_type="web_request", status=404):
    return ev(sec, event_type, None, ip, outcome=outcome, message=f"GET {path} -> {status}")


def coded(sec, path, status, ip="203.0.113.1", event_type="web_request"):
    """An access-log event carrying the code in the `http_status` column, as the parser stores it."""
    return ev(sec, event_type, None, ip, outcome="success" if status < 400 else "failure",
              http_status=status, message=f"GET {path} -> {status}")


def error_line(sec, path, ip="203.0.113.1"):
    """An nginx error.log line naming a request: no response code anywhere, which is the point."""
    return ev(sec, "web_error", None, ip, outcome="failure",
              message=f'GET {path} [error] open() "/var/www{path}" failed (2: No such file or directory), '
                      f"client: {ip}")


def error_line_without_a_request(sec, ip="203.0.113.1"):
    """An error.log line with no request in it, such as a TLS handshake failure."""
    return ev(sec, "web_error", None, ip, outcome="failure",
              message="[crit] SSL_do_handshake() failed (SSL: error:0A000126), client: " + ip)


class WebBehaviourRuleTests(unittest.TestCase):
    """Breadth (path discovery) and volume (request burst) are separate signals on purpose."""

    def test_path_discovery_needs_many_distinct_failing_paths(self):
        p = params("web_path_discovery")
        found = rules.web_path_discovery(make([web(i * 3, f"/dir{i}") for i in range(30)]), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "203.0.113.1")
        self.assertIn("30 distinct paths", found[0]["explanation"])
        self.assertIn("/dir0", found[0]["explanation"])
        self.assertEqual(rules.web_path_discovery(make([web(i * 3, f"/dir{i}") for i in range(29)]), p), [])

    def test_successful_browsing_is_not_discovery(self):
        """Many distinct paths that all succeed is a crawl, not enumeration."""
        p = params("web_path_discovery")
        browsing = make([web(i * 3, f"/page{i}", outcome="success", status=200) for i in range(40)])
        self.assertEqual(rules.web_path_discovery(browsing, p), [])

    def test_repeating_one_path_is_not_discovery(self):
        p = params("web_path_discovery")
        self.assertEqual(rules.web_path_discovery(make([web(i, "/api/orders") for i in range(200)]), p), [])

    def test_discovery_must_happen_inside_the_window(self):
        """A patient walk across an hour is not a burst of enumeration."""
        p = params("web_path_discovery")
        self.assertEqual(rules.web_path_discovery(make([web(i * 120, f"/dir{i}") for i in range(30)]), p), [])

    def test_a_known_scanner_can_be_ignored(self):
        p = params("web_path_discovery", ignore_ips=["10.0.50.5"])
        walk = make([web(i * 3, f"/dir{i}", ip="10.0.50.5") for i in range(40)])
        self.assertEqual(rules.web_path_discovery(walk, p), [])

    def test_nginx_error_log_probes_count_towards_discovery(self):
        """Error lines carry a path and a failure outcome, so a host that only logs errors there
        still gets breadth coverage."""
        p = params("web_path_discovery")
        errors = make([ev(i * 3, "web_error", None, outcome="failure",
                          message=f"GET /dir{i} [error] access forbidden by rule") for i in range(30)])
        self.assertEqual(len(rules.web_path_discovery(errors, p)), 1)

    def test_lines_without_a_parseable_path_never_look_like_discovery(self):
        p = params("web_path_discovery")
        cert_failures = make([ev(i * 3, "web_error", None, outcome="failure",
                                 message="[crit] SSL_do_handshake() failed, client: 198.51.100.9")
                              for i in range(300)])
        self.assertEqual(rules.web_path_discovery(cert_failures, p), [])

    def test_burst_needs_volume_inside_the_window(self):
        p = params("web_request_burst")
        found = rules.web_request_burst(
            make([web(i * 0.2, "/api/orders", outcome="success", status=200) for i in range(200)]), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "203.0.113.1")
        self.assertIn("200 requests", found[0]["explanation"])
        fewer = make([web(i * 0.2, "/api/orders", outcome="success", status=200) for i in range(199)])
        self.assertEqual(rules.web_request_burst(fewer, p), [])

    def test_a_spread_out_reader_is_not_a_burst(self):
        p = params("web_request_burst")
        spread = make([web(i * 5, "/index.html", outcome="success", status=200) for i in range(200)])
        self.assertEqual(rules.web_request_burst(spread, p), [])

    def test_the_rules_are_complementary_not_redundant(self):
        """A fast narrow flood trips only volume; a slow wide walk trips only breadth."""
        discovery, burst = params("web_path_discovery"), params("web_request_burst")
        wide_and_slow = make([web(i * 3, f"/dir{i}") for i in range(36)])
        self.assertEqual(len(rules.web_path_discovery(wide_and_slow, discovery)), 1)
        self.assertEqual(rules.web_request_burst(wide_and_slow, burst), [])
        fast_and_narrow = make([web(i * 0.25, "/health", outcome="success", status=200)
                                for i in range(240)])
        self.assertEqual(len(rules.web_request_burst(fast_and_narrow, burst)), 1)
        self.assertEqual(rules.web_path_discovery(fast_and_narrow, discovery), [])

    def test_a_known_heavy_client_can_be_ignored_for_bursts(self):
        p = params("web_request_burst", ignore_ips=["10.0.1.9"])
        flood = make([web(i * 0.2, "/health", ip="10.0.1.9", outcome="success", status=200)
                      for i in range(240)])
        self.assertEqual(rules.web_request_burst(flood, p), [])


class RapidDiscoveryRuleTests(unittest.TestCase):
    """Rapid path discovery is the *fast* sibling of web_path_discovery: distinct failing paths in a
    short window, not just anywhere inside five minutes."""

    def test_threshold_boundary(self):
        p = params("web_rapid_discovery")
        self.assertEqual(rules.web_rapid_discovery(make([web(i * 0.2, f"/w{i}") for i in range(24)]), p), [])
        found = rules.web_rapid_discovery(make([web(i * 0.2, f"/w{i}") for i in range(25)]), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "203.0.113.1")
        self.assertIn("25 different paths", found[0]["explanation"])

    def test_successful_browsing_is_not_discovery(self):
        """Many distinct paths that all succeed is a fast page load, not enumeration."""
        p = params("web_rapid_discovery")
        browsing = make([web(i * 0.2, f"/asset{i}", outcome="success", status=200) for i in range(60)])
        self.assertEqual(rules.web_rapid_discovery(browsing, p), [])

    def test_a_slow_wide_walk_is_breadth_not_rapid(self):
        """25 distinct failing paths spread over a minute never fit inside the 15 s window."""
        p = params("web_rapid_discovery")
        self.assertEqual(rules.web_rapid_discovery(make([web(i * 2, f"/w{i}") for i in range(25)]), p), [])

    def test_one_burst_is_one_alert_not_one_per_request(self):
        p = params("web_rapid_discovery")
        burst = make([web(i * 0.1, f"/w{i}") for i in range(60)])
        found = rules.web_rapid_discovery(burst, p)
        self.assertEqual(len(found), 1)
        self.assertEqual(len(found[0]["event_ids"]), 60)
        self.assertIn("60 attempts", found[0]["explanation"])

    def test_failures_must_dominate(self):
        """Interleaving enough successes dilutes the failure ratio below the gate."""
        p = params("web_rapid_discovery")
        mixed = make([web(i * 0.1, f"/missing{i}") for i in range(25)]
                     + [web(i * 0.1, f"/ok{i}", outcome="success", status=200) for i in range(25)])
        self.assertEqual(rules.web_rapid_discovery(mixed, p), [])  # 25/50 = 50% failure
        mostly_fail = make([web(i * 0.1, f"/missing{i}") for i in range(25)]
                           + [web(i * 0.1, f"/ok{i}", outcome="success", status=200) for i in range(1)])
        self.assertEqual(len(rules.web_rapid_discovery(mostly_fail, p)), 1)  # 25/26 = 96% failure

    def test_repeating_one_path_is_not_discovery(self):
        p = params("web_rapid_discovery")
        self.assertEqual(rules.web_rapid_discovery(make([web(i * 0.05, "/api/orders") for i in range(400)]), p), [])

    def test_rapid_and_breadth_are_complementary(self):
        rapid, breadth = params("web_rapid_discovery"), params("web_path_discovery")
        fast_and_wide = make([web(i * 0.1, f"/w{i}") for i in range(40)])
        self.assertEqual(len(rules.web_rapid_discovery(fast_and_wide, rapid)), 1)
        self.assertEqual(len(rules.web_path_discovery(fast_and_wide, breadth)), 1)
        slow_and_wide = make([web(i * 3, f"/w{i}") for i in range(36)])
        self.assertEqual(rules.web_rapid_discovery(slow_and_wide, rapid), [])
        self.assertEqual(len(rules.web_path_discovery(slow_and_wide, breadth)), 1)


=======
>>>>>>> upstream/main
class GeoLoginRuleTests(unittest.TestCase):
    def test_impossible_travel(self):
        p = params("impossible_geo_login")
        events = make([ev(0, "auth_success", "erin", "10.0.1.24"), ev(25 * 60, "vpn_login", "Erin", "203.0.113.150")])
        found = rules.impossible_geo_login(events, p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "erin|10.0.1.24|203.0.113.150")
        self.assertIn("Riverton HQ", found[0]["explanation"])
        self.assertIn("synthetic geo", found[0]["explanation"])

    def test_plausible_or_unknown_travel_is_quiet(self):
        p = params("impossible_geo_login")
        # Same city, or enough time to fly there, or an address the synthetic table does not know.
        cases = [
            [ev(0, "auth_success", "erin", "10.0.1.24"), ev(60, "auth_success", "erin", "10.9.9.9")],
            [ev(0, "auth_success", "erin", "10.0.1.24"), ev(15 * 3600, "auth_success", "erin", "203.0.113.150")],
            [ev(0, "auth_success", "erin", "10.0.1.24"), ev(60, "auth_success", "erin", "8.8.8.8")],
            [ev(0, "auth_success", "erin", "10.0.1.24"), ev(60, "auth_success", "bob", "203.0.113.150")],
            [ev(0, "auth_failure", "erin", "10.0.1.24"), ev(60, "auth_success", "erin", "203.0.113.150")],
        ]
        for case in cases:
            with self.subTest(case=case):
                self.assertEqual(rules.impossible_geo_login(make(case), p), [])

    def test_privilege_escalation_after_login(self):
        p = params("privilege_escalation_after_login")
        attack = [ev(i * 20, "auth_failure", "frank", "192.0.2.140") for i in range(3)]
        attack += [ev(60, "auth_success", "frank", "192.0.2.140"),
                   ev(420, "privilege_escalation", "frank", "192.0.2.140", host="web01")]
        found = rules.privilege_escalation_after_login(make(attack), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "frank|web01")
        self.assertEqual(len(found[0]["event_ids"]), 5)
        # Too few failures; escalation long after the login; escalation with no login at all.
        self.assertEqual(rules.privilege_escalation_after_login(make(attack[1:]), p), [])
        late = attack[:4] + [ev(60 + 3600, "privilege_escalation", "frank", host="web01")]
        self.assertEqual(rules.privilege_escalation_after_login(make(late), p), [])
        self.assertEqual(rules.privilege_escalation_after_login(
            make(attack[:3] + [ev(400, "privilege_escalation", "frank", host="web01")]), p), [])

<<<<<<< HEAD
=======
    def test_privilege_escalation_folds_ascii_host(self):
        p = params("privilege_escalation_after_login")

        def attack(host, at=420):
            rows = [ev(i * 20, "auth_failure", "frank", "192.0.2.140") for i in range(3)]
            rows += [ev(60, "auth_success", "frank", "192.0.2.140"),
                     ev(at, "privilege_escalation", "frank", "192.0.2.140", host=host)]
            return rows

        found = rules.privilege_escalation_after_login(make(attack("WEB01")), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "frank|web01")
        self.assertIn("WEB01", found[0]["title"])
        # Two spellings of one host share the key, so detection updates one alert.
        both = attack("WEB01") + [ev(500, "privilege_escalation", "frank", "192.0.2.140", host="web01")]
        found = rules.privilege_escalation_after_login(make(both), p)
        self.assertEqual([f["group_key"] for f in found], ["frank|web01", "frank|web01"])
        self.assertEqual(found[0]["event_ids"][-1], 5)
        self.assertEqual(found[1]["event_ids"][-1], 6)
        # Non-ASCII case stays apart, the same fold entities use.
        upper = rules.privilege_escalation_after_login(make(attack("Érin-host")), p)
        lower = rules.privilege_escalation_after_login(make(attack("érin-host")), p)
        self.assertEqual(upper[0]["group_key"], "frank|Érin-host")
        self.assertEqual(lower[0]["group_key"], "frank|érin-host")

>>>>>>> upstream/main

class CloudRuleTests(unittest.TestCase):
    def test_iam_change_by_new_principal(self):
        p = params("cloud_iam_change_by_new_principal")
        known = [ev(0, "cloud_api_call", "ops-admin"), ev(600, "cloud_iam_change", "ops-admin")]
        new = [ev(900 + i * 30, "cloud_iam_change", "svc-new", message=f"{a} on iam.amazonaws.com")
               for i, a in enumerate(["CreateUser", "CreateAccessKey"])]
        found = rules.cloud_iam_change_by_new_principal(make(known + new), p)
        self.assertEqual([f["group_key"] for f in found], ["svc-new"])
        self.assertEqual(len(found[0]["event_ids"]), 2)
        self.assertIn("CreateAccessKey", found[0]["explanation"])
        # History older than history_seconds does not count as history.
        stale = [ev(0, "cloud_api_call", "ops-admin"), ev(2 * 86400, "cloud_iam_change", "ops-admin")]
        self.assertEqual(len(rules.cloud_iam_change_by_new_principal(make(stale), p)), 1)

    def test_data_exfil_volume(self):
        p = params("data_exfil_volume")
        reads = [ev(i * 10, "cloud_data_access", "svc", bytes=50_000_000) for i in range(20)]
        found = rules.data_exfil_volume(make(reads), p)
        self.assertEqual(len(found), 1)
        self.assertIn("1.0 GB", found[0]["explanation"])
        self.assertEqual(rules.data_exfil_volume(make(reads[:19]), p), [])
        many_small = [ev(i, "cloud_data_access", "svc", bytes=10) for i in range(100)]
        self.assertEqual(len(rules.data_exfil_volume(make(many_small), p)), 1)
        # Outbound firewall bytes count per source IP when there is no account.
        uploads = [ev(i * 60, "fw_allow", None, "10.0.3.15", bytes=600_000_000) for i in range(2)]
        self.assertEqual([f["group_key"] for f in rules.data_exfil_volume(make(uploads), p)], ["10.0.3.15"])
        self.assertEqual(rules.data_exfil_volume(make([ev(0, "fw_allow", None, "10.0.3.15")] * 3), p), [])


def trail(sec, action, user="svc-x", ip="203.0.113.9", event_type="cloud_api_call", suffix=""):
    return ev(sec, event_type, user, ip, message=f"[SYNTHETIC] {action} on cloudtrail.amazonaws.com{suffix}")


<<<<<<< HEAD
=======
_RULE_FIELDS = tuple(part.strip() for part in RULE_EVENT_FIELDS.split(","))


def projected_cloudtrail(action, user="svc-x", ip="203.0.113.9", error=None, when="2026-09-15T14:00:00Z"):
    """One raw CloudTrail record as detection sees it: normalized, then rule fields only."""
    record = {
        "eventTime": when,
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": action,
        "sourceIPAddress": ip,
        "userIdentity": {"type": "IAMUser", "userName": user},
    }
    if error:
        record["errorCode"] = error
    stored = normalize_record(record, "cloudtrail")
    event = {field: stored.get(field) for field in _RULE_FIELDS}
    event.pop("id", None)
    return event


def assert_logging_title(test, title, *, denied):
    folded = title.lower()
    test.assertIn("requested", folded)
    for banned in ("disabled", "shutdown", "logging is off", "logging was off"):
        test.assertNotIn(banned, folded, title)
    if denied:
        test.assertIn("denied", folded)
    else:
        test.assertNotIn("denied", folded)


>>>>>>> upstream/main
class CloudLoggingDisabledTests(unittest.TestCase):
    def test_stop_and_delete_trail_fire_once_per_principal(self):
        p = params("cloud_logging_disabled")
        events = [trail(0, "DescribeTrails"), trail(30, "StopLogging"), trail(60, "DeleteTrail")]
        found = rules.cloud_logging_disabled(make(events), p)
        self.assertEqual([f["group_key"] for f in found], ["svc-x"])
        self.assertEqual(found[0]["event_ids"], [2, 3])  # DescribeTrails is reading, not disabling
        self.assertIn("StopLogging", found[0]["explanation"])
        self.assertIn("DeleteTrail", found[0]["explanation"])
<<<<<<< HEAD
=======
        assert_logging_title(self, found[0]["title"], denied=False)
        self.assertIn("StopLogging, DeleteTrail", found[0]["title"])
>>>>>>> upstream/main

    def test_changes_that_leave_logging_on_are_quiet(self):
        p = params("cloud_logging_disabled")
        events = [trail(i * 30, a, "ops-admin", "10.0.1.30") for i, a in enumerate(
            ["CreateTrail", "UpdateTrail", "PutEventSelectors", "StartLogging", "GetTrailStatus"])]
        self.assertEqual(rules.cloud_logging_disabled(make(events), p), [])
        # Only cloud audit events count, and the action is the word before " on ", never a substring.
        self.assertEqual(rules.cloud_logging_disabled(make([
            trail(0, "StopLogging", event_type="syslog"),
            ev(10, "cloud_api_call", "svc-x", message="[SYNTHETIC] ListBuckets on s3.amazonaws.com (StopLogging)"),
            trail(20, "StopLoggingSoon"),
            ev(30, "cloud_api_call", "svc-x", message="[SYNTHETIC] StopLogging"),
        ]), p), [])

    def test_cloudtrail_error_suffix_and_case_still_match(self):
        # A denied attempt is still an attempt to blind the audit trail.
        found = rules.cloud_logging_disabled(make([trail(0, "StopLogging", suffix=" (AccessDenied)")]),
                                             params("cloud_logging_disabled", logging_actions=["stoplogging"]))
        self.assertEqual(len(found), 1)
<<<<<<< HEAD
=======
        assert_logging_title(self, found[0]["title"], denied=True)
        self.assertIn("did not change logging", found[0]["explanation"])
>>>>>>> upstream/main

    def test_actions_list_window_and_ignore_lists(self):
        p = params("cloud_logging_disabled", logging_actions=["DeleteFlowLogs"])
        self.assertEqual(rules.cloud_logging_disabled(make([trail(0, "StopLogging")]), p), [])
        p = params("cloud_logging_disabled", window_seconds=60)
        self.assertEqual(len(rules.cloud_logging_disabled(make([trail(0, "StopLogging"), trail(600, "DeleteTrail")]),
                                                          p)), 2)
        p = params("cloud_logging_disabled", ignore_users=["SVC-X"])
        self.assertEqual(rules.cloud_logging_disabled(make([trail(0, "StopLogging")]), p), [])
        # Without an account the source IP is the key.
        found = rules.cloud_logging_disabled(make([trail(0, "StopLogging", user=None)]), params("cloud_logging_disabled"))
        self.assertEqual(found[0]["group_key"], "203.0.113.9")

    def test_removing_an_action_is_a_hiding_edit_matched_like_the_rule(self):
        self.assertEqual(rules.HIDING_EDITS["logging_actions"], "removed")
        entry = rules.list_entry("logging_actions", "StopLogging")
        self.assertTrue(rules.covers("logging_actions", {entry}, trail(0, "StopLogging", suffix=" (AccessDenied)")))
        self.assertFalse(rules.covers("logging_actions", {entry}, trail(0, "StartLogging")))

<<<<<<< HEAD
=======
    def test_projected_denied_success_and_maintenance(self):
        p = params("cloud_logging_disabled")
        denied_event = projected_cloudtrail("StopLogging", error="AccessDenied")
        self.assertNotIn("outcome", denied_event)
        self.assertIn("(AccessDenied)", denied_event["message"])
        denied = rules.cloud_logging_disabled(make([denied_event]), p)
        self.assertEqual(len(denied), 1)
        assert_logging_title(self, denied[0]["title"], denied=True)
        self.assertNotIn("disabled", denied[0]["title"].lower())

        ok = rules.cloud_logging_disabled(make([
            projected_cloudtrail("StopLogging", user="svc-deploy", when="2026-09-15T14:05:00Z"),
        ]), p)
        self.assertEqual(len(ok), 1)
        self.assertEqual(ok[0]["group_key"], "svc-deploy")
        assert_logging_title(self, ok[0]["title"], denied=False)
        self.assertIn("not that logging is off", ok[0]["explanation"])

        maintenance = [
            projected_cloudtrail(action, when=f"2026-09-15T15:{minute:02d}:00Z")
            for minute, action in enumerate(
                ["CreateTrail", "UpdateTrail", "PutEventSelectors", "StartLogging",
                 "GetTrailStatus", "DescribeTrails"])
        ]
        self.assertEqual(rules.cloud_logging_disabled(make(maintenance), p), [])

        mixed = rules.cloud_logging_disabled(make([
            trail(0, "StopLogging", suffix=" (AccessDenied)"),
            trail(30, "DeleteTrail"),
        ]), p)
        self.assertEqual(len(mixed), 1)
        assert_logging_title(self, mixed[0]["title"], denied=True)
        self.assertIn("a denied call is included", mixed[0]["title"])

    def test_stale_shutdown_titles_are_reported_and_left_in_place(self):
        catalog = next(r for r in rules.DEFAULT_RULES if r["id"] == "cloud_logging_disabled")
        self.assertEqual(catalog["id"], "cloud_logging_disabled")
        self.assertEqual(catalog["name"], "Cloud audit logging stopped or deleted")
        self.assertEqual(catalog["params"]["logging_actions"],
                         ["StopLogging", "DeleteTrail", "DeleteFlowLogs"])

        conn = connect(":memory:")
        self.addCleanup(conn.close)
        init_schema(conn)
        seed_rules(conn)
        stored = conn.execute(
            "SELECT id, name, description, params, version FROM rules WHERE id = 'cloud_logging_disabled'"
        ).fetchone()
        before_rule = tuple(stored)
        before_audit = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        stamp = "2026-09-15T14:00:00Z"
        conn.execute(
            "INSERT INTO alerts(rule_id, rule_version, group_key, severity, title, explanation,"
            " first_seen, last_seen, event_count, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("cloud_logging_disabled", 1, "svc-x", "high",
             "Cloud audit logging disabled by svc-x: StopLogging",
             "old title", stamp, stamp, 1, stamp, stamp),
        )
        conn.execute(
            "INSERT INTO alerts(rule_id, rule_version, group_key, severity, title, explanation,"
            " first_seen, last_seen, event_count, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("cloud_logging_disabled", 1, "svc-y", "high",
             "Cloud audit logging action requested by svc-y: DeleteTrail",
             "current title", stamp, stamp, 1, stamp, stamp),
        )
        conn.execute(
            "INSERT INTO alerts(rule_id, rule_version, group_key, severity, title, explanation,"
            " first_seen, last_seen, event_count, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("brute_force_ip", 1, "203.0.113.1", "high",
             "Account disabled after failures", "other rule", stamp, stamp, 1, stamp, stamp),
        )
        report = rules.stale_logging_display(conn)
        self.assertEqual(report, [{
            "id": 1,
            "title": "Cloud audit logging disabled by svc-x: StopLogging",
        }])
        titles = [row["title"] for row in conn.execute("SELECT title FROM alerts ORDER BY id")]
        self.assertEqual(titles, [
            "Cloud audit logging disabled by svc-x: StopLogging",
            "Cloud audit logging action requested by svc-y: DeleteTrail",
            "Account disabled after failures",
        ])
        after_rule = tuple(conn.execute(
            "SELECT id, name, description, params, version FROM rules WHERE id = 'cloud_logging_disabled'"
        ).fetchone())
        self.assertEqual(after_rule, before_rule)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0], before_audit)

>>>>>>> upstream/main

def priv(sec, user="kim", ip="10.0.1.33", event_type="cloud_iam_change", action="AttachUserPolicy"):
    return ev(sec, event_type, user, ip, message=f"[SYNTHETIC] {action} on iam.amazonaws.com")


DAY = 86400


class AdminNewSourceTests(unittest.TestCase):
    def history(self, days=3, ip="10.0.1.33"):
        return [priv(-DAY * back, ip=ip) for back in range(days, 0, -1)]

    def test_privileged_action_from_a_new_source_fires(self):
        p = params("admin_action_from_new_source")
        attack = [priv(0, ip="198.51.100.77", action="CreateAccessKey"), priv(60, ip="198.51.100.77")]
        found = rules.admin_action_from_new_source(make(self.history() + attack), p)
        self.assertEqual([f["group_key"] for f in found], ["kim|198.51.100.77"])
        self.assertEqual(found[0]["event_ids"], [4, 5])  # the second action joins the same alert
        self.assertIn("10.0.1.33", found[0]["explanation"])
        self.assertIn("CreateAccessKey", found[0]["explanation"])

    def test_known_source_and_unprivileged_actions_are_quiet(self):
        p = params("admin_action_from_new_source")
        self.assertEqual(rules.admin_action_from_new_source(make(self.history() + [priv(0)]), p), [])
        # A new address for a read-only call is not a privileged action.
        browse = ev(0, "cloud_api_call", "kim", "192.168.40.12", message="[SYNTHETIC] ListUsers on iam.amazonaws.com")
        login = ev(10, "auth_success", "kim", "192.168.40.12")
        self.assertEqual(rules.admin_action_from_new_source(make(self.history() + [browse, login]), p), [])

    def test_cold_start_needs_enough_history(self):
        # Fewer than min_prior_actions earlier privileged actions: no baseline yet, so no alert.
        p = params("admin_action_from_new_source")
        new = priv(0, ip="198.51.100.77")
        self.assertEqual(rules.admin_action_from_new_source(make(self.history(2) + [new]), p), [])
        self.assertEqual(rules.admin_action_from_new_source(make([new]), p), [])
        p = params("admin_action_from_new_source", min_prior_actions=2)
        self.assertEqual(len(rules.admin_action_from_new_source(make(self.history(2) + [new]), p)), 1)

    def test_history_outside_the_lookback_is_forgotten(self):
        p = params("admin_action_from_new_source", history_seconds=2 * DAY)
        # Only two of the three earlier actions are inside two days: under the default minimum of 3.
        self.assertEqual(rules.admin_action_from_new_source(make(self.history() + [priv(0, ip="198.51.100.77")]), p), [])
        # A source last used before the lookback counts as new again.
        old = [priv(-10 * DAY, ip="10.0.9.9")] + self.history()
        self.assertEqual([f["group_key"] for f in rules.admin_action_from_new_source(
            make(old + [priv(0, ip="10.0.9.9")]), params("admin_action_from_new_source"))], ["kim|10.0.9.9"])

    def test_host_privilege_events_count_and_missing_ips_are_skipped(self):
        p = params("admin_action_from_new_source")
        sudo = [ev(-DAY * b, "privilege_escalation", "grace", "10.0.1.26") for b in (3, 2, 1)]
        found = rules.admin_action_from_new_source(make(sudo + [ev(0, "privilege_use", "Grace", "203.0.113.5")]), p)
        self.assertEqual([f["group_key"] for f in found], ["grace|203.0.113.5"])
        self.assertEqual(rules.admin_action_from_new_source(make(sudo + [ev(0, "privilege_use", "grace", None)]), p), [])

    def test_ignore_lists(self):
        events = make(self.history() + [priv(0, ip="198.51.100.77")])
        for override in ({"ignore_ips": ["198.51.100.77"]}, {"ignore_users": ["KIM"]}):
            with self.subTest(**override):
                self.assertEqual(rules.admin_action_from_new_source(
                    events, params("admin_action_from_new_source", **override)), [])


<<<<<<< HEAD
=======
class AccountAsciiFoldTests(unittest.TestCase):
    """Account counts and finding keys use the ASCII fold, the same one as ignore_users.

    Alice, alice, and ALICE stay one account. ÉRIN and érin stay two, so a spray of
    only those two meets distinct_users 2. ÉRIN and Érin stay one account Érin and
    stay quiet at that threshold.
    """

    def test_spray_keeps_accented_accounts_apart(self):
        p = params("password_spray", distinct_users=2)
        apart = make([fail(0, user="ÉRIN"), fail(30, user="érin")])
        found = rules.password_spray(apart, p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "203.0.113.1")
        self.assertIn("2 different accounts (Érin, érin)", found[0]["explanation"])
        # The ASCII letters match, so this pair is one account and stays quiet.
        same = make([fail(0, user="ÉRIN"), fail(30, user="Érin")])
        self.assertEqual(rules.password_spray(same, p), [])
        ascii_one = make([fail(0, user="Alice"), fail(10, user="alice"), fail(20, user="ALICE")])
        self.assertEqual(rules.password_spray(ascii_one, p), [])
        # The named accounts in a brute-force finding use the same spelling.
        burst = make([fail(i, user="ÉRIN") for i in range(5)] + [fail(5 + i, user="érin") for i in range(5)])
        named = rules.brute_force_ip(burst, params("brute_force_ip"))
        self.assertIn("Most targeted accounts: Érin (5), érin (5).", named[0]["explanation"])

    def test_repeated_failures_key_uses_the_folded_spelling(self):
        p = params("account_repeated_failures")
        merged = make(
            [fail(i * 10, user="ÉRIN") for i in range(4)]
            + [fail(40 + i * 10, user="Érin") for i in range(4)]
        )
        found = rules.account_repeated_failures(merged, p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "Érin")
        self.assertEqual(found[0]["event_ids"], list(range(1, 9)))
        split = make(
            [fail(i * 10, user="ÉRIN") for i in range(4)]
            + [fail(40 + i * 10, user="érin") for i in range(4)]
        )
        self.assertEqual(rules.account_repeated_failures(split, p), [])

    def test_success_after_failures_looks_up_the_ascii_account(self):
        p = params("success_after_failures")
        failures = [fail(i * 10, user="ÉRIN") for i in range(3)] + [fail(30 + i * 10, user="Érin") for i in range(2)]
        other = rules.success_after_failures(make(failures + [ok(80, user="érin")]), p)
        self.assertEqual(other, [])
        found = rules.success_after_failures(make(failures + [ok(80, user="ÉRIN")]), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "Érin|203.0.113.1")
        self.assertEqual(found[0]["event_ids"], list(range(1, 7)))
        self.assertIn("ÉRIN", found[0]["title"])

    def test_impossible_travel_keeps_accented_accounts_apart(self):
        p = params("impossible_geo_login")
        apart = make([
            ev(0, "auth_success", "ÉRIN", "10.0.1.24"),
            ev(25 * 60, "vpn_login", "érin", "203.0.113.150"),
        ])
        self.assertEqual(rules.impossible_geo_login(apart, p), [])
        same = make([
            ev(0, "auth_success", "ÉRIN", "10.0.1.24"),
            ev(25 * 60, "vpn_login", "Érin", "203.0.113.150"),
        ])
        found = rules.impossible_geo_login(same, p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "Érin|10.0.1.24|203.0.113.150")

    def test_privilege_escalation_looks_up_the_ascii_account(self):
        p = params("privilege_escalation_after_login")

        def attack(user, host="web01"):
            rows = [ev(i * 20, "auth_failure", "ÉRIN", "192.0.2.140") for i in range(3)]
            rows += [ev(60, "auth_success", "Érin", "192.0.2.140"),
                     ev(420, "privilege_escalation", user, "192.0.2.140", host=host)]
            return rows

        self.assertEqual(rules.privilege_escalation_after_login(make(attack("érin")), p), [])
        found = rules.privilege_escalation_after_login(make(attack("Érin")), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "Érin|web01")
        self.assertIn("Érin", found[0]["title"])

    def test_new_principal_history_is_per_ascii_account(self):
        p = params("cloud_iam_change_by_new_principal")
        prior = [ev(0, "cloud_api_call", "ÉRIN")]
        other = rules.cloud_iam_change_by_new_principal(
            make(prior + [ev(900, "cloud_iam_change", "érin")]), p)
        self.assertEqual([f["group_key"] for f in other], ["érin"])
        self.assertEqual(rules.cloud_iam_change_by_new_principal(
            make(prior + [ev(900, "cloud_iam_change", "Érin")]), p), [])
        alone = rules.cloud_iam_change_by_new_principal(make([ev(0, "cloud_iam_change", "ÉRIN")]), p)
        self.assertEqual([f["group_key"] for f in alone], ["Érin"])

    def test_admin_new_source_baseline_is_per_ascii_account(self):
        p = params("admin_action_from_new_source")
        history = [priv(-DAY * back, user="ÉRIN", ip="10.0.1.33") for back in (3, 2, 1)]
        other = priv(0, user="érin", ip="198.51.100.77")
        self.assertEqual(rules.admin_action_from_new_source(make(history + [other]), p), [])
        same = priv(0, user="Érin", ip="198.51.100.77")
        found = rules.admin_action_from_new_source(make(history + [same]), p)
        self.assertEqual([f["group_key"] for f in found], ["Érin|198.51.100.77"])

    def test_the_docs_name_the_account_fold(self):
        text = (Path(__file__).resolve().parent.parent / "docs" / "REFERENCE.md").read_text()
        self.assertIn("fold ASCII letters only, the same fold as `ignore_users`", text)
        self.assertIn("`ÉRIN` and `érin` stay two accounts (`Érin` and `érin`)", text)


def _gb(sec, user, ip="203.0.113.9"):
    """1.2 GB as two cloud reads. One read alone stays under the 1 GB threshold."""
    return [ev(sec, "cloud_data_access", user, ip, bytes=600_000_000),
            ev(sec + 10, "cloud_data_access", user, ip, bytes=600_000_000)]


class PrincipalAsciiFoldTests(unittest.TestCase):
    """data_exfil_volume and cloud_logging_disabled key the account with the ASCII fold.

    Alice, alice, and ALICE stay one principal and share one exfil baseline.
    ÉRIN and érin stay two, so one account's history does not quiet the other.
    An IP principal stays the stored address.
    """

    def test_exfil_keeps_accented_principals_apart(self):
        p = params("data_exfil_volume")
        half = rules.data_exfil_volume(make([
            ev(0, "cloud_data_access", "Alice", bytes=600_000_000),
            ev(10, "cloud_data_access", "alice", bytes=600_000_000),
        ]), p)
        self.assertEqual(len(half), 1)
        self.assertEqual(half[0]["group_key"], "alice")
        self.assertEqual(half[0]["event_ids"], [1, 2])
        self.assertEqual(rules.data_exfil_volume(make([
            ev(0, "cloud_data_access", "Alice", bytes=600_000_000),
        ]), p), [])
        apart = rules.data_exfil_volume(make([
            ev(0, "cloud_data_access", "ÉRIN", bytes=600_000_000),
            ev(10, "cloud_data_access", "érin", bytes=600_000_000),
        ]), p)
        self.assertEqual(apart, [])
        both = rules.data_exfil_volume(make(_gb(0, "ÉRIN") + _gb(30, "érin")), p)
        self.assertEqual(sorted(f["group_key"] for f in both), ["Érin", "érin"])
        same = rules.data_exfil_volume(make(_gb(0, "ÉRIN") + _gb(30, "Érin")), p)
        self.assertEqual([f["group_key"] for f in same], ["Érin"])
        self.assertEqual(same[0]["event_ids"], [1, 2, 3, 4])

    def test_exfil_baseline_is_per_ascii_principal(self):
        # baseline_principals is engine-supplied; validate_params rejects it.
        def excepted(*principals):
            return {**params("data_exfil_volume"), "baseline_principals": list(principals)}

        shared = excepted("alice")
        found = rules.data_exfil_volume(make(_gb(-86400, "Alice") + _gb(0, "ALICE")), shared)
        self.assertEqual([f["group_key"] for f in found], ["alice"])
        self.assertEqual(found[0]["event_ids"], [1, 2])
        self.assertIn("Baseline mode", found[0]["explanation"])
        split = excepted("Érin")
        found = rules.data_exfil_volume(make(_gb(-86400, "ÉRIN") + _gb(0, "érin")), split)
        by_key = {f["group_key"]: f for f in found}
        self.assertEqual(set(by_key), {"Érin", "érin"})
        self.assertEqual(by_key["Érin"]["event_ids"], [1, 2])
        self.assertIn("Baseline mode", by_key["Érin"]["explanation"])
        self.assertEqual(by_key["érin"]["event_ids"], [3, 4])
        self.assertIn("no approved tuning exception", by_key["érin"]["explanation"])

    def test_exfil_ip_principal_stays_the_stored_address(self):
        uploads = [ev(i * 60, "fw_allow", None, "2001:DB8::1", bytes=600_000_000) for i in range(2)]
        found = rules.data_exfil_volume(make(uploads), params("data_exfil_volume"))
        self.assertEqual([f["group_key"] for f in found], ["2001:DB8::1"])

    def test_logging_disabled_keeps_accented_principals_apart(self):
        p = params("cloud_logging_disabled")
        merged = rules.cloud_logging_disabled(make([
            trail(0, "StopLogging", user="Alice"),
            trail(30, "DeleteTrail", user="ALICE"),
        ]), p)
        self.assertEqual([f["group_key"] for f in merged], ["alice"])
        self.assertEqual(merged[0]["event_ids"], [1, 2])
        apart = rules.cloud_logging_disabled(make([
            trail(0, "StopLogging", user="ÉRIN"),
            trail(30, "DeleteTrail", user="érin"),
        ]), p)
        self.assertEqual(sorted(f["group_key"] for f in apart), ["Érin", "érin"])
        self.assertEqual(sorted(f["event_ids"] for f in apart), [[1], [2]])
        same = rules.cloud_logging_disabled(make([
            trail(0, "StopLogging", user="ÉRIN"),
            trail(30, "DeleteTrail", user="Érin"),
        ]), p)
        self.assertEqual([f["group_key"] for f in same], ["Érin"])
        self.assertEqual(same[0]["event_ids"], [1, 2])
        found = rules.cloud_logging_disabled(
            make([trail(0, "StopLogging", user=None, ip="2001:DB8::1")]), p)
        self.assertEqual(found[0]["group_key"], "2001:DB8::1")

    def test_the_docs_name_the_principal_fold(self):
        text = (Path(__file__).resolve().parent.parent / "docs" / "REFERENCE.md").read_text()
        self.assertIn("`data_exfil_volume`, `cloud_logging_disabled`, and `unsanctioned_cloud_service`", text)
        self.assertIn("an exception for `Érin` does not quiet `érin`", text)
        self.assertIn("`2001:DB8::1` is not folded", text)


def _cloud(sec, user, service="personal-drive.example"):
    return ev(sec, "cloud_data_access", user, "10.0.1.40", message=f"UploadFile on {service} (x)")


class UnsanctionedAccountFoldTests(unittest.TestCase):
    """unsanctioned_cloud_service keys the account with the ASCII fold.

    Alice, alice, and ALICE stay one finding. ÉRIN and érin stay two findings on
    the same service. Sanctioned-service matching still folds the whole name.
    The title shows the account as logged.
    """

    def test_accented_accounts_stay_two_findings(self):
        p = params("unsanctioned_cloud_service")
        merged = rules.unsanctioned_cloud_service(make([
            _cloud(0, "Alice"),
            _cloud(30, "ALICE"),
        ]), p)
        self.assertEqual([f["group_key"] for f in merged], ["alice|personal-drive.example"])
        self.assertEqual(merged[0]["event_ids"], [1, 2])
        self.assertIn("Alice", merged[0]["title"])
        apart = rules.unsanctioned_cloud_service(make([
            _cloud(0, "ÉRIN"),
            _cloud(30, "érin"),
        ]), p)
        self.assertEqual(sorted(f["group_key"] for f in apart), [
            "Érin|personal-drive.example", "érin|personal-drive.example"])
        self.assertEqual(sorted(f["event_ids"] for f in apart), [[1], [2]])
        self.assertEqual(sorted(f["title"] for f in apart), [
            "Unsanctioned cloud service: ÉRIN used personal-drive.example",
            "Unsanctioned cloud service: érin used personal-drive.example"])
        same = rules.unsanctioned_cloud_service(make([
            _cloud(0, "ÉRIN"),
            _cloud(30, "Érin"),
        ]), p)
        self.assertEqual([f["group_key"] for f in same], ["Érin|personal-drive.example"])
        self.assertEqual(same[0]["event_ids"], [1, 2])
        self.assertIn("ÉRIN", same[0]["title"])

    def test_sanctioned_service_still_folds_the_whole_name(self):
        p = params("unsanctioned_cloud_service", sanctioned_services=[".ÉXAMPLE.com"])
        quiet = rules.unsanctioned_cloud_service(make([_cloud(0, "ÉRIN", "éxample.com")]), p)
        self.assertEqual(quiet, [])
        found = rules.unsanctioned_cloud_service(make([_cloud(0, "érin", "other.example")]), p)
        self.assertEqual([f["group_key"] for f in found], ["érin|other.example"])
        self.assertEqual(rules.unsanctioned_cloud_service(make([
            ev(0, "cloud_data_access", None, "10.0.1.40",
               message="UploadFile on personal-drive.example (x)"),
        ]), params("unsanctioned_cloud_service")), [])


NIGHT = datetime(2026, 9, 15, 3, 0, tzinfo=timezone.utc)


class OffHoursAccountFoldTests(unittest.TestCase):
    """off_hours_privileged_login keys the account with the ASCII fold.

    covers already used that fold. The finding key used str.lower(), so ÉRIN
    and érin shared one alert. Alice, alice, and ALICE stay one key. The title
    shows the account as logged.
    """

    def test_accented_accounts_do_not_share_a_key(self):
        p = params("off_hours_privileged_login", privileged_users=["ÉRIN", "érin", "alice"])
        merged = rules.off_hours_privileged_login(make([
            ok(0, "Alice", base=NIGHT),
            ok(60, "ALICE", base=NIGHT),
        ]), p)
        self.assertEqual([f["group_key"] for f in merged], [
            "alice|203.0.113.1|2026-09-15",
            "alice|203.0.113.1|2026-09-15",
        ])
        self.assertEqual(merged[0]["event_ids"], [1])
        self.assertEqual(merged[1]["event_ids"], [2])
        self.assertIn("Alice", merged[0]["title"])
        self.assertIn("ALICE", merged[1]["title"])
        apart = rules.off_hours_privileged_login(make([
            ok(0, "ÉRIN", base=NIGHT),
            ok(60, "érin", base=NIGHT),
        ]), p)
        self.assertEqual([f["group_key"] for f in apart], [
            "Érin|203.0.113.1|2026-09-15",
            "érin|203.0.113.1|2026-09-15",
        ])
        self.assertEqual([f["title"] for f in apart], [
            "Off-hours privileged login: ÉRIN",
            "Off-hours privileged login: érin",
        ])
        same = rules.off_hours_privileged_login(make([
            ok(0, "ÉRIN", base=NIGHT),
            ok(60, "Érin", base=NIGHT),
        ]), p)
        self.assertEqual([f["group_key"] for f in same], [
            "Érin|203.0.113.1|2026-09-15",
            "Érin|203.0.113.1|2026-09-15",
        ])
        self.assertIn("ÉRIN", same[0]["title"])
        self.assertIn("Érin", same[1]["title"])
        other_ip = rules.off_hours_privileged_login(make([
            ok(0, "ÉRIN", ip="198.51.100.8", base=NIGHT),
        ]), p)
        self.assertEqual([f["group_key"] for f in other_ip], ["Érin|198.51.100.8|2026-09-15"])

    def test_the_docs_name_the_off_hours_fold(self):
        text = (Path(__file__).resolve().parent.parent / "docs" / "REFERENCE.md").read_text()
        self.assertIn("`off_hours_privileged_login`", text)
        self.assertIn("the key is `account|src_ip|date`", text)
        self.assertIn("the title still shows the account as logged", text)


>>>>>>> upstream/main
class TechniqueMappingTests(unittest.TestCase):
    def test_every_rule_has_techniques_and_a_function(self):
        for rule in rules.DEFAULT_RULES:
            with self.subTest(rule=rule["id"]):
                self.assertIn(rule["id"], rules.RULE_FUNCTIONS)
                self.assertTrue(rule["techniques"])
                for t in rule["techniques"]:
                    self.assertEqual(set(t), {"id", "name", "tactic"})

    def test_lookback_covers_escalation_and_history(self):
        active = [{"params": rules.validate_params(r["id"], {})} for r in rules.DEFAULT_RULES]
        self.assertGreaterEqual(rules.lookback_seconds(active), 600 + 1800)
        self.assertEqual(rules.history_seconds(active), 604800)  # data_exfil_volume baseline


class ValidationTests(unittest.TestCase):
    def test_rejects_bad_params(self):
        bad = [
            ("brute_force_ip", {"threshold": 1}),
            ("brute_force_ip", {"threshold": "10"}),
            ("brute_force_ip", {"threshold": True}),
            ("brute_force_ip", {"nope": 1}),
            ("brute_force_ip", {"ignore_ips": ["not-an-ip"]}),
            ("off_hours_privileged_login", {"business_start_hour": 18, "business_end_hour": 8}),
            ("off_hours_privileged_login", {"privileged_users": []}),
            ("firewall_port_sweep", {"distinct_ports": 1}),
            ("impossible_geo_login", {"max_speed_kmh": 10}),
            ("privilege_escalation_after_login", {"escalation_seconds": 5}),
            ("cloud_iam_change_by_new_principal", {"history_seconds": "1d"}),
            ("data_exfil_volume", {"bytes_threshold": 0}),
            ("web_scanner", {"distinct_ports": 5}),
            ("cloud_logging_disabled", {"logging_actions": []}),
            ("cloud_logging_disabled", {"logging_actions": "StopLogging"}),
            ("cloud_logging_disabled", {"logging_actions": [""]}),
<<<<<<< HEAD
            ("cloud_logging_disabled", {"window_seconds": 5}),
=======
            ("cloud_logging_disabled", {"logging_actions": ["Stop Logging"]}),
            ("cloud_logging_disabled", {"logging_actions": ["x" * 129]}),
            ("cloud_logging_disabled", {"window_seconds": 5}),
            ("brute_force_ip", {"ignore_ips": ["10.0.0.0/8"]}),
            ("brute_force_ip", {"ignore_users": [" admin"]}),
            ("brute_force_ip", {"ignore_users": ["ad\x00min"]}),
            ("off_hours_privileged_login", {"privileged_users": ["   "]}),
            ("unsanctioned_cloud_service", {"sanctioned_services": ["..."]}),
            ("unsanctioned_cloud_service", {"sanctioned_services": ["corp drive.example"]}),
            ("unsanctioned_cloud_service", {"sanctioned_services": ["amazonaws.com."]}),
>>>>>>> upstream/main
            ("admin_action_from_new_source", {"min_prior_actions": 0}),
            ("admin_action_from_new_source", {"min_prior_actions": "3"}),
            ("admin_action_from_new_source", {"history_seconds": 30}),
            ("admin_action_from_new_source", {"logging_actions": ["StopLogging"]}),
            ("missing_rule", {}),
        ]
        for rule_id, p in bad:
            with self.subTest(rule=rule_id, params=p):
                with self.assertRaises(rules.RuleConfigError):
                    rules.validate_params(rule_id, p)

<<<<<<< HEAD
=======
    def test_bad_rule_errors_name_the_value(self):
        cases = [
            ("brute_force_ip", {"threshold": "10"},
             "threshold must be an integer between 2 and 10000 (got '10', a str)"),
            ("brute_force_ip", {"threshold": True},
             "threshold must be an integer between 2 and 10000 (got True, a boolean)"),
            ("brute_force_ip", {"threshold": 1},
             "threshold must be an integer between 2 and 10000 (got 1)"),
            ("brute_force_ip", {"nope": 1},
             "unknown parameter(s) for brute_force_ip: nope. "
             "Known parameters: ignore_ips, ignore_users, threshold, window_seconds"),
            ("brute_force_ip", {1: 2, "nope": 3},
             "unknown parameter(s) for brute_force_ip: 'nope', 1. "
             "Known parameters: ignore_ips, ignore_users, threshold, window_seconds"),
            ("brute_force_ip", ["threshold"],
             "params must be an object (got list)"),
            ("cloud_logging_disabled", {"logging_actions": "StopLogging"},
             "logging_actions must be a list with 1-500 entries (got a str)"),
            ("cloud_logging_disabled", {"logging_actions": []},
             "logging_actions must be a list with 1-500 entries (got 0)"),
            ("cloud_logging_disabled", {"logging_actions": [""]},
             "logging_actions entries must be non-empty strings of at most 128 characters "
             "(logging_actions[0] has length 0)"),
            ("cloud_logging_disabled", {"logging_actions": [1]},
             "logging_actions entries must be non-empty strings (logging_actions[0] is int)"),
            ("cloud_logging_disabled", {"logging_actions": ["x" * 129]},
             "logging_actions entries must be non-empty strings of at most 128 characters "
             "(logging_actions[0] has length 129)"),
            ("brute_force_ip", {"ignore_ips": ["10.0.0.0/8"]},
             "ignore_ips entry '10.0.0.0/8' is not an IP address (a prefix is not one address)"),
            ("brute_force_ip", {"ignore_ips": ["not-an-ip"]},
             "ignore_ips entry 'not-an-ip' is not an IP address"),
            ("brute_force_ip", {"ignore_users": [" admin"]},
             "ignore_users entry ' admin' has surrounding whitespace or control characters; "
             "stored events do not keep them, so this entry would match nothing"),
            ("brute_force_ip", {"ignore_users": ["ad\x00min"]},
             "ignore_users entry 'ad\\x00min' has surrounding whitespace or control characters; "
             "stored events do not keep them, so this entry would match nothing"),
            ("off_hours_privileged_login", {"privileged_users": ["   "]},
             "privileged_users entry '   ' has surrounding whitespace or control characters; "
             "stored events do not keep them, so this entry would match nothing"),
            ("off_hours_privileged_login", {"business_start_hour": 18, "business_end_hour": 8},
             "business_start_hour must be before business_end_hour (got 18 and 8)"),
            ("off_hours_privileged_login", {"business_start_hour": 20},
             "business_start_hour must be before business_end_hour (got 20 and 18)"),
            ("unsanctioned_cloud_service", {"sanctioned_services": ["..."]},
             "sanctioned_services entry '...' is only dots and matches no service"),
            ("unsanctioned_cloud_service", {"sanctioned_services": ["corp drive.example"]},
             "sanctioned_services entry 'corp drive.example' must be a single word; a space never matches"),
            ("unsanctioned_cloud_service", {"sanctioned_services": ["amazonaws.com."]},
             "sanctioned_services entry 'amazonaws.com.' has punctuation the service parser strips, "
             "so it would match nothing"),
            ("cloud_logging_disabled", {"logging_actions": ["Stop Logging"]},
             "logging_actions entry 'Stop Logging' must be a single word; a space never matches"),
            ("missing_rule", {}, "unknown rule 'missing_rule'"),
            (None, {}, "unknown rule None"),
        ]
        for rule_id, bad, message in cases:
            with self.subTest(rule=rule_id, params=bad):
                with self.assertRaises(rules.RuleConfigError) as caught:
                    rules.validate_params(rule_id, bad)
                self.assertEqual(str(caught.exception), message)

    def test_a_long_bad_value_stays_a_short_message(self):
        with self.assertRaises(rules.RuleConfigError) as caught:
            rules.validate_params("brute_force_ip", {"threshold": "x" * 500})
        text = str(caught.exception)
        self.assertLess(len(text), 200)
        self.assertIn("threshold must be an integer", text)
        self.assertIn("a str", text)

    def test_entries_that_can_match_still_pass(self):
        merged = rules.validate_params("brute_force_ip", {
            "threshold": 2,
            "ignore_ips": ["2001:DB8::1"],
            "ignore_users": ["érin", "John Doe"],
        })
        self.assertEqual(merged["threshold"], 2)
        self.assertEqual(merged["ignore_ips"], ["2001:DB8::1"])
        self.assertEqual(merged["ignore_users"], ["érin", "John Doe"])
        self.assertEqual(merged["window_seconds"], 300)
        hidden = make([
            fail(0, user="John Doe", ip="198.51.100.9"),
            fail(1, user="John Doe", ip="198.51.100.9"),
            fail(2, user="ada", ip="2001:DB8::1"),
            fail(3, user="ada", ip="2001:db8::1"),
        ])
        self.assertEqual(rules.brute_force_ip(hidden, merged), [])
        seen = rules.brute_force_ip(make([
            fail(0, user="ada", ip="198.51.100.9"),
            fail(1, user="ada", ip="198.51.100.9"),
        ]), merged)
        self.assertEqual([f["group_key"] for f in seen], ["198.51.100.9"])
        logging = rules.validate_params("cloud_logging_disabled", {"logging_actions": ["DeleteFlowLogs"]})
        flow = rules.cloud_logging_disabled(make([trail(0, "DeleteFlowLogs")]), logging)
        self.assertEqual(len(flow), 1)
        assert_logging_title(self, flow[0]["title"], denied=False)
        self.assertEqual(rules.cloud_logging_disabled(make([trail(0, "StopLogging")]), logging), [])
        rules.validate_params("unsanctioned_cloud_service", {"sanctioned_services": [".ÉXAMPLE.com"]})
        rules.validate_params("off_hours_privileged_login", {
            "business_start_hour": 0, "business_end_hour": 24, "privileged_users": ["root"],
        })
        rules.validate_params("cloud_logging_disabled", {"logging_actions": ["StopLogging"]})
        self.assertEqual(rules.validate_params("data_exfil_volume", {"baseline_multiplier": 0})["baseline_multiplier"], 0)

    def test_a_refused_proposal_leaves_rules_and_audit_unchanged(self):
        conn = connect(":memory:")
        self.addCleanup(conn.close)
        init_schema(conn)
        seed_rules(conn)

        def durable():
            rules_rows = [tuple(row) for row in conn.execute(
                "SELECT id, name, description, params, version FROM rules ORDER BY id")]
            history = [tuple(row) for row in conn.execute(
                "SELECT rule_id, version, enabled, params, note FROM rule_history ORDER BY id")]
            changes = conn.execute("SELECT COUNT(*) FROM change_requests").fetchone()[0]
            audit_rows = [tuple(row) for row in conn.execute(
                "SELECT actor, action, target, detail FROM audit_log ORDER BY id")]
            return rules_rows, history, changes, audit_rows

        before = durable()
        with self.assertRaises(ChangeError):
            propose_change(
                conn, "rule_update", "cloud_logging_disabled",
                {"params": {"logging_actions": ["Stop Logging"]}},
                "this value cannot match a stored action",
                "analyst",
            )
        after = durable()
        self.assertEqual(after, before)
        self.assertEqual(after[2], 0)
        actions = [row[1] for row in after[3]]
        self.assertNotIn("change_proposed", actions)
        self.assertFalse(any("refus" in action for action in actions))
        stored = next(row for row in after[0] if row[0] == "cloud_logging_disabled")
        self.assertEqual(stored[0], "cloud_logging_disabled")
        self.assertIn("StopLogging", stored[3])
        self.assertIn("DeleteTrail", stored[3])
        self.assertIn("DeleteFlowLogs", stored[3])

>>>>>>> upstream/main

class EvaluationTests(unittest.TestCase):
    def test_default_rules_on_labeled_scenarios(self):
        defaults = {r["id"]: r["params"] for r in rules.DEFAULT_RULES}
        result = evaluate(defaults)["rules"]
        for rule_id, r in result.items():
            with self.subTest(rule=rule_id):
                self.assertEqual(r["fn"], 0, r)
                self.assertEqual(r["recall"], 1.0)
        # The internal scanner is a deliberate false-positive source for the feedback demo.
        self.assertIn("noisy_scanner", result["brute_force_ip"]["false_positives"])
        # 3.0 look-alike: a branch NAT after a password-expiry day is the spray rule's only noise.
        self.assertEqual(result["password_spray"]["false_positives"], ["password_expiry_nat"])

    def test_allowlisting_scanner_removes_false_positive(self):
        defaults = {r["id"]: r["params"] for r in rules.DEFAULT_RULES}
        tuned = rules.validate_params("brute_force_ip", {"ignore_ips": ["10.0.50.5"]})
        after = evaluate({"brute_force_ip": tuned})["rules"]["brute_force_ip"]
        self.assertEqual(after["fp"], 0)
        self.assertEqual(after["tp"], evaluate(defaults)["rules"]["brute_force_ip"]["tp"])


<<<<<<< HEAD
class OwaspWebRuleTests(unittest.TestCase):
    """The OWASP Top 10 web rules: what nginx logs can and cannot show.

    Five of the ten are observable from an access log; the rest are application-level and are
    deliberately not claimed. These cover the boundaries, and the two distinctions the design leans
    on: failure-versus-401 for credential attacks, and 5xx-versus-error-log for the error rules.
    """

    # --- A07: credential attacks -------------------------------------------------------

    def test_login_abuse_threshold_and_endpoints(self):
        p = params("web_login_abuse")
        self.assertEqual(rules.web_login_abuse(make([coded(i, "/login", 401) for i in range(9)]), p), [])
        found = rules.web_login_abuse(make([coded(i, "/login", 401) for i in range(10)]), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "203.0.113.1")
        self.assertIn("10 failed request(s)", found[0]["explanation"])
        self.assertIn("/login", found[0]["explanation"])

    def test_login_abuse_reads_web_scan_as_well_as_web_request(self):
        """ /wp-login.php is a scanner-shaped path, so the parser types those events web_scan.
        A rule that only read web_request would miss WordPress login attacks entirely."""
        p = params("web_login_abuse")
        only_real_form = make([coded(i, "/login", 401) for i in range(6)])
        self.assertEqual(rules.web_login_abuse(only_real_form, p), [])
        with_wordpress = only_real_form + make(
            [coded(100 + i, "/wp-login.php", 403, event_type="web_scan") for i in range(4)])
        found = rules.web_login_abuse(with_wordpress, p)
        self.assertEqual(len(found), 1)
        self.assertEqual(len(found[0]["event_ids"]), 10)

    def test_successful_logins_are_not_abuse(self):
        p = params("web_login_abuse")
        self.assertEqual(rules.web_login_abuse(
            make([coded(i, "/login", 200, event_type="web_request") for i in range(30)]), p), [])

    def test_failures_away_from_a_login_endpoint_are_not_abuse(self):
        p = params("web_login_abuse")
        self.assertEqual(rules.web_login_abuse(make([coded(i, "/product/7", 404) for i in range(40)]), p), [])

    def test_login_abuse_must_happen_inside_the_window(self):
        p = params("web_login_abuse")
        self.assertEqual(rules.web_login_abuse(
            make([coded(i * 60, "/login", 401) for i in range(10)]), p), [])

    def test_a_known_client_can_be_ignored(self):
        p = params("web_login_abuse", ignore_ips=["203.0.113.1"])
        self.assertEqual(rules.web_login_abuse(make([coded(i, "/login", 401) for i in range(20)]), p), [])

    def test_auth_brute_force_counts_one_endpoint_not_one_client(self):
        """Twelve 401s spread over two endpoints is not ten against one, which is the whole
        difference between this rule and web_login_abuse."""
        p = params("web_auth_brute_force")
        spread = make([coded(i, "/login", 401) for i in range(6)]
                      + [coded(60 + i, "/admin/login", 401) for i in range(6)])
        self.assertEqual(rules.web_auth_brute_force(spread, p), [])
        self.assertEqual(len(rules.web_login_abuse(spread, params("web_login_abuse"))), 1)

    def test_auth_brute_force_threshold_and_that_403_is_not_a_401(self):
        p = params("web_auth_brute_force")
        self.assertEqual(rules.web_auth_brute_force(make([coded(i, "/login", 401) for i in range(9)]), p), [])
        found = rules.web_auth_brute_force(make([coded(i, "/login", 401) for i in range(10)]), p)
        self.assertEqual(len(found), 1)
        self.assertIn("/login", found[0]["title"])
        self.assertEqual(rules.web_auth_brute_force(make([coded(i, "/login", 403) for i in range(30)]), p), [])

    # --- A03: injection ---------------------------------------------------------------

    def test_one_request_is_enough(self):
        p = params("web_injection_attempt")
        found = rules.web_injection_attempt(make([coded(0, "/product?id=1%27%20OR%20%271%27=%271", 500,
                                                        event_type="web_scan")]), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["group_key"], "203.0.113.1")
        self.assertIn("One request is enough", found[0]["explanation"])

    def test_each_payload_family_is_caught(self):
        p = params("web_injection_attempt")
        payloads = [
            "/product?id=1%20UNION%20SELECT%20password%20FROM%20users",
            "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "/download?file=../../etc/passwd",
            "/api/tools?cmd=%3Bcat%20/etc/shadow",
            "/render?name=%7B%7Bconfig%7D%7D",
            "/index.php?page=php://filter/convert.base64-encode/resource=index",
            "/xml?data=%3C!ENTITY%20xxe%20SYSTEM%20'file:///etc/passwd'%3E",
            "/login?user=admin%27--",
        ]
        for i, payload in enumerate(payloads):
            with self.subTest(payload=payload):
                self.assertEqual(len(rules.web_injection_attempt(make([coded(i, payload, 200)]), p)), 1)

    def test_ordinary_requests_are_not_injections(self):
        p = params("web_injection_attempt")
        ordinary = ["/", "/search?q=shoes", "/product/7", "/api/orders?page=2&size=25",
                    "/assets/app.4f2a1b.js", "/blog/2026/10/03/hello-world", "/users/erin/profile"]
        events = make([coded(i, path, 200) for i, path in enumerate(ordinary * 5)])
        self.assertEqual(rules.web_injection_attempt(events, p), [])

    def test_encoded_payloads_are_decoded_before_matching(self):
        p = params("web_injection_attempt")
        for payload in ["/p?q=%27%20OR%20%271%27%3D%271", "/p?f=%2e%2e%2f%2e%2e%2fetc%2fpasswd",
                        "/p?c=%3Bid"]:
            with self.subTest(payload=payload):
                self.assertEqual(len(rules.web_injection_attempt(make([coded(0, payload, 200)]), p)), 1)

    def test_repeated_attempts_become_one_alert_within_the_window(self):
        p = params("web_injection_attempt")
        burst = make([coded(i * 10, "/p?q=%3Bid", 200) for i in range(5)])
        found = rules.web_injection_attempt(burst, p)
        self.assertEqual(len(found), 1)
        self.assertEqual(len(found[0]["event_ids"]), 5)
        spread = make([coded(i * 600, "/p?q=%3Bid", 200) for i in range(5)])
        self.assertEqual(len(rules.web_injection_attempt(spread, p)), 5)

    def test_injection_is_read_from_the_message_when_the_column_is_absent(self):
        """Events stored before http_status existed still have to be judged."""
        p = params("web_injection_attempt")
        legacy = make([web(0, "/p?id=1'%20OR%20'1'='1", event_type="web_scan", status=500)])
        self.assertNotIn("http_status", legacy[0])
        self.assertEqual(len(rules.web_injection_attempt(legacy, p)), 1)

    # --- A05 / A01: sensitive files ---------------------------------------------------

    def test_a_served_secret_is_a_finding_and_a_refusal_is_not(self):
        p = params("web_sensitive_file_served")
        served = make([coded(0, "/.env", 200, event_type="web_scan")])
        found = rules.web_sensitive_file_served(served, p)
        self.assertEqual(len(found), 1)
        self.assertIn("/.env", found[0]["title"])
        for status in (403, 404):
            with self.subTest(status=status):
                self.assertEqual(rules.web_sensitive_file_served(
                    make([coded(0, "/.env", status, event_type="web_scan")]), p), [])

    def test_a_redirect_is_not_a_disclosure(self):
        """nginx sends unknown paths to the login page with a 302; that must not read as a leak."""
        p = params("web_sensitive_file_served")
        self.assertEqual(rules.web_sensitive_file_served(
            make([coded(0, "/.env", 302, event_type="web_scan")]), p), [])

    def test_ordinary_files_are_not_sensitive(self):
        p = params("web_sensitive_file_served")
        ordinary = ["/", "/assets/app.js", "/downloads/release-notes.txt", "/api/orders",
                    "/.well-known/acme-challenge/token"]
        self.assertEqual(rules.web_sensitive_file_served(
            make([coded(i, path, 200) for i, path in enumerate(ordinary)]), p), [])

    def test_sensitive_paths_cover_the_usual_suspects(self):
        p = params("web_sensitive_file_served")
        for path in ["/.env", "/.git/config", "/.aws/credentials", "/wp-config.php", "/backup/db.sql",
                     "/id_rsa", "/config.php", "/uploads/dump.sql", "/index.php.bak"]:
            with self.subTest(path=path):
                self.assertEqual(len(rules.web_sensitive_file_served(make([coded(0, path, 200)]), p)), 1)

    # --- A01 / A06: denials, breakage, and the error log -------------------------------

    def test_access_denied_burst_threshold_and_that_404_does_not_count(self):
        p = params("web_access_denied_burst")
        self.assertEqual(rules.web_access_denied_burst(make([coded(i, f"/admin/{i}", 403)
                                                             for i in range(19)]), p), [])
        found = rules.web_access_denied_burst(make([coded(i, f"/admin/{i}", 403) for i in range(20)]), p)
        self.assertEqual(len(found), 1)
        self.assertIn("20 403 responses", found[0]["explanation"])
        self.assertEqual(rules.web_access_denied_burst(make([coded(i, f"/x{i}", 404)
                                                             for i in range(60)]), p), [])

    def test_server_error_burst_needs_5xx_not_4xx(self):
        p = params("web_server_error_burst")
        self.assertEqual(rules.web_server_error_burst(make([coded(i, "/checkout", 500)
                                                            for i in range(9)]), p), [])
        found = rules.web_server_error_burst(
            make([coded(i, "/checkout", 500 if i % 2 else 503, event_type="web_error")
                  for i in range(10)]), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(rules.web_server_error_burst(make([coded(i, "/checkout", 404)
                                                            for i in range(40)]), p), [])

    def test_error_probe_burst_threshold_and_that_a_request_is_required(self):
        p = params("web_error_probe_burst")
        self.assertEqual(rules.web_error_probe_burst(
            make([error_line(i, f"/dir{i}") for i in range(19)]), p), [])
        found = rules.web_error_probe_burst(make([error_line(i, f"/dir{i}") for i in range(20)]), p)
        self.assertEqual(len(found), 1)
        self.assertEqual(len(found[0]["event_ids"]), 20)
        # A TLS handshake failure names a client but no request, so it is not probing.
        self.assertEqual(rules.web_error_probe_burst(
            make([error_line_without_a_request(i) for i in range(60)]), p), [])

    def test_the_two_error_rules_never_count_the_same_event(self):
        """The split the design rests on: a 5xx from the access log has a status, an error.log line
        never does. Without it, one probe recorded in both logs would be counted twice and whichever
        rule had the lower threshold would fire early."""
        access_five_hundreds = make([coded(i, "/checkout", 500) for i in range(12)])
        error_lines = make([error_line(i, f"/checkout{i}") for i in range(22)])
        self.assertEqual(len(rules.web_server_error_burst(access_five_hundreds,
                                                          params("web_server_error_burst"))), 1)
        self.assertEqual(rules.web_error_probe_burst(access_five_hundreds,
                                                     params("web_error_probe_burst")), [])
        self.assertEqual(rules.web_server_error_burst(error_lines, params("web_server_error_burst")), [])
        self.assertEqual(len(rules.web_error_probe_burst(error_lines,
                                                         params("web_error_probe_burst"))), 1)

    def test_the_web_rules_fall_back_to_the_message_for_the_status(self):
        """Every status rule has to keep working on events stored before the column existed."""
        legacy_denials = make([web(i, f"/admin/{i}", status=403) for i in range(20)])
        self.assertNotIn("http_status", legacy_denials[0])
        self.assertEqual(len(rules.web_access_denied_burst(legacy_denials,
                                                           params("web_access_denied_burst"))), 1)


=======
>>>>>>> upstream/main
if __name__ == "__main__":
    unittest.main()

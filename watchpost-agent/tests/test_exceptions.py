"""Global exceptions: what they silence, and what they must not."""

from exceptions import Exceptions
from tests.test_agent import NGINX, WEB_SHELL, Base, event, run_of


def only(**kinds):
    return {"ips": [], "programs": [], "commands": [], **kinds}


def outbound(event_id, dest, src="192.168.8.178", **more):
    return event(event_id, operation="Outbound Connection", src_ip=src, dest_ip=dest, dest_port=443, **more)


class MatchingTests(Base):
    def test_addresses_networks_and_wildcards(self):
        for pattern, address, listed in (
                ("192.168.8.20", "192.168.8.20", True), ("192.168.8.20", "192.168.8.200", False),
                ("10.0.0.0/8", "10.9.8.7", True), ("10.*", "10.9.8.7", True), ("10.*", "100.9.8.7", False),
                ("192.168.*.5", "192.168.77.5", True), ("192.168.*.5", "192.168.77.55", False),
                ("162.159.*", "162.159.136.234", True), ("fd00::/8", "fd00::1", True),
                ("10.0.0.0/8", "not an address", False)):
            self.assertEqual(Exceptions(only(ips=[pattern])).event({"src_ip": address}), listed, (pattern, address))

    def test_an_internal_source_does_not_except_an_outbound_connection(self):
        internal = Exceptions(only(ips=["192.168.0.0/16"]))
        self.assertFalse(internal.event(outbound(1, "203.0.113.9")))
        self.assertFalse(internal.event({"src_ip": "192.168.8.178", "dest_ip": "8.8.8.8"}))
        self.assertTrue(internal.event(outbound(2, "192.168.8.1")))
        # Inbound from outside to an internal server is not internal activity either.
        self.assertFalse(internal.event({"src_ip": "8.8.8.8", "dest_ip": "192.168.8.178"}))

    def test_programs_and_commands(self):
        run = run_of(1, "/usr/lib/postgresql/18/bin/pg_isready", "pg_isready -U postgres")
        for kind, pattern, listed in (
                ("programs", "pg_isready", True), ("programs", "pg_*", True),
                ("programs", "/usr/lib/postgresql/*/bin/pg_isready", True), ("programs", "/usr/bin/pg_isready", False),
                ("programs", "isready", False), ("commands", "pg_isready -U postgres", True),
                ("commands", "pg_isready *", True), ("commands", "pg_isready", False),
                ("commands", "pg_isready -U p?stgres", False)):
            self.assertEqual(Exceptions(only(**{kind: [pattern]})).event(run), listed, (kind, pattern))

    def test_a_threat_listed_event_is_never_excepted(self):
        self.assertFalse(Exceptions(only(ips=["10.*"])).event({"src_ip": "10.0.0.1", "threat": "ioc"}))


def entry(host="web01", rule="server_egress_new_dest", **conditions):
    return {"host": host, "rule_id": rule, "conditions": conditions}


class WhitelistTests(Base):
    def test_an_entry_applies_to_its_server_rule_and_conditions(self):
        connection = outbound(1, "162.159.136.232", host="web01")
        for listed, expected in (
                (entry(dest_ip="162.159.136.232", dest_port=443), True),
                (entry(dest_ip="162.159.136.0/24"), True), (entry(host="WEB01", dest_port=443), True),
                (entry(host="db01", dest_ip="162.159.136.232"), False),
                (entry(dest_ip="162.159.136.233"), False),
                (entry(dest_ip="162.159.136.232", dest_port=80), False),
                (entry(rule="web_scanner", dest_ip="162.159.136.232"), False), (entry(), False)):
            self.assertEqual(Exceptions(whitelist=[listed]).event(connection), expected, listed)

    def test_a_whitelisted_connection_raises_no_lead(self):
        self.old_host()
        self.watchpost.stored = [run_of(1, "/usr/bin/curl", "curl https://203.0.113.9", seconds_ago=60),
                                 outbound(2, "203.0.113.9", host="web01", seconds_ago=30)]
        self.cycle(whitelist=[entry(dest_ip="203.0.113.9", dest_port=443)])
        self.assertNotIn("exec_then_egress", [d for f in self.watchpost.findings for d in f["detectors"]])

    def test_an_alert_is_skipped_only_under_its_own_rule(self):
        evidence = [event(1, src_ip="192.168.8.177")]
        allowed = Exceptions(whitelist=[entry(rule="web_scanner", src_ip="192.168.8.177")])
        self.assertTrue(allowed.alert(evidence, "web_scanner"))
        self.assertFalse(allowed.alert(evidence, "brute_force"))


class CycleTests(Base):
    def alert(self, evidence):
        stamp = evidence[0]["ts"]
        return {"id": 5, "rule_id": "server_egress_new_dest", "severity": "high", "title": "t", "explanation": "e",
                "event_count": len(evidence), "first_seen": stamp, "last_seen": stamp, "updated_at": stamp,
                "synthetic": 0, "evidence": evidence}

    def test_a_command_exception_silences_a_detector_but_keeps_the_history(self):
        self.watchpost.stored = [NGINX, WEB_SHELL]
        self.cycle(exceptions=only(commands=["sh -c id"]))
        self.assertEqual([self.watchpost.findings, self.model.calls], [[], []])
        self.assertEqual(self.state.first_seen("web01", "exe", "/usr/bin/dash"), 2)

    def test_an_unrelated_exception_changes_nothing(self):
        self.watchpost.stored = [NGINX, WEB_SHELL]
        self.cycle(exceptions=only(ips=["10.*"], commands=["sh -c whoami"]))
        self.assertEqual(len(self.watchpost.findings), 1)

    def test_the_program_of_the_lead_counts_not_its_parent(self):
        self.old_host()
        self.watchpost.stored = [run_of(1, "/usr/bin/curl", "curl https://203.0.113.9", seconds_ago=60),
                                 outbound(2, "203.0.113.9", host="web01", seconds_ago=30)]
        self.cycle(exceptions=only(programs=["curl"]))
        self.assertEqual(self.watchpost.findings, [])

    def test_an_alert_for_a_listed_destination_is_not_investigated(self):
        self.watchpost.stored = [outbound(1, "162.159.136.234")]
        self.watchpost.open_alerts = [self.alert(self.watchpost.stored)]
        self.cycle(exceptions=only(ips=["162.159.*.*"]))
        self.assertEqual([self.watchpost.findings, self.model.calls], [[], []])

    def test_an_alert_with_evidence_outside_the_list_is_investigated(self):
        self.watchpost.stored = [outbound(1, "162.159.136.234"), outbound(2, "203.0.113.9")]
        self.watchpost.open_alerts = [self.alert(self.watchpost.stored)]
        self.cycle(exceptions=only(ips=["162.159.*.*"]))
        self.assertEqual([f["alert_ids"] for f in self.watchpost.findings], [[5]])

"""The incident workbench draws its graph and flow only from the incident's own alerts and evidence."""

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.helpers import app_source

STATIC = Path(__file__).resolve().parent.parent / "static"


def read(name):
    return (STATIC / name).read_text(encoding="utf-8")


def function_body(source, name):
    match = re.search(rf"^(?:async )?function {name}\(.*?^\}}$", source, re.S | re.M)
    if not match:
        raise AssertionError(f"function {name} not found")
    return match.group(0)


def const_body(source, name):
    match = re.search(rf"^const {name} = .*?;(?=[ \t]*(?://[^\n]*)?$)", source, re.S | re.M)
    if not match:
        raise AssertionError(f"const {name} not found")
    return match.group(0)


def alert(alert_id, **extra):
    return {"id": alert_id, "title": f"Alert {alert_id}", "rule_id": "r", "rule_name": f"Rule {alert_id}",
            "first_seen": "2026-12-30T10:11:12.000Z", **extra}


def event(alert_ids, **extra):
    return {"alert_ids": alert_ids, "ts": "2026-12-30T10:11:12.000Z", "event_type": "other", "source": None,
            "host": None, "user": None, "src_ip": None, "dest_ip": None, "message": "", **extra}


class WorkbenchModelTests(unittest.TestCase):
    def setUp(self):
        self.node = shutil.which("node")
        if self.node is None:
            self.skipTest("node is not installed")
        self.app = app_source()

    def run_js(self, expression, value):
        parts = [const_body(self.app, name) for name in
                 ("IW_DRAWN", "fmtTime", "iwClock", "iwCut", "iwPrivateIp", "iwRows")]
        script = "\n".join(parts) + "\n" + function_body(self.app, "iwModel") + f"""
const input = JSON.parse(require("fs").readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify({expression}));
"""
        out = subprocess.run([self.node, "-e", script], input=json.dumps(value),
                             capture_output=True, text=True, encoding="utf-8", check=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def model(self, **incident):
        return self.run_js("iwModel(input)", incident)

    def test_the_center_is_the_host_then_the_source_ip_then_the_account_then_the_title(self):
        entities = {"host": ["web01"], "src_ip": ["203.0.113.5"], "user": ["carol"]}
        self.assertEqual(self.model(entities=entities)["center"], {"label": "web01", "kind": "host"})
        del entities["host"]
        self.assertEqual(self.model(entities=entities)["center"], {"label": "203.0.113.5", "kind": "ip"})
        del entities["src_ip"]
        model = self.model(entities=entities)
        self.assertEqual(model["center"], {"label": "carol", "kind": "user"})
        self.assertEqual(model["actors"], [], "the center is not also drawn as its own actor")
        self.assertEqual(self.model(title="Cloud change")["center"]["label"], "Cloud change")

    def test_a_hosts_own_address_is_merged_when_it_only_appears_as_that_hosts_egress(self):
        model = self.model(
            entities={"host": ["kali"], "src_ip": ["192.168.8.177"], "user": []},
            events=[event([1], host="kali", src_ip="192.168.8.177", dest_ip="83.137.225.123", event_type="fw_allow"),
                    event([1], host="kali", message="pam_unix(cron:session): session closed for user root")])
        self.assertEqual(model["center"], {"label": "kali (192.168.8.177)", "kind": "host"})
        self.assertNotIn("192.168.8.177", [a["label"] for a in model["actors"]])

    def test_an_attackers_address_stays_an_actor(self):
        def center_and_actors(ip, events):
            model = self.model(entities={"host": ["fw01"], "src_ip": [ip]}, events=events)
            return model["center"]["label"], [a["label"] for a in model["actors"]]

        inbound = event([1], host="fw01", src_ip="10.0.1.66", dest_ip="10.0.0.10", event_type="fw_deny")
        self.assertEqual(center_and_actors("10.0.1.66", [inbound]), ("fw01", ["10.0.1.66"]))
        # One outbound record does not make it the host's own while it also attacks the host.
        outbound = event([1], host="fw01", src_ip="10.0.1.66", dest_ip="198.51.100.9", event_type="fw_allow")
        self.assertEqual(center_and_actors("10.0.1.66", [outbound, inbound]), ("fw01", ["10.0.1.66"]))
        login = event([1], host="fw01", src_ip="10.0.1.66", event_type="auth_failure")
        self.assertEqual(center_and_actors("10.0.1.66", [outbound, login]), ("fw01", ["10.0.1.66"]))
        public = event([1], host="fw01", src_ip="203.0.113.5", dest_ip="198.51.100.9", event_type="fw_allow")
        self.assertEqual(center_and_actors("203.0.113.5", [public]), ("fw01", ["203.0.113.5"]))

    def test_actors_come_from_entities_and_fall_back_to_the_messages(self):
        messages = [event([1], message="pam_unix(sshd:session): session opened for user deploy(uid=1001)"),
                    event([1], message="Failed password for root"),
                    event([1], message=None),
                    event([1], message="session closed for user deploy")]
        named = self.model(entities={"host": ["db01"], "user": ["carol"], "src_ip": ["203.0.113.5"]},
                           events=messages)
        self.assertEqual([(a["label"], a["kind"]) for a in named["actors"]],
                         [("carol", "user"), ("203.0.113.5", "ip")])
        found = self.model(entities={"host": ["db01"]}, events=messages)
        self.assertEqual([a["label"] for a in found["actors"]], ["deploy", "root"])
        self.assertEqual(found["actors"][0]["note"], "Account named in an evidence message")

    def test_each_step_takes_its_label_and_indicator_from_its_own_evidence(self):
        model = self.model(
            entities={"host": ["web01"]},
            alerts=[alert(1), alert(2), alert(3), alert(4), alert(5, rule_name=None, rule_id=None, first_seen=None)],
            events=[event([1], user="carol", source="auth", event_type="auth_success"),
                    event([1], dest_ip="198.51.100.9", event_type="fw_allow"),
                    event([2], user="carol", event_type="auth_failure"),
                    event([3], message="sshd[42]: Accepted publickey", event_type="auth_success"),
                    event([4], event_type="file_access")])
        steps = {s["id"]: s for s in model["steps"]}
        self.assertEqual(steps[1]["label"], "auth")
        self.assertEqual(steps[1]["indicator"], {"label": "198.51.100.9", "kind": "net", "type": "fw_allow"})
        self.assertEqual(steps[2]["label"], "Rule 2")
        self.assertEqual(steps[2]["indicator"], {"label": "carol", "kind": "user", "type": "auth_failure"})
        self.assertEqual(steps[3]["indicator"], {"label": "sshd", "kind": "proc", "type": "auth_success"})
        self.assertEqual(steps[4]["indicator"], {"label": "file_access", "kind": "proc", "type": "file_access"})
        self.assertIsNone(steps[5]["indicator"])
        self.assertEqual((steps[5]["label"], steps[5]["time"]), ("alert 5", "—"))
        self.assertEqual(steps[1]["time"], "10:11:12Z")

    def test_drawn_alerts_and_sources_are_capped_and_the_rest_counted(self):
        model = self.model(
            entities={"host": ["web01"], "src_ip": [f"203.0.113.{n}" for n in range(9)]},
            alerts=[alert(n) for n in range(1, 11)], alerts_omitted=5)
        self.assertEqual([s["id"] for s in model["steps"]], [1, 2, 3, 4, 5, 6])
        self.assertEqual(model["more"], 9)
        self.assertEqual(len(model["actors"]), 6)
        self.assertEqual(model["moreActors"], 3)

    def test_an_empty_incident_draws_only_a_center(self):
        self.assertEqual(self.model(), {
            "center": {"label": "incident", "kind": "host"},
            "actors": [], "steps": [], "more": 0, "moreActors": 0})

    def test_rows_are_centred_on_the_height(self):
        self.assertEqual(self.run_js("input.map((a) => iwRows(...a))", [[0, 300, 90], [1, 300, 90], [3, 300, 90]]),
                         [[], [150], [60, 150, 240]])

    def test_long_labels_are_cut_to_the_limit(self):
        self.assertEqual(self.run_js("input.map((t) => iwCut(t, 5))", ["", "abcde", "abcdef"]),
                         ["", "abcde", "abcd…"])

    def test_private_addresses_are_told_from_public_ones(self):
        private = ["10.0.0.1", "127.0.0.1", "192.168.8.177", "172.16.0.1", "172.31.255.1", "169.254.1.1",
                   "fd12::1", "fc00::1", "fe80::1", "::1"]
        public = ["11.0.0.1", "172.15.0.1", "172.32.0.1", "192.169.0.1", "203.0.113.5", "83.137.225.123",
                  "2001:db8::1", "", None]
        self.assertEqual(self.run_js("input.map(iwPrivateIp)", private + public),
                         [True] * len(private) + [False] * len(public))


def raw(event_id, **extra):
    """One event as get_alert sends it."""
    return {"id": event_id, "ts": "2026-12-30T10:11:12.345Z", "event_type": "fw_allow", "source": "ufw",
            "host": "web01", "user": None, "src_ip": "192.168.8.5", "dest_ip": None, "dest_port": None,
            "message": "", "threat": None, **extra}


class AlertModelTests(unittest.TestCase):
    def setUp(self):
        self.node = shutil.which("node")
        if self.node is None:
            self.skipTest("node is not installed")
        self.app = app_source()

    def model(self, evidence, **alert_fields):
        parts = [const_body(self.app, name) for name in
                 ("IW_DRAWN", "fmtTime", "iwClock", "iwPrivateIp")]
        parts += [function_body(self.app, name) for name in ("iwModel", "iwAlertModel")]
        script = "\n".join(parts) + """
process.stdout.write(JSON.stringify(iwAlertModel(JSON.parse(require("fs").readFileSync(0, "utf8")))));
"""
        value = {"title": "New destination", "evidence": evidence, **alert_fields}
        out = subprocess.run([self.node, "-e", script], input=json.dumps(value),
                             capture_output=True, text=True, encoding="utf-8", check=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_events_are_grouped_by_log_source_and_destination(self):
        model = self.model([raw(1, dest_ip="38.17.125.28", dest_port=80),
                            raw(2, dest_ip="38.17.125.28", dest_port=80),
                            raw(3, dest_ip="38.17.125.28", dest_port=443),
                            raw(4, dest_ip="38.17.125.28", dest_port=80, source="auditd"),
                            raw(5, source="auth", user="carol", event_type="auth_failure")])
        self.assertEqual([(s["label"], s["indicator"]["label"], s["indicator"]["kind"], s["ids"]) for s in model["steps"]],
                         [("ufw", "38.17.125.28:80", "net", [1, 2]), ("ufw", "38.17.125.28:443", "net", [3]),
                          ("auditd", "38.17.125.28:80", "net", [4]), ("auth", "carol", "user", [5])])
        self.assertEqual([s["time"] for s in model["steps"][:2]], ["10:11:12Z · 2 events", "10:11:12Z · 1 event"])
        self.assertEqual([e["alert_ids"] for e in model["events"]], [[1], [2], [3], [4], [5]])

    def test_a_destination_is_marked_only_when_it_is_the_listed_end(self):
        evidence = [raw(1, dest_ip="38.17.125.28", dest_port=80, threat="feed: c2"),
                    raw(2, src_ip="203.0.113.9", dest_ip="10.0.0.10", dest_port=22, threat="feed: scanner")]
        matches = [{"address": "38.17.125.28"}, {"address": "203.0.113.9"}]
        model = self.model(evidence, threat_matches=matches)
        self.assertEqual([s["indicator"]["threat"] for s in model["steps"]], ["feed: c2", None])
        # A server not restarted sends no matches, so the event's own tag stands.
        self.assertEqual([s["indicator"]["threat"] for s in self.model(evidence)["steps"]],
                         ["feed: c2", "feed: scanner"])

    def test_nearby_destinations_leave_out_evidence_ones_and_stop_at_three(self):
        def line(event_id, ip, src="192.168.8.5", **extra):
            return {"id": event_id, "src_ip": src, "message": f"[UFW ALLOW] SRC={src} DST={ip} DPT=80",
                    "is_evidence": False, **extra}

        model = self.model([raw(1, dest_ip="38.17.125.28", dest_port=80)], timeline=[
            line(1, "198.51.100.1", is_evidence=True), line(2, "38.17.125.28"),
            line(3, "198.51.100.2"), line(4, "198.51.100.2"),
            line(5, "192.168.8.5", src="203.0.113.9"),  # inbound: the destination is this server
            line(6, "198.51.100.3"), line(7, "198.51.100.4"), line(8, "198.51.100.5")])
        self.assertEqual([(x["label"], x["ids"]) for x in model["extras"]],
                         [("198.51.100.2:80", [3, 4]), ("198.51.100.3:80", [6]), ("198.51.100.4:80", [7])])

    def test_drawn_groups_are_capped_and_the_rest_counted(self):
        model = self.model([raw(n, dest_ip=f"198.51.100.{n}") for n in range(1, 10)])
        self.assertEqual([s["id"] for s in model["steps"]], [1, 2, 3, 4, 5, 6])
        self.assertEqual(model["more"], 3)
        self.assertEqual(len(model["events"]), 9)

    def test_evidence_without_a_destination_still_makes_a_step(self):
        model = self.model([raw(1, source=None, event_type="file_access", src_ip=None)])
        step = model["steps"][0]
        self.assertEqual((step["label"], step["indicator"]["label"], step["indicator"]["kind"]),
                         ("file_access", "file_access", "proc"))
        self.assertEqual(model["extras"], [])

    def test_empty_evidence_draws_only_a_center(self):
        model = self.model([])
        self.assertEqual(model["center"], {"label": "New destination", "kind": "host"})
        self.assertEqual((model["actors"], model["steps"], model["extras"], model["events"], model["more"]),
                         ([], [], [], [], 0))


class WorkbenchSourceTests(unittest.TestCase):
    def test_alert_writes_keep_their_role_gates(self):
        detail = function_body(app_source(), "alertDetail")
        self.assertIn('const noteForm = can("analyst") ?', detail)
        self.assertIn('can("analyst") && a.status !== "resolved"', detail)
        self.assertRegex(detail, r'if \(can\("analyst"\)\) \{\s+if \(a\.status === "open"\) actions\.push')
        self.assertIn('const exception = can("admin") && events.some((e) => e.host)', detail)

    def test_the_dock_appends_the_evidence_views_as_elements(self):
        # el() flattens one level and the evidence pane is [[table, log], note], which printed as "[object ...]".
        self.assertIn("[s.content].flat(2)", function_body(app_source(), "iwDock"))

    def test_the_drawer_redraws_itself_after_a_playbook_step(self):
        app = app_source()
        self.assertIn("function playbookCard(a, refresh = () => alertDetail(a.id))", app)
        card = function_body(app, "playbookCard")
        self.assertIn("await refresh();", card)
        self.assertIn("playbookCard(a, reload)", function_body(app, "incidentDetail"))

    def test_server_data_is_never_parsed_as_markup(self):
        for name in ("app/views/incidents.js", "app/views/playbook.js", "app/views/alerts/detail.js"):
            source = read(name)
            for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
                self.assertNotIn(sink, source, name)

    def test_note_writes_need_an_analyst_and_late_reads_are_dropped(self):
        detail = function_body(app_source(), "incidentDetail")
        self.assertIn('can("analyst") && i.alerts?.length', detail)
        self.assertIn("read !== detailRead || !stillHere() || !root.isConnected", detail)
        self.assertIn("const alertId = target.value;", detail)
        self.assertIn("`Note added to alert #${alertId}.`", detail)


if __name__ == "__main__":
    unittest.main()

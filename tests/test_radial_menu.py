"""The right-click radial menu: which wedge a direction picks, and what each row offers."""

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.helpers import app_source

STATIC = Path(__file__).resolve().parent.parent / "static"

# The console helpers the action lists call, reduced to what decides a label or a greyed wedge.
STUBS = """
const ROLE = { viewer: 0, analyst: 1, admin: 2 };
let role = "admin";
const can = (needed) => ROLE[role] >= ROLE[needed];
const eventMessage = (e) => e.message || "";
const commandText = (args) => args.join(" ");
const labels = (slots) => slots.map((s) => s && s.label);
const off = (slots) => slots.map((s) => s && s.disabled);
"""


class RadialMenuTests(unittest.TestCase):
    def setUp(self):
        self.node = shutil.which("node")
        if self.node is None:
            self.skipTest("node is not installed")
        self.source = (STATIC / "radial.js").read_text(encoding="utf-8")

    def js(self, body):
        script = self.source + STUBS + f"process.stdout.write(JSON.stringify((() => {{ {body} }})()));"
        out = subprocess.run([self.node, "-"], input=script, capture_output=True, text=True,
                             encoding="utf-8", check=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_app_js_can_reach_the_menu_through_the_global_object(self):
        # app.js asks for globalThis.Radial, so a page without radial.js still draws its tables.
        self.assertIn("globalThis.Radial?.attach", app_source())
        self.assertEqual(self.js("return typeof globalThis.Radial?.attach;"), "function")

    def test_the_wheel_runs_clockwise_from_north(self):
        self.assertEqual(self.js("""
            const at = [[0,-100],[75,-75],[100,0],[75,75],[0,100],[-75,75],[-100,0],[-75,-75]];
            return at.map(([x, y]) => Radial.sectorAt(x, y));
        """), [0, 1, 2, 3, 4, 5, 6, 7])

    def test_the_hub_and_outside_the_ring_pick_nothing(self):
        self.assertEqual(self.js("""
            return [0, 39, 41, 170, 171].map((r) => Radial.sectorAt(0, -r));
        """), [-1, -1, 0, 0, -1])

    def test_the_wheel_stays_on_the_mouse_and_is_pushed_inside_at_an_edge(self):
        middle, left, corner, small = self.js("""
            return [Radial.place(500, 400, 1000, 800), Radial.place(5, 400, 1000, 800),
                    Radial.place(998, 798, 1000, 800), Radial.place(10, 10, 300, 600)];
        """)
        self.assertEqual(middle, {"x": 500, "y": 400, "scale": 1})
        self.assertEqual(left, {"x": 178, "y": 400, "scale": 1})
        self.assertEqual(corner, {"x": 822, "y": 622, "scale": 1})
        self.assertLess(small["scale"], 1)
        self.assertAlmostEqual(small["x"], 150)

    def test_an_action_is_told_which_row_it_was_picked_on(self):
        self.assertEqual(self.js("""
            return RadialMenus.event({ id: 7, host: "h", user: "u", src_ip: "10.0.0.1" }, null,
                                     { rule_id: "r" }).context;
        """), {"event": 7, "host": "h", "user": "u", "sourceIp": "10.0.0.1", "ruleId": "r"})

    def test_a_direction_means_the_same_on_a_log_and_an_alert(self):
        log, alert = self.js("""
            return [labels(RadialMenus.event({ id: 1, host: "kali", src_ip: "10.0.0.5", user: "bob" }, null)),
                    labels(RadialMenus.alert({ id: 2, title: "t", status: "open" }))];
        """)
        self.assertEqual(log, ["Add exception", "Event details", "Hunt host", "Hunt source IP", "Hunt user",
                               "Copy message", "Open endpoint", None])
        self.assertEqual(alert, ["Add exception", "Open alert", "Hunt host", "Hunt source IP", "Hunt user",
                                 "Copy title", "Open endpoint", "Investigate"])

    def test_missing_fields_are_greyed_in_place(self):
        greyed = self.js("return off(RadialMenus.event({ id: 1 }, null));")
        self.assertEqual(greyed, ["no host on this log", None, "no host on this log", "no source IP",
                                  "no user on this log", None, "no host on this log", None])

    def test_roles(self):
        analyst, viewer = self.js("""
            const read = () => [off(RadialMenus.event({ id: 1, host: "h" }, null))[0],
                                off(RadialMenus.alert({ id: 2, title: "t", status: "open" }))[7]];
            role = "analyst"; const a = read();
            role = "viewer"; return [a, read()];
        """)
        self.assertEqual(analyst, ["admin only", None])
        self.assertEqual(viewer, ["admin only", "analyst only"])

    def test_the_status_wedge_follows_the_alert(self):
        self.assertEqual(self.js("""
            return ["open", "investigating", "resolved"]
                .map((status) => RadialMenus.alert({ id: 1, title: "t", status })[7].label);
        """), ["Investigate", "Resolve", "Reopen"])

    def test_a_pool_finding_offers_only_what_it_can_still_take(self):
        pending, decided = self.js("""
            const e = { host: "h", rules: [{ id: "r" }] };
            const p = { id: 1, rule_id: "r", title: "t", status: "pending", alert_id: null };
            return [off(RadialMenus.finding(e, p)),
                    off(RadialMenus.finding(e, { ...p, status: "alerted", alert_id: 9 }))];
        """)
        self.assertEqual((pending[0], pending[1], pending[7]), (None, "not raised as an alert", None))
        self.assertEqual((decided[0], decided[1], decided[7]), ("already decided", None, "already decided"))

    def test_a_command_cannot_be_decided_while_learning(self):
        review, learning, approved = self.js("""
            const x = { id: 1, args: ["id"], exe: "/usr/bin/id", status: "pending" };
            const at = (stage, status) => off(RadialMenus.command({ host: "h" }, { stage }, { ...x, status }, null));
            return [at("review", "pending"), at("learning", "pending"), at("review", "approved")];
        """)
        self.assertEqual((review[0], review[7]), (None, None))
        self.assertEqual((learning[0], learning[7]), ("finish learning first", "finish learning first"))
        self.assertEqual((approved[0], approved[7]), ("already excluded", "already decided"))

    def test_the_console_loads_the_menu_before_the_app_and_keeps_to_the_csp(self):
        page = (STATIC / "index.html").read_text(encoding="utf-8")
        self.assertLess(page.index('src="/radial.js"'), page.index('src="/app.js"'))
        self.assertNotIn('"style"', self.source)
        self.assertNotIn("innerHTML", self.source)


if __name__ == "__main__":
    unittest.main()

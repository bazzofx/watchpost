"""The menu's Alerts and Incidents buttons show open counts by severity colour."""

import json
import re
import shutil
import subprocess
import unittest

from tests.helpers import ServerTestCase
from tests.test_strip_skeleton import function_body, read


class NavCountApiTests(ServerTestCase):
    def test_open_counts_by_severity_follow_status(self):
        client = self.client("analyst")
        client.post("/api/demo/simulate", {"scenario": "brute_force", "seed": 7})
        client.post("/api/detection/run", {})
        before = client.get("/api/dashboard")[1]
        counts = before["open_by_severity"]
        self.assertEqual(sum(counts["alerts"].values()),
                         before["alerts_open"] + before["alerts_investigating"])
        open_incidents = client.get("/api/incidents?status=open,investigating")[1]
        self.assertEqual(sum(counts["incidents"].values()), len(open_incidents))
        alert = client.get("/api/alerts?status=open")[1][0]
        client.post(f"/api/alerts/{alert['id']}/status", {"status": "resolved", "disposition": "benign"})
        after = client.get("/api/dashboard")[1]["open_by_severity"]["alerts"]
        self.assertEqual(after.get(alert["severity"], 0), counts["alerts"][alert["severity"]] - 1)


class NavBadgeScriptTests(unittest.TestCase):
    def setUp(self):
        self.node = shutil.which("node")
        if self.node is None:
            self.skipTest("node is not installed")
        dash = read("dashboard.js")
        table = re.search(r"^const NAV_BADGES = \[.*?^\];$", dash, re.S | re.M)
        self.assertIsNotNone(table)
        self.script = "\n".join([
            table.group(0), function_body(dash, "navBadges"),
            'process.stdout.write(JSON.stringify(navBadges(JSON.parse(require("fs").readFileSync(0, "utf8")))));',
        ])

    def badges(self, counts):
        out = subprocess.run([self.node, "-e", self.script], input=json.dumps(counts),
                             capture_output=True, text=True, check=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        return [(b["tone"], b["count"]) for b in json.loads(out.stdout)]

    def test_severities_group_into_three_colours(self):
        self.assertEqual(self.badges({"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}),
                         [("red", 3), ("yellow", 3), ("blue", 9)])

    def test_a_colour_with_nothing_open_has_no_badge(self):
        self.assertEqual(self.badges({"medium": 2}), [("yellow", 2)])
        self.assertEqual(self.badges({}), [])
        self.assertEqual(self.badges(None), [])


if __name__ == "__main__":
    unittest.main()

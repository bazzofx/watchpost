"""The signed-in dashboard map places alert addresses by country (watchpost/alert_map.py)."""

import sqlite3
import unittest
from contextlib import closing

from tests.helpers import ServerTestCase
from tests.test_attackers_omitted import ANCHOR, add_alert, add_event
from watchpost import alert_map, geocountry

US, JAPAN = "8.8.8.8", "133.11.0.1"


class AlertMapTests(ServerTestCase):
    def setUp(self):
        super().setUp()
        alert_map.clear_cache()
        self.viewer = self.client("viewer")

    def evidence(self, *addresses, rule=None):
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            events = []
            for src, dest in addresses:
                event = add_event(conn, ANCHOR, src_ip=src, synthetic=0)
                conn.execute("UPDATE events SET dest_ip = ? WHERE id = ?", (dest, event))
                events.append(event)
            alert = add_alert(conn, "medium", ANCHOR, events)
            if rule:
                conn.execute("UPDATE alerts SET rule_id = ? WHERE id = ?", (rule, alert))
        alert_map.clear_cache()

    def routes(self):
        status, data, _ = self.viewer.get("/api/dashboard")
        self.assertEqual(status, 200, data)
        return data["map"]

    def test_sources_are_inbound_and_lan_to_public_is_outbound(self):
        us, japan = (geocountry.COUNTRIES[geocountry.country(ip)]["name"] for ip in (US, JAPAN))
        self.evidence((US, "10.0.0.10"), (US, None), ("10.0.0.5", JAPAN))
        arcs = self.routes()["arcs"]
        self.assertEqual([(a["city"], a["count"], a["outbound"]) for a in arcs], [(us, 2, False), (japan, 1, True)])

    def test_new_egress_alerts_use_the_destination(self):
        self.evidence((US, JAPAN), rule="server_egress_new_dest")
        arcs = self.routes()["arcs"]
        self.assertEqual([(a["code"], a["outbound"]) for a in arcs], [(geocountry.country(JAPAN), True)])

    def test_private_and_documentation_addresses_are_counted_not_placed(self):
        self.evidence(("10.0.0.5", "10.0.0.10"), ("203.0.113.45", None), ("203.0.113.45", None))
        self.assertEqual(self.routes(), {"arcs": [], "unmapped": 2})

    def test_the_investigation_map_and_attacker_list_name_countries(self):
        name = geocountry.COUNTRIES[geocountry.country(US)]["name"]
        self.evidence((US, "10.0.0.10"), ("10.0.0.5", None))
        investigation = self.viewer.get("/api/dashboard/investigation")[1]
        self.assertEqual([a["city"] for a in investigation["arcs"]], [name])
        countries = sorted(a["country"] for a in self.viewer.get("/api/dashboard")[1]["attackers"])
        self.assertEqual(countries, sorted([name, "private network"]))


if __name__ == "__main__":
    unittest.main()

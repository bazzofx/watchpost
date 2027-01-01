import unittest

from watchpost import attack, attack_links, crs, crs_detect, engine, incidents, rules
from watchpost.db import connect, init_schema


class AttackLinkTests(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")
        self.addCleanup(self.conn.close)
        init_schema(self.conn)
        engine.seed_rules(self.conn)

    def coverage(self):
        result = incidents.coverage(self.conn)
        return result, {t["id"]: t for t in result["techniques"]}

    def test_every_link_names_something_that_exists(self):
        crs_ids = {r.id for r in crs.engine().rules if r.detects and r.status != "unsupported"}
        known = {"crs_rules": crs_ids, "crs_categories": set(crs_detect.CATEGORIES),
                 "rules": {r["id"] for r in rules.DEFAULT_RULES}}
        for technique_id, kind, ids, confidence, _ in attack_links.LINKS:
            with self.subTest(technique=technique_id, kind=kind):
                self.assertIn(technique_id, attack_links.REQUESTED)
                self.assertEqual(set(ids) - known[kind], set())
                self.assertIn(confidence, ("low", "medium", "high"))
        self.assertEqual(set(attack_links.REQUESTED) - set(attack.TECHNIQUES), set())

    def test_crs_links_run_only_when_crs_is_on_and_never_count_as_covered(self):
        off, by_id = self.coverage()
        self.assertEqual(by_id["T1083"]["level"], "gap")
        self.assertEqual(by_id["T1083"]["links"][0]["off_reason"], "OWASP CRS is turned off")
        crs_detect.save_settings(self.conn, "tester", {"enabled": True})
        on, by_id = self.coverage()
        self.assertEqual((by_id["T1083"]["level"], by_id["T1083"]["covered"]), ("mapped", False))
        self.assertIn("930100", by_id["T1083"]["why"])
        self.assertEqual(on["summary"]["covered"], off["summary"]["covered"])
        self.assertEqual(sum(on["summary"]["levels"].values()), on["summary"]["techniques"])
        self.assertEqual(by_id["T1053"]["level"], "gap")

    def test_a_disabled_rule_does_not_run_its_link(self):
        self.assertEqual(self.coverage()[1]["T1499.003"]["level"], "mapped")
        self.conn.execute("UPDATE rules SET enabled = 0, version = version + 1 WHERE id = 'web_flood'")
        self.assertEqual(self.coverage()[1]["T1499.003"]["level"], "gap")

    def test_links_stay_off_the_alert_rules(self):
        crs_detect.save_settings(self.conn, "tester", {"enabled": True})
        _, by_id = self.coverage()
        self.assertEqual(by_id["T1083"]["rules"], [])
        shown = {r["id"]: r for r in crs_detect.overview(self.conn)["rules"]}
        self.assertEqual([t["id"] for t in shown[930100]["related"]], ["T1083"])
        self.assertNotIn("T1083", [t["id"] for t in shown[930100]["techniques"]])


if __name__ == "__main__":
    unittest.main()

"""The noise lab tests each OWASP CRS category once CRS is turned on."""

import unittest

from watchpost import crs_detect, engine, improve, simulate
from watchpost.db import connect, init_schema


class CrsNoiseLabTests(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")
        self.addCleanup(self.conn.close)
        init_schema(self.conn)
        engine.seed_rules(self.conn)

    def test_every_category_has_an_attack_and_a_lookalike(self):
        for category in crs_detect.CATEGORIES:
            rule = crs_detect.rule_id(category)
            with self.subTest(rule=rule):
                self.assertIn(rule, simulate.CRS_SCENARIOS[f"{rule}_attack"]["expected"])
                self.assertEqual(simulate.CRS_SCENARIOS[f"{rule}_lookalike"]["lookalike_of"], rule)

    def test_without_crs_the_lab_lists_none_of_them(self):
        names = {s["name"] for s in improve.noise_lab(self.conn)["scenarios"]}
        self.assertFalse(names & set(simulate.CRS_SCENARIOS))

    def test_with_crs_each_category_catches_its_attack_and_ignores_its_lookalike(self):
        crs_detect.save_settings(self.conn, "test", {"enabled": True})
        rows = {r["rule_id"]: r for r in improve.noise_lab(self.conn)["rules"]}
        for category in crs_detect.CATEGORIES:
            rule = crs_detect.rule_id(category)
            with self.subTest(rule=rule):
                self.assertEqual(rows[rule]["verdict"], "quiet", rows[rule]["summary"])
                self.assertEqual(rows[rule]["detected"], [f"{rule}_attack"])
                self.assertEqual(rows[rule]["lookalikes_tested"], [f"{rule}_lookalike"])


if __name__ == "__main__":
    unittest.main()

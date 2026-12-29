"""Approving a rule_update change applies it and audits who changed the rule and what changed.

The approve control in the Rules & review table posts to /api/changes/<id>/review with decision
"approve"; the server must persist the modified rule and write a rule_changed audit entry naming the
reviewer (the actor) and the fields the approval applied.
"""

import json

from tests.helpers import ServerTestCase


class RuleApproveAuditTests(ServerTestCase):
    def _approve(self, admin, change, **extra):
        body = {"decision": "approve", "evidence_digest": change["evidence_digest"], **extra}
        return admin.post(f"/api/changes/{change['id']}/review", body)

    def test_one_admin_can_propose_and_approve_their_own_change(self):
        # Separation of duties removed: a single admin both proposes and approves, and the rule applies.
        admin = self.client("admin")
        change = admin.post("/api/rules/password_spray/proposals",
                            {"params": {"window_seconds": 301}, "reason": "single-operator tuning"})[1]
        status, reviewed, _ = self._approve(admin, change)
        self.assertEqual((status, reviewed["status"], reviewed["reviewed_by"]), (200, "approved", "admin"))
        after = {r["id"]: r for r in admin.get("/api/rules")[1]}["password_spray"]
        self.assertEqual(after["params"]["window_seconds"], 301)

    def test_approving_a_rule_update_applies_it_and_audits_the_actor_and_change(self):
        analyst, admin = self.client("analyst"), self.client("admin")
        # A tuning change that loses no labeled detection, so no acknowledgement is needed.
        change = analyst.post("/api/rules/password_spray/proposals",
                              {"params": {"window_seconds": 301}, "reason": "widen the spray window slightly"})[1]
        before = {r["id"]: r for r in analyst.get("/api/rules")[1]}["password_spray"]
        self.assertNotEqual(before["params"]["window_seconds"], 301)

        status, reviewed, _ = self._approve(admin, change)
        self.assertEqual((status, reviewed["status"]), (200, "approved"))

        # The rule is actually modified and its version advanced.
        after = {r["id"]: r for r in analyst.get("/api/rules")[1]}["password_spray"]
        self.assertEqual(after["params"]["window_seconds"], 301)
        self.assertEqual(after["version"], before["version"] + 1)

        # An audit entry names the actor (the reviewer) and what changed.
        entries = admin.get("/api/audit")[1]
        rule_changed = [a for a in entries if a["action"] == "rule_changed" and a["target"] == "password_spray"]
        self.assertEqual(len(rule_changed), 1)
        entry = rule_changed[0]
        self.assertEqual(entry["actor"], "admin")
        detail = json.loads(entry["detail"])
        self.assertEqual(detail["change_request"], change["id"])
        self.assertEqual(detail["proposed_by"], "analyst")
        self.assertEqual(detail["changes"]["params"], {"window_seconds": 301})
        self.assertEqual(detail["version"], after["version"])

    def test_enabling_a_rule_through_approval_audits_the_enabled_change(self):
        analyst, admin = self.client("analyst"), self.client("admin")
        # web_scanner ships enabled; disable it so we can audit a re-enable through the approve flow.
        off = analyst.post("/api/rules/web_scanner/proposals",
                           {"enabled": False, "reason": "disable scanner coverage for the test"})[1]
        self.assertEqual(self._approve(admin, off, acknowledge_detection_loss=True)[0], 200)
        on = analyst.post("/api/rules/web_scanner/proposals",
                          {"enabled": True, "reason": "restore scanner coverage"})[1]
        self.assertEqual(self._approve(admin, on)[0], 200)

        entries = admin.get("/api/audit")[1]
        enabled_entry = next(a for a in entries if a["action"] == "rule_changed" and a["target"] == "web_scanner"
                             and json.loads(a["detail"]).get("changes", {}).get("enabled") is True)
        self.assertEqual(enabled_entry["actor"], "admin")
        self.assertEqual(json.loads(enabled_entry["detail"])["proposed_by"], "analyst")


if __name__ == "__main__":
    import unittest
    unittest.main()

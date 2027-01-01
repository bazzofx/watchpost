"""Suggestion normalization: single-address whitelist entries replaced by the subnets that hold them."""

from watchpost import endpoints

from .test_endpoints import EGRESS, KNOWN, Base


class NormalizeExceptionsTests(Base):
    def setUp(self):
        super().setUp()
        self.egress(*KNOWN)
        self.a = self.add("198.51.100.61", days=30)
        self.b = self.add("198.51.100.63")
        self.lone = self.add("203.0.113.9")
        self.ported = self.add("198.51.100.60", dest_port=80)

    def add(self, dest_ip, days=None, **more):
        item = {"rule_id": EGRESS, "conditions": {"dest_ip": dest_ip, **more}}
        return endpoints.add_exceptions(self.conn, "web01", [item], "known and expected", days, "manual", "admin")["created"][0]

    def normalize(self, merges=None, **kw):
        return endpoints.normalize_exceptions(self.conn, "web01", merges, kw.pop("reason", "same provider"), "admin", **kw)

    def active(self):
        return {r["id"]: dict(r) for r in self.conn.execute(
            "SELECT * FROM endpoint_exceptions WHERE revoked_at IS NULL ORDER BY id")}

    def test_preview_suggests_and_changes_nothing(self):
        before = self.active()
        plan = self.normalize(preview=True)
        self.assertEqual(plan["active"], 4)
        [merge] = plan["merges"]   # the entry with a port differs in more than its address
        self.assertEqual(merge["ids"], [self.a, self.b])
        self.assertEqual(merge["conditions"], {"dest_ip": "198.51.100.60/30"})
        self.assertEqual(merge["extra_addresses"], 2)
        self.assertTrue(merge["expiry_differs"])
        self.assertEqual(merge["expires_at"], before[self.a]["expires_at"])
        self.assertEqual(self.active(), before)

    def test_apply_replaces_only_the_approved_entries_and_keeps_the_earliest_expiry(self):
        expires = self.active()[self.a]["expires_at"]
        out = self.normalize([[self.b, self.a]])
        self.assertEqual((out["removed"], len(out["created"])), (2, 1))
        active = self.active()
        self.assertEqual(sorted(active), sorted([self.lone, self.ported, *out["created"]]))
        new = active[out["created"][0]]
        self.assertEqual(new["conditions"], '{"dest_ip": "198.51.100.60/30"}')
        self.assertEqual(new["expires_at"], expires)
        self.assertIn("replaces 198.51.100.61, 198.51.100.63", new["reason"])
        self.assertEqual(self.normalize(preview=True)["merges"], [])

    def test_a_stale_or_invented_suggestion_changes_nothing(self):
        before = self.active()
        for merges in ([[self.a, self.lone]], [[self.a, self.b], [9998, 9999]]):
            with self.assertRaises(endpoints.EndpointError) as caught:
                self.normalize(merges)
            self.assertEqual(caught.exception.status, 409)
        for merges, reason in (([], "same provider"), ([[True]], "same provider"), ([[self.a, self.b]], "no")):
            with self.assertRaises(endpoints.EndpointError):
                self.normalize(merges, reason=reason)
        self.assertEqual(self.active(), before)

    def test_apply_can_keep_the_replaced_entries(self):
        before = self.active()
        out = self.normalize([[self.a, self.b]], remove=False)
        self.assertEqual((out["removed"], len(out["created"])), (0, 1))
        active = self.active()
        self.assertEqual({k: active[k] for k in before}, before)
        self.assertIn("covers 198.51.100.61", active[out["created"][0]]["reason"])
        self.assertEqual(self.normalize(preview=True)["merges"], [])   # the subnet is already listed

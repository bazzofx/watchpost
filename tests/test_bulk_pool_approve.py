"""Learning pool "Approve selected": exceptions for several pool entries at once."""

from watchpost import endpoints

from .test_endpoints import EGRESS, KNOWN, Base

FIELDS = ["dest_ip", "dest_port", "src_ip", "user"]


class BulkPoolApproveTests(Base):
    def setUp(self):
        super().setUp()
        self.egress(*KNOWN)
        endpoints.start_learning(self.conn, "web01", None, "admin")
        self.egress("198.51.100.7")
        self.egress("198.51.100.8")
        self.ids = [r[0] for r in self.conn.execute(
            "SELECT id FROM learning_findings WHERE rule_id = ? AND status = 'pending' ORDER BY id", (EGRESS,))]
        self.assertTrue(self.ids)

    def approve(self, ids, fields=FIELDS, **kw):
        kw.setdefault("reason", "known and expected")
        return endpoints.add_exceptions_from_findings(self.conn, "web01", ids, fields, days=None, actor="admin", **kw)

    def count(self, table, where="1"):
        return self.conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}").fetchone()[0]

    def test_preview_reads_only_and_apply_settles_the_entries(self):
        plan = self.approve(self.ids, preview=True)
        self.assertTrue(plan["exceptions"])
        self.assertEqual(self.count("endpoint_exceptions"), 0)
        out = self.approve(self.ids)
        self.assertEqual((len(out["created"]), out["findings"], out["skipped"]),
                         (len(plan["exceptions"]), len(self.ids), []))
        self.assertEqual(self.count("learning_findings", "status = 'pending'"), 0)

    def test_unknown_entries_are_skipped_and_bad_input_refused(self):
        out = self.approve(self.ids + [9999])
        self.assertEqual([x["finding_id"] for x in out["skipped"]], [9999])
        for ids, fields in (([], FIELDS), ([True], FIELDS), (self.ids, []), (self.ids, ["message"])):
            with self.assertRaises(endpoints.EndpointError):
                self.approve(ids, fields, preview=True)

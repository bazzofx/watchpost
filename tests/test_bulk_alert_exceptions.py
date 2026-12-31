"""Alerts page bulk actions: exceptions for several selected alerts at once."""

from watchpost import endpoints

from .test_endpoints import EGRESS, KNOWN, Base

FIELDS = ["dest_ip", "dest_port", "src_ip", "user"]


class BulkExceptionTests(Base):
    def setUp(self):
        super().setUp()
        for host in ("web01", "db01"):
            self.egress(*KNOWN, host=host)
        self.egress("198.51.100.7")
        self.egress("198.51.100.8", host="db01")
        self.ids = [a["id"] for a in self.alerts(EGRESS)]

    def add(self, ids, fields=FIELDS, **kw):
        kw.setdefault("reason", "known and expected")
        return endpoints.add_exceptions_from_alerts(self.conn, ids, fields, days=None, actor="admin", **kw)

    def exceptions(self):
        return [dict(r) for r in self.conn.execute("SELECT * FROM endpoint_exceptions ORDER BY id")]

    def test_preview_reads_only_and_apply_covers_every_endpoint(self):
        plan = self.add(self.ids, preview=True)
        self.assertEqual([x["host"] for x in plan["exceptions"]], ["web01", "db01"])
        self.assertEqual(self.exceptions(), [])
        out = self.add(self.ids)
        self.assertEqual((len(out["created"]), out["alerts"], out["skipped"]), (2, 2, []))
        self.assertEqual([x["host"] for x in self.exceptions()], ["web01", "db01"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM alert_notes").fetchone()[0], 2)

    def test_existing_ones_and_unknown_alerts_are_skipped(self):
        self.add(self.ids[:1])
        out = self.add(self.ids + [9999])
        self.assertEqual((len(out["created"]), out["existing"]), (1, 1))
        self.assertEqual([x["alert_id"] for x in out["skipped"]], [9999])
        with self.assertRaises(endpoints.EndpointError):
            self.add(self.ids)

    def test_a_true_positive_stops_the_whole_batch_until_confirmed(self):
        self.conn.execute("UPDATE alerts SET status='resolved', disposition='true_positive' WHERE id=?", (self.ids[1],))
        self.conn.commit()
        self.assertEqual(self.add(self.ids, preview=True)["true_positives"], [self.ids[1]])
        with self.assertRaises(endpoints.EndpointError):
            self.add(self.ids)
        self.assertEqual(self.exceptions(), [])   # web01's was not kept either
        self.assertEqual(len(self.add(self.ids, acknowledge=True)["created"]), 2)

    def test_bad_input_is_refused(self):
        for ids, fields in (([], FIELDS), ([True], FIELDS), (self.ids, []), (self.ids, ["message"])):
            with self.assertRaises(endpoints.EndpointError):
                self.add(ids, fields, preview=True)

"""Process Exceptions search: where a command is, and whether it is excluded."""

from watchpost import endpoints, process_learning

from .test_process_learning import PG, Base, audit_event

LINE = f"Process Executed also /lib64/ld-linux-x86-64.so.2 pid=2 ppid=1 exe={PG} cmd={PG} -U postgres key=wp_exec"


class ProcessSearchTests(Base):
    def setUp(self):
        super().setUp()
        self.learn(audit_event(), audit_event())

    def search(self, query):
        return process_learning.search(self.conn, "web01", query)

    def test_a_pasted_line_shows_a_learned_command_that_is_not_excluded(self):
        out = self.search(LINE)
        self.assertEqual((out["excluded"], out["exceptions"]), (False, []))
        self.assertEqual([(p["exe"], p["status"]) for p in out["patterns"]], [(PG, "pending")])
        self.assertTrue(out["stored"]["events"])

    def test_an_approved_command_shows_as_excluded(self):
        self.approve()
        for query in (LINE, "pg_isready"):
            out = self.search(query)
            self.assertEqual([x["state"] for x in out["exceptions"]], ["active"])
        self.assertTrue(self.search(LINE)["excluded"])

    def test_it_says_why_an_exception_does_not_cover_the_newest_run(self):
        self.approve()
        self.send(audit_event(uid=1000))
        out = self.search(LINE)
        self.assertFalse(out["excluded"])
        self.assertIn("uid", out["exceptions"][0]["differs"])

    def test_wildcards_are_text_and_short_queries_are_refused(self):
        self.assertEqual(self.search("%%")["stored"]["events"], 0)
        with self.assertRaises(endpoints.EndpointError):
            self.search("a")

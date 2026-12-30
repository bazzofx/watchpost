"""Event search and hunt: telemetry columns added to result rows, and server-side sorting.

Sorting covers every match, not one page. Names go into SQL, so only the fixed lists are accepted.
"""

import unittest

from watchpost import hunt, queries
from watchpost.db import connect, init_schema

ROWS = [("web01", "low", "b", "id -u"), ("Alpha", "critical", "c", None), (None, "medium", "a", "ls")]


def memory_db():
    conn = connect(":memory:")
    init_schema(conn)
    for n, (host, severity, message, cmdline) in enumerate(ROWS):
        ts = f"2026-10-07T11:{n:02d}:00.000Z"
        conn.execute(
            "INSERT INTO events(ts, ingested_at, source, host, event_type, severity, message, cmdline, synthetic)"
            " VALUES (?,?,'demo',?,'process_start',?,?,?,1)", (ts, ts, host, severity, message, cmdline))
    return conn


class EventColumnTests(unittest.TestCase):
    def setUp(self):
        self.conn = memory_db()
        self.addCleanup(self.conn.close)

    def messages(self, **params):
        return [e["message"] for e in queries.search_events(self.conn, params)["events"]]

    def test_telemetry_is_returned_only_when_asked_for(self):
        self.assertNotIn("cmdline", queries.search_events(self.conn, {})["events"][0])
        for page in (queries.search_events(self.conn, {"columns": "cmdline,pid"}),
                     hunt.run(self.conn, {"q": "", "columns": "cmdline,pid"})):
            self.assertEqual([e["cmdline"] for e in page["events"]], ["ls", None, "id -u"])
            self.assertIn("pid", page["events"][0])

    def test_sorting_orders_every_match_before_paging(self):
        self.assertEqual(self.messages(), ["a", "c", "b"])  # newest first, as before
        self.assertEqual(self.messages(sort="ts", dir="asc"), ["b", "c", "a"])
        self.assertEqual(self.messages(sort="ts", dir="asc", limit="1", offset="2"), ["a"])
        self.assertEqual(self.messages(sort="severity"), ["c", "a", "b"])  # by rank, not by spelling
        # Case is ignored and a missing value stays last in both directions.
        self.assertEqual(self.messages(sort="host", dir="asc"), ["c", "b", "a"])
        self.assertEqual(self.messages(sort="host", dir="desc"), ["b", "c", "a"])
        page = hunt.run(self.conn, {"q": "", "sort": "cmdline", "dir": "asc"})
        self.assertEqual(([e["message"] for e in page["events"]], page["sort"], page["dir"]), (["b", "a", "c"], "cmdline", "asc"))

    def test_names_outside_the_lists_are_refused(self):
        for params in ({"columns": "raw"}, {"columns": "cmdline; DROP TABLE events"}, {"sort": "raw"},
                       {"sort": "ts", "dir": "up"}):
            with self.subTest(params=params), self.assertRaises(queries.QueryError):
                queries.search_events(self.conn, params)


if __name__ == "__main__":
    unittest.main()

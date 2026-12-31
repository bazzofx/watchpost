"""The request fields of web access logs are stored, searchable and filled in for older events."""

import unittest

from watchpost import db, engine, hunt, normalize, queries

LINE = ('192.168.8.177 - - [31/Dec/2026:01:39:05 +0000] "GET /fetch?url=http://169.254.169.254/latest/meta-data/ '
        'HTTP/1.1" 404 162 "-" "curl/8.15.0" CF_IP:- XFF:-')


def parse(line):
    events, rejections = normalize.parse_payload(line, "weblog", "web")
    assert not rejections, rejections
    return events[0]


class WebFieldsTest(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")
        self.addCleanup(self.conn.close)
        db.init_schema(self.conn)

    def store(self, *lines):
        events, _ = normalize.parse_payload("\n".join(lines), "weblog", "web")
        engine.store_batch(self.conn, events, [], "web", "weblog", "test")

    def test_fields_of_a_combined_line(self):
        event = parse(LINE)
        self.assertEqual(
            {f: event[f] for f in normalize.WEB_FIELDS},
            {"method": "GET", "url": "/fetch?url=http://169.254.169.254/latest/meta-data/", "status_code": 404,
             "http_version": "HTTP/1.1", "referer": None, "user_agent": "curl/8.15.0", "cf_ip": None, "xff": None})

    def test_proxy_addresses_come_from_the_end_of_the_line(self):
        event = parse(LINE.replace("CF_IP:- XFF:-", "CF_IP:203.0.113.9 XFF:198.51.100.1, 10.0.0.1"))
        self.assertEqual((event["cf_ip"], event["xff"]), ("203.0.113.9", "198.51.100.1, 10.0.0.1"))
        forged = parse(LINE.replace("curl/8.15.0", "x CF_IP:1.2.3.4").replace(" CF_IP:- XFF:-", ""))
        self.assertEqual((forged["cf_ip"], forged["user_agent"]), (None, "x CF_IP:1.2.3.4"))

    def test_search_group_and_add_columns(self):
        self.store(LINE, LINE.replace('" 404 ', '" 200 '))
        found = hunt.run(self.conn, {"q": "status_code:404 user_agent:curl*", "columns": "status_code,user_agent"})
        self.assertEqual([(e["status_code"], e["user_agent"]) for e in found["events"]], [(404, "curl/8.15.0")])
        grouped = hunt.run(self.conn, {"q": "| stats count by status_code"})
        self.assertEqual(sorted(r[0] for r in grouped["rows"]), [200, 404])
        page = queries.page_events(self.conn, [], [], {"columns": "url,xff", "sort": "status_code", "dir": "asc"})
        self.assertIn("url", page["events"][0])

    def test_older_events_are_filled_once_from_their_raw_line(self):
        self.store(LINE)
        syslog_frame = "<190>Dec 31 01:39:05 web1 nginx: " + LINE
        self.conn.execute("UPDATE events SET status_code = NULL, user_agent = NULL")
        self.conn.execute("INSERT INTO events(ts, ingested_at, source, event_type, severity, raw)"
                          " SELECT ts, ingested_at, source, event_type, severity, ? FROM events", (syslog_frame,))
        self.conn.execute("DELETE FROM meta WHERE key = 'web_fields_filled'")
        db.init_schema(self.conn)
        rows = self.conn.execute("SELECT status_code, user_agent FROM events").fetchall()
        self.assertEqual([tuple(r) for r in rows], [(404, "curl/8.15.0")] * 2)


if __name__ == "__main__":
    unittest.main()

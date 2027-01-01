"""Admin > System > Clear logs runs scripts/clear_logs.py against the server's own database."""

import unittest
from pathlib import Path

from tests.helpers import ServerTestCase


class ClearLogsApiTest(ServerTestCase):
    def _count(self, table):
        conn = self.app.conn()
        try:
            return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        finally:
            conn.close()

    def test_admin_clears_logs_and_keeps_a_backup(self):
        admin = self.client("admin")
        self.assertEqual(admin.request("POST", "/api/demo/load", {})[0], 200)
        events, users = self._count("events"), self._count("users")
        self.assertGreater(events, 0)
        # A CRS match goes with its event (a database trigger), so the script has to count it as a log.
        conn = self.app.conn()
        conn.execute("INSERT INTO crs_matches SELECT MIN(id), 'sqli', 5, '942100', '4', 'web', '203.0.113.5',"
                     " '2027-01-01T00:00' FROM events")
        conn.execute("INSERT INTO crs_counts VALUES (942100, 'web', '203.0.113.5', '2027-01-01T00:00', 1)")
        conn.commit()
        conn.close()

        status, body = admin.request("POST", "/api/logs/clear", {})[:2]

        self.assertEqual(status, 200, body)
        self.assertTrue(body["summary"][0].startswith("Backup: "), body)
        self.assertTrue(Path(body["summary"][0].removeprefix("Backup: ")).is_file())
        self.assertEqual((self._count("events"), self._count("alerts")), (0, 0))
        self.assertEqual((self._count("crs_matches"), self._count("crs_counts")), (0, 0))
        self.assertEqual(self._count("users"), users)

    def test_analyst_may_not_clear(self):
        self.assertEqual(self.client("analyst").request("POST", "/api/logs/clear", {})[0], 403)


if __name__ == "__main__":
    unittest.main()

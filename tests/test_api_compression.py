"""Large API answers are gzipped, and the Noise Lab result is computed before a page asks for it."""

import gzip
import json
import threading
import unittest
import urllib.request
from unittest import mock

from tests.helpers import ServerTestCase
from watchpost import improve
from watchpost.warmer import NoiseLabWarmer


class ApiCompressionTest(ServerTestCase):
    def _get(self, path, encoding=None):
        headers = {"Accept-Encoding": encoding} if encoding else {}
        request = urllib.request.Request(self.base + path, headers=headers)
        with self.admin.opener.open(request) as response:
            return response.read(), response.headers

    def setUp(self):
        super().setUp()
        self.admin = self.client("admin")

    def test_large_answer_is_gzipped_when_accepted(self):
        plain, plain_headers = self._get("/api/rules")
        body, headers = self._get("/api/rules", "gzip")
        self.assertIsNone(plain_headers["Content-Encoding"])
        self.assertEqual(headers["Content-Encoding"], "gzip")
        self.assertEqual(headers["Vary"], "Accept-Encoding")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(int(headers["Content-Length"]), len(body))
        self.assertLess(len(body), len(plain))
        self.assertEqual(json.loads(gzip.decompress(body)), json.loads(plain))

    def test_small_answer_stays_plain(self):
        body, headers = self._get("/api/auth/me", "gzip")
        self.assertIsNone(headers["Content-Encoding"])
        self.assertLess(len(body), 1024)
        self.assertIn(b"csrf", body)


class NoiseLabWarmerTest(unittest.TestCase):
    def test_fills_the_cache_and_closes_its_connection(self):
        called = threading.Event()
        conn = mock.Mock()
        with mock.patch.object(improve, "cached_noise_lab", side_effect=lambda c: called.set()) as compute:
            warmer = NoiseLabWarmer(lambda: conn, interval=60).start()
            self.assertTrue(called.wait(5))
            warmer.stop()
            warmer._thread.join(5)
        compute.assert_called_with(conn)
        conn.close.assert_called()

    def test_keeps_running_after_a_failure(self):
        second = threading.Event()
        calls = []

        def compute(_conn):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("boom")
            second.set()

        with mock.patch.object(improve, "cached_noise_lab", side_effect=compute):
            warmer = NoiseLabWarmer(mock.Mock, interval=0.01).start()
            self.assertTrue(second.wait(5))
            warmer.stop()
            warmer._thread.join(5)


if __name__ == "__main__":
    unittest.main()

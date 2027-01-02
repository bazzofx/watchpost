"""Tests for the dashboard/metrics aggregate TTL cache (watchpost/aggcache.py).

Covers the cache primitive's hit/miss/expiry/clear semantics, that the /api/metrics and
/api/dashboard handlers serve repeat calls from cache, and that storing events clears it
(so freshly ingested events appear promptly).
"""

import unittest
from unittest import mock

from tests.helpers import ServerTestCase
from watchpost import aggcache, queries
from watchpost.aggcache import TTLProxy


class TTLProxyTest(unittest.TestCase):
    def setUp(self):
        aggcache.store.clear()

    def test_returns_cached_value_within_ttl(self):
        proxy = TTLProxy(ttl=60)
        calls = {"n": 0}

        def compute():
            calls["n"] += 1
            return ["payload"]

        self.assertEqual(proxy.get("k", compute), ["payload"])
        self.assertEqual(proxy.get("k", compute), ["payload"])
        self.assertEqual(calls["n"], 1, "compute must run once while the key is fresh")

    def test_recomputes_after_expiry(self):
        # A zero TTL never caches: get forces a rebuild every time.
        proxy = TTLProxy(ttl=0)
        calls = {"n": 0}

        def compute():
            calls["n"] += 1
            return object()

        proxy.get("k", compute)
        proxy.get("k", compute)
        self.assertEqual(calls["n"], 2)

    def test_clear_drops_entries(self):
        proxy = TTLProxy(ttl=60)
        calls = {"n": 0}

        def compute():
            calls["n"] += 1
            return 1

        proxy.get("k", compute)
        proxy.clear()
        proxy.get("k", compute)
        self.assertEqual(calls["n"], 2)

    def test_distinct_keys_do_not_collide(self):
        proxy = TTLProxy(ttl=60)
        self.assertEqual(proxy.get(("a",), lambda: "A"), "A")
        self.assertEqual(proxy.get(("b",), lambda: "B"), "B")


class MetricsDashboardCacheTest(ServerTestCase):
    """The /api/metrics and /api/dashboard routes must serve repeat calls from the cache and
    recompute after events are ingested."""

    def setUp(self):
        super().setUp()
        aggcache.store.clear()

    def test_metrics_serves_repeat_calls_from_cache(self):
        client = self.client("analyst")
        # Seed a little data so metrics returns non-empty.
        client.post("/api/ingest", {"source": "cachetest", "synthetic": True,
                                    "events": [_event(i) for i in range(20)]})
        aggcache.store.clear()
        with mock.patch.object(queries, "metrics", wraps=queries.metrics) as spy:
            status, first, _ = client.get("/api/metrics")
            self.assertEqual(status, 200)
            status, second, _ = client.get("/api/metrics")
            self.assertEqual(status, 200)
            self.assertEqual(first, second, "two quick calls return the same cached payload")
            # The first call (after clear + metrics test data) computes; the immediate second hits cache.
            self.assertLessEqual(spy.call_count, 1)

    def test_dashboard_serves_repeat_calls_from_cache(self):
        client = self.client("analyst")
        client.post("/api/ingest", {"source": "cachetest", "synthetic": True,
                                    "events": [_event(i) for i in range(20)]})
        aggcache.store.clear()
        with mock.patch.object(queries, "dashboard", wraps=queries.dashboard) as spy:
            status, first, _ = client.get("/api/dashboard")
            self.assertEqual(status, 200)
            status, second, _ = client.get("/api/dashboard")
            self.assertEqual(status, 200)
            self.assertEqual(first, second)
            self.assertLessEqual(spy.call_count, 1)

    def test_ingest_clears_metrics_cache(self):
        client = self.client("analyst")
        client.post("/api/ingest", {"source": "cachetest", "synthetic": True,
                                    "events": [_event(i) for i in range(10)]})
        aggcache.store.clear()
        # First GET computes and caches.
        with mock.patch.object(queries, "metrics", wraps=queries.metrics) as spy:
            client.get("/api/metrics")
            self.assertEqual(spy.call_count, 1)
            # A quick second GET is served from cache (no recompute).
            client.get("/api/metrics")
            self.assertEqual(spy.call_count, 1)
        # Ingest more events -> cache is cleared -> next GET recomputes.
        client.post("/api/ingest", {"source": "cachetest", "synthetic": True,
                                    "events": [_event(i + 50) for i in range(5)]})
        self.assertEqual(len(aggcache.store), 0, "storing events clears the aggregate cache")
        with mock.patch.object(queries, "metrics", wraps=queries.metrics) as spy2:
            client.get("/api/metrics")
            self.assertEqual(spy2.call_count, 1, "after ingest the aggregate is recomputed")

    def test_a_resolved_alert_leaves_the_open_count_at_once(self):
        client = self.client("analyst")
        client.post("/api/demo/simulate", {"scenario": "brute_force", "seed": 7})
        client.post("/api/detection/run", {})
        before = client.get("/api/dashboard")[1]
        self.assertGreater(before["alerts_open"], 0)
        alert = client.get("/api/alerts?status=open")[1][0]
        status, _, _ = client.post(f"/api/alerts/{alert['id']}/status",
                                   {"status": "resolved", "disposition": "benign"})
        self.assertEqual(status, 200)
        after = client.get("/api/dashboard")[1]
        self.assertEqual(after["alerts_open"], before["alerts_open"] - 1)


def _event(i):
    return {"source": "cachetest", "host": "h1", "event_type": "auth_failure",
            "user": "alice", "src_ip": "10.0.0.1", "message": f"fail {i}"}


if __name__ == "__main__":
    unittest.main()

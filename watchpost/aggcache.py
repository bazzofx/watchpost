"""A small, thread-safe TTL cache for the expensive aggregate reads.

The dashboard and metrics handlers scan whole tables (COUNT, GROUP BY, histograms). They are
called on every refresh and recompute the same result. This cache serves a recent result for a
few seconds per key, collapsing those repeated scans to ~0.

Blindly reusing one shared cache for every response would be unsafe because a masked viewer sees
pseudonyms — but masking is applied at the HTTP response layer AFTER the handler returns the raw
aggregate (see server.Handler._handle). So we cache the raw aggregate keyed by (db_path, hours);
masking still runs downstream on the cached dict.

Invalidation: engine.store_batch calls clear_all() after committing, so freshly ingested events are
never hidden behind a stale board. A short TTL bounds any remaining staleness.

This is one process-wide cache (like watchpost/public.py's pulse cache): keys include the database
path, so independent databases never collide. Tests that instantiate fresh App objects exercise the
same cache; TTL expiry keeps results from going stale.
"""

import threading
import time

TTL_SECONDS = 5.0


class TTLProxy:
    """A shared cache object for one database process.

    Stores {key: (expires_at_monotonic, value)}. get(key, compute) computes on miss or expiry and
    stores the result; clear() drops everything.
    """

    def __init__(self, ttl=TTL_SECONDS):
        self._ttl = float(ttl)
        self._cache = {}
        self._lock = threading.Lock()

    def get(self, key, compute):
        now = time.monotonic()
        with self._lock:
            hit = self._cache.get(key)
            if hit and now < hit[0]:
                return hit[1]
        # Compute outside the lock so a slow rebuild never blocks other readers.
        value = compute()
        with self._lock:
            self._cache[key] = (time.monotonic() + self._ttl, value)
        return value

    def clear(self):
        with self._lock:
            self._cache.clear()

    def __len__(self):
        with self._lock:
            return len(self._cache)


# The single process-wide store used by every App. Keys embed the db path, so separate
# databases share the cache without colliding.
store = TTLProxy()


def clear_all():
    """Drop every cached aggregate (called after events are stored)."""
    store.clear()

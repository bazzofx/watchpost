"""Keep the Noise Lab result computed ahead of the first page that needs it.

/api/attack/coverage reads improve.cached_noise_lab(), which takes seconds to fill and slows every
other request while it runs. This thread fills it at startup, and again within INTERVAL_SECONDS of
whatever changes it: a rule, a tuning exception, the paranoia level or the demo day.
"""

import threading

from . import improve
from .diagnostics import log

INTERVAL_SECONDS = 5.0


class NoiseLabWarmer:
    def __init__(self, connect, interval=INTERVAL_SECONDS):
        self._connect = connect
        self._interval = interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="noise-lab-warmer", daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()

    def _run(self):
        failed = None  # the last failure logged, so a lasting one is not logged every few seconds
        while not self._stop.is_set():
            try:
                conn = self._connect()
                try:
                    improve.cached_noise_lab(conn)
                finally:
                    conn.close()
                failed = None
            except Exception as exc:  # the request that needs the result still computes it and reports errors
                if repr(exc) != failed:
                    failed = repr(exc)
                    log.warning("Noise Lab warm-up failed: %s", failed)
            self._stop.wait(self._interval)

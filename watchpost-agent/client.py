"""The Watchpost API, and nothing else: no database access."""

import json
import urllib.error
import urllib.request


class WatchpostError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None   # the token is never sent anywhere but the configured URL


class Watchpost:
    def __init__(self, base_url, token, timeout=60):
        self.base, self.token, self.timeout = base_url, token, timeout
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def _request(self, path, body=None):
        headers = {"Authorization": f"Bearer {self.token}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base + path, data=data, headers=headers,
                                         method="GET" if body is None else "POST")
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                return json.loads(response.read() or b"null")
        except urllib.error.HTTPError as exc:
            with exc:
                try:
                    detail = json.loads(exc.read()).get("error", "")
                except (ValueError, AttributeError, OSError):
                    detail = ""
            raise WatchpostError(f"Watchpost answered {exc.code} on {path.split('?')[0]}: {detail}", exc.code)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise WatchpostError(f"Watchpost is not reachable: {exc}")

    def config(self, stopping=False):
        """`stopping` tells Watchpost this is the last request before the agent exits."""
        return self._request("/api/agent/config" + ("?stopping=1" if stopping else ""))

    def events(self, after_id, limit=2000, synthetic=False):
        return self._request(f"/api/agent/events?after_id={after_id}&limit={limit}&synthetic={int(synthetic)}")

    def alerts(self, severities):
        return self._request(f"/api/alerts?status=open,investigating&severity={','.join(severities)}")

    def alert(self, alert_id):
        return self._request(f"/api/alerts/{int(alert_id)}")

    def alerted(self, event_ids):
        return self._request("/api/agent/alerted", {"event_ids": event_ids})

    def post_observations(self, notes):
        return self._request("/api/agent/observations", {"observations": notes})

    def post_finding(self, finding):
        return self._request("/api/agent/findings", finding)

    def post_unanalysable(self, fingerprint):
        return self._request("/api/agent/findings/unanalysable", {"fingerprint": fingerprint})

    def post_queue(self, queue):
        return self._request("/api/agent/queue", queue)

    def post_run(self, run):
        return self._request("/api/agent/runs", run)

"""HTTP API and static UI server (standard library only)."""

import gzip
import hmac
import ipaddress
import json
import queue
import mimetypes
import re
import sqlite3
import subprocess
import sys
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, unquote_plus, urlparse

from . import (__version__, agent_api, agent_chat, agent_memory, agent_notes, agent_remarks, briefing, aggcache, aggregation, agent_bundle, agent_process, crs_detect, alert_map, assets, attack, auth, case_record, dashboard_views, ecs, endpoint_removal, endpoints, engine, entities, geo, graph, host_health, hunt, improve, incidents,
               live_feed, masking, playback, playbooks, portability, process_ai, process_learning, public, queries, report, retention, search_rules, sigma, simulate, sources, static_assets, storyline, stream, theme,
               threat_intel, trained_pool, triage)
from . import backtest as backtest_mod
from . import rules as rules_mod
from . import runtime_rules
from .ratelimit import TokenBucketLimiter
from .config import Config
from .warmer import NoiseLabWarmer
from .db import audit, connect, init_schema, now_iso, row_to_dict, utcnow, verify_chain
from .diagnostics import configure_logging, log, record_error
from .health import STATIC_DIR, HealthSnapshot, run_health_checks
from .normalize import EventError, parse_payload, validate_source

SESSION_COOKIE = "wp_session"
# The request line is decoded as iso-8859-1, so this count is the query's wire bytes.
# A longer string is refused before parse_qs. Field limits (a hunt query is 500 characters) still apply under it.
MAX_QUERY_BYTES = 8192
# Health details returns this many error_log rows, newest by id. The rest are recent_errors_omitted.
RECENT_ERRORS_LIMIT = 20
# Health details returns this many detection runs, newest by id. The rest are recent_detection_runs_omitted.
RECENT_RUNS_LIMIT = 10
# These stay bare arrays. The rows past the cap are X-Watchpost-Omitted.
AUDIT_LIMIT = 200
# Ingest batches, newest by created_at, then id. The same timestamp keeps the higher id.
BATCH_LIMIT = 50
# Change requests, newest by id. A status filter counts only that status.
CHANGES_LIMIT = 100
# Approved tuning exceptions, newest by id. `active` stays on each row.
SUPPRESSIONS_LIMIT = 100
# Approved rule-wide windows, newest by id. Each row keeps upcoming, active, expired, or ended.
WINDOWS_LIMIT = 100
# Evaluation history, newest by id.
EVALUATIONS_LIMIT = 20
# One rule's versions, newest by version. An unknown rule is an empty array.
RULE_HISTORY_LIMIT = 50
# The rules list, first by id. A Sigma rule on that page still includes its YAML.
# The rest of the catalog is X-Watchpost-Omitted.
RULES_LIMIT = 500
OMITTED_HEADER = "X-Watchpost-Omitted"


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def query_params(raw):
    """One value per query key. A repeated key is a 400 that names it.

    A query longer than MAX_QUERY_BYTES is 414 before parse_qs. The hunt
    check (500 characters) runs only after this returns.

    parse_qs keeps every value, and taking the first would hide the rest
    (severity=low&severity=critical would filter as low).
    """
    if len(raw) > MAX_QUERY_BYTES:
        raise ApiError(414, f"query string exceeds {MAX_QUERY_BYTES} bytes")
    pairs = parse_qs(raw)
    for key, values in pairs.items():
        if len(values) > 1:
            raise ApiError(400, f"repeated query key '{key}'")
    params = {key: values[0] for key, values in pairs.items()}
    # parse_qs drops a blank value, so `synthetic=` never arrived and event
    # search treated the filter as absent. Keep that one empty value. Two
    # blanks are a repeated key. Scan the raw pieces so a query with no
    # synthetic key still calls parse_qs once.
    if "synthetic" not in params:
        blank = _blank_synthetic(raw)
        if blank is not None:
            params["synthetic"] = blank
    return params


def _blank_synthetic(raw):
    """`""` when a `synthetic` key was present and blank, else None.

    Two blanks raise the same repeated-key 400 as two copies of any other
    value. A non-blank value is already in the parsed params, so this is
    only called when parse_qs dropped every copy.
    """
    found = False
    for piece in raw.split("&"):
        name, sep, value = piece.partition("=")
        if unquote_plus(name) != "synthetic":
            continue
        if (unquote_plus(value) if sep else "") != "":
            continue
        if found:
            raise ApiError(400, "repeated query key 'synthetic'")
        found = True
    return "" if found else None


class Download:
    """A non-JSON response body sent as a file attachment.

    With `render`, the body is render(data) and is built in the response path, which masks `data` first for
    a masked viewer (a PDF cannot be masked as text). See Handler._download_body.
    """

    def __init__(self, body, content_type, filename, data=None, render=None):
        self.body, self.content_type, self.filename = body, content_type, filename
        self.data, self.render = data, render


GZIP_MIN_BYTES = 1024


class App:
    def __init__(self, config: Config):
        self.config = config
        self.retention_policy = None  # set below from the runtime settings after schema init
        self.threat_feeds = threat_intel.feeds_from_config(config)    # presets and URLs to fetch; refuses plain http
        conn = connect(config.db_path, config.audit_key)
        try:
            init_schema(conn)
            engine.seed_rules(conn)
            improve.seed_settings(conn)
            retention.seed_settings(conn, config)  # tolerant default hot=3d (or the env-configured value)
            self.retention_policy = retention.reload_policy(config, conn)
            self.credentials_file = auth.bootstrap_users(conn, config, Path(config.db_path).parent)
            masking.key(conn)  # create the per-database pseudonym key now, not on a viewer's GET
            playbooks.configure(conn, config)  # refuses to start on a webhook URL it would not deliver to
        finally:
            conn.close()
        self.login_limiter = self.request_limiter = self.backtest_limiter = self.change_backtest_limiter = None
        if config.rate_limit_enabled:
            self.login_limiter = TokenBucketLimiter(config.login_rate_burst, config.login_rate_per_minute)
            self.request_limiter = TokenBucketLimiter(config.rate_burst, config.rate_per_minute)
            # Per account: each backtest replays up to backtest.MAX_EVENTS stored events twice. Previews are the
            # cheap thing to repeat and get the tight bucket; rule proposals and approvals get their own.
            self.backtest_limiter = TokenBucketLimiter(BACKTEST_BURST, BACKTEST_PER_MINUTE)
            self.change_backtest_limiter = TokenBucketLimiter(CHANGE_BACKTEST_BURST, BACKTEST_PER_MINUTE)
        # The password-free demo door gets its own per-IP bucket sized like the login one (10 a minute by
        # default), and it stays on even when the general rate limits are off.
        self.demo_limiter = (TokenBucketLimiter(config.login_rate_burst, config.login_rate_per_minute)
                             if config.public_demo else None)
        self.health_snapshot = HealthSnapshot(self.conn, config.db_path)
        self.storyline = storyline.Runner(self.conn)
        self.agent = agent_process.AgentProcess(config.port, config.host)
        # Process-wide TTL cache for the expensive dashboard/metrics aggregates (aggcache.py).
        self.agg_cache = aggcache.store

    def conn(self):
        return connect(self.config.db_path, self.config.audit_key)


# --- Routing ---------------------------------------------------------------------------

ROUTES = []


def route(method, pattern, role="viewer", csrf=True):
    """role: minimum role, 'public' for no auth, or 'ingest' to also accept API tokens.

    `viewer` accounts are read-only: whatever a route declares, a viewer may only send GETs
    (plus logout). See Handler._authorize.
    """
    def decorator(fn):
        ROUTES.append((method, re.compile(f"^{pattern}$"), fn, role, csrf))
        return fn
    return decorator


def body_json(req):
    try:
        data = json.loads(req.body or b"{}")
    except (ValueError, RecursionError):
        raise ApiError(400, "request body must be valid JSON")
    if not isinstance(data, dict):
        raise ApiError(400, "request body must be a JSON object")
    return data


@route("POST", "/api/auth/login", role="public", csrf=False)
def login(req):
    data = body_json(req)
    result = auth.login(req.conn, data.get("username", ""), data.get("password", ""),
                        req.app.config.session_ttl_seconds)
    if isinstance(result, auth.MfaChallenge):
        # Not a session: a short-lived, single-use token for POST /api/auth/mfa.
        return {"mfa_required": True, "mfa_token": result.mfa_token,
                "expires_in": auth.MFA_TOKEN_TTL_SECONDS}
    token, csrf, user = result
    req.set_cookie = token
    return _masked_flag(req.conn, user, {"user": user, "csrf_token": csrf})


@route("POST", "/api/auth/mfa", role="public", csrf=False)
def login_mfa(req):
    data = body_json(req)
    token, csrf, user = auth.complete_mfa(req.conn, data.get("mfa_token"), data.get("code"),
                                          req.app.config.session_ttl_seconds)
    req.set_cookie = token
    return _masked_flag(req.conn, user, {"user": user, "csrf_token": csrf})


@route("GET", "/api/auth/demo", role="public")
def demo_availability(req):
    return {"available": req.app.config.public_demo and auth.demo_viewer(req.conn) is not None}


@route("POST", "/api/auth/demo", role="public", csrf=False)
def login_demo(req):
    """Enter the public live demo as the read-only viewer, without a password. Off unless SIEM_PUBLIC_DEMO=1."""
    if not req.app.config.public_demo:
        raise ApiError(404, "not found")
    # An empty HTML form can carry no body. Browser demo entry still needs
    # the JSON media type, which a foreign origin cannot send without preflight.
    if ("Origin" in req.headers or "Sec-Fetch-Site" in req.headers) and not _one_json_content_type(req.headers):
        raise ApiError(415, "Content-Type must be application/json")
    allowed, retry_after = req.app.demo_limiter.allow(req._client_ip())
    if not allowed:
        raise ApiError(429, f"too many demo sessions; retry in {retry_after} s")
    req.cookie_max_age = min(req.cookie_max_age, auth.DEMO_SESSION_MAX_SECONDS)
    token, csrf, user = auth.demo_session(req.conn, req.cookie_max_age)
    req.set_cookie = token
    return _masked_flag(req.conn, user, {"user": user, "csrf_token": csrf, "demo_session": True})


@route("GET", "/api/public/pulse", role="public")
def public_pulse(req):
    """Aggregates for the signed-out live landing: counts, synthetic cities, rule ids. Off unless SIEM_PUBLIC_DEMO=1."""
    if not req.app.config.public_demo:
        raise ApiError(404, "not found")
    return public.pulse(req.conn, req.app.config, req.app.storyline.snapshot().get("running", False))


def _masked_flag(conn, user, payload):
    """Tell a viewer that masking is on (the UI shows a "Masked view" pill). Other responses are unchanged."""
    if user.get("role") == "viewer" and masking.enabled(conn):
        payload["masked"] = True
    return payload


@route("POST", "/api/auth/logout")
def logout(req):
    auth.logout(req.conn, req.session_token)
    req.set_cookie = ""
    return {"ok": True}


@route("GET", "/api/auth/me")
def me(req):
    payload = {"user": {"username": req.user["username"], "role": req.user["role"]}}
    if req.user.get("public_demo"):
        payload["demo_session"] = True
    if "csrf" in req.user:
        payload["csrf_token"] = req.user["csrf"]
    return _masked_flag(req.conn, req.user, payload)


# Account security belongs to authenticated operators, including password-signed-in viewers.

def _require_personal_account(req):
    if req.user.get("public_demo"):
        raise ApiError(403, "account security is unavailable in the public demo")


@route("GET", "/api/auth/mfa/status")
def mfa_status(req):
    _require_personal_account(req)
    return auth.mfa_status(req.conn, req.user["username"])


@route("POST", "/api/auth/mfa/enroll", role="analyst")
def mfa_enroll(req):
    return auth.mfa_enroll(req.conn, req.user["username"])


@route("POST", "/api/auth/mfa/confirm", role="analyst")
def mfa_confirm(req):
    return auth.mfa_confirm(req.conn, req.user["username"], body_json(req).get("code"))


@route("POST", "/api/auth/mfa/disable", role="analyst")
def mfa_disable(req):
    return auth.mfa_disable(req.conn, req.user["username"], body_json(req).get("code"))


@route("GET", "/api/auth/sessions")
def my_sessions(req):
    _require_personal_account(req)
    rows, omitted = auth.list_sessions(
        req.conn, req.user["username"], req.user.get("sid"))
    _set_omitted(req, omitted)
    return rows


@route("POST", r"/api/auth/sessions/([0-9a-f]{16})/revoke", role="analyst")
def my_session_revoke(req, sid):
    return auth.revoke_session(req.conn, sid, req.user["username"], owner=req.user["username"])


@route("POST", "/api/auth/password")
def my_password(req):
    _require_personal_account(req)
    data = body_json(req)
    current_password = data.get("current_password")
    new_password = data.get("new_password")
    if not isinstance(current_password, str) or not isinstance(new_password, str):
        raise ApiError(400, "current_password and new_password are required")
    return auth.change_password(req.conn, req.user["username"], current_password, new_password,
                                keep_token=req.session_token)


@route("GET", "/api/health", role="public")
def health_summary(req):
    report = req.app.health_snapshot.report()
    req.status = 503 if report["status"] == "failing" else 200
    # Public view: statuses only, no internal details.
    return {"status": report["status"], "version": __version__, "checked_at": report["checked_at"],
            "checks": {c["name"]: c["status"] for c in report["checks"]}}


def _newest(conn, count_sql, rows_sql, limit):
    """The newest `limit` rows, and how many the cap left out (0 when the table fits)."""
    total = conn.execute(count_sql).fetchone()[0]
    rows = [dict(r) for r in conn.execute(rows_sql, (limit,))]
    return rows, total - len(rows)


def _set_omitted(req, omitted):
    """A bare-array response cannot grow a field. The count rides in this header."""
    req.extra_headers[OMITTED_HEADER] = str(omitted)


@route("GET", "/api/health/details")
def health_details(req):
    if req.user["role"] == "viewer":
        report = req.app.health_snapshot.report()
    else:
        report = run_health_checks(req.app.conn, req.app.config.db_path)
    errors, errors_omitted = _newest(
        req.conn, "SELECT COUNT(*) FROM error_log",
        "SELECT created_at, component, message, guidance FROM error_log ORDER BY id DESC LIMIT ?",
        RECENT_ERRORS_LIMIT)
    runs, runs_omitted = _newest(
        req.conn, "SELECT COUNT(*) FROM detection_runs",
        "SELECT * FROM detection_runs ORDER BY id DESC LIMIT ?",
        RECENT_RUNS_LIMIT)
    report["recent_errors"] = errors
    report["recent_errors_omitted"] = errors_omitted
    report["recent_detection_runs"] = runs
    report["recent_detection_runs_omitted"] = runs_omitted
    return report


# Log source health ------------------------------------------------------------------------
# Not a check in /api/health: that endpoint reports Watchpost's own health, and a silent upstream source is
# not a fault of this service. It is a detection (log_source_silent) and this inventory.

@route("GET", "/api/sources/health")
def sources_health(req):
    return sources.inventory(req.conn)


@route("POST", "/api/sources/maintenance", role="admin")
def maintenance_propose(req):
    """Propose a maintenance window; it excuses silence only once an admin approves it."""
    data = body_json(req)
    req.status = 201
    return improve.propose_change(req.conn, "maintenance_add", data.get("source"),
                                  {k: data[k] for k in ("host", "start", "end") if k in data},
                                  data.get("reason"), req.user["username"])


@route("POST", r"/api/sources/maintenance/(\d+)/end", role="admin")
def maintenance_end(req, window_id):
    """End a window early: silence counts again from now. Stricter detection, so no review is needed."""
    return sources.end_window(req.conn, int(window_id), req.user["username"])


# Endpoints: the machines that send logs, their learning stage and learned exceptions (endpoints.py) ----

@route("GET", "/api/endpoints")
def endpoint_list(req):
    """Every endpoint, or with ?host= one endpoint with its latest logs, learning pool and suggestions."""
    host = req.query.get("host")
    return endpoints.overview(req.conn) if host is None else endpoints.detail(req.conn, host)


@route("GET", "/api/playback")
def playback_window(req):
    """The real events of a time window, for all endpoints or one (?host=). Reads only."""
    return playback.window(req.conn, req.query)


@route("POST", "/api/endpoints/remove", role="admin")
def endpoint_remove(req):
    """Delete an endpoint's events and what was built on them. It returns when it sends again."""
    return endpoint_removal.remove_endpoint(req.conn, body_json(req).get("host"), req.user["username"])


@route("POST", "/api/endpoints/silence-mute", role="admin")
def endpoint_silence_mute(req):
    """Turn "Log source went silent" alerts off or on for one endpoint."""
    data = body_json(req)
    return endpoints.set_silence_mute(req.conn, data.get("host"), data.get("muted"), req.user["username"])


@route("POST", "/api/endpoints/egress-mute", role="admin")
def endpoint_egress_mute(req):
    """Pause "Server reached a new external destination" alerts for one endpoint, or turn them back on."""
    data = body_json(req)
    return endpoints.set_egress_mute(req.conn, data.get("host"), data.get("muted"), req.user["username"])


@route("POST", "/api/endpoints/learning", role="admin")
def endpoint_learning_start(req):
    data = body_json(req)
    result = endpoints.start_learning(req.conn, data.get("host"), data.get("days"), req.user["username"],
                                      data.get("category", "findings"))
    req.status = 201
    return result


@route("POST", r"/api/endpoints/learning/(\d+)/finish", role="admin")
def endpoint_learning_finish(req, learning_id):
    return endpoints.finish_learning(req.conn, int(learning_id), req.user["username"])


@route("POST", r"/api/endpoints/learning/(\d+)/ready", role="admin")
def endpoint_ready(req, learning_id):
    return endpoints.mark_ready(req.conn, int(learning_id), req.user["username"])


@route("POST", r"/api/endpoints/pool/(\d+)/alert", role="analyst")
def endpoint_pool_alert(req, finding_id):
    """Raise one learning pool entry as a real alert."""
    return engine.raise_learned(req.conn, int(finding_id), req.user["username"])


@route("POST", "/api/endpoints/pool/remove", role="admin")
def endpoint_pool_remove(req):
    data = body_json(req)
    return endpoints.remove_findings(req.conn, data.get("host"), data.get("finding_ids"), req.user["username"])


@route("POST", "/api/endpoints/pool/approve", role="admin")
def endpoint_pool_approve(req):
    """Exceptions for several pool entries at once. With preview true, only says what would be added."""
    data = body_json(req)
    preview = data.get("preview") is True
    result = endpoints.add_exceptions_from_findings(
        req.conn, data.get("host"), data.get("finding_ids"), data.get("fields"), data.get("reason"), data.get("days"),
        req.user["username"], data.get("acknowledge_true_positive") is True, preview)
    if not preview:
        req.status = 201
    return result


@route("POST", "/api/endpoints/exceptions", role="admin")
def endpoint_exceptions_add(req):
    data = body_json(req)
    result = endpoints.add_exceptions(req.conn, data.get("host"), data.get("exceptions"), data.get("reason"),
                                      data.get("days"), data.get("origin", "manual"), req.user["username"],
                                      data.get("acknowledge_true_positive") is True)
    req.status = 201
    return result


@route("POST", "/api/endpoints/exceptions/normalize", role="admin")
def endpoint_exceptions_normalize(req):
    """Suggest subnets for single-address exceptions (preview true), or apply the approved ones."""
    data = body_json(req)
    preview = data.get("preview") is True
    result = endpoints.normalize_exceptions(req.conn, data.get("host"), data.get("merges"), data.get("reason"),
                                            req.user["username"], data.get("acknowledge_true_positive") is True, preview,
                                            data.get("remove_replaced") is not False)
    if not preview:
        req.status = 201
    return result


@route("POST", r"/api/endpoints/exceptions/(\d+)/revoke", role="admin")
def endpoint_exception_revoke(req, exception_id):
    return endpoints.revoke_exception(req.conn, int(exception_id), req.user["username"])


# Process behaviour learning and pre-ingestion suppression (process_learning.py) -------------------------

@route("GET", "/api/endpoints/process")
def process_detail(req):
    return process_learning.detail(req.conn, req.query.get("host"))


@route("GET", "/api/endpoints/process/search")
def process_search(req):
    return process_learning.search(req.conn, req.query.get("host"), req.query.get("q"))


@route("POST", "/api/endpoints/process/approve", role="admin")
def process_approve(req):
    data = body_json(req)
    result = process_learning.approve(req.conn, data.get("host"), data.get("pattern_ids"), data.get("reason"),
                                      data.get("days"), req.user["username"],
                                      data.get("acknowledge_interpreter") is True)
    req.status = 201
    return result


@route("POST", "/api/endpoints/process/analyze", role="admin")
def process_analyze(req):
    """The local model's advice on excluding the ticked commands. Changes nothing."""
    data = body_json(req)
    return process_ai.analyze(req.conn, data.get("host"), data.get("pattern_ids"))


@route("POST", "/api/endpoints/process/reject", role="admin")
def process_reject(req):
    data = body_json(req)
    return process_learning.reject(req.conn, data.get("host"), data.get("pattern_ids"), req.user["username"])


@route("POST", "/api/endpoints/process/remove", role="admin")
def process_remove(req):
    data = body_json(req)
    return process_learning.remove(req.conn, data.get("host"), req.user["username"], data.get("pattern_ids"),
                                   data.get("group_ids"), data.get("everything") is True)


@route("POST", "/api/endpoints/process/exceptions", role="admin")
def process_exception_add(req):
    data = body_json(req)
    # Every server only when asked for by name: a missing host is a mistake, not a global exception.
    everywhere = data.get("scope") == "global"
    if not everywhere and not data.get("host"):
        raise ApiError(400, "name a host, or set scope to global")
    result = process_learning.add_exception(
        req.conn, None if everywhere else data.get("host"), data.get("conditions"), data.get("reason"),
        data.get("days"), req.user["username"], data.get("acknowledge_interpreter") is True)
    req.status = 201
    return result


@route("POST", r"/api/endpoints/process/exceptions/(\d+)/(disable|enable|revoke)", role="admin")
def process_exception_change(req, exception_id, action):
    return process_learning.change_exception(req.conn, int(exception_id), action, req.user["username"])


@route("POST", "/api/detection/run", role="analyst")
def detection_run(req):
    result = engine.run_detection(req.conn, trigger=f"full:{req.user['username']}")
    audit(req.conn, req.user["username"], "detection_run", None, result)
    return result


# Ingestion ---------------------------------------------------------------------------

# ASCII letters only, the same fold as COLLATE NOCASE. Not str.lower().
_ASCII_FOLD = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
# random.Random treats a bool as 0 or 1 and will hash a multi-megabyte int. A seed is a 64-bit integer.
_SEED_MIN = -2**63
_SEED_MAX = 2**63 - 1


def _seed(value):
    if isinstance(value, bool) or not isinstance(value, int) or not _SEED_MIN <= value <= _SEED_MAX:
        raise ApiError(400, "seed must be an integer")
    return value


def _decimal_param(value, minimum, maximum, message):
    if value.isdecimal():
        try:
            number = int(value)
        except ValueError:  # The interpreter limits the length of decimal conversions.
            pass
        else:
            if minimum <= number <= maximum:
                return number
    raise ApiError(400, message)


def _one_json_content_type(headers):
    """Exactly one Content-Type whose media type is application/json.

    Parameters such as charset are allowed. A substring match is not: text/plain
    with a parameter that contains the letters json would pass the ingest gate.
    """
    values = headers.get_all("Content-Type")
    if not values or len(values) != 1:
        return False
    media = values[0].split(";", 1)[0].strip().translate(_ASCII_FOLD)
    return media == "application/json"


def _synthetic_flag(value):
    """One present synthetic flag: the hunt set, folded on ASCII letters.

    JSON true/false and the integers 0 and 1 are those words. Any other
    present value is 400. The caller treats an absent flag as not synthetic.
    """
    if isinstance(value, str):
        folded = value.translate(_ASCII_FOLD)
    elif isinstance(value, int) and value in (0, 1):
        # bool is an int, so True is 1. str(True) is "True", then the ASCII fold.
        folded = str(value).translate(_ASCII_FOLD)
    else:
        folded = None
    if folded not in hunt.FLAGS:
        raise ApiError(400, "synthetic must be 0, 1, true or false")
    return bool(hunt.FLAGS[folded])


def _ingest(req, text, fmt, source, synthetic, year=None):
    try:
        source = validate_source(source)
        events, rejections = parse_payload(text, fmt, source, year=year,
                                           max_events=req.app.config.max_batch_events)
    except EventError as exc:
        raise ApiError(400, str(exc))
    if synthetic:
        for event in events:
            if not event["source"].startswith("demo:"):
                event["source"] = "demo:" + event["source"][:59]
    try:
        result = engine.ingest(req.conn, events, rejections, source, fmt, req.user["username"], synthetic)
    except Exception as exc:
        record_error(req.conn, "ingestion", exc,
                     guidance="The batch was not stored. Check storage health, then resubmit the batch.")
        raise ApiError(500, "ingestion failed; the batch was not stored (see Health for details)")
    req.status = 207 if result["rejected"] and result["accepted"] else (422 if not result["accepted"] else 201)
    return result


@route("POST", "/api/ingest", role="ingest", csrf=True)
def ingest_json(req):
    """Body: one event, an array, or {"source", "synthetic", "events"}.

    synthetic, when present, is 0, 1, true, or false (ASCII case).
    """
    try:
        data = json.loads(req.body or b"null")
    except (ValueError, RecursionError):
        raise ApiError(400, "request body must be valid JSON")
    source, synthetic = "api", False
    if isinstance(data, dict) and "events" in data:
        source = data.get("source") or source
        if "synthetic" in data:
            synthetic = _synthetic_flag(data["synthetic"])
        data = data["events"]
    return _ingest(req, json.dumps(data), "json", source, synthetic)


@route("POST", "/api/ingest/upload", role="ingest", csrf=True)
def ingest_upload(req):
    """Raw file body. Query: format, source, synthetic=0|1|true|false, year=YYYY."""
    try:
        text = req.body.decode("utf-8")
    except UnicodeDecodeError:
        raise ApiError(400, "upload must be UTF-8 text")
    if not text.strip():
        raise ApiError(400, "upload is empty")
    year = req.query.get("year")
    if year is not None:
        year = _decimal_param(year, 2000, 2100, "year must be between 2000 and 2100")
    return _ingest(req, text, req.query.get("format", "auto"), req.query.get("source", "upload"),
                   _upload_synthetic(req), year)


def _upload_synthetic(req):
    """The upload query flag. A blank `synthetic=` is present, not absent.

    parse_qs drops a blank value, so that key never reaches req.query.
    """
    if "synthetic" in req.query:
        return _synthetic_flag(req.query["synthetic"])
    values = parse_qs(urlparse(req.path).query, keep_blank_values=True).get("synthetic")
    if not values:
        return False
    if len(values) > 1:
        raise ApiError(400, "repeated query key 'synthetic'")
    return _synthetic_flag(values[0])


@route("GET", "/api/ingest/batches")
def batches(req):
    total = req.conn.execute("SELECT COUNT(*) FROM ingest_batches").fetchone()[0]
    rows = req.conn.execute(
        "SELECT * FROM ingest_batches ORDER BY created_at DESC, id DESC LIMIT ?", (BATCH_LIMIT,))
    shown = [row_to_dict(r, ["errors"]) for r in rows]
    _set_omitted(req, total - len(shown))
    return shown


@route("POST", "/api/demo/load", role="admin")
def demo_load(req):
    data = body_json(req)
    existing = req.conn.execute("SELECT COUNT(*) FROM events WHERE synthetic = 1").fetchone()[0]
    if existing and not data.get("force"):
        raise ApiError(409, f"{existing} synthetic events already loaded; send force=true to add another copy")
    seed = _seed(data.get("seed", 7))
    results = {}
    demo_assets = assets.seed_demo_assets(req.conn, req.user["username"])
    for name, events in simulate.build(seed=seed).items():
        normalized, rejections = parse_payload(json.dumps(events), "json", f"demo:{name}")
        results[name] = engine.ingest(req.conn, normalized, rejections, f"demo:{name}", "json",
                                      req.user["username"], synthetic=True)
    audit(req.conn, req.user["username"], "demo_loaded", None, {"seed": seed, "assets_created": demo_assets})
    return {name: {k: r[k] for k in ("accepted", "rejected", "detection")} for name, r in results.items()}


@route("GET", "/api/demo/scenarios", role="viewer")
def demo_scenarios(req):
    return [{"name": n, "malicious": s["malicious"], "description": s["description"],
             "expected_rules": list(s["expected"])} for n, s in simulate.SCENARIOS.items()]


@route("POST", "/api/demo/simulate", role="analyst")
def demo_simulate(req):
    """Replay one labeled attack scenario into the local store (synthetic, loopback only by design)."""
    data = body_json(req)
    name, seed = data.get("scenario"), data.get("seed", 7)
    if not any(name in known for known in (simulate.SCENARIOS, simulate.CRS_SCENARIOS, simulate.RUNTIME_SCENARIOS)):
        raise ApiError(400, f"scenario must be one of {', '.join(simulate.SCENARIOS)}")
    seed = _seed(seed)
    events = simulate.build([name], seed=seed)[name]
    fmt, text = "json", None
    if name in simulate.RUNTIME_SCENARIOS:   # collector records: the JSON format has no process fields
        fmt, text = simulate.wire(name, events)
    normalized, rejections = parse_payload(text or json.dumps(events), fmt, f"demo:{name}")
    req.status = 201
    return engine.ingest(req.conn, normalized, rejections, f"demo:{name}", fmt,
                         req.user["username"], synthetic=True)


@route("POST", "/api/storyline/start", role="admin")
def storyline_start(req):
    """Replay the scripted six-stage synthetic intrusion over wall-clock time (one run at a time)."""
    data = body_json(req)
    speed, seed = data.get("speed", 1.0), data.get("seed", 7)
    if not isinstance(speed, (int, float)) or isinstance(speed, bool) or not (0.1 <= speed <= 10000):
        raise ApiError(400, "speed must be a number between 0.1 and 10000")
    seed = _seed(seed)
    if not req.app.storyline.start(speed=speed, seed=seed, started_by=req.user["username"]):
        raise ApiError(409, "a storyline is already running; stop it first")
    audit(req.conn, req.user["username"], "storyline_started", None, {"speed": speed, "seed": seed})
    req.status = 202
    return req.app.storyline.snapshot()


@route("POST", "/api/storyline/stop", role="admin")
def storyline_stop(req):
    req.app.storyline.stop()
    return req.app.storyline.snapshot()


@route("GET", "/api/storyline/status")
def storyline_status(req):
    status = req.app.storyline.snapshot()
    status["stages"] = [{"name": n, "starts_at": t, "description": d} for n, t, d in storyline.STAGES]
    status["synthetic"] = True
    return status


# Events and alerts ---------------------------------------------------------------------

@route("GET", "/api/behaviours")
def behaviour_list(req):
    """Summaries of repetitive activity, or with ?alert_id= those behind one alert's evidence (aggregation.py)."""
    wanted = req.query.get("alert_id")
    if wanted is not None and not (wanted.isascii() and wanted.isdigit() and len(wanted) < 19):
        raise ApiError(400, "alert_id must be a number")
    return aggregation.list_records(req.conn, None if wanted is None else int(wanted))


@route("GET", "/api/events")
def events(req):
    return queries.search_events(req.conn, req.query)


def _resolved_ips(req):
    masker = getattr(req, "masker", None)
    return masker.resolved_ips if masker is not None else ()


@route("GET", "/api/hunt")
def hunt_run(req):
    return hunt.run(req.conn, req.query, resolved_ips=_resolved_ips(req))


@route("GET", "/api/hunt/saved")
def hunt_saved(req):
    rows, omitted = hunt.list_saved(req.conn)
    _set_omitted(req, omitted)
    return rows


@route("POST", "/api/hunt/saved", role="analyst")
def hunt_save(req):
    req.status = 201
    return hunt.save_search(req.conn, body_json(req), req.user["username"])


@route("POST", r"/api/hunt/saved/(\d+)/delete", role="analyst")
def hunt_delete(req, search_id):
    return hunt.delete_saved(req.conn, int(search_id), req.user["username"], auth.has_role(req.user, "admin"))


PROMOTE_MAX_BODY = 64 * 1024  # the definition plus its labeled sample


@route("POST", r"/api/hunt/saved/(\d+)/promote", role="analyst")
def hunt_promote(req, search_id):
    """Promote a saved search to a threshold detection rule. Applies nothing by itself.

    Body: {group_by, threshold, window_minutes, severity, techniques (optional), name (optional, defaults to the
    saved search's name), sample (optional), reason (optional)}. The saved search's query is copied into the
    request, so later edits or deletion of the saved search do not change it. ?dry_run=1 compiles it and
    previews its findings on stored events; otherwise it becomes a `search_add` change request, and approval
    adds the rule disabled. Either way it spends one backtest from the rule-proposal bucket.
    """
    if len(req.body) > PROMOTE_MAX_BODY:
        raise ApiError(413, f"a promotion is at most {PROMOTE_MAX_BODY} bytes")
    data = body_json(req)
    if not set(data) <= search_rules.DEFINITION_KEYS | {"sample", "reason"}:
        raise ApiError(400, "a promotion is {group_by, threshold, window_minutes, severity, techniques (optional), "
                            "name (optional), sample (optional), reason (optional)}")
    saved = req.conn.execute("SELECT id, name, query FROM saved_searches WHERE id = ?", (int(search_id),)).fetchone()
    if saved is None:
        raise ApiError(404, "saved search not found")
    dry_run = req.query.get("dry_run") == "1"
    _backtest_quota(req, req.app.change_backtest_limiter)  # the preview, and the proposal's evidence, backtest
    definition = {k: data[k] for k in search_rules.DEFINITION_KEYS if k in data}
    try:
        compiled = search_rules.compile_rule(saved["name"], saved["query"], definition)
        sample = search_rules.validate_sample(data["sample"]) if data.get("sample") is not None else None
    except search_rules.SearchRuleError as exc:
        if not dry_run:
            raise ApiError(400, f"refused: {exc}")
        return {"dry_run": True, "ok": False, "refused": str(exc)}
    if dry_run:
        exists = req.conn.execute("SELECT 1 FROM rules WHERE id = ?", (compiled["rule_id"],)).fetchone()
        return {"dry_run": True, "ok": not exists,
                "refused": f"rule {compiled['rule_id']!r} already exists" if exists else None,
                "compiled": {k: compiled[k] for k in ("rule_id", "title", "severity", "techniques", "conditions",
                                                      "query", "params")},
                "sample": search_rules.sample_result(compiled["params"], sample),
                "backtest": search_rules.preview(req.conn, compiled["params"])}
    payload = {"saved_search_id": saved["id"], "query": compiled["query"],
               "definition": {**definition, "name": compiled["title"]},
               **({"sample": sample} if sample is not None else {})}
    req.status = 201
    return improve.propose_change(req.conn, "search_add", compiled["rule_id"], payload,
                                  data.get("reason") or f"promote saved search {saved['name']}"[:2000],
                                  req.user["username"])


@route("GET", r"/api/events/(\d+)")
def event_detail(req, event_id):
    return queries.get_event(req.conn, int(event_id))


@route("GET", r"/api/events/(\d+)/ecs")
def event_ecs(req, event_id):
    """The event as an ECS-shaped document (ecs.py). A field mapping for export, not how events are stored."""
    event = queries.get_event(req.conn, int(event_id))
    event.pop("alerts")
    return ecs.to_ecs(event)


@route("GET", "/api/alerts")
def alerts(req):
    now = utcnow()
    rows, omitted = queries.list_alerts(req.conn, req.query)
    _set_omitted(req, omitted)
    return [{**a, "sla_breach": triage.pending_breaches(a, now)} for a in rows]


@route("GET", "/api/alerts/summary")
def alert_summary(req):
    return queries.alert_summary(req.conn, req.query)


@route("GET", r"/api/alerts/(\d+)")
def alert_detail(req, alert_id):
    return queries.get_alert(req.conn, int(alert_id))


@route("POST", "/api/alerts/exceptions", role="admin")
def alert_bulk_exceptions(req):
    """Endpoint exceptions for several alerts at once. With preview true, only says what would be added."""
    data = body_json(req)
    preview = data.get("preview") is True
    result = endpoints.add_exceptions_from_alerts(
        req.conn, data.get("alert_ids"), data.get("fields"), data.get("reason"), data.get("days"),
        req.user["username"], data.get("acknowledge_true_positive") is True, preview)
    if not preview:
        req.status = 201
    return result


@route("POST", r"/api/alerts/(\d+)/notes", role="analyst")
def alert_note(req, alert_id):
    req.status = 201
    return queries.add_note(req.conn, int(alert_id), req.user["username"], body_json(req).get("body"))


@route("POST", r"/api/alerts/(\d+)/status", role="analyst")
def alert_status(req, alert_id):
    data = body_json(req)
    result = queries.update_status(req.conn, int(alert_id), req.user["username"], data.get("status"),
                                   data.get("disposition"), data.get("note"))
    aggcache.clear_all()  # the open and critical counts must not come from before this change
    return result


@route("POST", r"/api/alerts/(\d+)/assign", role="analyst")
def alert_assign(req, alert_id):
    return queries.assign(req.conn, int(alert_id), req.user["username"], body_json(req).get("assignee"))


# Agentic SOC (agent_api.py). The agent reads with `read` and writes with `agent`; no other write is open to it.

@route("GET", "/api/agent/events")
def agent_events(req):
    after = _decimal_param(req.query.get("after_id", "0"), 0, 2**63 - 1, "after_id must be a whole number")
    limit = _decimal_param(req.query.get("limit", "500"), 1, agent_api.FEED_LIMIT,
                           f"limit must be from 1 to {agent_api.FEED_LIMIT}")
    synthetic = _synthetic_flag(req.query["synthetic"]) if "synthetic" in req.query else False
    return agent_api.event_feed(req.conn, after, limit, synthetic)


@route("GET", "/api/agent/config", role="analyst")
def agent_config(req):
    config = agent_api.agent_config(req.conn)
    if req.user.get("via") == "token" and "agent" in req.user.get("capabilities", ()):
        req.app.agent.polled(stopping=req.query.get("stopping") == "1")
        config["stop"] = req.app.agent.stop_token
    return config


def _agent_only(req):
    if req.user.get("via") != "token":
        raise ApiError(403, "only an API token with the agent capability can write findings")


# A POST only because the ids do not fit in a URL: it changes nothing.
@route("POST", "/api/agent/alerted", role="analyst")
def agent_alerted(req):
    _agent_only(req)
    return agent_api.alerted(req.conn, body_json(req))


@route("POST", "/api/agent/findings", role="analyst")
def agent_finding(req):
    _agent_only(req)
    result = agent_api.save_finding(req.conn, body_json(req))
    req.status = 201 if result["created"] else 200
    return result


@route("POST", "/api/agent/findings/unanalysable", role="analyst")
def agent_finding_unanalysable(req):
    _agent_only(req)
    return agent_api.set_unanalysable(req.conn, body_json(req))


@route("POST", "/api/agent/queue", role="analyst")
def agent_queue(req):
    _agent_only(req)
    req.app.agent.report_queue(agent_api.queue_report(body_json(req)))
    return {"saved": True}


@route("POST", "/api/agent/runs", role="analyst")
def agent_run(req):
    _agent_only(req)
    req.status = 201
    return agent_api.save_run(req.conn, body_json(req))


@route("GET", "/api/agent/status")
def agent_status(req):
    return _agent_status(req, agent_api.status_of(req.conn))


def _agent_status(req, status):
    """The stored status, plus whether the agent program is running now."""
    poll = agent_api.get_settings(req.conn)["settings"]["fast_poll_seconds"]
    return {**status, "running": req.app.agent.running(poll), "queue": req.app.agent.queue_now()}


def _agent_control(req, action, result):
    audit(req.conn, req.user["username"], f"agent_{action}", "agent",
          {"ok": result["ok"], "message": result["message"]})
    return result


@route("POST", "/api/agent/start", role="admin")
def agent_start(req):
    _person_only(req)
    settings = agent_api.get_settings(req.conn)["settings"]
    result = req.app.agent.start(settings)
    if result["ok"] and not settings["enabled"]:
        agent_api.update_settings(req.conn, {"enabled": True}, req.user["username"])
    return _agent_control(req, "start", result)


@route("POST", "/api/agent/pause", role="admin")
def agent_pause(req):
    _person_only(req)
    agent_api.update_settings(req.conn, {"enabled": False}, req.user["username"])
    return _agent_control(req, "pause", {"ok": True, "message": "The agent is paused"})


@route("POST", "/api/agent/ollama-start", role="admin")
def agent_ollama_start(req):
    _person_only(req)
    return _agent_control(req, "ollama_start", req.app.agent.start_ollama())


@route("POST", "/api/agent/stop", role="admin")
def agent_stop(req):
    _person_only(req)
    poll = agent_api.get_settings(req.conn)["settings"]["fast_poll_seconds"]
    return _agent_control(req, "stop", req.app.agent.stop(poll))


@route("GET", "/api/agent/health", role="admin")
def agent_health(req):
    return host_health.report(req.conn)


@route("GET", "/api/agent/findings")
def agent_findings(req):
    listed = agent_api.list_findings(req.conn, req.query.get("status"))
    return {**listed, "status": _agent_status(req, listed["status"])}


@route("POST", r"/api/agent/findings/(\d+)/status", role="analyst")
def agent_finding_status(req, finding_id):
    return agent_api.set_status(req.conn, int(finding_id), body_json(req).get("status"), req.user["username"])


@route("GET", "/api/agent/settings", role="admin")
def agent_settings(req):
    return {**agent_api.get_settings(req.conn), "detector_names": agent_api.DETECTORS}


@route("POST", "/api/agent/settings", role="admin")
def agent_settings_save(req):
    return agent_api.update_settings(req.conn, body_json(req), req.user["username"])


@route("POST", "/api/agent/run-now", role="analyst")
def agent_run_now(req):
    return agent_api.request_run(req.conn, req.user["username"])


def _person_only(req):
    """What teaches the agent comes from signed-in users, never from a token."""
    if req.user.get("via") == "token":
        raise ApiError(403, "sign in to do this")


def _agent_memory_call(call, *args):
    try:
        return call(*args)
    except agent_memory.MemoryError_ as exc:
        raise ApiError(exc.status, str(exc))


@route("POST", r"/api/agent/findings/(\d+)/verdict", role="analyst")
def agent_finding_verdict(req, finding_id):
    _person_only(req)
    return _agent_memory_call(agent_memory.set_verdict, req.conn, int(finding_id), body_json(req),
                              req.user["username"])


@route("POST", r"/api/agent/findings/(\d+)/normal", role="analyst")
def agent_finding_normal(req, finding_id):
    _person_only(req)
    return _agent_memory_call(agent_memory.set_normal, req.conn, int(finding_id), body_json(req),
                              req.user["username"])


@route("GET", "/api/agent/memories", role="analyst")
def agent_memories(req):
    return agent_memory.list_memories(req.conn)


@route("POST", r"/api/agent/memories/(\d+)", role="analyst")
def agent_memory_change(req, memory_id):
    _person_only(req)
    return _agent_memory_call(agent_memory.change_memory, req.conn, int(memory_id), body_json(req),
                              req.user["username"])


@route("GET", "/api/agent/remarks", role="analyst")
def agent_remarks_list(req):
    return agent_remarks.listing(req.conn)


@route("POST", "/api/agent/remarks", role="analyst")
def agent_remark_add(req):
    _person_only(req)
    return agent_remarks.add(req.conn, body_json(req), req.user["username"])


@route("POST", r"/api/agent/remarks/(\d+)/remove", role="analyst")
def agent_remark_remove(req, note_id):
    _person_only(req)
    return agent_remarks.remove(req.conn, int(note_id), req.user["username"])


@route("GET", "/api/agent/activity", role="analyst")
def agent_activity(req):
    return agent_memory.activity(req.conn)


@route("POST", "/api/agent/observations", role="analyst")
def agent_observations_save(req):
    _agent_only(req)
    return agent_notes.save(req.conn, body_json(req))


@route("GET", "/api/agent/observations", role="analyst")
def agent_observations(req):
    return agent_notes.listing(req.conn, req.query.get("status", "open"))


@route("POST", r"/api/agent/observations/(\d+)", role="analyst")
def agent_observation_act(req, note_id):
    _person_only(req)
    return _agent_memory_call(agent_notes.act, req.conn, int(note_id), body_json(req), req.user["username"])


@route("GET", "/api/agent/briefing", role="analyst")
def agent_briefing(req):
    return briefing.build(req.conn, run_health_checks(req.app.conn, req.app.config.db_path))


@route("POST", "/api/agent/briefing/dismiss", role="analyst")
def agent_briefing_dismiss(req):
    _person_only(req)
    return briefing.dismiss(req.conn, body_json(req), req.user["username"])


@route("POST", "/api/agent/briefing/restore", role="analyst")
def agent_briefing_restore(req):
    _person_only(req)
    return briefing.restore(req.conn, body_json(req), req.user["username"])


@route("POST", "/api/agent/chat", role="analyst")
def agent_chat_ask(req):
    _person_only(req)
    data = body_json(req)
    item = briefing.find(req.conn, run_health_checks(req.app.conn, req.app.config.db_path), data.get("key"))
    return agent_chat.ask(req.conn, item, data)


# Threat intelligence ----------------------------------------------------------------------
@route("GET", "/api/threat-intel")
def threat_overview(req):
    """The feeds and what they tagged. With ?ip=, also what lists that one address."""
    overview = threat_intel.overview(req.conn, req.app.threat_feeds)
    config = req.app.config
    overview["settings"] = {"interval_minutes": config.threat_feed_minutes, "otx_days": config.otx_days,
                            "otx_key_set": bool(config.otx_api_key)}   # whether, never the key
    overview["storage"] = threat_intel.storage(req.conn)
    if req.user["role"] != "admin":
        overview["storage"]["path"] = None   # where files are on the server is the operator's business
    if req.query.get("ip"):
        overview["lookup"] = threat_intel.lookup(req.conn, req.query["ip"])
    return overview


@route("POST", r"/api/threat-intel/feeds/([a-z0-9_-]{1,32})", role="admin")
def threat_feed_import(req, name):
    data = body_json(req)
    return threat_intel.replace_feed(req.conn, name, data.get("text"), req.user["username"],
                                     synthetic=data.get("synthetic") is True)


@route("POST", r"/api/threat-intel/feeds/([a-z0-9_-]{1,32})/delete", role="admin")
def threat_feed_delete(req, name):
    return threat_intel.delete_feed(req.conn, name, req.user["username"])


@route("POST", "/api/threat-intel/refresh", role="admin")
def threat_refresh(req):
    if not req.app.threat_feeds:
        raise threat_intel.ThreatIntelError("no feed URL is configured (SIEM_THREAT_FEEDS)", 409)
    config = req.app.config
    return threat_intel.refresh(req.conn, req.app.threat_feeds, req.user["username"], timeout=15,
                                otx_api_key=config.otx_api_key, otx_days=config.otx_days,
                                min_age_seconds=threat_intel.MIN_FETCH_SECONDS)


# Tiered retention -------------------------------------------------------------------------
@route("GET", "/api/retention")
def retention_status(req):
    r = retention.status(req.conn, req.app.retention_policy)
    r["settings"] = retention.load_settings(req.conn)
    r["capacity"] = retention.capacity(req.conn)
    return r


@route("POST", "/api/retention/settings", role="admin")
def retention_save_settings(req):
    """Change the retention tiers from the UI without a restart. Discordant values are rejected."""
    data = body_json(req)
    saved = retention.save_settings(req.conn, req.user["username"], data)
    req.app.retention_policy = retention.reload_policy(req.app.config, req.conn)
    audit(req.conn, req.user["username"], "retention_settings_changed", None, saved)
    return {"saved": saved,
            "policy": req.app.retention_policy.describe() if req.app.retention_policy else None,
            "enabled": req.app.retention_policy is not None}


@route("POST", "/api/retention/run", role="admin")
def retention_run(req):
    summary = retention.run(req.conn, req.app.retention_policy)
    audit(req.conn, req.user["username"], "retention_run", None,
          {k: summary[k] for k in ("archived_days", "archived_events", "removed_from_hot", "moved_to_cold",
                                   "deleted_archives")} | {"errors": len(summary["errors"])})
    return summary


@route("POST", "/api/retention/verify", role="admin")
def retention_verify(req):
    if req.app.retention_policy is None:
        raise retention.RetentionError("retention is off", 409)
    problems = retention.verify(req.conn, req.app.retention_policy)
    audit(req.conn, req.user["username"], "retention_verified", None, {"problems": len(problems)})
    return {"problems": problems}


@route("GET", r"/api/retention/archives/(\d{4}-\d{2}-\d{2})/events", role="analyst")
def retention_search(req, day):
    return retention.search(req.conn, req.app.retention_policy, day, req.query)


@route("POST", r"/api/retention/archives/(\d{4}-\d{2}-\d{2})/thaw", role="admin")
def retention_thaw(req, day):
    return retention.thaw(req.conn, req.app.retention_policy, day, req.user["username"])


# Clear logs --------------------------------------------------------------------------------
CLEAR_LOGS_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "clear_logs.py"


@route("POST", "/api/logs/clear", role="admin")
def logs_clear(req):
    """Run scripts/clear_logs.py --yes: back up the database, then empty logs, alerts and incidents."""
    # --port 0 skips the script's "stop Watchpost first" check: this server is the one asking. The script
    # still backs up first and clears inside one transaction.
    done = subprocess.run(
        [sys.executable, "-X", "utf8", str(CLEAR_LOGS_SCRIPT), "--yes", "--port", "0",
         "--app", str(CLEAR_LOGS_SCRIPT.parent.parent), "--db", str(req.app.config.db_path)],
        capture_output=True, encoding="utf-8", errors="replace", timeout=600)
    if done.returncode:
        log.error("clear_logs.py failed: %s", done.stderr.strip())
        reason = (done.stderr.strip().splitlines() or ["no error message"])[-1]
        raise ApiError(500, f"clearing the logs failed: {reason}")
    aggcache.clear_all()
    audit(req.conn, req.user["username"], "logs_clear_requested", None, None)
    # The last part of the script's output: the backup path, the row count and the file size.
    return {"summary": done.stdout[done.stdout.index("Backup: "):].strip().splitlines()}


# Response playbooks ---------------------------------------------------------------------
@route("GET", "/api/playbooks")
def playbook_catalogue(req):
    return playbooks.catalogue(req.conn)


@route("POST", r"/api/alerts/(\d+)/playbook", role="analyst")
def playbook_start(req, alert_id):
    req.status = 201
    return playbooks.start_for(req.conn, int(alert_id), req.user["username"])


@route("POST", r"/api/alerts/(\d+)/playbook/steps/([a-z_]{1,40})", role="analyst")
def playbook_step(req, alert_id, step_key):
    data = body_json(req)
    return playbooks.set_step(req.conn, int(alert_id), step_key, req.user["username"], data.get("status"), data.get("note"))


@route("POST", r"/api/alerts/(\d+)/playbook/steps/([a-z_]{1,40})/request", role="analyst")
def playbook_action(req, alert_id, step_key):
    data = body_json(req)
    return playbooks.request_action(req.conn, int(alert_id), step_key, req.user["username"],
                                    data.get("target"), data.get("reason"))


# Incidents (correlated alerts) and ATT&CK coverage -------------------------------------

@route("GET", "/api/incidents")
def incident_list(req):
    rows, omitted = incidents.list_incidents(req.conn, req.query)
    _set_omitted(req, omitted)
    return rows


@route("GET", r"/api/incidents/(\d+)")
def incident_detail(req, incident_id):
    return incidents.get_incident(req.conn, int(incident_id))


@route("POST", r"/api/incidents/(\d+)/status", role="analyst")
def incident_status(req, incident_id):
    data = body_json(req)
    return incidents.update_status(req.conn, int(incident_id), req.user["username"], data.get("status"),
                                   data.get("note"))


@route("GET", "/api/attack/coverage")
def attack_coverage(req):
    return incidents.coverage(req.conn)


@route("GET", r"/api/attack/navigator\.json")
def attack_navigator(req):
    """The same coverage as a MITRE ATT&CK Navigator layer (open it with 'Open Existing Layer')."""
    return attack.navigator_layer(incidents.coverage(req.conn))


# Reports ---------------------------------------------------------------------------------

def _report(req, kind, ident, fmt):
    model = report.build(req.conn, ident) if kind == "incident" else report.build_from_alert(req.conn, ident)
    audit(req.conn, req.user["username"], "report_downloaded", f"{kind}:{ident}", {"format": fmt})
    name = f"watchpost-{kind}-{ident}-report.{fmt}"
    if fmt == "pdf":
        return Download(None, "application/pdf", name, model, report.to_pdf_bytes)
    return Download(None, "text/markdown; charset=utf-8", name, model, lambda m: report.to_markdown(m).encode("utf-8"))


@route("GET", r"/api/alerts/(\d+)/report\.(md|pdf)")
def alert_report(req, alert_id, fmt):
    return _report(req, "alert", int(alert_id), fmt)


@route("GET", r"/api/incidents/(\d+)/report\.(md|pdf)")
def incident_report(req, incident_id, fmt):
    return _report(req, "incident", int(incident_id), fmt)


@route("GET", r"/api/incidents/(\d+)/case\.(json|md)")
def incident_case(req, incident_id, fmt):
    ident = int(incident_id)
    model = case_record.build(req.conn, ident)
    audit(req.conn, req.user["username"], "case_exported", f"incident:{ident}", {"format": fmt})
    render = case_record.to_json_bytes if fmt == "json" else case_record.to_markdown_bytes
    content_type = "application/json" if fmt == "json" else "text/markdown; charset=utf-8"
    return Download(None, content_type, f"watchpost-incident-{ident}-case.{fmt}", model, render)


@route("GET", "/api/metrics")
def metrics(req):
    hours = req.query.get("hours")
    key = (req.app.config.db_path, "metrics", hours)
    return req.app.agg_cache.get(key, lambda: queries.metrics(req.conn, hours))


@route("GET", "/api/metrics/triage")
def triage_metrics(req):
    return triage.triage_metrics(req.conn, req.query.get("window"))


# SOC dashboard ---------------------------------------------------------------------------

GEO_MAX_IPS = 200
DASHBOARD_ENTITIES = 8


@route("GET", "/api/dashboard/views")
def dashboard_view_list(req):
    rows, omitted = dashboard_views.list_views(req.conn, req.user["username"])
    _set_omitted(req, omitted)
    return rows


@route("POST", "/api/dashboard/views", role="analyst")
def dashboard_view_create(req):
    req.status = 201
    return dashboard_views.save(req.conn, body_json(req), req.user["username"])


@route("POST", r"/api/dashboard/views/(\d+)", role="analyst")
def dashboard_view_update(req, view_id):
    return dashboard_views.save(req.conn, body_json(req), req.user["username"], int(view_id))


@route("POST", r"/api/dashboard/views/(\d+)/delete", role="analyst")
def dashboard_view_delete(req, view_id):
    return dashboard_views.delete(req.conn, int(view_id), req.user["username"])


@route("GET", "/api/dashboard")
def dashboard(req):
    # The expensive part (queries.dashboard + entities.list_entities + alert_map.snapshot) is
    # cached for a few seconds; a fresh ingest/detection clears it so the board stays live.
    def compute():
        ranked = entities.list_entities(req.conn, {"limit": DASHBOARD_ENTITIES})
        summary = queries.dashboard(req.conn)
        for attacker in summary["attackers"]:
            attacker["country"] = alert_map.name_of(attacker["ip"])
        return {**summary,
                "map": alert_map.snapshot(req.conn, req.app.config),
                "risky_entities": ranked["entities"],
                "risky_entities_omitted": ranked["entities_omitted"]}
    key = (req.app.config.db_path, "dashboard")
    return req.app.agg_cache.get(key, compute)


@route("GET", "/api/dashboard/investigation")
def dashboard_investigation(req):
    routes = alert_map.snapshot(req.conn, req.app.config)
    hq = live_feed.hq_site(live_feed.get_settings(req.conn)["hq"])
    return {"arcs": routes["arcs"], "hq": {key: hq[key] for key in ("name", "lat", "lon")},
            "graph": public._graph(req.conn, alert_map.locate)}


@route("GET", "/api/live-feed")
def live_feed_view(req):
    """HQ, and while the Live Feed UI is on, recent log traffic per source country. No addresses."""
    return live_feed.snapshot(req.conn, req.app.config)


@route("GET", "/api/graph")
def investigation_graph(req):
    before = queries._int(req.query.get("before"), "before", None, 1, 2**63 - 1)
    return graph.snapshot(req.conn, before)


@route("GET", "/api/entities")
def entity_list(req):
    return entities.list_entities(req.conn, req.query)


def _entity_route(kind):
    # One literal route per kind; the value is percent-encoded in the path (it may hold dots, colons, pipes).
    @route("GET", rf"/api/entities/{kind}/([^/]+)")
    def entity_detail(req, value):
        return entities.get_entity(req.conn, kind, unquote(value), resolved_ips=_resolved_ips(req))


for _kind in entities.KINDS:
    _entity_route(_kind)


@route("GET", "/api/geo")
def geo_lookup(req):
    """Positions from the synthetic geo table only. Addresses outside it come back null ("unknown").

    The response key is the compressed form ipaddress uses, so 2001:DB8::1 and 2001:db8::1 are one key.
    A repeated address counts once toward GEO_MAX_IPS.
    """
    keys = []
    seen = set()
    for raw in req.query.get("ips", "").split(","):
        text = raw.strip()
        if not text:
            continue
        try:
            key = str(ipaddress.ip_address(text))
        except ValueError:
            raise ApiError(400, "ips must be a comma-separated list of IP addresses")
        if key not in seen:
            seen.add(key)
            keys.append(key)
    if len(keys) > GEO_MAX_IPS:
        raise ApiError(400, f"at most {GEO_MAX_IPS} ips per request")
    ips = {}
    for key in keys:
        loc = geo.locate(key)
        ips[key] = {**loc, "internal": geo.is_internal(key)} if loc else None
    return {"label": geo.LABEL, "ips": ips}


class _StreamResponse:
    """Returned by the stream route; the handler then keeps the connection open."""


STREAM_RESPONSE = _StreamResponse()


@route("GET", "/api/stream")
def event_stream(req):
    return STREAM_RESPONSE


# Rules, feedback, and reviewed changes ----------------------------------------------------

@route("GET", "/api/rules")
def rules(req):
    catalog = engine.load_rules(req.conn, enabled_only=False)
    shown = catalog[:RULES_LIMIT]
    _set_omitted(req, len(catalog) - len(shown))
    perf = improve.rule_performance(req.conn)
    latest, _eval_omitted = improve.list_evaluations(req.conn, limit=1)
    evaluation = latest[0]["results"]["rules"] if latest else {}
    extra = crs_detect.extra_rules(req.conn) if any(crs_detect.is_crs(r["id"]) for r in shown) else {}
    return [{**r, "performance": perf.get(r["id"]), "evaluation": evaluation.get(r["id"]),
             **({"paranoia_extra": extra[r["id"]]} if r["id"] in extra else {}),
             **({"runtime": runtime_rules.describe(r["id"])} if runtime_rules.is_runtime(r["id"]) else {}),
             **({"sigma": _sigma_detail(req.conn, r)} if sigma.is_sigma(r["id"]) else {}),
             **({"search": _search_detail(req.conn, r)} if search_rules.is_search(r["id"]) else {})}
            for r in shown]


def _search_detail(conn, rule):
    """A promoted saved search's query (read-only), where it came from, and its sample."""
    rec = search_rules.stored(conn, rule["id"])
    if rec is None:
        return None
    return {**{k: rec[k] for k in ("query", "saved_search_id", "proposed_by", "approved_by", "change_request_id",
                                   "created_at", "sample")},
            "conditions": search_rules.describe(rule["params"]),
            "sample_result": search_rules.sample_result(rule["params"], rec["sample"])}


def _sigma_detail(conn, rule):
    """An imported rule's original YAML (read-only), its sha256, its compiled conditions and its sample."""
    rec = sigma.stored(conn, rule["id"])
    if rec is None:
        return None
    return {**{k: rec[k] for k in ("source", "sha256", "sigma_id", "imported_by", "approved_by", "change_request_id",
                                   "created_at", "sample")},
            "conditions": sigma.describe(rule["params"]["detection"]),
            "sample_result": sigma.sample_result(rule["params"], rec["sample"])}


@route("GET", r"/api/rules/([a-z0-9_]+)/history")
def rule_history(req, rule_id):
    rows, omitted = improve.list_rule_history(req.conn, rule_id, RULE_HISTORY_LIMIT)
    _set_omitted(req, omitted)
    return rows


def _backtest_quota(req, limiter, cost=1):
    """Spend `cost` backtests, all or none, from the account's quota in `limiter` (None when rate limiting is off)."""
    if limiter is not None:
        needed = f" ({cost} needed)" if cost > 1 else ""
        if cost > limiter.burst:
            raise ApiError(429, f"too many backtests{needed}: the quota holds at most {int(limiter.burst)}")
        allowed, retry_after = limiter.allow(req.user["username"], cost)
        if not allowed:
            raise ApiError(429, f"too many backtests{needed}; retry in {retry_after} s")


@route("POST", r"/api/rules/([a-z0-9_]+)/proposals", role="analyst")
def rule_propose(req, rule_id):
    data = body_json(req)
    _backtest_quota(req, req.app.change_backtest_limiter)  # the proposal's evidence carries a backtest
    payload = {k: data[k] for k in ("params", "enabled", "grouping") if k in data}
    req.status = 201
    return improve.propose_change(req.conn, "rule_update", rule_id, payload, data.get("reason"),
                                  req.user["username"])


@route("GET", "/api/rules/export")
def rules_export(req):
    """Every rule's tuning as a versioned JSON document. Detection logic is code and is not exported."""
    body = json.dumps(portability.export_rules(req.conn), sort_keys=True, indent=2).encode()
    return Download(body, "application/json", "watchpost-rules.json")


IMPORT_LABEL_RE = re.compile(r"[^A-Za-z0-9 ._()\-]")


@route("POST", "/api/rules/import", role="analyst")
def rules_import(req):
    """Turn an exported rules document into reviewed rule_update proposals. Applies nothing by itself.

    ?dry_run=1 returns the per-rule outcomes and proposes nothing. ?label= names the file in each reason.
    """
    if len(req.body) > portability.MAX_IMPORT_BYTES:
        raise ApiError(413, f"a rules import is at most {portability.MAX_IMPORT_BYTES} bytes")
    dry_run = req.query.get("dry_run") == "1"
    label = IMPORT_LABEL_RE.sub("", req.query.get("label", ""))[:100].strip() or "upload"
    plan = portability.plan_import(req.conn, body_json(req))
    if not dry_run:
        # Each proposal runs a backtest: spend one per changed rule from the same bucket as hand-made
        # proposals, all up front, so an import is refused whole rather than half proposed.
        if portability.to_propose(plan):
            _backtest_quota(req, req.app.change_backtest_limiter, portability.to_propose(plan))
        portability.propose_import(req.conn, plan, label, req.user["username"])
    return {"dry_run": dry_run, "label": label, "summary": portability.summary(plan), "rules": plan}


SIGMA_MAX_BODY = 256 * 1024  # the YAML (at most sigma.MAX_SOURCE_BYTES) plus its labeled sample


@route("POST", "/api/rules/sigma", role="analyst")
def sigma_import(req):
    """Import a Sigma rule: {source, sample (optional), reason (optional)}. Applies nothing by itself.

    ?dry_run=1 compiles it and previews it on stored events (spends one preview backtest) and returns the
    compiled conditions or the refusal reason. Otherwise it becomes a `sigma_add` change request (spends one
    from the rule-proposal bucket, as its evidence carries the same preview); approval adds the rule disabled.
    """
    if len(req.body) > SIGMA_MAX_BODY:
        raise ApiError(413, f"a Sigma import is at most {SIGMA_MAX_BODY} bytes")
    data = body_json(req)
    if not set(data) <= {"source", "sample", "reason"}:
        raise ApiError(400, "a Sigma import is {source, sample (optional), reason (optional)}")
    dry_run = req.query.get("dry_run") == "1"
    _backtest_quota(req, req.app.backtest_limiter if dry_run else req.app.change_backtest_limiter)
    try:
        compiled = sigma.compile_rule(data.get("source"))
        sample = sigma.validate_sample(data["sample"]) if data.get("sample") is not None else None
    except sigma.SigmaError as exc:
        if not dry_run:
            raise ApiError(400, f"refused: {exc}")
        return {"dry_run": True, "ok": False, "refused": str(exc)}
    if dry_run:
        exists = req.conn.execute("SELECT 1 FROM rules WHERE id = ?", (compiled["rule_id"],)).fetchone()
        return {"dry_run": True, "ok": not exists,
                "refused": f"rule {compiled['rule_id']!r} already exists" if exists else None,
                "compiled": {k: compiled[k] for k in ("rule_id", "title", "severity", "techniques", "conditions",
                                                      "warnings", "sha256", "params", "logsource")},
                "sample": sigma.sample_result(compiled["params"], sample),
                "backtest": sigma.preview(req.conn, compiled["params"])}
    payload = {"source": data["source"], **({"sample": sample} if sample is not None else {})}
    req.status = 201
    return improve.propose_change(req.conn, "sigma_add", compiled["rule_id"], payload,
                                  data.get("reason") or f"import Sigma rule {compiled['title']}"[:2000],
                                  req.user["username"])


@route("POST", r"/api/rules/([a-z0-9_]+)/sigma-sample", role="analyst")
def sigma_sample_propose(req, rule_id):
    """Attach or replace an imported rule's labeled sample; a change request like any other."""
    data = body_json(req)
    req.status = 201
    return improve.propose_change(req.conn, "sigma_sample", rule_id, {"sample": data.get("sample")},
                                  data.get("reason"), req.user["username"])


@route("POST", r"/api/rules/([a-z0-9_]+)/search-sample", role="analyst")
def search_sample_propose(req, rule_id):
    """Attach or replace a promoted search rule's labeled sample; a change request like any other."""
    data = body_json(req)
    req.status = 201
    return improve.propose_change(req.conn, "search_sample", rule_id, {"sample": data.get("sample")},
                                  data.get("reason"), req.user["username"])


BACKTEST_BURST, BACKTEST_PER_MINUTE = 6, 12
CHANGE_BACKTEST_BURST = 20  # rule proposals and approvals: room for a review session


@route("GET", r"/api/rules/([a-z0-9_]+)/backtest", role="analyst")
def rule_backtest(req, rule_id):
    """Preview a draft rule change on stored events before proposing it. Changes nothing.

    Analyst and above, like proposing; a viewer sees the backtest inside a change request's evidence.
    ?params=<JSON object of the params to change>&days=<1-30, default 7>.
    """
    try:
        params = json.loads(req.query.get("params") or "{}")
    except (ValueError, RecursionError):
        raise ApiError(400, "params must be a JSON object")
    days = req.query.get("days", str(backtest_mod.DEFAULT_WINDOW_DAYS))
    days = _decimal_param(days, 1, backtest_mod.MAX_WINDOW_DAYS,
                          f"days must be an integer between 1 and {backtest_mod.MAX_WINDOW_DAYS}")
    _backtest_quota(req, req.app.backtest_limiter)
    return improve.preview_backtest(req.conn, rule_id, params, days)


@route("POST", r"/api/rules/([a-z0-9_]+)/suppressions", role="analyst")
def suppression_propose(req, rule_id):
    """Propose a tuning exception; nothing is suppressed until an admin approves the change request."""
    data = body_json(req)
    req.status = 201
    return improve.propose_change(req.conn, "suppression_add", rule_id,
                                  {"group_key": data.get("group_key"), "days": data.get("days")},
                                  data.get("reason"), req.user["username"])


@route("GET", "/api/suppressions")
def suppressions(req):
    rows, omitted = improve.list_suppressions(req.conn, SUPPRESSIONS_LIMIT)
    _set_omitted(req, omitted)
    return rows


@route("POST", r"/api/rules/([a-z0-9_]+)/suppression-windows", role="analyst")
def rule_suppression_propose(req, rule_id):
    data = body_json(req)
    req.status = 201
    return improve.propose_change(req.conn, "rule_suppression_add", rule_id,
                                  {"starts_at": data.get("starts_at"), "expires_at": data.get("expires_at")},
                                  data.get("reason"), req.user["username"])


@route("GET", "/api/rule-suppression-windows")
def rule_suppression_windows(req):
    rows, omitted = improve.list_rule_suppression_windows(req.conn, WINDOWS_LIMIT)
    _set_omitted(req, omitted)
    return rows


@route("POST", r"/api/rule-suppression-windows/(\d+)/end", role="admin")
def rule_suppression_end(req, window_id):
    return improve.end_rule_suppression_window(req.conn, int(window_id), req.user["username"])


@route("POST", r"/api/suppressions/(\d+)/revoke", role="admin")
def suppression_revoke(req, suppression_id):
    """End an approved exception before it expires; it stops applying from the next detection run."""
    return improve.revoke_suppression(req.conn, int(suppression_id), req.user["username"])


# Trained Telemetry Pool: the shipped rules, their off/shadow/on switch and what they matched (trained_pool.py).

@route("GET", "/api/trained-pool", role="admin")
def trained_pool_overview(req):
    return trained_pool.overview(req.conn)


@route("GET", "/api/trained-pool/preview", role="admin")
def trained_pool_preview(req):
    return process_learning.trained_preview(req.conn)


@route("POST", "/api/trained-pool", role="admin")
def trained_pool_save(req):
    try:
        return trained_pool.save_settings(req.conn, req.user["username"], body_json(req))
    except ValueError as exc:
        raise ApiError(400, str(exc))


@route("GET", "/api/noise-lab")
def noise_lab(req):
    return improve.noise_lab(req.conn)


@route("GET", "/api/runtime-detection")
def runtime_overview(req):
    collection = req.query.get("collection") or "host"
    if collection not in runtime_rules.SETTINGS_KEYS:
        raise ApiError(400, "collection must be host or docker")
    return improve.runtime_overview(req.conn, collection)


@route("POST", "/api/runtime-detection", role="admin")
def runtime_save(req):
    data = body_json(req)
    collection = data.get("collection", "host")
    if not isinstance(collection, str):
        raise ApiError(400, "collection must be host or docker")
    try:
        runtime_rules.set_enabled(req.conn, req.user["username"], data.get("enabled"), collection)
    except ValueError as exc:
        raise ApiError(400, str(exc))
    return improve.runtime_overview(req.conn, collection)


@route("POST", r"/api/rules/([a-z0-9_]+)/runtime-test", role="analyst")
def runtime_rule_test(req, rule_id):
    """What one runtime rule finds in stored auditd events, and why given events did not match. Raises no
    alert; the counts are written to the audit log as the record of the test."""
    if not runtime_rules.is_runtime(rule_id):
        raise ApiError(404, "not a runtime detection rule")
    data = body_json(req)
    ids, days = data.get("event_ids", []), data.get("days", 7)
    if not isinstance(ids, list) or len(ids) > 200 or not all(type(i) is int and 0 < i < 2 ** 63 for i in ids):
        raise ApiError(400, "event_ids must be a list of at most 200 event numbers")
    if type(days) is not int or not 1 <= days <= 30:
        raise ApiError(400, "days must be an integer between 1 and 30")
    _backtest_quota(req, req.app.backtest_limiter)
    stored = next((r for r in engine.load_rules(req.conn, enabled_only=False) if r["id"] == rule_id), None)
    params = stored["params"] if stored else runtime_rules.BY_ID[rule_id]["params"]
    result = runtime_rules.try_rule(req.conn, rule_id, rules_mod.validate_params(rule_id, params), ids, days)
    missed = sum(not e["matched"] for e in result["expected"])
    audit(req.conn, req.user["username"], "runtime_rule_tested", rule_id,
          {"days": days, "events_read": result["events_read"], "matches": result["matches"],
           "expected": len(result["expected"]), "missed": missed})
    return result


@route("POST", "/api/rules/suggestions", role="analyst")
def rule_suggestions(req):
    created = improve.generate_suggestions(req.conn)
    return {"created": created,
            "message": f"{len(created)} new proposal(s) from analyst feedback" if created
            else "no new suggestions: each rule needs at least 2 false-positive verdicts with a common cause"}


@route("GET", "/api/crs")
def crs_overview(req):
    return crs_detect.overview(req.conn)


@route("GET", "/api/crs/matches")
def crs_matches(req):
    wanted = req.query.get("crs_id") or ""
    if not wanted:
        return []
    if not (wanted.isdigit() and len(wanted) <= 7):
        raise ApiError(400, "crs_id must be a CRS rule number")
    return crs_detect.matched_events(req.conn, int(wanted))


@route("POST", "/api/crs", role="admin")
def crs_save(req):
    data = body_json(req)
    try:
        return crs_detect.save_settings(req.conn, req.user["username"], data)
    except ValueError as exc:
        raise ApiError(400, str(exc))


@route("POST", "/api/crs/scan", role="admin")
def crs_scan(req):
    try:
        result = crs_detect.scan(req.conn)
    except ValueError as exc:
        raise ApiError(400, str(exc))
    audit(req.conn, req.user["username"], "crs_scan", "stored_events", result)
    if result["matched"]:
        result["detection"] = engine.run_detection(req.conn, trigger="crs-scan")
    return result


@route("GET", "/api/settings")
def settings(req):
    return improve.list_settings(req.conn)


@route("POST", r"/api/settings/([a-z_]+)/proposals", role="admin")
def setting_propose(req, key):
    data = body_json(req)
    req.status = 201
    return improve.propose_change(req.conn, "setting_update", key, {"value": data.get("value")},
                                  data.get("reason"), req.user["username"])


@route("GET", "/api/changes")
def changes(req):
    rows, omitted = improve.list_changes(req.conn, req.query.get("status"), CHANGES_LIMIT)
    _set_omitted(req, omitted)
    return rows


@route("POST", r"/api/changes/(\d+)/review", role="admin")
def change_review(req, change_id):
    data = body_json(req)
    if data.get("decision") == "approve":
        row = req.conn.execute("SELECT kind FROM change_requests WHERE id = ?", (int(change_id),)).fetchone()
        if row is not None and row["kind"] in ("rule_update", "sigma_add", "search_add"):
            _backtest_quota(req, req.app.change_backtest_limiter)  # approval recomputes the evidence, backtest included
    return improve.review_change(req.conn, int(change_id), data.get("decision"), req.user["username"],
                                 data.get("note", ""), data.get("evidence_digest"),
                                 data.get("acknowledge_detection_loss"))


@route("GET", "/api/evaluations")
def evaluations(req):
    rows, omitted = improve.list_evaluations(req.conn, EVALUATIONS_LIMIT)
    _set_omitted(req, omitted)
    return rows


@route("POST", "/api/evaluations", role="analyst")
def evaluation_run(req):
    req.status = 201
    return improve.run_evaluation(req.conn, req.user["username"])


# Asset inventory ------------------------------------------------------------------------

@route("GET", "/api/assets")
def asset_list(req):
    listed, assets_omitted = assets.list_assets_page(req.conn)
    pending, pending_omitted = improve.list_changes(req.conn, "pending", kinds=improve.ASSET_KINDS)
    return {"assets": listed, "criticalities": list(assets.CRITICALITIES),
            "kinds": list(assets.KINDS), "data_tags": assets.DATA_TAGS, "pending": pending,
            "pending_omitted": pending_omitted, "assets_omitted": assets_omitted}


def _asset_saved(req, asset):
    """After an inventory change, re-weigh open alerts and refresh incident severities."""
    changed = assets.rescore_open_alerts(req.conn)
    if changed:
        engine.correlate_alerts(req.conn)
    return {"asset": asset, "alerts_rescored": changed}


def _review_required(req, exc, proposal_route):
    """409 for a direct edit that could lower alert severity, pointing at the route that proposes it."""
    req.status = 409
    return {"error": f"{exc}; propose it with POST {proposal_route}", "review_required": True,
            "reasons": exc.reasons, "proposal_route": proposal_route}


# Edits that can only keep or raise alert severity apply here at once; the rest are refused with 409 and go
# through /proposals and an admin's review (assets.review_reasons decides which is which).
@route("POST", "/api/assets", role="admin")
def asset_create(req):
    try:
        asset = assets.save_asset(req.conn, body_json(req), req.user["username"], gated=True)
    except assets.ReviewRequired as exc:
        return _review_required(req, exc, "/api/assets/proposals")
    req.status = 201
    return _asset_saved(req, asset)


@route("POST", r"/api/assets/(\d+)", role="admin")
def asset_update(req, asset_id):
    try:
        asset = assets.save_asset(req.conn, body_json(req), req.user["username"], int(asset_id), gated=True)
    except assets.ReviewRequired as exc:
        return _review_required(req, exc, f"/api/assets/{asset_id}/proposals")
    return _asset_saved(req, asset)


@route("POST", r"/api/assets/(\d+)/delete", role="admin")
def asset_delete(req, asset_id):
    """A delete always needs an approved change request. Kept as a route so older clients get a pointer, not a 404."""
    assets.get_asset(req.conn, int(asset_id))  # an unknown asset is still a 404
    return _review_required(req, assets.ReviewRequired(assets.review_reasons(None, None)),
                            f"/api/assets/{asset_id}/proposals")


@route("POST", "/api/assets/proposals", role="admin")
def asset_propose_add(req):
    data = body_json(req)
    asset = assets.validate({k: v for k, v in data.items() if k != "reason"})  # stored as validated, nothing else
    req.status = 201
    return improve.propose_change(req.conn, "asset_add", asset["name"], asset, data.get("reason"),
                                  req.user["username"])


@route("POST", r"/api/assets/(\d+)/proposals", role="admin")
def asset_propose(req, asset_id):
    """Propose an edit (the full asset, as for a direct edit) or, with {"delete": true}, a delete."""
    data = body_json(req)
    if data.get("delete") is True:
        assets.get_asset(req.conn, int(asset_id))
        kind, payload = "asset_delete", {}
    else:
        kind, payload = "asset_update", assets.edit_payload(req.conn, int(asset_id),
                                                            {k: v for k, v in data.items() if k != "reason"})
    req.status = 201
    return improve.propose_change(req.conn, kind, asset_id, payload, data.get("reason"), req.user["username"])


# Administration ------------------------------------------------------------------------

@route("GET", "/api/tokens", role="admin")
def tokens(req):
    rows, omitted = auth.list_api_tokens(req.conn)
    _set_omitted(req, omitted)
    return rows


@route("POST", "/api/tokens", role="admin")
def token_create(req):
    body = body_json(req)
    token = auth.create_api_token(req.conn, body.get("name"), req.user["username"],
                                  body.get("role", "analyst"), body.get("capabilities"),
                                  body.get("expires_in_days"))
    req.status = 201
    return {"token": token, "note": "Shown once. Only a hash is stored."}


@route("POST", r"/api/tokens/(\d+)/revoke", role="admin")
def token_revoke(req, token_id):
    cur = req.conn.execute("UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                           (now_iso(), int(token_id)))
    if not cur.rowcount:
        raise ApiError(404, "token not found or already revoked")
    audit(req.conn, req.user["username"], "api_token_revoked", token_id)
    return {"ok": True}


@route("POST", r"/api/tokens/(\d+)/remove", role="admin")
def token_remove(req, token_id):
    """Take a token that no longer works off the list. An active one must be revoked first."""
    now = now_iso()
    cur = req.conn.execute(
        "UPDATE api_tokens SET hidden_at = ? WHERE id = ? AND hidden_at IS NULL"
        " AND (revoked_at IS NOT NULL OR expires_at <= ?)", (now, int(token_id), now))
    if not cur.rowcount:
        raise ApiError(404, "no revoked or expired token with that id is on the list")
    audit(req.conn, req.user["username"], "api_token_removed", token_id)
    return {"ok": True}


@route("GET", "/api/theme", role="public")
def theme_view(req):
    # Public so the sign-in page is drawn in the chosen theme too. It holds only the theme's name.
    return {"theme": theme.get_theme(req.conn)}


@route("GET", "/api/theme/settings", role="admin")
def theme_settings(req):
    return theme.overview(req.conn)


@route("POST", "/api/theme/settings", role="admin")
def theme_save(req):
    return theme.save_theme(req.conn, body_json(req), req.user["username"])


@route("GET", "/api/live-feed/settings", role="admin")
def live_feed_settings(req):
    return live_feed.overview(req.conn)


@route("POST", "/api/live-feed/settings", role="admin")
def live_feed_save(req):
    return live_feed.save_settings(req.conn, body_json(req), req.user["username"])


@route("GET", "/api/agents", role="admin")
def agents(req):
    return agent_bundle.overview(req.conn, req.app.config)


@route("POST", "/api/agents/settings", role="admin")
def agent_bundle_settings(req):
    return agent_bundle.save_settings(req.conn, req.app.config, body_json(req), req.user["username"])


@route("GET", "/api/agents/linux-installer", role="admin")
def agent_linux_installer(req):
    return Download(agent_bundle.linux_bundle(req.conn, req.app.config, req.user["username"]),
                    "application/gzip", "watchpost-agent-linux.tar.gz")


@route("GET", "/api/agents/linux-verbose-installer", role="admin")
def agent_linux_verbose_installer(req):
    return Download(agent_bundle.linux_bundle(req.conn, req.app.config, req.user["username"], verbose=True),
                    "application/gzip", "watchpost-agent-verbose-linux.tar.gz")


@route("GET", "/api/sessions", role="admin")
def sessions(req):
    # ?user= folds ASCII case. The signed-in list does not.
    rows, omitted = auth.list_sessions(
        req.conn, req.query.get("user") or None, req.user.get("sid"),
        fold_user=bool(req.query.get("user")))
    _set_omitted(req, omitted)
    return rows


@route("POST", r"/api/sessions/([0-9a-f]{16})/revoke", role="admin")
def session_revoke(req, sid):
    return auth.revoke_session(req.conn, sid, req.user["username"])


@route("POST", r"/api/users/([^/]+)/mfa/reset", role="admin")
def user_mfa_reset(req, username):
    # The path may be percent-encoded (Érin). Length and the ASCII fold are checked below.
    return auth.mfa_admin_reset(req.conn, unquote(username), req.user["username"])


@route("GET", "/api/users", role="admin")
def users(req):
    return auth.list_users(req.conn)


@route("POST", "/api/users", role="admin")
def user_create(req):
    """Create an account with one of the existing roles (viewer, analyst, admin)."""
    data = body_json(req)
    auth.create_user(req.conn, data.get("username", ""), data.get("password", ""),
                     data.get("role", ""), actor=req.user["username"])
    req.status = 201
    return {"ok": True}


@route("POST", r"/api/users/([^/]+)/password", role="admin")
def user_set_password(req, username):
    data = body_json(req)
    return auth.set_password(req.conn, unquote(username), data.get("new_password", ""),
                             req.user["username"])


@route("GET", "/api/audit", role="admin")
def audit_log(req):
    rows, omitted = _newest(
        req.conn, "SELECT COUNT(*) FROM audit_log",
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", AUDIT_LIMIT)
    _set_omitted(req, omitted)
    return rows


@route("GET", "/api/audit/verify", role="admin")
def audit_verify(req):
    return verify_chain(req.conn)


# The only non-GET routes a read-only viewer may call.
VIEWER_WRITES = (logout, my_password)


# --- Request handling --------------------------------------------------------------------

SECURITY_HEADERS = {
    # object-src, frame-src, worker-src, and script-src-attr are stricter than default-src.
    # COOP and CORP keep this console from being embedded or opened cross-origin.
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; script-src-attr 'none'; "
                               "style-src 'self'; img-src 'self' data:; connect-src 'self'; "
                               "object-src 'none'; frame-src 'none'; worker-src 'none'; "
                               "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "Watchpost"
    sys_version = ""
    app: App = None

    def end_headers(self):
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        if self.app.config.secure_cookies:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        super().end_headers()

    def send_error(self, code, message=None, explain=None):
        # The stdlib handles parser errors and unsupported methods before routing.
        self.close_connection = True
        self._send(code, {"error": self.responses.get(code, ("HTTP error",))[0]},
                   extra_headers={"Cache-Control": "no-store", "Connection": "close"})

    def log_message(self, fmt, *args):
        # Path only (no query string, which may carry search terms).
        try:
            path = urlparse(getattr(self, "path", "")).path
        except ValueError:
            path = "<invalid request target>"
        log.info("%s %s %s", self.command, path, args[1] if len(args) > 1 else "")

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PUT(self):
        self._method_not_routed()

    def do_PATCH(self):
        self._method_not_routed()

    def do_DELETE(self):
        self._method_not_routed()

    def do_OPTIONS(self):
        self._method_not_routed()

    def do_TRACE(self):
        self._method_not_routed()

    def _request_target(self):
        try:
            return urlparse(self.path)
        except ValueError:
            self.send_error(400)
            return None

    def _method_not_routed(self):
        """PUT, PATCH, DELETE, OPTIONS, and TRACE are not routes.

        The base handler would answer 501 as HTML without the security headers.
        A body is not read, so the connection closes.
        """
        parsed = self._request_target()
        if parsed is None or self._rate_limited(parsed.path):
            return
        self.close_connection = True
        extra = {"Cache-Control": "no-store", "Connection": "close"}
        if not parsed.path.startswith("/api/"):
            self._send(405, {"error": "method not allowed"}, extra_headers=extra)
            return
        allowed = any(pattern.match(parsed.path) for _, pattern, _, _, _ in ROUTES)
        if allowed:
            self._send(405, {"error": "method not allowed"}, extra_headers=extra)
        else:
            self._send(404, {"error": "not found"}, extra_headers=extra)

    def _unread_body_headers(self, extra=None):
        """Close when a POST body is still on the socket.

        A 413, 414, 404, or 405 can be decided before the body is read. Leaving
        those bytes would desync the next request if the server spoke HTTP/1.1.
        """
        extra = dict(extra or {})
        if getattr(self, "_body_pending", False):
            self.close_connection = True
            extra["Connection"] = "close"
        return extra

    def _send(self, status, payload, content_type="application/json", extra_headers=None):
        body = payload if isinstance(payload, bytes) else json.dumps(payload, default=str).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True

    def _send_api(self, result, headers):
        """A successful API answer, gzipped when it is large enough to gain and the client accepts it.

        Small answers stay plain: that includes the sign-in ones, which carry the CSRF token.
        """
        body = result if isinstance(result, bytes) else json.dumps(result, default=str).encode()
        if len(body) >= GZIP_MIN_BYTES:
            headers["Vary"] = "Accept-Encoding"
            if static_assets.accepts_gzip(self.headers.get("Accept-Encoding", "")):
                headers["Content-Encoding"] = "gzip"
                body = gzip.compress(body, compresslevel=5, mtime=0)
        self._send(self.status, body, extra_headers=headers)

    def _content_length(self):
        """The single Content-Length as an int, or an error string.

        A POST is framed only by one header whose value is one token of ASCII
        digits. Two headers, a comma list, or any other token is not a length:
        the first header must not be trusted and the body must not be read.
        """
        if self.headers.get("Transfer-Encoding") is not None:
            return "Transfer-Encoding is not supported"
        lengths = self.headers.get_all("Content-Length") or []
        if not lengths:
            return "Content-Length is required"
        token = lengths[0].strip()
        if len(lengths) != 1 or not token.isascii() or not token.isdigit():
            return "invalid Content-Length"
        token = token.lstrip("0") or "0"
        limit = self.app.config.max_upload_bytes
        if len(token) > len(str(limit)):
            return limit + 1
        return int(token)

    def _unframed_post_message(self):
        """A POST body is framed only by one integer Content-Length.

        Chunked encoding is not read. A missing length is not an empty body.
        A second Content-Length, or a value that is not one ASCII integer
        token, is not a length either. Any of these leaves unread bytes that
        a keep-alive socket would take as the next request.
        """
        if self.command != "POST":
            return None
        length = self._content_length()
        if isinstance(length, str):
            return length
        return None

    def _reject_unframed_post(self):
        message = self._unframed_post_message()
        if message is None:
            return False
        self.close_connection = True
        self._send(400, {"error": message},
                   extra_headers={"Cache-Control": "no-store", "Connection": "close"})
        return True

    def _read_body(self):
        message = self._unframed_post_message()
        if message is not None:
            self.close_connection = True
            raise ApiError(400, message)
        length = self._content_length()
        if length > self.app.config.max_upload_bytes:
            raise ApiError(413, f"request body exceeds {self.app.config.max_upload_bytes} bytes")
        body = self.rfile.read(length)
        if len(body) != length:
            self.close_connection = True
            raise ApiError(400, "request body is incomplete")
        return body

    def _session_token(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def _client_ip(self):
        """The peer address, or the last entry of exactly one X-Forwarded-For header.

        With SIEM_TRUST_PROXY=1 and a loopback peer, one header is the line the local
        proxy wrote. Its last comma-separated entry is the client. Two headers mean a
        client-supplied line arrived as well, so neither is used. A value that is not
        an address stays the peer address.
        """
        ip = self.client_address[0]
        if self.app.config.trust_proxy and ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            forwarded = self.headers.get_all("X-Forwarded-For") or []
            if len(forwarded) == 1:
                candidate = forwarded[0].split(",")[-1].strip()
                try:
                    return str(ipaddress.ip_address(candidate))
                except ValueError:
                    pass
        return ip

    def _rate_limited(self, path):
        """Spend a token from the login or general bucket; on an empty bucket send 429 and return True."""
        is_login = self.command == "POST" and path in ("/api/auth/login", "/api/auth/mfa")
        limiter = self.app.login_limiter if is_login else self.app.request_limiter
        if limiter is None:
            return False
        allowed, retry_after = limiter.allow(self._client_ip())
        if allowed:
            return False
        what = "login attempts" if is_login else "requests"
        self.close_connection = True  # the unread body (if any) must not be parsed as the next request
        self._send(429, {"error": f"too many {what}; retry in {retry_after} s", "retry_after": retry_after},
                   extra_headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"})
        return True

    def _handle(self):
        parsed = self._request_target()
        if parsed is None or self._rate_limited(parsed.path):
            return
        if self._reject_unframed_post():
            return
        # Set before routing so a 404, 405, or 414 still closes an unread POST body.
        self._body_pending = self.command == "POST"
        if not parsed.path.startswith("/api/"):
            return self._static(parsed.path)
        self.status = 200
        self.set_cookie = None
        self.cookie_max_age = self.app.config.session_ttl_seconds
        self.extra_headers = {}
        self.conn = None
        self.masker = None
        try:
            self.query = query_params(parsed.query)
            for method, pattern, fn, role, csrf in ROUTES:
                match = pattern.match(parsed.path)
                if match and method == self.command:
                    break
            else:
                allowed = any(p.match(parsed.path) for _, p, _, _, _ in ROUTES)
                raise ApiError(405 if allowed else 404, "method not allowed" if allowed else "not found")

            self.body = self._read_body() if self.command == "POST" else b""
            self._body_pending = False
            if self.command == "POST" and self.body and \
                    fn not in (ingest_upload,) and not _one_json_content_type(self.headers):
                raise ApiError(415, "Content-Type must be application/json")
            self.conn = self.app.conn()
            self._authorize(role, csrf, fn)
            groups = match.groups()
            # The one masking choke point: a viewer's pseudonyms resolve on the way in (pivots), and every
            # response below (JSON, downloads, and the stream in _frame) is masked on the way out.
            if fn is investigation_graph:
                # Masking candidates, alert membership and evidence must see the same snapshot.
                # Create the masking key first so the snapshot transaction stays read-only.
                masking.key(self.conn)
                self.conn.execute("BEGIN")
            self.masker = masking.for_user(self.conn, self.user)
            if self.masker is not None:
                self.query = {k: self.masker.unmask(self.conn, v) for k, v in self.query.items()}
                groups = tuple(g if g is None else self.masker.unmask(self.conn, g, path=True) for g in groups)
            result = fn(self, *groups)
            if result is STREAM_RESPONSE:
                return self._stream()
            headers = {"Cache-Control": "no-store"}
            headers.update(self.extra_headers)
            if self.set_cookie is not None:
                headers["Set-Cookie"] = self._cookie_header(self.set_cookie)
            if isinstance(result, Download):
                headers["Content-Disposition"] = f'attachment; filename="{result.filename}"'
                return self._send(self.status, self._download_body(result), result.content_type, headers)
            # The investigation summary uses the public pulse schema, and the live feed holds countries and
            # counts: neither contains identity fields.
            if self.masker is not None and fn not in (dashboard_investigation, live_feed_view):
                result = graph.mask_snapshot(result, self.masker) if fn is investigation_graph else self.masker.mask(result)
            self._send_api(result, headers)
        except ApiError as exc:
            self._send_error(exc.status, str(exc))
        except (auth.AuthError, queries.QueryError, improve.ChangeError, assets.AssetError,
                sources.WindowError, masking.Unavailable, agent_bundle.AgentError,
                live_feed.LiveFeedError, theme.ThemeError, endpoints.EndpointError, agent_api.AgentApiError) as exc:
            self._send_error(getattr(exc, "status", 400), str(exc))
        except OverflowError:
            # A path id or JSON integer past SQLite's signed 64-bit range. Not a Health incident.
            self._send_error(400, "integer is out of range")
        except Exception as exc:
            if self.conn is not None and self.conn.in_transaction:
                self.conn.execute("ROLLBACK")  # so the error record below commits
            record_error(self.conn, "api", exc, guidance=f"Unhandled error on {self.command} {parsed.path}")
            self._send(500, {"error": "internal error; it has been recorded on the Health page"},
                       extra_headers=self._unread_body_headers({"Cache-Control": "no-store"}))
        finally:
            if self.conn is not None:
                if self.conn.in_transaction:
                    self.conn.execute("ROLLBACK")  # the graph snapshot is read-only; end it explicitly
                self.conn.close()

    def _send_error(self, status, message):
        """Errors echo request values, and a viewer's pivot has already resolved to the real value: mask them.

        no-store matches a successful /api response so a shared cache cannot keep that echo.
        """
        payload = {"error": message}
        self._send(status, self.masker.mask(payload) if self.masker is not None else payload,
                   extra_headers=self._unread_body_headers({"Cache-Control": "no-store"}))

    def _download_body(self, download):
        if download.render is not None:
            return download.render(self.masker.mask(download.data) if self.masker else download.data)
        if self.masker is None:
            return download.body
        if download.content_type.startswith("application/json"):  # as data: escaped names, identity fields
            return json.dumps(self.masker.mask(json.loads(download.body)), sort_keys=True, indent=2).encode()
        if not download.content_type.startswith("text/"):
            raise ApiError(403, "this download is not available in the masked view")  # fail closed
        return self.masker.text(download.body.decode("utf-8")).encode("utf-8")

    def _authorize(self, role, csrf, fn=None, *, record_token_use=True):
        self.session_token = self._session_token()
        self.user = None
        if role == "public":
            return
        header = self.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            self.user = auth.token_user(self.conn, header[7:].strip(), record_use=record_token_use)
            if self.user is None:
                raise ApiError(401, "invalid or revoked API token")
            mutation_capabilities = {
                "ingest_json": "ingest", "ingest_upload": "ingest",
                "alert_note": "triage", "alert_status": "triage", "alert_assign": "triage",
                "incident_status": "triage",
                "agent_finding": "agent", "agent_run": "agent", "agent_alerted": "agent", "agent_observations_save": "agent",
                "agent_finding_unanalysable": "agent", "agent_queue": "agent",
            }
            capability = "read" if self.command == "GET" else mutation_capabilities.get(fn.__name__ if fn else "")
            if capability is None or capability not in self.user["capabilities"]:
                raise ApiError(403, "API token does not have the required capability")
            minimum = "analyst" if role == "ingest" else role
            if not auth.has_role(self.user, minimum):
                raise ApiError(403, f"requires the {minimum} role")
            if self.user["role"] == "viewer" and self.command != "GET":
                raise ApiError(403, "viewer tokens are read-only")
            return  # bearer tokens are not sent automatically by browsers, so no CSRF risk
        self.user = auth.session_user(self.conn, self.session_token, public_demo=self.app.config.public_demo)
        if self.user is None:
            raise ApiError(401, "authentication required")
        minimum = "analyst" if role == "ingest" else role
        if not auth.has_role(self.user, minimum):
            raise ApiError(403, f"requires the {minimum} role")
        if self.user["role"] == "viewer" and self.command != "GET" and fn not in VIEWER_WRITES:
            raise ApiError(403, "viewer accounts are read-only")
        if self.command == "POST" and csrf:
            sent = self.headers.get("X-CSRF-Token", "")
            if not sent.isascii() or not hmac.compare_digest(sent, self.user["csrf"]):
                raise ApiError(403, "missing or invalid CSRF token")

    def _stream(self):
        """Server-Sent Events: hello and a health snapshot, then published messages and heartbeats.

        Runs on this connection's own thread (ThreadingHTTPServer) until the client goes away.
        """
        self.conn.close()
        self.conn = None  # hold no database connection while streaming
        try:
            sub = stream.BROKER.subscribe()
        except stream.TooManySubscribers:
            return self._send(503, {"error": "too many live stream connections; retry later"},
                              extra_headers={"Cache-Control": "no-store"})
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self.close_connection = True
            report = self.app.health_snapshot.report()
            self._frame("hello", {"version": __version__, "user": self.user["username"],
                                  "heartbeat_seconds": stream.HEARTBEAT_SECONDS}, retry=3000)
            self._frame("health", {"partial": False, "status": report["status"], "checked_at": report["checked_at"],
                                   "checks": {c["name"]: c["status"] for c in report["checks"]}})
            while True:
                try:
                    kind, data = sub.get(timeout=stream.HEARTBEAT_SECONDS)
                except queue.Empty:
                    kind, data = "heartbeat", {"ts": now_iso(), "subscribers": stream.BROKER.active()}
                self._frame(kind, data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, OSError):
            pass  # client went away
        finally:
            stream.BROKER.unsubscribe(sub)

    def _frame(self, kind, data, retry=None):
        # Each frame must honor expiry, revocation and the current masking policy.
        try:
            self.conn = self.app.conn()
            self._authorize("viewer", False, event_stream, record_token_use=False)
            masker = masking.for_user(self.conn, self.user)
            data = masker.mask(data) if masker else data
        except (ApiError, sqlite3.Error, masking.Unavailable) as exc:
            raise ConnectionAbortedError("stream authorization unavailable") from exc
        finally:
            if self.conn is not None:
                self.conn.close()
                self.conn = None
        payload = (f"retry: {retry}\n".encode() if retry else b"") + \
            stream.frame(kind, data, stream.BROKER.next_id())
        self.wfile.write(payload)
        self.wfile.flush()

    def _cookie_header(self, token):
        parts = [f"{SESSION_COOKIE}={token}", "Path=/", "HttpOnly", "SameSite=Strict"]
        if self.app.config.secure_cookies:
            parts.append("Secure")
        if token:
            parts.append(f"Max-Age={self.cookie_max_age}")
        else:
            parts.append("Max-Age=0")
        return "; ".join(parts)

    def _static(self, path):
        """A file that exists is no-cache. A missing path or a non-GET is no-store, like an API error."""
        if self.command != "GET":
            return self._send(405, {"error": "method not allowed"},
                              extra_headers=self._unread_body_headers({"Cache-Control": "no-store"}))
        name = "index.html" if path in ("", "/") else path.lstrip("/")
        if path == "/overview":  # the website-style explainer page for Watchpost itself
            name = "overview.html"
        if name == "sitemap.xml":
            return self._send(410, b"gone", "text/plain", {"Cache-Control": "no-store"})
        names = static_assets.BUNDLES.get(path, (name,))
        root = STATIC_DIR.resolve()
        paths = tuple(static_assets.public_file(root, filename) for filename in names)
        if None in paths:
            return self._send(404, b"not found", "text/plain", {"Cache-Control": "no-store"})
        ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
        headers = {"Cache-Control": "no-cache"}
        compress = False
        if ctype.startswith("text/") or ctype.endswith("javascript"):
            ctype += "; charset=utf-8"
            headers["Vary"] = "Accept-Encoding"
            compress = static_assets.accepts_gzip(self.headers.get("Accept-Encoding", ""))
            if compress:
                headers["Content-Encoding"] = "gzip"
        body, etag = static_assets.representation(paths, compress)
        headers["ETag"] = etag
        validators = self.headers.get("If-None-Match", "")
        if any(tag.strip().removeprefix("W/") in ("*", etag) for tag in validators.split(",")):
            self.send_response(304)
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            return
        self._send(200, body, ctype, headers)


def make_server(config=None):
    config = config or Config.from_env()
    app = App(config)
    handler = type("BoundHandler", (Handler,), {"app": app})
    server = ThreadingHTTPServer((config.host, config.port), handler)
    server.daemon_threads = True
    return server, app


def main(before_serve=None):
    """`before_serve(app)` may start extra services; it returns an object with stop(), or None."""
    configure_logging()
    server, app = make_server()
    host, port = server.server_address[:2]
    log.info("Watchpost %s listening on http://%s:%s", __version__, host, port)
    if app.credentials_file:
        log.info("Initial admin/analyst passwords were generated and saved to %s", app.credentials_file)
    if host not in ("127.0.0.1", "localhost", "::1"):
        log.warning("Bound to %s: reachable beyond this machine. Set SIEM_SECURE_COOKIES=1 behind HTTPS.", host)
    service = before_serve(app) if before_serve else None
    warmer = NoiseLabWarmer(app.conn).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        warmer.stop()
        if service is not None:
            service.stop()
        app.storyline.stop()
        server.server_close()


if __name__ == "__main__":
    main()

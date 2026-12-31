"""Web attack detection from access logs: enumeration, request floods and the OWASP request patterns.

Every rule is a pure function (events, params) -> findings, like those in rules.py, which registers these.
The lists a rule matches against are its params, so they are edited on the Rules page as reviewed changes,
with no code change.

A stored event may carry `dropped` and `dropped_failed`: how many more requests like it, in the same minute,
aggregation.py counted without storing. Rules that count add them, so their ratios and rates are the true ones.

Access logs hold the method, path, query, status and agent. A request body is not in them.
"""

import ipaddress
import posixpath
import re
from collections import Counter
from urllib.parse import parse_qsl, unquote_plus, urlsplit

WEB_TYPES = ("web_request", "web_scan", "web_error")
_MESSAGE = re.compile(r"^([A-Z-]{1,10}) (\S+) -> (\d{3})(?: ua=(.*))?")
_ID_VALUE = re.compile(r"\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}", re.I)
_LONG_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}", re.I)
_OPERATOR_SPACE = re.compile(r"\s*([;|&`])\s*")
EXAMPLES = 5


def parse(event):
    """{"method", "path", "status", "agent"} from a web event's message, or None. Kept on the event."""
    if "_web" not in event:
        match = _MESSAGE.match(event.get("message") or "")
        event["_web"] = match and {"method": match[1], "path": match[2], "status": int(match[3]),
                                   "agent": match[4]}
    return event["_web"]


def decode(value):
    """Percent-decoded twice (%252e is still encoded after one pass) and lower-cased."""
    for _ in range(2):
        nxt = unquote_plus(value)
        if nxt == value:
            break
        value = nxt
    return value.lower()


def split(path):
    """(decoded path without its query, decoded query)."""
    base, _, query = path.partition("?")
    return decode(base), decode(query)


# Several rules read the same request: each reading is kept on the parsed request.

def _base(web):
    if "base" not in web:
        web["base"] = decode(web["path"].partition("?")[0])
    return web["base"]


def _pairs(web):
    if "pairs" not in web:
        web["pairs"] = query_pairs(web["path"]) if "?" in web["path"] else []
    return web["pairs"]


def query_pairs(path):
    """[(name, value)] of the query string, names lower-cased. Split before decoding, so %26 stays in a value."""
    query = path.partition("?")[2]
    return [(decode(k), decode(v)) for k, v in parse_qsl(query.replace(";", "%3B"), keep_blank_values=True)]


def template(path):
    """The shape of a request: identifiers in the path become {id} or {n}, query values {v}."""
    base, _, query = path.partition("?")
    segments = []
    for segment in base.split("/"):
        segments.append("{id}" if _LONG_ID.fullmatch(segment) else re.sub(r"\d+", "{n}", segment))
    shape = "/".join(segments)
    if query:
        names = sorted({part.partition("=")[0] for part in query.split("&") if part})
        shape += "?" + "&".join(f"{name}={{v}}" for name in names)
    return shape


def _identifiers(event, ignore):
    """[(slot, value)] an IDOR walk would change: id-shaped path segments and query values."""
    web = parse(event)
    if "ids" not in web:
        base = web["path"].partition("?")[0]
        segments = base.split("/")
        web["ids"] = [("/".join(segments[:i] + ["{id}"] + segments[i + 1:]), segment, None)
                      for i, segment in enumerate(segments) if _ID_VALUE.fullmatch(segment)]
        web["ids"] += [(f"{base}?{name}={{id}}", value, name)
                       for name, value in _pairs(web) if _ID_VALUE.fullmatch(value)]
    return [(slot, value) for slot, value, name in web["ids"] if name not in ignore]


# --- One request -----------------------------------------------------------------------------

def _has_pattern(text, pattern):
    """Substring match; a pattern ending in a letter or digit must not run on into a longer word."""
    start = text.find(pattern)
    while start >= 0:
        end = start + len(pattern)
        if not pattern[-1].isalnum() or end == len(text) or not (text[end].isalnum() or text[end] in "_="):
            return True
        start = text.find(pattern, start + 1)
    return False


def _command_injection(web, params):
    if "?" not in web["path"]:
        return None
    if "query" not in web:
        web["query"] = _OPERATOR_SPACE.sub(r"\1", split(web["path"])[1])
    query = web["query"]
    return next((p for p in (p.lower() for p in params["patterns"]) if _has_pattern(query, p)), None)


def _shell_access(web, params):
    base = _base(web)
    name = posixpath.basename(base)
    if name in {n.lower() for n in params["shell_names"]}:
        return name
    ext = posixpath.splitext(name)[1]
    if ext not in {e.lower() for e in params["shell_extensions"]}:
        return None
    if "/upload" in base:
        return f"{ext} under an upload folder"
    wanted = {p.lower() for p in params["shell_params"]}
    return next((f"{ext}?{key}=" for key, _ in _pairs(web) if key in wanted), None)


def _internal_host(host, names):
    if host in names:
        return True
    try:
        address = ipaddress.ip_address(int(host) if host.isdigit() else host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified


def _ssrf(web, params):
    names = {h.lower() for h in params["internal_hosts"]}
    schemes = tuple(s.lower() for s in params["url_schemes"])
    for key, value in _pairs(web):
        if schemes and value.startswith(schemes):
            return f"{key}={value[:80]}"
        if not value.startswith(("http://", "https://", "//")):
            continue
        try:
            host = urlsplit(value).hostname
        except ValueError:
            continue
        if host and _internal_host(host, names):
            return f"{key}={value[:80]}"
    return None


def _sensitive_path(web, params):
    if not 200 <= web["status"] < 400:
        return None
    base = _base(web).rstrip("/")
    for entry in (e.lower() for e in params["sensitive_paths"]):
        if entry.startswith("/"):
            # Whole segments: /admin does not match /administrator. Hidden files and folders (/.git) count
            # anywhere in the path; other entries only from the site root, so /docs/config is not one.
            anchor = "" if entry.startswith("/.") else "^"
            if re.search(anchor + re.escape(entry) + r"(?:$|[/.])", base):
                return entry
        elif base.endswith(entry):
            return entry
    return None


def _login(web, params):
    """A login attempt: a POST, or a refused request, on a login path."""
    if web["method"] != "POST" and web["status"] not in (401, 403, 404, 429):
        return None
    base = _base(web).rstrip("/")
    return next((p for p in (p.lower().rstrip("/") for p in params["login_paths"]) if base.endswith(p)), None)


def _nosql(web, params):
    """NoSQL operator markers, or prototype pollution, in a decoded query (OWASP A03)."""
    if "?" not in web["path"]:
        return None
    if "query" not in web:
        web["query"] = split(web["path"])[1]
    query = web["query"]
    return next((p for p in (p.lower() for p in params["nosql_patterns"]) if _has_pattern(query, p)), None)


def _graphql_introspection(web, params):
    """A request to a GraphQL endpoint that carries an introspection marker."""
    base = _base(web)
    if "query" not in web:
        web["query"] = split(web["path"])[1]
    endpoints = {e.lower() for e in params["graphql_endpoints"]}
    if not any(base.endswith(e) for e in endpoints):
        return None
    return next((m for m in (m.lower() for m in params["graphql_markers"])
                 if _has_pattern(web["query"], m) or _has_pattern(base, m)), None)


def _metadata_host(value, names):
    if value in names:
        return True
    try:
        address = ipaddress.ip_address(int(value) if value.isdigit() else value)
    except ValueError:
        return False
    # Link-local 169.254.0.0/16 and the AWS/GCP/Azure metadata specific ranges and addresses.
    return (address.is_link_local or address.is_loopback or address.is_private or address.is_unspecified
            or int(address) in _METADATA_LITERALS)


# Recognition-defeating metadata addresses that some classifiers fall back to "internal" for anyway.
_METADATA_LITERALS = frozenset(ipaddress.ip_address(h) for h in (
    "169.254.169.254", "169.254.170.2", "169.254.170.23", "169.254.169.253",
    "100.100.100.200", "100.100.100.204", "fd00:ec2::254", "fd00:ec2::253"))


def _metadata_ssrf(web, params):
    """A query value asking the server to fetch a cloud-metadata or loopback/private address."""
    names = {h.lower() for h in params["metadata_hosts"]}
    for key, value in _pairs(web):
        if not value.startswith(("http://", "https://", "//")):
            continue
        try:
            host = urlsplit(value).hostname
        except ValueError:
            continue
        if host and _metadata_host(host, names):
            return f"{key}={value[:80]}"
    return None


_ABSOLUTE = ("http://", "https://", "//")


def _redirect(web, params):
    """A redirect parameter whose value goes to an external host or a scripted location."""
    wanted = {p.lower() for p in params["redirect_params"]}
    trusted = {h.lower() for h in params["trusted_hosts"]}
    for key, value in _pairs(web):
        if key not in wanted or not value:
            continue
        lowered = value.lower()
        if "javascript:" in lowered or "data:text/html" in lowered:
            return f"{key}={value[:80]}"
        if not lowered.startswith(_ABSOLUTE):
            continue
        try:
            host = urlsplit(value).hostname
        except ValueError:
            continue
        if host and not _internal_host(host, trusted):
            return f"{key}={value[:80]}"
    return None


def _upload_webshell(web, params):
    """A POST/PUT that uploads a server-script filename into an upload folder."""
    if web["method"] not in ("POST", "PUT"):
        return None
    base = _base(web)
    uploads = {p.lower() for p in params["upload_paths"]}
    if not any(p in base for p in uploads):
        return None
    name = posixpath.basename(base)
    ext = posixpath.splitext(name)[1]
    if ext not in {e.lower() for e in params["upload_shell_extensions"]}:
        return None
    return f"{ext} under an upload folder"


# rule_id -> what in one request the rule matches, or None.
MATCHERS = {
    "web_command_injection": _command_injection,
    "web_shell_access": _shell_access,
    "web_ssrf_attempt": _ssrf,
    "web_sensitive_path_hit": _sensitive_path,
    "web_login_bruteforce": _login,
    "web_nosql_injection": _nosql,
    "web_graphql_introspection": _graphql_introspection,
    "web_metadata_ssrf": _metadata_ssrf,
    "web_open_redirect": _redirect,
    "web_upload_webshell": _upload_webshell,
}
# The rules whose single matching request must be stored even in a burst.
SINGLE_REQUEST = ("web_command_injection", "web_shell_access", "web_ssrf_attempt", "web_sensitive_path_hit",
                  "web_nosql_injection", "web_graphql_introspection", "web_metadata_ssrf",
                  "web_open_redirect", "web_upload_webshell")

# List parameters where removing an entry hides activity; `ignore_params` hides it by adding one.
LIST_PARAMS = {
    "patterns": "web_command_injection",
    "shell_extensions": "web_shell_access", "shell_params": "web_shell_access", "shell_names": "web_shell_access",
    "internal_hosts": "web_ssrf_attempt", "url_schemes": "web_ssrf_attempt",
    "sensitive_paths": "web_sensitive_path_hit",
    "login_paths": "web_login_bruteforce",
    "nosql_patterns": "web_nosql_injection",
    "graphql_endpoints": "web_graphql_introspection", "graphql_markers": "web_graphql_introspection",
    "metadata_hosts": "web_metadata_ssrf",
    "redirect_params": "web_open_redirect", "trusted_hosts": "web_open_redirect",
    "upload_paths": "web_upload_webshell", "upload_shell_extensions": "web_upload_webshell",
}


def covers(param, entries, event):
    """Whether `event` is one the rule matches, or skips, because of `entries` of a list parameter."""
    web = parse(event)
    if not web:
        return False
    if param == "ignore_params":
        return any(name in entries for name, _ in query_pairs(web["path"]))
    rule_id = LIST_PARAMS[param]
    empty = {name: [] for name, owner in LIST_PARAMS.items() if owner == rule_id}
    # One list alone, with the lists it needs to reach it.
    only = {**empty, param: list(entries)}
    if param == "shell_params":
        only["shell_extensions"] = [posixpath.splitext(split(web["path"])[0])[1]]
    if param == "shell_extensions":
        only["shell_params"] = [name for name, _ in query_pairs(web["path"])]
    return MATCHERS[rule_id](web, only) is not None


# --- Rules -----------------------------------------------------------------------------------

def _by_ip(events, params):
    """{ip: its parsed web events, oldest first}."""
    from .rules import _filtered, _group
    return _group([e for e in _filtered(events, params, WEB_TYPES) if parse(e)], "src_ip")


def _weights(event):
    """(requests, failed requests) this stored event stands for."""
    failed = parse(event)["status"] >= 400
    return 1 + event.get("dropped", 0), int(failed) + event.get("dropped_failed", 0)


def _windows(group, window, add, remove, hit):
    """rules._clusters for a test kept as running totals (`add`/`remove` one event, `hit()` for the window),
    in one pass: rules._clusters marks the whole window again for every event, which a burst makes slow."""
    from .rules import _epoch
    low, marked_to, clusters = 0, -1, []
    for high, event in enumerate(group):
        add(event)
        while _epoch(event) - _epoch(group[low]) > window:
            remove(group[low])
            low += 1
        if not hit():
            continue
        for i in range(max(low, marked_to + 1), high + 1):
            if not clusters or _epoch(group[i]) - _epoch(clusters[-1][-1]) > window:
                clusters.append([])
            clusters[-1].append(group[i])
        marked_to = high
    return clusters


def _enumerations(group, params):
    """Bursts of one address: many distinct paths, mostly refused."""
    needed, percent = params["distinct_paths"], params["failure_percent"]
    paths, totals = Counter(), [0, 0]

    def change(event, sign):
        total, failed = _weights(event)
        totals[0] += sign * total
        totals[1] += sign * failed
        web = parse(event)
        if web["status"] >= 400:
            paths[web["path"]] += sign
            if not paths[web["path"]]:
                del paths[web["path"]]

    return _windows(group, params["window_seconds"], lambda e: change(e, 1), lambda e: change(e, -1),
                    lambda: len(paths) >= needed and totals[1] * 100 >= percent * totals[0])


def _examples(paths):
    return ", ".join(p[:60] for p in list(paths)[:EXAMPLES])


def web_enumeration(events, params):
    from .rules import _finding
    findings = []
    for ip, group in _by_ip(events, params).items():
        for cluster in _enumerations(group, params):
            refused = dict.fromkeys(parse(e)["path"] for e in cluster if parse(e)["status"] >= 400)
            total = sum(_weights(e)[0] for e in cluster)
            findings.append(_finding(
                ip, cluster,
                f"Resource enumeration from {ip}: {len(refused)} missing paths",
                f"{ip} made {total} requests between {cluster[0]['ts']} and {cluster[-1]['ts']}, mostly refused "
                f"({len(refused)} distinct refused paths stored, e.g. {_examples(refused)}). Threshold: "
                f"{params['distinct_paths']} paths, {params['failure_percent']}% refused, within "
                f"{params['window_seconds']}s.",
            ))
    return findings


def web_enumeration_hit(events, params):
    from .rules import _epoch, _finding
    findings = []
    for ip, group in _by_ip(events, params).items():
        for cluster in _enumerations(group, params):
            start, end = _epoch(cluster[0]), _epoch(cluster[-1]) + params["window_seconds"]
            refused = {split(parse(e)["path"])[0] for e in cluster if parse(e)["status"] >= 400}
            hits = [e for e in group if start <= _epoch(e) <= end and parse(e)["status"] < 400
                    and split(parse(e)["path"])[0] not in refused | {"/"}]
            if not hits:
                continue
            found = dict.fromkeys(parse(e)["path"] for e in hits)
            findings.append(_finding(
                ip, hits,
                f"Enumeration from {ip} found {len(found)} path{'s' if len(found) > 1 else ''}",
                f"While {ip} was probing for paths, these requests succeeded: {_examples(found)}. "
                "Check what they return.",
            ))
    return findings


def web_id_enumeration(events, params):
    from .rules import _finding
    needed = params["distinct_values"]
    ignore = {p.lower() for p in params["ignore_params"]}
    findings = []
    for ip, group in _by_ip(events, params).items():
        walked = [e for e in group if _identifiers(e, ignore)]
        values, full = {}, set()

        def change(event, sign):
            for slot, value in _identifiers(event, ignore):
                seen = values.setdefault(slot, Counter())
                seen[value] += sign
                if not seen[value]:
                    del seen[value]
                (full.add if len(seen) >= needed else full.discard)(slot)

        for cluster in _windows(walked, params["window_seconds"], lambda e: change(e, 1),
                                lambda e: change(e, -1), lambda: bool(full)):
            slots = {}
            for e in cluster:
                for slot, value in _identifiers(e, ignore):
                    slots.setdefault(slot, set()).add(value)
            slot = max(slots, key=lambda s: len(slots[s]))
            answered = sum(1 for e in cluster if parse(e)["status"] < 400)
            worked = answered * 2 >= len(cluster)
            findings.append(_finding(
                ip, cluster,
                f"{'Possible IDOR' if worked else 'Identifier enumeration'} from {ip}: "
                f"{len(slots[slot])} values of {slot[:80]}",
                f"{ip} requested {len(slots[slot])} different values of {slot[:80]} between {cluster[0]['ts']} "
                f"and {cluster[-1]['ts']}; {answered} of {len(cluster)} stored requests succeeded"
                f"{', so data may have been read' if worked else ''}. Threshold: {needed} values within "
                f"{params['window_seconds']}s.",
            ))
    return findings


def web_flood(events, params):
    from .rules import _finding
    needed = params["requests"]
    findings = []
    for ip, group in _by_ip(events, params).items():
        total = [0]

        def change(event, sign):
            total[0] += sign * _weights(event)[0]

        for cluster in _windows(group, params["window_seconds"], lambda e: change(e, 1),
                                lambda e: change(e, -1), lambda: total[0] >= needed):
            count = sum(_weights(e)[0] for e in cluster)
            findings.append(_finding(
                ip, cluster,
                f"Request flood from {ip}: {count} requests",
                f"{ip} sent {count} requests between {cluster[0]['ts']} and {cluster[-1]['ts']}. "
                f"Threshold: {needed} within {params['window_seconds']}s.",
            ))
    return findings


def _matching(rule_id, events, params, needed, title, explain):
    """Findings for the rules that judge requests one at a time, `needed` of them in the window."""
    from .rules import _finding
    findings = []
    for ip, group in _by_ip(events, params).items():
        matched = [(e, found) for e in group if (found := MATCHERS[rule_id](parse(e), params))]
        what = {e["id"]: found for e, found in matched}
        inside = [0]

        def change(sign):
            inside[0] += sign

        for cluster in _windows([e for e, _ in matched], params["window_seconds"], lambda e: change(1),
                                lambda e: change(-1), lambda: inside[0] >= needed):
            count = len(cluster)  # stored requests: what was not stored cannot be told apart
            seen = dict.fromkeys(what[e["id"]] for e in cluster)
            paths = dict.fromkeys(f"{parse(e)['method']} {parse(e)['path'][:80]} -> {parse(e)['status']}"
                                  for e in cluster)
            findings.append(_finding(
                ip, cluster, title.format(ip=ip, count=count),
                f"{explain.format(ip=ip, count=count)} Matched: {_examples(seen)}. "
                f"Requests: {'; '.join(list(paths)[:EXAMPLES])}."))
    return findings


def web_command_injection(events, params):
    return _matching("web_command_injection", events, params, 1, "Injection attempt from {ip}",
                     "{ip} sent {count} request(s) whose query holds command, NoSQL or template injection.")


def web_shell_access(events, params):
    return _matching("web_shell_access", events, params, 1, "Web shell request from {ip}",
                     "{ip} sent {count} request(s) that look like the use of a web shell.")


def web_ssrf_attempt(events, params):
    return _matching("web_ssrf_attempt", events, params, 1, "Server-side request forgery attempt from {ip}",
                     "{ip} asked the server {count} time(s) to fetch an internal address or file.")


def web_sensitive_path_hit(events, params):
    return _matching("web_sensitive_path_hit", events, params, 1, "Sensitive path served to {ip}",
                     "The server answered {count} request(s) from {ip} for a sensitive path without refusing.")


def web_nosql_injection(events, params):
    return _matching("web_nosql_injection", events, params, 1, "NoSQL / prototype pollution attempt from {ip}",
                     "{ip} sent {count} request(s) whose query holds a NoSQL operator or a prototype-pollution "
                     "marker. Secrets and JSON bodies are not in an access log, so only the visible query is read.")


def web_graphql_introspection(events, params):
    return _matching("web_graphql_introspection", events, params, 1, "GraphQL introspection from {ip}",
                     "{ip} sent {count} request(s) to a GraphQL endpoint carrying an introspection query "
                     "(`__schema`, `__type`, introspectionQuery), which dumps the whole API schema.")


def web_metadata_ssrf(events, params):
    return _matching("web_metadata_ssrf", events, params, 1, "Metadata / internal fetch attempt from {ip}",
                     "{ip} asked the server {count} time(s) to fetch a cloud-metadata or loopback/private "
                     "address. Fetching the metadata service can leak the server's IAM credentials.")


def web_open_redirect(events, params):
    return _matching("web_open_redirect", events, params, 1, "Open redirect from {ip}",
                     "{ip} sent {count} request(s) whose redirect parameter points at an external or "
                     "scripted location. Open redirects are a phishing and credential-capture vector.")


def web_upload_webshell(events, params):
    return _matching("web_upload_webshell", events, params, 1, "Web shell filed into an upload folder",
                     "{ip} POST/PUT a server-script file into an upload folder. "
                     "The file may have been written; the landing side is not in an access log.")


def web_login_bruteforce(events, params):
    return _matching("web_login_bruteforce", events, params, params["threshold"],
                     "Web login guessing from {ip}: {count} attempts",
                     "{ip} made {count} login attempts. A failed login answered with 200 cannot be told "
                     "from a successful one in an access log.")


FUNCTIONS = {f.__name__: f for f in (
    web_enumeration, web_enumeration_hit, web_id_enumeration, web_flood, web_command_injection,
    web_shell_access, web_ssrf_attempt, web_sensitive_path_hit, web_login_bruteforce,
    web_nosql_injection, web_graphql_introspection, web_metadata_ssrf, web_open_redirect,
    web_upload_webshell)}


def _rule(rule_id, name, description, technique_ids, severity, params):
    from .attack import techniques
    return {"id": rule_id, "name": name, "description": description, "techniques": techniques(*technique_ids),
            "severity": severity, "params": {**params, "ignore_ips": []}}


_BURST = {"distinct_paths": 20, "failure_percent": 80, "window_seconds": 300}

RULES = [
    _rule("web_enumeration", "Web resource enumeration from one IP",
          "Fires when one source IP requests at least `distinct_paths` different paths that are refused, with at "
          "least `failure_percent` of its requests refused, within `window_seconds`. Directory brute force and "
          "forced browsing (OWASP A01). Order does not matter, so shuffled word lists are caught.",
          ("T1595.003",), "medium", _BURST),
    _rule("web_enumeration_hit", "Successful request during web enumeration",
          "Fires when a source IP that is enumerating (same test as web_enumeration) gets a success on a path "
          "other than /, during the burst or `window_seconds` after it. The enumeration found something.",
          ("T1595.003",), "high", _BURST),
    _rule("web_id_enumeration", "Identifier walking (IDOR)",
          "Fires when one source IP requests at least `distinct_values` different values of one query parameter "
          "or numeric path segment within `window_seconds`, whatever the answers (OWASP A01). "
          "`ignore_params` lists parameters that change normally, such as paging.",
          ("T1595.003", "T1119"), "medium",
          {"distinct_values": 20, "window_seconds": 300,
           "ignore_params": ["_", "t", "ts", "v", "cb", "page", "offset", "limit"]}),
    _rule("web_flood", "Request flood from one IP",
          "Fires when one source IP sends at least `requests` web requests within `window_seconds`, counting "
          "requests that were aggregated and not stored one by one. Denial of service or an aggressive tool.",
          ("T1499", "T1499.002"), "medium", {"requests": 600, "window_seconds": 60}),
    _rule("web_command_injection", "Command, NoSQL or template injection attempt",
          "Fires when a request's query string holds one of `patterns` (OWASP A03). SQL injection and script "
          "tags are already classified as scanning. Request bodies are not in access logs.",
          ("T1190", "T1059.004"), "high",
          {"patterns": [";id", ";cat", ";ls", ";whoami", ";uname", ";wget", ";curl", ";nc", "|id", "|cat",
                        "|whoami", "|sh", "|bash", "&&id", "&&whoami", "&&cat", "`id`", "`whoami`", "$(",
                        "/bin/sh", "/bin/bash", "cmd.exe", "powershell", "[$ne]", "[$gt]", "[$regex]", "[$where]",
                        "{{7*7}}", "${7*7}", "<%="],
           "window_seconds": 300}),
    _rule("web_shell_access", "Web shell request",
          "Fires on a request for a file in `shell_names`, or for a server script (`shell_extensions`) with a "
          "command parameter (`shell_params`) or under an upload folder (OWASP A08). Any answer counts.",
          ("T1505.003",), "high",
          {"shell_extensions": [".php", ".phtml", ".php5", ".jsp", ".jspx", ".aspx", ".asp", ".cgi"],
           "shell_params": ["cmd", "exec", "command", "shell", "execute", "system"],
           "shell_names": ["shell.php", "cmd.php", "c99.php", "r57.php", "webshell.php", "cmd.jsp", "cmd.aspx"],
           "window_seconds": 300}),
    _rule("web_ssrf_attempt", "Server-side request forgery attempt",
          "Fires when a query value is a URL to a loopback, private or link-local address or a name in "
          "`internal_hosts`, or starts with a scheme in `url_schemes` (OWASP A10).",
          ("T1190", "T1552.005"), "high",
          {"internal_hosts": ["localhost", "metadata.google.internal"], "url_schemes": ["file:", "gopher:", "dict:"],
           "window_seconds": 300}),
    _rule("web_sensitive_path_hit", "Sensitive path served",
          "Fires when a request for one of `sensitive_paths` is answered with 2xx or 3xx (OWASP A01, A05). An "
          "entry starting with /. matches that segment anywhere, another starting with / matches from the site "
          "root, and any other entry matches the end of the path. Add your own administrators to `ignore_ips`.",
          ("T1595.003", "T1005"), "medium",
          {"sensitive_paths": ["/.env", "/.git", "/.svn", "/.aws", "/.ssh", "/.htpasswd", "/backup", "/admin",
                               "/config", "/server-status", "/phpinfo.php", ".bak", ".old", ".sql", ".zip",
                               ".tar.gz"],
           "window_seconds": 300}),
    _rule("web_login_bruteforce", "Web login brute force",
          "Fires when one source IP makes at least `threshold` login attempts (a POST, or a 401, 403, 404 or "
          "429) on a path ending in one of `login_paths` within `window_seconds` (OWASP A07).",
          ("T1110.001",), "high",
          {"threshold": 10, "window_seconds": 300,
           "login_paths": ["/login", "/signin", "/sign-in", "/auth", "/wp-login.php", "/api/login", "/session"]}),
    _rule("web_nosql_injection", "NoSQL / prototype pollution attempt",
          "Fires when a request's query string holds one of `nosql_patterns` (OWASP A03): NoSQL operators "
          "such as `[$ne]`, `[$gt]`, `[$regex]`, `$where`, or prototype-pollution markers such as `__proto__` "
          "and `constructor[prototype]`. Request bodies are not in access logs, so JSON NoSQL injection in a "
          "body is not seen here.",
          ("T1190", "T1059.004"), "high",
          {"nosql_patterns": ["[$ne]", "[$gt]", "[$lt]", "[$gte]", "[$lte]", "[$nin]", "[$in]", "[$exists]",
                              "[$regex]", "[$elemMatch]", "[$where]", "$where", "__proto__",
                              "constructor[prototype]", "constructor.prototype",
                              "constructor[prototype][__proto__]"],
           "window_seconds": 300}),
    _rule("web_graphql_introspection", "GraphQL introspection",
          "Fires when a request to a path ending in one of `graphql_endpoints` carries an introspection marker "
          "from `graphql_markers` (`__schema`, `introspectionQuery`, `__type`). Introspection lists the whole "
          "API schema and is the usual first step against a GraphQL endpoint.",
          ("T1595.003", "T1190"), "medium",
          {"graphql_endpoints": ["/graphql", "/graphiql", "/playground", "/v1/graphql", "/api/graphql", "/gql"],
           "graphql_markers": ["__schema", "introspectionquery", "__type", "{__schema"],
           "window_seconds": 300}),
    _rule("web_metadata_ssrf", "Cloud metadata / internal fetch request",
          "Fires when a query value is a URL to the cloud-metadata address space (AWS `169.254.169.254`, "
          "GCP `metadata.google.internal`, Tencent `100.100.100.200`, IPv6 link-local) or any loopback/private "
          "address in `metadata_hosts`. A successful fetch can hand over the server's IAM credentials "
          "(T1552.005). This is the high-value subset of `web_ssrf_attempt`, raised to high.",
          ("T1190", "T1552.005"), "high",
          {"metadata_hosts": ["localhost", "169.254.169.254", "metadata.google.internal", "metadata",
                              "instance-data"], "window_seconds": 300}),
    _rule("web_open_redirect", "Open redirect in a request",
          "Fires when an authentication-oriented redirect parameter in `redirect_params` (`next`, `redirect`, "
          "`return`, `callback`, ...) points at an external host (not in `trusted_hosts`), or at a `javascript:` / "
          "`data:` location. Generic link parameters such as `url` are left out deliberately: following a link is "
          "not a redirect. Open redirects are a phishing and credential-capture vector.",
          ("T1190",), "medium",
          {"redirect_params": ["next", "redirect", "redirect_url", "redirect_uri", "return", "returnurl",
                               "return_to", "callback", "continue", "goto", "target", "login_redirect"],
           "trusted_hosts": ["localhost", "127.0.0.1"], "window_seconds": 300}),
    _rule("web_upload_webshell", "Web shell filed into an upload folder",
          "Fires when a POST or PUT request to a path containing one of `upload_paths` targets a "
          "server-script filename ending in one of `upload_shell_extensions`. A web shell is usually *written* "
          "by upload and then *served*; the served half is `web_shell_access`. Writing an executable code file "
          "under a web root is the delivery of a webshell (T1505.003).",
          ("T1505.003",), "high",
          {"upload_paths": ["/upload", "/uploads", "/avatar", "/media", "/files", "/images/upload", "/import"],
           "upload_shell_extensions": [".php", ".phtml", ".php5", ".php7", ".jsp", ".jspx", ".aspx", ".asp",
                                       ".cgi", ".pl", ".rb", ".py", ".sh"],
           "window_seconds": 300}),
]

PARAM_SCHEMA = {
    "distinct_paths": ("int", 2, 10000),
    "failure_percent": ("int", 1, 100),
    "distinct_values": ("int", 2, 10000),
    "requests": ("int", 2, 1_000_000),
    "ignore_params": ("list", 0, 500),
    "patterns": ("list", 1, 500),
    "shell_extensions": ("list", 1, 500),
    "shell_params": ("list", 0, 500),
    "shell_names": ("list", 0, 500),
    "internal_hosts": ("list", 0, 500),
    "url_schemes": ("list", 0, 500),
    "sensitive_paths": ("list", 1, 500),
    "login_paths": ("list", 1, 500),
    "nosql_patterns": ("list", 1, 500),
    "graphql_endpoints": ("list", 1, 500),
    "graphql_markers": ("list", 1, 500),
    "metadata_hosts": ("list", 0, 500),
    "redirect_params": ("list", 1, 500),
    "trusted_hosts": ("list", 0, 500),
    "upload_paths": ("list", 1, 500),
    "upload_shell_extensions": ("list", 1, 500),
}

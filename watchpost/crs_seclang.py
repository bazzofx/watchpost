"""Reads the OWASP Core Rule Set files in crs_rules/ (ModSecurity SecLang) without changing them.

Only the syntax CRS uses is understood, and anything else raises CrsError: a rule is never silently dropped.

WatchPost holds access-log fields only, so every detection rule gets a status:
- "full": everything it inspects is stored;
- "url-only": it also inspects the body, cookies or XML, which are not stored, so it sees the URL side alone;
- "unsupported": it cannot run here, with the reason.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path

RULES_DIR = Path(__file__).parent / "crs_rules"

# Stored on a web event, so a rule reading only these sees everything it was written for.
FULL = frozenset((
    "REQUEST_METHOD", "REQUEST_FILENAME", "REQUEST_BASENAME", "REQUEST_URI", "REQUEST_URI_RAW", "QUERY_STRING",
    "ARGS_GET", "ARGS_GET_NAMES", "REQUEST_PROTOCOL", "REQUEST_LINE", "RESPONSE_STATUS"))
HEADERS = frozenset(("user-agent", "referer"))  # the request headers a combined access log holds
PARTIAL = frozenset(("ARGS", "ARGS_NAMES", "REQUEST_HEADERS"))  # the query or two headers of the whole
DERIVED = frozenset(("TX", "MATCHED_VAR", "MATCHED_VARS", "MATCHED_VAR_NAME"))  # built while a rule runs

# Request files that hold detection rules, and what each one is about.
CATEGORIES = {
    "911": "protocol", "913": "scanner", "920": "protocol", "921": "protocol", "922": "protocol",
    "930": "lfi", "931": "rfi", "932": "rce", "933": "php", "934": "generic", "941": "xss", "942": "sqli",
    "943": "session", "944": "java"}
SCORES = {"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2}
TRANSFORMS = frozenset((
    "base64Decode", "cmdLine", "compressWhitespace", "cssDecode", "escapeSeqDecode", "hexEncode",
    "htmlEntityDecode", "jsDecode", "length", "lowercase", "normalizePath", "normalizePathWin", "removeCommentsChar",
    "removeNulls", "removeWhitespace", "replaceComments", "sha1", "urlDecodeUni", "utf8toUnicode"))
OPERATORS = frozenset((
    "rx", "pm", "pmFromFile", "within", "contains", "streq", "endsWith", "beginsWith", "eq", "ge", "gt", "lt",
    "validateByteRange", "validateUrlEncoding", "validateUtf8Encoding", "unconditionalMatch",
    "detectSQLi", "detectXSS", "ipMatch"))

_DIRECTIVES = ("SecRule", "SecAction", "SecMarker", "SecComponentSignature", "SecRuleUpdateTargetById")
_ADDS_SCORE = re.compile(r"tx\.(?:in|out)bound_anomaly_score_pl\d=\+", re.I)
_TOKEN = re.compile(r'"((?:\\"|\\(?!")|[^"\\])*)"|(\S+)', re.S)
_ACTION = re.compile(r"\s*([A-Za-z]+)(?::('(?:\\.|[^'\\])*'|[^,]*))?\s*(?:,|$)", re.S)
_TARGET = re.compile(r"([!&])?([A-Za-z_]+)(?::(/(?:\\.|[^/\\])*/|[^|]+))?(?:\||$)")


class CrsError(ValueError):
    pass


@dataclass(frozen=True)
class Target:
    collection: str
    selector: str | None   # a name, or /regex/
    count: bool            # & : the number of values, not the values


@dataclass
class Link:
    targets: list
    excluded: list
    op: str
    arg: str
    negate: bool
    transforms: tuple
    capture: bool
    multi: bool
    setvars: list          # [(name, value)] without the anomaly score ones
    controls: list = field(default_factory=list)   # [(ctl name, value)] that switch off a rule or a target


@dataclass
class Rule:
    id: int
    file: str
    links: list
    msg: str = ""
    severity: str = ""
    paranoia: int = 0
    category: str = ""
    detects: bool = False  # adds to the CRS anomaly score
    status: str = "helper"
    reason: str = ""
    tags: list = field(default_factory=list)


def _directives(text):
    """Logical lines: comment lines dropped, continuation lines joined."""
    buffer = ""
    for line in text.split("\n"):
        line = line.rstrip("\r")
        if line.lstrip().startswith("#"):
            continue
        if line.endswith("\\"):
            buffer += line[:-1].lstrip() if buffer else line[:-1]
            continue
        buffer += line.lstrip() if buffer else line
        if buffer.strip():
            yield buffer.strip()
        buffer = ""


def _tokens(line):
    return [quoted.replace('\\"', '"') if not bare else bare for quoted, bare in _TOKEN.findall(line)]


def _actions(text):
    """[(name, value)] of an action list; quotes around a value are removed."""
    out, position = [], 0
    text = text.strip()
    while position < len(text):
        match = _ACTION.match(text, position)
        if not match:
            raise CrsError(f"cannot read actions: {text[position:position + 60]!r}")
        value = match[2] or ""
        if value.startswith("'"):
            value = value[1:-1].replace("\\'", "'")
        out.append((match[1], value))
        position = match.end()
    return out


def _targets(text):
    targets, excluded, position = [], [], 0
    while position < len(text):
        match = _TARGET.match(text, position)
        if not match:
            raise CrsError(f"cannot read variables: {text[position:]!r}")
        item = Target(match[2].upper(), match[3], match[1] == "&")
        (excluded if match[1] == "!" else targets).append(item)
        position = match.end()
    return targets, excluded


def _link(variables, operator, actions):
    targets, excluded = _targets(variables)
    negate = operator.startswith("!")
    operator = operator[1:] if negate else operator
    if operator.startswith("@"):
        op, _, arg = operator[1:].partition(" ")
        arg = arg.strip()
    else:
        op, arg = "rx", operator
    if op not in OPERATORS:
        raise CrsError(f"unknown operator @{op}")
    transforms, setvars = [], []
    for name, value in actions:
        if name == "t":
            if value == "none":
                transforms = []
            elif value in TRANSFORMS:
                transforms.append(value)
            else:
                raise CrsError(f"unknown transformation t:{value}")
        elif name == "setvar" and "anomaly_score" not in value:
            key, _, setting = value.partition("=")
            if key.lower().startswith("tx."):
                setvars.append((key[3:], setting))
    names = {name for name, _ in actions}
    controls = [value.partition("=")[::2] for name, value in actions if name == "ctl"]
    return Link(targets, excluded, op, arg, negate, tuple(transforms), "capture" in names, "multiMatch" in names,
                setvars, [(key, value) for key, value in controls if key.startswith("ruleRemove")])


def _read(path):
    """[Rule] of one file, chains joined. Read as bytes (latin-1): CRS patterns match bytes, not characters."""
    rules, pending = [], None
    for line in _directives(path.read_bytes().decode("latin-1")):
        parts = _tokens(line)
        if parts[0] not in _DIRECTIVES:
            raise CrsError(f"{path.name}: unknown directive {parts[0]}")
        if parts[0] == "SecRule":
            variables, operator, action_text = parts[1], parts[2], parts[3] if len(parts) > 3 else ""
            actions = _actions(action_text)
            link = _link(variables, operator, actions)
        elif parts[0] == "SecAction":
            actions = _actions(parts[1])
            link = _link("", "@unconditionalMatch", actions)
        else:
            continue
        if pending:
            pending[0].links.append(link)
        else:
            values = dict(actions)
            if "id" not in values:
                raise CrsError(f"{path.name}: rule without an id")
            pending = (Rule(int(values["id"]), path.name, [link]), actions)
        rule, head = pending
        if any(name == "setvar" and _ADDS_SCORE.search(value) for name, value in actions):
            rule.detects = True
        if "chain" in {name for name, _ in actions}:
            continue
        for name, value in head:
            if name == "msg":
                rule.msg = value.encode("latin-1").decode("utf-8", "replace")
            elif name == "tag":
                rule.tags.append(value)
                if value.startswith("paranoia-level/"):
                    rule.paranoia = int(value.rpartition("/")[2])
        severity = [value for name, value in head if name == "severity"]
        rule.severity = severity[0].upper() if severity else ""
        rules.append(rule)
        pending = None
    return rules


def _available(target, count_ok=("ARGS", "TX")):
    name = target.collection
    if target.count and name not in count_ok:
        return None  # "this header is missing" cannot be told from "the log does not hold it"
    if name == "REQUEST_HEADERS" and target.selector:
        return "full" if target.selector.lower() in HEADERS else None
    if name in FULL or name in DERIVED:
        return "full"
    return "partial" if name in PARTIAL else None


def _classify(rule, defaults):
    """(status, reason) of a detection rule."""
    if rule.file.startswith("RESPONSE"):
        return "unsupported", "inspects the response, which access logs do not hold"
    status = "full"
    for link in rule.links:
        if link.op in ("detectSQLi", "detectXSS"):
            return "unsupported", f"needs libinjection (@{link.op})"
        if "%{request_headers." in link.arg.lower():
            return "unsupported", "compares with a request header the log does not hold"
        for target in link.targets:
            if target.count and target.collection == "TX" and (target.selector or "").lower() not in defaults:
                return "unsupported", f"the CRS setting {target.selector} is not set by default"
        found = [_available(t) for t in link.targets]
        if link.targets and not any(found):
            names = ", ".join(sorted({t.collection + (f":{t.selector}" if t.selector else "") for t in link.targets}))
            return "unsupported", f"inspects only {names[:120]}, which access logs do not hold"
        if "partial" in found or None in found:
            status = "url-only"
    return status, ""


def version(directory=RULES_DIR):
    return (directory / "VERSION").read_text(encoding="utf-8").split("\n", 1)[0].strip()


def load(directory=RULES_DIR):
    """(rules in file order, {tx name: default value})."""
    rules = []
    for path in sorted(directory.glob("*.conf")):
        rules.extend(_read(path))
    defaults = {}
    for rule in rules:
        if "-901-" in rule.file:
            for link in rule.links:
                for name, value in link.setvars:
                    defaults.setdefault(name.lower(), value)
    for rule in rules:
        number = rule.file.split("-")[1]
        rule.category = CATEGORIES.get(number, "")
        if rule.detects:
            rule.status, rule.reason = _classify(rule, defaults)
    return rules, defaults

"""Evaluates the OWASP Core Rule Set against a web event's stored request fields.

`evaluate(event)` reads method, url, http_version, user_agent, referer and status_code as they are stored and
returns the CRS rules that match. It never changes the event. The rules are read unchanged from crs_rules/ by
crs_seclang.py; rules that need a body, cookies, other headers or a response are not run (see that module).

A match says a request *looks like* an attack. It does not say the attack worked.

Values are handled as byte strings (one character per byte, latin-1), as CRS patterns expect.
"""

import base64
import hashlib
import re
import threading
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote_to_bytes

from . import crs_seclang

try:   # the pattern parser moved in Python 3.11
    from re import _parser
except ImportError:
    import sre_parse as _parser

CACHED_LENGTH = 600   # longer values are rarely repeated, and keeping them would cost memory
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


@dataclass(frozen=True)
class Match:
    id: int
    category: str
    score: int
    field: str     # the CRS variable that matched, such as ARGS:id
    matched: str   # a short piece of the value
    msg: str
    paranoia: int


# --- Transformations (ModSecurity's, on byte strings) ----------------------------------------

def _low_byte(code):
    """%uXXXX and \\uXXXX keep the low byte; full-width ASCII becomes ASCII."""
    return chr(code - 0xFEE0) if 0xFF01 <= code <= 0xFF5E else chr(code & 0xFF)


def _url_decode(value):
    if "%" not in value and "+" not in value:
        return value
    value = re.sub(r"%[uU]([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})|\+",
                   lambda m: _low_byte(int(m[1], 16)) if m[1] else chr(int(m[2], 16)) if m[2] else " ", value)
    return value


def _utf8_to_unicode(value):
    if value.isascii():
        return value
    def one(match):
        try:
            return f"%u{ord(match[0].encode('latin-1').decode('utf-8')):04x}"
        except UnicodeDecodeError:
            return match[0]
    return re.sub(r"[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}", one, value)


_ENTITIES = {"quot": '"', "amp": "&", "lt": "<", "gt": ">", "nbsp": "\xa0"}


def _html_decode(value):
    if "&" not in value:
        return value
    def one(match):
        if match[1]:
            return chr(int(match[1], 16) & 0xFF)   # zero padding can be any length
        if match[2]:
            return chr(int(match[2][-4000:]) & 0xFF)
        return _ENTITIES[match[3].lower()]
    return re.sub(r"&(?:#[xX]([0-9a-fA-F]+)|#([0-9]+)|((?i:quot|amp|lt|gt|nbsp)));?", one, value)


_CONTROL = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}


def _js_decode(value):
    if "\\" not in value:
        return value
    def one(match):
        if match[1]:
            return _low_byte(int(match[1], 16))
        if match[2]:
            return chr(int(match[2], 16))
        if match[3]:
            return chr(int(match[3], 8) & 0xFF)
        return _CONTROL.get(match[4], match[4])
    return re.sub(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([0-7]{1,3})|(.))", one, value, flags=re.S)


def _css_decode(value):
    if "\\" not in value:
        return value
    def one(match):
        if match[1]:
            return _low_byte(int(match[1], 16))
        return "" if match[2] == "\n" else match[2]
    return re.sub(r"\\(?:([0-9a-fA-F]{1,6})[ \t\n\r\f\v]?|(.))", one, value, flags=re.S)


def _normalize_path(value):
    if "/" not in value:
        return value
    absolute, trailing = value.startswith("/"), value.endswith(("/", "/.", "/.."))
    out = []
    for segment in value.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if out and out[-1] != "..":
                out.pop()
                continue
            if absolute:
                continue
        out.append(segment)
    joined = "/".join(out)
    return ("/" if absolute else "") + joined + ("/" if trailing and joined else "")


def _cmd_line(value):
    value = re.sub(r"[\\\"'^]", "", value)
    value = re.sub(r"[\s,;]+", " ", value)
    return re.sub(r" (?=[/(])", "", value).translate(_ASCII_LOWER)


def _base64_decode(value):
    good = re.match(r"[A-Za-z0-9+/]*", value)[0]
    good = good[:len(good) - (len(good) % 4 == 1)]
    return base64.b64decode(good + "=" * (-len(good) % 4)).decode("latin-1")


TRANSFORMS = {
    "urlDecodeUni": _url_decode,
    "utf8toUnicode": _utf8_to_unicode,
    "htmlEntityDecode": _html_decode,
    "jsDecode": _js_decode,
    "escapeSeqDecode": _js_decode,
    "cssDecode": _css_decode,
    "lowercase": lambda v: v.translate(_ASCII_LOWER),
    "removeNulls": lambda v: v.replace("\0", ""),
    "compressWhitespace": lambda v: re.sub(r"[\s\xa0]+", " ", v),
    "removeWhitespace": lambda v: re.sub(r"[\s\xa0]+", "", v),
    "replaceComments": lambda v: re.sub(r"/\*.*?(?:\*/|\Z)", " ", v, flags=re.S) if "/*" in v else v,
    "removeCommentsChar": lambda v: re.sub(r"/\*|\*/|--|#", "", v),
    "normalizePath": _normalize_path,
    "normalizePathWin": lambda v: _normalize_path(v.replace("\\", "/")),
    "cmdLine": _cmd_line,
    "base64Decode": _base64_decode,
    "length": lambda v: str(len(v)),
    "sha1": lambda v: hashlib.sha1(v.encode("latin-1", "replace"), usedforsecurity=False).digest().decode("latin-1"),
    "hexEncode": lambda v: v.encode("latin-1", "replace").hex(),
}


@lru_cache(maxsize=50_000)
def _cached_transform(name, value):
    return TRANSFORMS[name](value)


def _transform(name, value):
    return _cached_transform(name, value) if len(value) <= CACHED_LENGTH else TRANSFORMS[name](value)


def _apply(transforms, value):
    for name in transforms:
        try:
            value = _transform(name, value)
        except (ValueError, UnicodeError):
            continue
    return value


# Most links share a few chains of transformations, so the result is worked out once per value and chain.
@lru_cache(maxsize=20_000)
def _prepared(transforms, value):
    """(the value as compared, the same in lower case for the pre-filters)."""
    value = _apply(transforms, value)
    return value, value.translate(_ASCII_LOWER)


# --- Operators -------------------------------------------------------------------------------

def translate(pattern):
    """A CRS (PCRE) pattern as a Python one, and its flags."""
    pattern = re.sub(r"\\x\{([0-9a-fA-F]+)\}",
                     lambda m: f"\\x{int(m[1], 16):02x}" if int(m[1], 16) < 256 else f"\\U{int(m[1], 16):08x}",
                     pattern)
    for posix, inside in (("[:alpha:]", "a-zA-Z"), ("[:digit:]", "0-9"), ("[:alnum:]", "a-zA-Z0-9"),
                          ("[:space:]", r"\s")):
        pattern = pattern.replace(posix, inside)
    pattern = pattern.replace("\\z", "\\Z")
    flags = re.ASCII | re.DOTALL
    if pattern.find("(?i)") > 0:   # Python takes a global flag only at the start
        pattern, flags = pattern.replace("(?i)", "", 1), flags | re.IGNORECASE
    return pattern, flags


@lru_cache(maxsize=512)
def _compile(pattern):
    return re.compile(*translate(pattern))


# A pattern that cannot match without one of a few words need not run on a value that holds none of them.
_LITERAL_LIMIT = 300


def _one_letter(node):
    """The lower-case character a node stands for: a literal, or a class like [sS]; else None."""
    kind, value = node
    if str(kind) == "LITERAL":
        return chr(value).translate(_ASCII_LOWER)
    if str(kind) == "IN" and all(str(k) == "LITERAL" for k, _ in value):
        letters = {chr(v).translate(_ASCII_LOWER) for _, v in value}
        return letters.pop() if len(letters) == 1 else None
    return None


def _required(nodes):
    """A set of strings of which every match holds at least one (lower case), or None when there is none."""
    found, run = [], ""
    for node in [*nodes, (None, None)]:
        letter = None if node[0] is None else _one_letter(node)
        if letter is not None:
            run += letter
            continue
        if run:
            found.append({run})
            run = ""
        kind, value = str(node[0]), node[1]
        inner = None
        if kind == "SUBPATTERN":
            inner = _required(value[3])
        elif kind == "ATOMIC_GROUP":
            inner = _required(value)
        elif kind in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") and value[0] >= 1:
            inner = _required(value[2])
        elif kind == "BRANCH":
            branches = [_required(branch) for branch in value[1]]
            if all(branches):
                inner = set().union(*branches)
        elif kind == "IN" and len(value) <= 8 and all(str(k) == "LITERAL" for k, _ in value):
            inner = {chr(v).translate(_ASCII_LOWER) for _, v in value}
        if inner and len(inner) <= _LITERAL_LIMIT:
            found.append(inner)
    # The most telling set: its shortest word is longest, and it has few words.
    return max(found, key=lambda words: (min(map(len, words)), -len(words)), default=None)


@lru_cache(maxsize=512)
def _prefilter(pattern):
    """A cheap test that is false only when `pattern` cannot match the value, or None."""
    source, flags = translate(pattern)
    words = _required(_parser.parse(source, flags))
    return re.compile(_trie_pattern(words)) if words else None


def _trie_pattern(words):
    """One pattern for many phrases that shares their prefixes, which `a|b|c` does not."""
    trie = {}
    for word in words:
        node = trie
        for char in word:
            node = node.setdefault(char, {})
        node[""] = {}

    def build(node):
        if "" in node:   # a shorter phrase already matches: what follows cannot change the answer
            return ""
        parts = [re.escape(char) + build(child) for char, child in sorted(node.items())]
        return parts[0] if len(parts) == 1 else "(?:" + "|".join(parts) + ")"

    return build(trie)


def _phrases(link, directory):
    if link.op == "pm":
        words = link.arg.split()
    else:
        words = [line.strip() for name in link.arg.split()
                 for line in (directory / name).read_bytes().decode("latin-1").split("\n")
                 if line.strip() and not line.startswith("#")]
    return re.compile(_trie_pattern({w.translate(_ASCII_LOWER) for w in words}))


@lru_cache(maxsize=32)
def _out_of_range(arg):
    """Matches a byte outside the ranges, such as "32-47,61"."""
    allowed = ""
    for part in arg.split(","):
        low, _, high = part.strip().partition("-")
        allowed += f"\\x{int(low):02x}-\\x{int(high or low):02x}"
    return re.compile(f"[^{allowed}]")


def _number(text):
    match = re.match(r"\s*[+-]?\d+", text)
    return int(match[0]) if match else 0


def _operate(op, arg, value, phrases):
    """None when the operator does not match, else what it captured (empty when it captures nothing)."""
    if op == "rx":
        needed = _prefilter(arg)
        if needed is not None and needed.search(value.translate(_ASCII_LOWER)) is None:
            return None
        found = _compile(arg).search(value)
        return None if found is None else (found[0], *(g or "" for g in found.groups()))
    if op in ("pm", "pmFromFile"):
        found = phrases.search(value.translate(_ASCII_LOWER))
        return None if found is None else (found[0],)
    if op in ("eq", "ge", "gt", "lt"):
        left, right = _number(value), _number(arg)
        ok = {"eq": left == right, "ge": left >= right, "gt": left > right, "lt": left < right}[op]
    elif op == "within":
        ok = value in arg
    elif op == "contains":
        ok = arg in value
    elif op == "streq":
        ok = arg == value
    elif op == "endsWith":
        ok = value.endswith(arg)
    elif op == "beginsWith":
        ok = value.startswith(arg)
    elif op == "unconditionalMatch":
        ok = True
    elif op == "validateByteRange":
        ok = _out_of_range(arg).search(value) is not None
    elif op == "validateUrlEncoding":
        ok = re.search(r"%(?![0-9a-fA-F]{2})", value) is not None
    elif op == "validateUtf8Encoding":
        try:
            value.encode("latin-1").decode("utf-8")
            ok = False
        except UnicodeError:
            ok = True
    else:
        ok = False   # ipMatch is only in rules that are not run
    return (value,) if ok else None


# --- The request -----------------------------------------------------------------------------

def _bytes(text):
    return text if text.isascii() else text.encode("utf-8", "surrogatepass").decode("latin-1")


def _percent(text):
    return unquote_to_bytes(text).decode("latin-1") if "%" in text else text


def request_values(event):
    """{CRS collection: [(name, value)]} from the stored fields of a web event, or None without a URL."""
    url = event.get("url")
    if not url:
        return None
    url = _bytes(url)
    method = _bytes(event.get("method") or "")
    protocol = _bytes(event.get("http_version") or "")
    path, _, query = url.partition("?")
    filename = _percent(path)
    args = [(_url_decode(name), _url_decode(value))
            for name, _, value in (part.partition("=") for part in query.split("&") if part)]
    headers = [(name, _bytes(event[column])) for name, column in (("User-Agent", "user_agent"), ("Referer", "referer"))
               if event.get(column) not in (None, "-")]   # "-" is how a log writes a header that was not sent
    single = {"REQUEST_METHOD": method, "REQUEST_URI": url, "REQUEST_URI_RAW": url, "REQUEST_FILENAME": filename,
              "REQUEST_BASENAME": filename.replace("\\", "/").rsplit("/", 1)[-1], "QUERY_STRING": query,
              "REQUEST_PROTOCOL": protocol, "REQUEST_LINE": f"{method} {url} {protocol}".rstrip()}
    if event.get("status_code") is not None:
        single["RESPONSE_STATUS"] = str(event["status_code"])
    values = {name: [(name, value)] for name, value in single.items()}
    values["ARGS"] = [(f"ARGS:{name}", value) for name, value in args]
    values["ARGS_NAMES"] = [(f"ARGS_NAMES:{name}", name) for name, _ in args]
    values["ARGS_GET"], values["ARGS_GET_NAMES"] = values["ARGS"], values["ARGS_NAMES"]
    values["REQUEST_HEADERS"] = [(f"REQUEST_HEADERS:{name}", value) for name, value in headers]
    return values


def _named(selector, name):
    """Whether a value's name is the one a selector asks for: a name, or /regex/."""
    if selector.startswith("/") and selector.endswith("/") and len(selector) > 1:
        return re.search(selector[1:-1], name, re.I) is not None
    return name.lower() == selector.lower()


# --- The engine ------------------------------------------------------------------------------

class Engine:
    def __init__(self, directory=crs_seclang.RULES_DIR):
        self.directory = directory
        self.version = crs_seclang.version(directory)
        self.rules, self.defaults = crs_seclang.load(directory)
        # In file order: the detections that can run, and the rules that build variables they read or switch
        # some of them off for a request.
        self.runnable = [r for r in self.rules if r.category and (
            r.status in ("full", "url-only")
            or (not r.detects and any(link.setvars or link.controls for link in r.links)))]
        self._phrases = {}
        for rule in self.runnable:
            for link in rule.links:
                if link.op in ("pm", "pmFromFile"):
                    self._phrases[id(link)] = _phrases(link, directory)
                elif link.op == "rx" and "%{" not in link.arg:
                    _compile(link.arg)
        self._links = {id(link): link for rule in self.runnable for link in rule.links}
        # A link without a %{macro} answers the same for the same value, so its answer is kept. Links whose
        # variables come from the request alone also share one list of values per request.
        self._fixed = {key for key, link in self._links.items() if "%{" not in link.arg}
        signatures = {}
        self._shared = {
            key: signatures.setdefault((tuple(link.targets), tuple(link.excluded)), len(signatures))
            for key, link in self._links.items()
            if not any(t.collection in crs_seclang.DERIVED for t in link.targets)}
        # The usual link (one pattern, not negated, no macro) gets a short path: it is most of the work.
        self._plain = {
            key: (link.transforms, _prefilter(link.arg), _compile(link.arg))
            for key, link in self._links.items()
            if link.op == "rx" and not link.negate and not link.multi and key in self._fixed}
        self._cached = lru_cache(maxsize=100_000)(self._link_value)
        # Most detections stand alone: one plain link, nothing read from or left for another rule. Those with
        # the same variables and transformations are checked together, one cached answer for each value.
        groups, self._alone = {}, set()
        for order, rule in enumerate(self.runnable):
            link = rule.links[0]
            if (rule.detects and len(rule.links) == 1 and id(link) in self._plain and id(link) in self._shared
                    and not link.setvars and not link.controls):
                groups.setdefault((self._shared[id(link)], link.transforms), []).append((order, rule))
                self._alone.add(rule.id)
        self._order = {rule.id: order for order, rule in enumerate(self.runnable)}
        self._groups = [(members[0][1].links[0], [rule for _, rule in members])
                        for members in groups.values()]
        self._group_hits = lru_cache(maxsize=20_000)(self._check_group)

    def _check_group(self, number, value):
        """((rule, the value as compared, captures), ...) of one group's rules that match a value."""
        link, rules = self._groups[number]
        compared, lowered = _prepared(link.transforms, value)
        hits = []
        for rule in rules:
            _, needed, pattern = self._plain[id(rule.links[0])]
            if needed is not None and needed.search(lowered) is None:
                continue
            found = pattern.search(compared)
            if found is not None:
                hits.append((rule, compared, (found[0], *(g or "" for g in found.groups()))))
        return tuple(hits)

    def _grouped(self, values, state, paranoia, disabled):
        """{rule id: (rule, name, value, captures)} for the rules that stand alone."""
        matched = {}
        for number, (link, _) in enumerate(self._groups):
            for name, value in self._candidates(link, values, state, ()):
                hits = (self._group_hits(number, value) if len(value) <= CACHED_LENGTH
                        else self._check_group(number, value))
                for rule, compared, captured in hits:
                    if rule.id in matched or rule.paranoia > paranoia or rule.id in disabled \
                            or rule.id in state["removed"]:
                        continue
                    if any(name.partition(":")[0] == target and tag in rule.tags for tag, target in state["cut"]):
                        continue
                    matched[rule.id] = (rule, name, compared, captured)
        return matched

    def _link_value(self, key, value):
        plain = self._plain.get(key)
        if plain is None:
            return self._match_value(self._links[key], value, None)
        transforms, needed, pattern = plain
        compared, lowered = _prepared(transforms, value)
        if needed is not None and needed.search(lowered) is None:
            return None
        found = pattern.search(compared)
        return None if found is None else (compared, (found[0], *(g or "" for g in found.groups())))

    def _values(self, target, values, state):
        """[(name, value)] one variable of a rule stands for."""
        name = target.collection
        if name == "TX":
            tx = state["tx"]
            keys = ([k for k in tx if _named(target.selector, k)] if target.selector.startswith("/")
                    else [target.selector.lower()] if target.selector.lower() in tx else [])
            found = [(f"TX:{k}", tx[k]) for k in keys]
        elif name == "MATCHED_VARS":
            found = state["matched"]
        elif name in ("MATCHED_VAR", "MATCHED_VAR_NAME"):
            last = state["last"]
            found = [] if last is None else [(name, last[1] if name == "MATCHED_VAR" else last[0])]
        else:
            found = values.get(name, [])
            if target.selector:
                found = [(n, v) for n, v in found if _named(target.selector, n.partition(":")[2])]
        return [(f"&{name}", str(len(found)))] if target.count else found

    @staticmethod
    def _expand(text, state):
        def one(match):
            key = match[1]
            lower = key.lower()
            if lower.startswith("tx."):
                return state["tx"].get(lower[3:], "")
            if lower in ("matched_var", "matched_var_name"):
                last = state["last"]
                return "" if last is None else last[1 if lower == "matched_var" else 0]
            return ""
        return re.sub(r"%\{([^}]+)\}", one, text) if "%{" in text else text

    def _match_value(self, link, value, state):
        """(the value as compared, captures) when the link matches this value, else None."""
        compared = [value]
        for transform in link.transforms:
            try:
                value = _transform(transform, value)
            except (ValueError, UnicodeError):
                continue
            compared.append(value)
        arg = self._expand(link.arg, state) if "%{" in link.arg else link.arg
        for candidate in (compared if link.multi else compared[-1:]):
            captured = _operate(link.op, arg, candidate, self._phrases.get(id(link)))
            if link.negate:
                captured = (candidate,) if captured is None else None
            if captured is not None:
                return candidate, captured
        return None

    def _candidates(self, link, values, state, cut):
        """[(name, value)] a link looks at."""
        shared = self._shared.get(id(link))
        if shared is not None and not cut:
            found = state["lists"].get(shared)
            if found is not None:
                return found
        found = []
        for target in link.targets:
            if target.collection not in cut:
                found.extend(self._values(target, values, state))
        if link.excluded:
            found = [(n, v) for n, v in found if not any(
                n.partition(":")[0] == e.collection
                and (e.selector is None or _named(e.selector, n.partition(":")[2])) for e in link.excluded)]
        if shared is not None and not cut:
            state["lists"][shared] = found
        return found

    def _run(self, rule, values, state):
        cut = {target for tag, target in state["cut"] if tag in rule.tags}
        """What the last link matched, [(name, value, captured)], or None when the rule does not match."""
        hits = []
        state["matched"], state["last"] = [], None
        for link in rule.links:
            # A SecAction has no variables and always matches.
            candidates = self._candidates(link, values, state, cut) if link.targets else [("", "")]
            link_id = id(link)
            fixed = link_id in self._fixed
            hits = []
            for name, value in candidates:
                found = (self._cached(link_id, value) if fixed and len(value) <= CACHED_LENGTH
                         else self._match_value(link, value, state))
                if found is None:
                    continue
                compared, captured = found
                state["last"] = (name, compared)
                if link.capture:
                    for index in range(10):
                        state["tx"].pop(str(index), None)
                    state["tx"].update((str(i), text) for i, text in enumerate(captured[:10]))
                for key, setting in link.setvars:
                    key = self._expand(key, state).lower()
                    setting = self._expand(setting, state)
                    if re.fullmatch(r"[+-]\d+", setting):
                        setting = str(_number(state["tx"].get(key, "0")) + int(setting))
                    state["tx"][key] = setting
                hits.append((name, compared, captured))
            if not hits:
                return None
            state["matched"] = [(name, value) for name, value, _ in hits]
            for kind, what in link.controls:
                if kind == "ruleRemoveById":
                    state["removed"].update(int(i) for i in what.split() if i.isdigit())
                elif kind == "ruleRemoveTargetByTag":
                    tag, _, target = what.partition(";")
                    state["cut"].append((tag, target.upper()))
        return hits

    def evaluate(self, event, paranoia=1, disabled=frozenset()):
        """[Match] of the detection rules one web event matches."""
        values = request_values(event)
        if values is None:
            return []
        state = {"tx": dict(self.defaults), "matched": [], "last": None, "removed": set(), "cut": [],
                 "lists": {}}
        found = []
        for rule in self.runnable:
            if rule.id in self._alone or rule.paranoia > paranoia or rule.id in disabled \
                    or rule.id in state["removed"]:
                continue
            hits = self._run(rule, values, state)
            if hits is not None and rule.detects:
                found.append((rule, *hits[0]))
        found.extend(self._grouped(values, state, paranoia, disabled).values())
        matches = []
        for rule, name, value, captured in sorted(found, key=lambda item: self._order[item[0].id]):
            piece = captured[0] if captured and captured[0] else value
            matches.append(Match(rule.id, rule.category, crs_seclang.SCORES.get(rule.severity, 2), name[:80],
                                 piece[:100].encode("latin-1", "replace").decode("utf-8", "replace"),
                                 rule.msg, rule.paranoia))
        return matches


_engine = None
_engine_lock = threading.Lock()


def engine():
    """The shared engine, read once on first use (CRS off costs nothing)."""
    global _engine
    with _engine_lock:
        if _engine is None:
            _engine = Engine()
    return _engine


def evaluate(event, paranoia=1, disabled=frozenset()):
    return engine().evaluate(event, paranoia, disabled)

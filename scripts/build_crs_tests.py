#!/usr/bin/env python3
"""Turn the CRS regression tests into tests/data/crs_regression.json, keeping only what an access log holds.

Run once per CRS upgrade, with the unpacked release: python scripts/build_crs_tests.py <coreruleset-folder>
Needs PyYAML, which Watchpost itself does not use.
"""

import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from watchpost import crs_seclang  # noqa: E402


def expected(output):
    """(ids that must match, ids that must not)."""
    log = output.get("log") or {}
    want, never = list(log.get("expect_ids") or []), list(log.get("no_expect_ids") or [])
    for key, into in (("log_contains", want), ("no_log_contains", never)):
        text = output.get(key) or log.get(key)
        if text:
            into.extend(int(n) for n in re.findall(r"9\d{5}", str(text)))
    return want, never


def cases(source, loadable, unread):
    for path in sorted(source.glob("tests/regression/tests/*/*.yaml")):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:   # antivirus can block a test that holds a web shell; leave it out, and say so
            unread.append(path.name)
            continue
        document = yaml.safe_load(text)
        if not document:
            continue
        rule = int(document.get("rule_id") or path.stem)
        if rule not in loadable:
            continue
        for number, test in enumerate(document["tests"], 1):
            for index, stage in enumerate(test["stages"]):
                stage = stage.get("stage", stage)
                request, output = stage["input"], stage.get("output") or {}
                want, never = expected(output)
                if "encoded_request" in request or (rule not in want and rule not in never):
                    continue
                headers = {k.lower(): str(v) for k, v in (request.get("headers") or {}).items()}
                case = {"id": f"{rule}-{test.get('test_id', number)}-{index}", "rule": rule, "match": rule in want,
                        "method": request.get("method", "GET"), "url": str(request.get("uri", "/")),
                        "http_version": request.get("version", "HTTP/1.1"),
                        "user_agent": headers.get("user-agent"), "referer": headers.get("referer")}
                if request.get("data"):
                    case["body"] = True
                if "cookie" in headers:
                    case["cookie"] = True
                yield case


def main(source):
    rules, _ = crs_seclang.load()
    loadable = {r.id for r in rules if r.status in ("full", "url-only")}
    unread = []
    found = list(cases(Path(source), loadable, unread))
    out = ROOT / "tests" / "data" / "crs_regression.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text("[\n" + ",\n".join(json.dumps(c, separators=(",", ":")) for c in found) + "\n]\n",
                   encoding="utf-8", newline="\n")
    print(f"{len(found)} cases for {len({c['rule'] for c in found})} rules -> {out}")
    if unread:
        print("NOT READ (check your antivirus):", ", ".join(unread))


if __name__ == "__main__":
    main(sys.argv[1])

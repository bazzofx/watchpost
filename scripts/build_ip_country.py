#!/usr/bin/env python3
"""Build watchpost/geodata/ip-country.bin.gz from the two iptoasn.com country lists.

Usage: python3 scripts/build_ip_country.py ip2country-v4.tsv.gz ip2country-v6.tsv.gz [--date YYYY-MM-DD]

The lists are read from disk; this script downloads nothing. The format is described in watchpost/geocountry.py.
"""

import argparse
import datetime
import gzip
import ipaddress
import sys
from array import array
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from watchpost import geocountry  # noqa: E402


def ranges(path, version, known):
    """(first, last, code or '') per line, in address order. Codes without a country (EU, AP, None) are ''."""
    with gzip.open(path, "rt", encoding="ascii") as lines:
        for line in lines:
            first, last, code = line.rstrip("\r\n").split("\t")[:3]
            a, b = ipaddress.ip_address(first), ipaddress.ip_address(last)
            if a.version != version or b.version != version or b < a:
                raise SystemExit(f"{path}: not an IPv{version} range: {line!r}")
            yield int(a), int(b), code if code in known else ""


def table(rows, index, shift):
    """Start of each run and its code index. Neighbouring runs of one country are joined; gaps are index 0."""
    starts, codes, expected = [0], [0], 0

    def add(start, code):
        if starts[-1] == start:
            codes[-1] = code
        elif codes[-1] != code:
            starts.append(start)
            codes.append(code)

    for first, last, code in rows:
        # IPv6 is kept to the /64: round inward, so an address is never given a neighbour's country.
        lo, hi = -(-first >> shift), ((last + 1) >> shift) - 1
        if hi < lo:
            continue
        if lo < expected:
            raise SystemExit("ranges overlap or are out of order")
        if lo > expected:
            add(expected, 0)
        add(lo, index[code])
        expected = hi + 1
    if expected < 1 << (32 if not shift else 64):
        add(expected, 0)
    return starts, codes


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("v4")
    parser.add_argument("v6")
    parser.add_argument("--date", default=datetime.date.today().isoformat())
    parser.add_argument("--out", default=str(geocountry.DATA_FILE))
    args = parser.parse_args()
    codes = sorted(geocountry.COUNTRIES)
    index = {"": 0, **{code: i for i, code in enumerate(codes, 1)}}
    v4 = table(ranges(args.v4, 4, index), index, 0)
    v6 = table(ranges(args.v6, 6, index), index, 64)
    body = geocountry.pack(codes, (array("I", v4[0]), bytes(v4[1])), (array("Q", v6[0]), bytes(v6[1])), args.date)
    Path(args.out).write_bytes(gzip.compress(body, 9, mtime=0))
    print(f"{args.out}: {len(v4[0])} IPv4 and {len(v6[0])} IPv6 runs, {Path(args.out).stat().st_size} bytes")


if __name__ == "__main__":
    main()

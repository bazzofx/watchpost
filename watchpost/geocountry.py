"""Country of a public IP address, from a table stored with Watchpost. No lookup leaves this machine.

Used only by the Live Feed UI and the HQ setting (live_feed.py). Detection keeps using geo.py's synthetic
table, so country data can never change what a rule finds.

geodata/ip-country.bin.gz is gzip of: MAGIC, one line of JSON {date, codes, v4, v6}, then for IPv4 and for
IPv6 the start of each run (little-endian; u32 addresses, u64 upper halves of IPv6 addresses) followed by one
byte per run: 0 for no country, else a 1-based index into codes. scripts/build_ip_country.py writes it.
"""

import csv
import gzip
import ipaddress
import json
import sys
import threading
from array import array
from bisect import bisect_right
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "geodata"
DATA_FILE = DATA_DIR / "ip-country.bin.gz"
MAGIC = b"WPCOUNTRY1\n"


def _countries():
    with open(DATA_DIR / "countries.csv", encoding="utf-8", newline="") as rows:
        return {code: {"code": code, "name": name, "lat": float(lat), "lon": float(lon)}
                for code, name, lat, lon in csv.reader(rows)}


COUNTRIES = _countries()  # ISO code -> {code, name, lat, lon}; the point is roughly the middle of the country
_lock = threading.Lock()
_table = None


def _little(values):
    if sys.byteorder == "big":
        values = values[:]
        values.byteswap()
    return values


def pack(codes, v4, v6, date):
    head = json.dumps({"date": date, "codes": codes, "v4": len(v4[0]), "v6": len(v6[0])}).encode()
    return b"".join((MAGIC, head, b"\n", _little(v4[0]).tobytes(), v4[1], _little(v6[0]).tobytes(), v6[1]))


def _load():
    """The table, read once on first use so that a console without the live feed never pays for it."""
    global _table
    with _lock:
        if _table is None:
            body = gzip.decompress(DATA_FILE.read_bytes())
            if not body.startswith(MAGIC):
                raise ValueError(f"{DATA_FILE.name} is not a Watchpost country table")
            end = body.index(b"\n", len(MAGIC))
            head = json.loads(body[len(MAGIC):end])
            at, parts = end + 1, {"date": head["date"], "codes": head["codes"]}
            for version, kind, size in ((4, "I", 4), (6, "Q", 8)):
                count = head[f"v{version}"]
                starts = array(kind, body[at:at + count * size])
                at += count * size
                parts[version] = (_little(starts), body[at:at + count])
                at += count
            if at != len(body):
                raise ValueError(f"{DATA_FILE.name} is damaged")
            _table = parts
        return _table


def data_date():
    return _load()["date"]


def public_address(ip):
    """The address when it is one the internet routes, else None (private, documentation, loopback, invalid)."""
    try:
        addr = ipaddress.ip_address(ip.strip() if isinstance(ip, str) else ip)
    except ValueError:
        return None
    addr = getattr(addr, "ipv4_mapped", None) or addr
    return addr if addr.is_global and not addr.is_multicast else None


@lru_cache(maxsize=65536)
def country(ip):
    """ISO code for a public address, or None when it is not public or the table has no country for it."""
    addr = public_address(ip)
    if addr is None:
        return None
    data = _load()
    starts, codes = data[addr.version]
    index = codes[bisect_right(starts, int(addr) >> (0 if addr.version == 4 else 64)) - 1]
    return data["codes"][index - 1] if index else None

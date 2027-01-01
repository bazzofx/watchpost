#!/usr/bin/env python3
"""Suggest subnets that combine whitelisted IPv4 addresses. Prints only; it changes nothing.

Addresses that share their first three numbers (the same /24) are replaced by the smallest network that holds
all of them. An address with no neighbour stays as it is.

    python scripts/normalize_ips.py ips.txt
    python scripts/normalize_ips.py 192.0.2.61 192.0.2.63
    python scripts/normalize_ips.py < ips.txt

--widest 28 splits a group rather than suggest a network wider than /28.
"""
import argparse
import ipaddress
import os
import sys


def _smallest(low, high):
    """The smallest network that holds both addresses."""
    bits = (int(low) ^ int(high)).bit_length()
    return ipaddress.ip_network((int(low) >> bits << bits, 32 - bits))


def normalize(addresses, widest=24):
    """(network, members) pairs in address order, covering every address given. ValueError on a bad one."""
    hosts = sorted({ipaddress.IPv4Address(a.strip()) for a in addresses})
    groups = []
    for host in hosts:
        # Hosts are sorted, so a group only ever grows at its top end.
        if groups and _smallest(groups[-1][0], host).prefixlen >= widest:
            groups[-1].append(host)
        else:
            groups.append([host])
    return [(_smallest(g[0], g[-1]), [str(h) for h in g]) for g in groups]


def _read(args):
    if len(args) == 1 and os.path.isfile(args[0]):
        with open(args[0], encoding="utf-8-sig") as handle:
            return handle.read().replace(",", " ").split()
    return args or sys.stdin.read().replace(",", " ").split()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("ips", nargs="*", help="addresses, or one file of them; default: standard input")
    parser.add_argument("--widest", type=int, default=24, choices=range(16, 33), metavar="PREFIX",
                        help="widest network to suggest, 16 to 32 (default: 24)")
    args = parser.parse_args(argv)
    try:
        given = _read(args.ips)
        result = normalize(given, args.widest)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    merged = [(net, members) for net, members in result if len(members) > 1]
    extra = sum(net.num_addresses - len(members) for net, members in merged)
    unique = sum(len(members) for _, members in result)
    print("Merged:" if merged else "Nothing to merge.")
    for net, members in merged:
        print(f"  {str(net):<20} replaces {', '.join(members)}  (+{net.num_addresses - len(members)} addresses)")
    print(f"\n{unique} addresses -> {len(result)} entries; {extra} addresses allowed that were not listed\n")
    for net, members in result:
        print(members[0] if len(members) == 1 else net)
    return 0


if __name__ == "__main__":
    sys.exit(main())

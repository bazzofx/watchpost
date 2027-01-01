"""Combine IPv4 addresses into the smallest networks that hold them. Arithmetic only: nothing is read or written."""
import ipaddress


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

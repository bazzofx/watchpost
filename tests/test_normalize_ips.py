import importlib.util
import ipaddress
import unittest
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "normalize_ips", Path(__file__).resolve().parent.parent / "scripts" / "normalize_ips.py")
normalize_ips = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(normalize_ips)


def nets(addresses, **kwargs):
    return [str(net) for net, _ in normalize_ips.normalize(addresses, **kwargs)]


class NormalizeIpsTest(unittest.TestCase):
    def test_smallest_network_for_neighbours(self):
        self.assertEqual(nets(["192.0.2.63", "192.0.2.60"]), ["192.0.2.60/30"])
        self.assertEqual(nets(["192.0.2.37", "192.0.2.47"]), ["192.0.2.32/28"])

    def test_addresses_in_different_24s_stay_apart(self):
        self.assertEqual(nets(["192.0.2.255", "192.0.3.0"]), ["192.0.2.255/32", "192.0.3.0/32"])

    def test_widest_splits_a_group(self):
        self.assertEqual(nets(["192.0.2.1", "192.0.2.2", "192.0.2.200"], widest=28),
                         ["192.0.2.0/30", "192.0.2.200/32"])

    def test_every_address_is_covered_once(self):
        given = [f"198.51.100.{n}" for n in (1, 14, 15, 16, 130, 254)] + ["203.0.113.9", "203.0.113.9"]
        for widest in (24, 28, 32):
            result = normalize_ips.normalize(given, widest)
            self.assertEqual(sorted(m for _, members in result for m in members), sorted(set(given)))
            for net, members in result:
                self.assertGreaterEqual(net.prefixlen, widest)
                self.assertTrue(all(ipaddress.ip_address(m) in net for m in members))
            networks = [net for net, _ in result]
            self.assertFalse(any(a.overlaps(b) for i, a in enumerate(networks) for b in networks[i + 1:]))

    def test_a_bad_address_is_refused(self):
        for bad in ("192.0.2.300", "192.0.2.0/24", "2001:db8::1"):
            with self.assertRaises(ValueError):
                normalize_ips.normalize([bad])


if __name__ == "__main__":
    unittest.main()

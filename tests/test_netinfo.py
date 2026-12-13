import ipaddress
import unittest

from scanner.netinfo import (
    detect_subnet,
    expand_hosts,
    is_locally_administered,
    is_unicast_mac,
    normalize_mac,
    parse_arp_text,
)

WINDOWS_ARP = """
Interface: 192.168.1.10 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           00-11-22-33-44-55     dynamic
  192.168.1.42          3c-22-fb-aa-bb-cc     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""

LINUX_NEIGH = """
192.168.1.1 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE
192.168.1.42 dev eth0 lladdr 3c:22:fb:aa:bb:cc STALE
192.168.1.99 dev eth0  FAILED
"""

BSD_ARP = """
? (192.168.1.1) at 0:11:22:33:44:55 on en0 ifscope [ethernet]
? (192.168.1.42) at 3c:22:fb:aa:bb:cc on en0 ifscope [ethernet]
? (192.168.1.99) at (incomplete) on en0 ifscope [ethernet]
"""


class MacTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_mac("0:11:22:33:44:55"), "00:11:22:33:44:55")
        self.assertEqual(normalize_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")
        self.assertIsNone(normalize_mac("nope"))
        self.assertIsNone(normalize_mac("aa:bb:cc:dd:ee"))
        self.assertIsNone(normalize_mac("aa:bb:cc:dd:ee:100"))

    def test_unicast_and_local_bits(self):
        self.assertTrue(is_unicast_mac("b8:27:eb:aa:bb:cc"))
        self.assertFalse(is_unicast_mac("01:00:5e:00:00:16"))
        self.assertFalse(is_unicast_mac("00:00:00:00:00:00"))
        self.assertTrue(is_locally_administered("02:11:22:33:44:55"))
        self.assertFalse(is_locally_administered("b8:27:eb:aa:bb:cc"))


class ArpParsingTests(unittest.TestCase):
    def test_windows_output(self):
        entries = parse_arp_text(WINDOWS_ARP)
        self.assertEqual(entries["192.168.1.1"], "00:11:22:33:44:55")
        self.assertEqual(entries["192.168.1.42"], "3c:22:fb:aa:bb:cc")
        self.assertNotIn("192.168.1.255", entries)
        self.assertNotIn("224.0.0.22", entries)

    def test_linux_output(self):
        entries = parse_arp_text(LINUX_NEIGH)
        self.assertEqual(set(entries), {"192.168.1.1", "192.168.1.42"})

    def test_bsd_output(self):
        entries = parse_arp_text(BSD_ARP)
        self.assertEqual(entries["192.168.1.1"], "00:11:22:33:44:55")
        self.assertEqual(entries["192.168.1.42"], "3c:22:fb:aa:bb:cc")
        self.assertNotIn("192.168.1.99", entries)


class NetworkTests(unittest.TestCase):
    def test_expand_hosts(self):
        hosts = expand_hosts(ipaddress.ip_network("192.168.1.0/30"))
        self.assertEqual(hosts, ["192.168.1.1", "192.168.1.2"])

    def test_expand_hosts_rejects_large_networks(self):
        with self.assertRaises(ValueError):
            expand_hosts(ipaddress.ip_network("10.0.0.0/16"))

    def test_detect_subnet_is_private_ish(self):
        network = detect_subnet()
        self.assertIsInstance(network, ipaddress.IPv4Network)
        self.assertEqual(network.prefixlen, 24)


if __name__ == "__main__":
    unittest.main()

import unittest

from scanner.device import Device, guess_os
from scanner.portscan import describe_ports, parse_ports


class DeviceTests(unittest.TestCase):
    def test_key_prefers_mac(self):
        self.assertEqual(Device(ip="192.168.1.2", mac="aa:bb:cc:dd:ee:ff").key, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(Device(ip="192.168.1.2").key, "ip:192.168.1.2")

    def test_to_dict_contains_services(self):
        data = Device(ip="192.168.1.2", open_ports=[22, 80]).to_dict()
        self.assertEqual(data["open_ports"], [22, 80])
        self.assertEqual(data["services"], "22/ssh 80/http")

    def test_guess_os(self):
        self.assertEqual(guess_os(64, [62078]), "iOS")
        self.assertEqual(guess_os(64, [548]), "macOS / Apple")
        self.assertEqual(guess_os(128, [3389]), "Windows")
        self.assertEqual(guess_os(64, [9100]), "Printer / embedded")
        self.assertEqual(guess_os(64, []), "Linux / Unix / embedded")
        self.assertEqual(guess_os(128, []), "Windows")
        self.assertEqual(guess_os(255, []), "Network device")
        self.assertIsNone(guess_os(None, []))
        self.assertEqual(guess_os(64, [], "Raspberry Pi Foundation"), "Linux (Raspberry Pi)")


class PortParsingTests(unittest.TestCase):
    def test_parse_list_and_range(self):
        self.assertEqual(parse_ports("443,22,80"), [22, 80, 443])
        self.assertEqual(parse_ports("8000-8002"), [8000, 8001, 8002])

    def test_parse_rejects_bad_input(self):
        for text in ("", "abc", "0", "70000", "90-80"):
            with self.assertRaises(ValueError):
                parse_ports(text)

    def test_describe_ports(self):
        self.assertEqual(describe_ports([22, 9999]), "22/ssh 9999/tcp")
        self.assertEqual(describe_ports([]), "")


if __name__ == "__main__":
    unittest.main()

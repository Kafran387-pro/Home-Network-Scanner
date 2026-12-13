import unittest

from scanner.vendor import BUILTIN_OUI, lookup_vendor


class VendorTests(unittest.TestCase):
    def test_builtin_lookup(self):
        self.assertEqual(lookup_vendor("b8:27:eb:12:34:56"), "Raspberry Pi Foundation")
        self.assertEqual(lookup_vendor("B8-27-EB-12-34-56"), "Raspberry Pi Foundation")

    def test_custom_database(self):
        vendors = {"001122": "Example Corp"}
        self.assertEqual(lookup_vendor("00:11:22:33:44:55", vendors), "Example Corp")
        self.assertEqual(lookup_vendor("00:11:22:33:44:55", {}), None)

    def test_randomized_mac(self):
        self.assertEqual(lookup_vendor("02:11:22:33:44:55", {}), "Randomized MAC")

    def test_builtin_table_is_upper_hex(self):
        for prefix, name in BUILTIN_OUI.items():
            self.assertEqual(len(prefix), 6, prefix)
            self.assertEqual(prefix, prefix.upper())
            self.assertTrue(name)


if __name__ == "__main__":
    unittest.main()

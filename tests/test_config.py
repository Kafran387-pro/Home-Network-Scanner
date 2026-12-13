import tempfile
import unittest
from pathlib import Path

from scanner.config import DEFAULTS, load_config, save_config, set_value


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "config.json"

    def tearDown(self):
        self.temp.cleanup()

    def test_defaults_when_missing(self):
        config = load_config(self.path)
        self.assertEqual(config["workers"], DEFAULTS["workers"])
        self.assertIsNone(config["subnet"])

    def test_round_trip(self):
        config = load_config(self.path)
        set_value(config, "timeout=2.5")
        set_value(config, "workers=8")
        set_value(config, "port_scan=false")
        set_value(config, "subnet=10.0.0.0/24")
        set_value(config, "ports=22,80,8000-8001")
        save_config(config, self.path)

        loaded = load_config(self.path)
        self.assertEqual(loaded["timeout"], 2.5)
        self.assertEqual(loaded["workers"], 8)
        self.assertFalse(loaded["port_scan"])
        self.assertEqual(loaded["subnet"], "10.0.0.0/24")
        self.assertEqual(loaded["ports"], [22, 80, 8000, 8001])

    def test_invalid_values(self):
        config = load_config(self.path)
        with self.assertRaises(ValueError):
            set_value(config, "unknown=1")
        with self.assertRaises(ValueError):
            set_value(config, "port_scan=maybe")
        with self.assertRaises(ValueError):
            set_value(config, "workers=0")
        with self.assertRaises(ValueError):
            set_value(config, "timeout")


if __name__ == "__main__":
    unittest.main()

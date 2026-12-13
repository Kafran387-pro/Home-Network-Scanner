import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from scanner.device import Device
from scanner.storage import Store


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "scanner.db")

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_new_then_offline(self):
        diff = self.store.record_scan(
            [Device(ip="192.168.1.5", mac="aa:bb:cc:dd:ee:01", open_ports=[22])]
        )
        self.assertEqual(len(diff.new), 1)
        self.assertEqual(self.store.device_count(), 1)

        diff = self.store.record_scan([Device(ip="192.168.1.6", mac="aa:bb:cc:dd:ee:02")])
        self.assertEqual(len(diff.new), 1)
        self.assertEqual(len(diff.offline), 1)
        self.assertEqual(diff.offline[0].mac, "aa:bb:cc:dd:ee:01")

        online = {device.mac: device.online for device in self.store.devices()}
        self.assertFalse(online["aa:bb:cc:dd:ee:01"])
        self.assertTrue(online["aa:bb:cc:dd:ee:02"])

        # A device that comes back is updated, not reported as new again.
        diff = self.store.record_scan([Device(ip="192.168.1.5", mac="aa:bb:cc:dd:ee:01")])
        self.assertEqual(len(diff.new), 0)
        self.assertEqual(len(diff.offline), 1)  # .6 disappeared

    def test_first_seen_preserved_and_move_detected(self):
        self.store.record_scan([Device(ip="192.168.1.5", mac="aa:bb:cc:dd:ee:01")])
        first_seen = self.store.devices()[0].first_seen

        diff = self.store.record_scan([Device(ip="192.168.1.9", mac="aa:bb:cc:dd:ee:01")])
        self.assertEqual(len(diff.moved), 1)
        self.assertEqual(diff.moved[0][1], "192.168.1.5")

        device = self.store.devices()[0]
        self.assertEqual(device.ip, "192.168.1.9")
        self.assertEqual(device.first_seen, first_seen)

    def test_port_changes(self):
        mac = "aa:bb:cc:dd:ee:03"
        self.store.record_scan([Device(ip="192.168.1.7", mac=mac, open_ports=[22, 80])])
        diff = self.store.record_scan([Device(ip="192.168.1.7", mac=mac, open_ports=[22, 443])])
        self.assertEqual(len(diff.port_changes), 1)
        _, removed, added = diff.port_changes[0]
        self.assertEqual(removed, [80])
        self.assertEqual(added, [443])

        diff = self.store.record_scan([Device(ip="192.168.1.7", mac=mac, open_ports=[22, 443])])
        self.assertFalse(diff.changed)

    def test_ip_key_migrates_to_mac(self):
        self.store.record_scan([Device(ip="192.168.1.8", hostname="nas")])
        diff = self.store.record_scan([Device(ip="192.168.1.8", mac="aa:bb:cc:dd:ee:04")])
        self.assertEqual(len(diff.new), 0)
        self.assertEqual(self.store.device_count(), 1)
        device = self.store.devices()[0]
        self.assertEqual(device.mac, "aa:bb:cc:dd:ee:04")
        self.assertEqual(device.hostname, "nas")

    def test_events_and_scan_history(self):
        self.store.record_scan([Device(ip="192.168.1.5", mac="aa:bb:cc:dd:ee:01")])
        events = self.store.recent_events(10)
        self.assertEqual(events[0]["kind"], "new")
        self.assertEqual(self.store.scan_count(), 1)

    def test_export_json_and_csv(self):
        self.store.record_scan(
            [Device(ip="192.168.1.5", mac="aa:bb:cc:dd:ee:01", hostname="nas", open_ports=[22, 80])]
        )
        json_path = self.root / "out.json"
        csv_path = self.root / "out.csv"

        self.assertEqual(self.store.export_json(json_path), 1)
        self.assertEqual(self.store.export_csv(csv_path), 1)

        data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(data[0]["ip"], "192.168.1.5")
        self.assertIn("22/ssh", data[0]["services"])

        with io.StringIO(csv_path.read_text(encoding="utf-8")) as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(rows[0]["hostname"], "nas")
        self.assertEqual(rows[0]["open_ports"], "22 80")


if __name__ == "__main__":
    unittest.main()

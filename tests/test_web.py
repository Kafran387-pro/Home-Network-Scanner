import unittest

from app import app
from scanner import (
    DEFAULT_PORTS,
    MAX_PORTS,
    PORT_PROFILES,
    ScanError,
    build_device,
    describe_port,
    devices_to_csv,
    parse_ports,
    validate_network,
)


class ValidationTests(unittest.TestCase):
    def test_private_and_loopback_networks_allowed(self):
        self.assertEqual(str(validate_network("192.168.1.0/24")), "192.168.1.0/24")
        self.assertEqual(str(validate_network("10.0.0.0/30")), "10.0.0.0/30")
        self.assertEqual(str(validate_network("127.0.0.0/29")), "127.0.0.0/29")
        self.assertEqual(str(validate_network("169.254.0.0/30")), "169.254.0.0/30")

    def test_public_network_rejected(self):
        with self.assertRaises(ScanError):
            validate_network("8.8.8.0/24")

    def test_invalid_network_rejected(self):
        with self.assertRaises(ScanError):
            validate_network("not-a-subnet")
        with self.assertRaises(ScanError):
            validate_network("192.168.1.0/31")

    def test_oversized_network_rejected(self):
        with self.assertRaises(ScanError):
            validate_network("10.0.0.0/8")


class PortParsingTests(unittest.TestCase):
    def test_default_ports(self):
        ports = parse_ports(None)
        self.assertTrue(ports)
        self.assertIn(445, ports)

    def test_ranges_and_duplicates(self):
        self.assertEqual(parse_ports("22,80,80,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_invalid_ports(self):
        for value in ("abc", "0", "70000", "10-5"):
            with self.assertRaises(ScanError):
                parse_ports(value)

    def test_port_limit(self):
        with self.assertRaises(ScanError):
            parse_ports(f"1-{MAX_PORTS + 1}")


class PortProfileTests(unittest.TestCase):
    def test_every_default_port_has_service_and_reason(self):
        for port in DEFAULT_PORTS:
            entry = describe_port(port)
            self.assertTrue(entry["service"], port)
            self.assertTrue(entry["reason"], port)
            self.assertTrue(entry["recommendation"], port)
            self.assertIn(entry["risk"], {"high", "medium", "low", "none"})
            self.assertEqual(entry["note"], entry["reason"])

    def test_known_risky_port_explains_exposure(self):
        entry = describe_port(445)
        self.assertEqual(entry["service"], "smb")
        self.assertEqual(entry["risk"], "high")
        self.assertIn("ransomware", entry["reason"])
        self.assertTrue(entry["recommendation"])

    def test_unknown_port_is_not_flagged(self):
        entry = describe_port(54321)
        self.assertEqual(entry["risk"], "none")
        self.assertIn("No bundled exposure profile", entry["reason"])
        self.assertTrue(entry["recommendation"])

    def test_extra_profiles_have_service_names(self):
        self.assertEqual(describe_port(6379)["service"], "redis")
        self.assertEqual(describe_port(9200)["service"], "elasticsearch")
        self.assertEqual(describe_port(27017)["service"], "mongodb")

    def test_every_profiled_port_has_a_service_name(self):
        for port in PORT_PROFILES:
            entry = describe_port(port)
            self.assertNotEqual(entry["service"], "tcp", port)
            self.assertTrue(entry["reason"], port)
            self.assertTrue(entry["recommendation"], port)


class DeviceExplanationTests(unittest.TestCase):
    def make_device(self, ports):
        return build_device(
            ip="192.168.1.20",
            mac="00:11:22:33:44:55",
            hostname="desktop",
            vendor="Acme",
            os_guess="Windows",
            ports=ports,
        )

    def test_device_risk_is_explained_without_compromise_claim(self):
        device = self.make_device([445, 22])
        self.assertEqual(device["risk"], "high")
        self.assertIn("445/smb", device["risk_reason"])
        self.assertIn("not proof of compromise", device["risk_reason"])
        self.assertFalse(device["compromise"]["assessed"])
        self.assertIn("No compromise", device["compromise"]["label"])
        self.assertIn("does not check for malware", device["compromise"]["note"])
        self.assertEqual(device["risk_counts"]["high"], 1)
        self.assertEqual(device["risk_counts"]["low"], 1)
        self.assertEqual(device["risk_counts"]["none"], 0)

    def test_device_without_open_ports_avoids_alarm(self):
        device = self.make_device([])
        self.assertEqual(device["risk"], "none")
        self.assertIn("No open TCP ports", device["risk_reason"])
        self.assertIn("not a full security audit", device["risk_reason"])
        self.assertEqual(device["port_count"], 0)

    def test_custom_ports_are_not_flagged(self):
        device = self.make_device([54321, 54322])
        self.assertEqual(device["risk"], "none")
        self.assertIn("No known exposure profile", device["risk_reason"])
        self.assertTrue(all(entry["risk"] == "none" for entry in device["ports"]))

    def test_low_only_device_explained(self):
        device = self.make_device([22, 80])
        self.assertEqual(device["risk"], "low")
        self.assertIn("Only low-exposure services", device["risk_reason"])


class CsvTests(unittest.TestCase):
    def test_csv_contains_device_rows(self):
        device = build_device(
            ip="192.168.1.10",
            mac="00:11:22:33:44:55",
            hostname="laptop",
            vendor="Acme",
            os_guess="Linux",
            ports=[22, 445],
        )
        document = devices_to_csv([device], subnet="192.168.1.0/24", scanned_at="2024-01-01 10:00:00")
        lines = document.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("192.168.1.10", lines[1])
        self.assertIn("445/smb (high)", lines[1])
        self.assertIn("Port Details", lines[0])
        self.assertIn("Risk Reasons", lines[0])
        self.assertIn("Compromise Assessment", lines[0])
        self.assertIn("No compromise inferred", lines[1])
        self.assertIn("ransomware", lines[1])

    def test_csv_escapes_formula_injection(self):
        device = build_device(
            ip="192.168.1.10",
            mac=None,
            hostname="=cmd|calc",
            vendor=None,
            os_guess=None,
            ports=[],
        )
        document = devices_to_csv([device])
        self.assertIn("'=cmd|calc", document)

    def test_risk_is_highest_port_risk(self):
        device = build_device(
            ip="10.0.0.5",
            mac=None,
            hostname=None,
            vendor=None,
            os_guess=None,
            ports=[22, 5900],
        )
        self.assertEqual(device["risk"], "high")
        self.assertEqual(device["high_risk_ports"], 1)


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_index_renders(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Home Network Scanner", response.data)

    def test_security_headers(self):
        response = self.client.get("/")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])

    def test_info(self):
        response = self.client.get("/api/info")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertIn("default_ports", payload)
        self.assertLessEqual(payload["max_hosts"], 4096)

    def test_status(self):
        response = self.client.get("/api/status")
        self.assertEqual(response.status_code, 200)
        self.assertIn(response.get_json()["state"], {"idle", "done", "cancelled", "error"})

    def test_scan_rejects_public_subnet(self):
        response = self.client.post("/api/scan", json={"subnet": "1.1.1.0/30"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("private", response.get_json()["error"])

    def test_scan_rejects_bad_ports(self):
        response = self.client.post("/api/scan", json={"subnet": "127.0.0.0/30", "ports": "nope"})
        self.assertEqual(response.status_code, 400)

    def test_report_without_scan(self):
        response = self.client.get("/api/report.csv")
        self.assertEqual(response.status_code, 409)

    def test_unknown_api_returns_json(self):
        response = self.client.get("/api/does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json(), {"error": "Endpoint not found."})


if __name__ == "__main__":
    unittest.main()

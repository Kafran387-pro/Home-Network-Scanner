import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from scanner.cli import build_parser, main


class CliTests(unittest.TestCase):
    def test_parser_has_all_commands(self):
        parser = build_parser()
        with tempfile.TemporaryDirectory() as temp:
            extra = {"export": ["-o", str(Path(temp) / "out.csv")]}
            for command in ("scan", "monitor", "devices", "export", "events", "oui", "config"):
                args = parser.parse_args([command, *extra.get(command, [])])
                self.assertTrue(callable(args.func))

    def test_scan_options(self):
        parser = build_parser()
        args = parser.parse_args(
            ["scan", "--subnet", "192.168.1.0/24", "--ports", "22,80", "--no-ports", "-q"]
        )
        self.assertEqual(args.subnet, "192.168.1.0/24")
        self.assertEqual(args.ports, "22,80")
        self.assertTrue(args.no_ports)
        self.assertTrue(args.quiet)

    def test_devices_on_empty_database(self):
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "scanner.db"
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = main(["--db", str(database), "devices"])
            self.assertEqual(code, 0)
            self.assertIn("No devices recorded", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()

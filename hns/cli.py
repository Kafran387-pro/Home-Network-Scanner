"""Command line interface for Home Network Scanner."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import sys
import time
from pathlib import Path

from . import __version__
from .config import DEFAULTS, load_config, save_config, set_value
from .device import Device
from .discovery import scan_network
from .monitor import run_monitor
from .netinfo import detect_subnet
from .portscan import parse_ports
from .render import diff_lines, render_table
from .storage import Store, default_db_path, now_stamp
from .vendor import download_oui

EPILOG = """examples:
  hns scan                          scan the auto-detected subnet
  hns scan --subnet 192.168.1.0/24  scan an explicit subnet
  hns monitor --interval 120        watch for changes every two minutes
  hns devices --online              show devices seen in the last scan
  hns export -f json -o devices.json
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hns",
        description="Discover and monitor the devices on your home network.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="device database file (default: ~/.home-network-scanner/scanner.db)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="show scan progress")

    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan the network once")
    _add_scan_options(scan)
    scan.add_argument("--json", action="store_true", help="print results as JSON")
    scan.add_argument("--csv", type=Path, help="also write this scan's results to a CSV file")
    scan.set_defaults(func=cmd_scan)

    monitor = sub.add_parser("monitor", help="scan repeatedly and report changes")
    _add_scan_options(monitor)
    monitor.add_argument("-i", "--interval", type=float, help="seconds between scans (default: 60)")
    monitor.add_argument("-n", "--count", type=int, help="stop after N scans")
    monitor.set_defaults(func=cmd_monitor)

    devices = sub.add_parser("devices", help="list devices from the database")
    devices.add_argument("--online", action="store_true", help="only show devices seen in the last scan")
    devices.add_argument("--json", action="store_true", help="print as JSON")
    devices.set_defaults(func=cmd_devices)

    export = sub.add_parser("export", help="export the inventory as CSV or JSON")
    export.add_argument("-f", "--format", choices=["csv", "json"], help="output format")
    export.add_argument("-o", "--out", type=Path, required=True, help="destination file")
    export.add_argument("--online", action="store_true", help="only export devices seen in the last scan")
    export.set_defaults(func=cmd_export)

    events = sub.add_parser("events", help="show recent change events")
    events.add_argument("-n", "--limit", type=int, default=20, help="number of events (default: 20)")
    events.set_defaults(func=cmd_events)

    oui = sub.add_parser("oui", help="download the full IEEE vendor registry")
    oui.set_defaults(func=cmd_oui)

    config = sub.add_parser("config", help="show or change persistent settings")
    config.add_argument(
        "--set",
        dest="assignments",
        action="append",
        metavar="KEY=VALUE",
        help="change a setting (repeatable)",
    )
    config.set_defaults(func=cmd_config)

    return parser


def _add_scan_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--subnet", help="target network in CIDR form, e.g. 192.168.1.0/24")
    parser.add_argument("--timeout", type=float, help="per-host ICMP timeout in seconds")
    parser.add_argument("--workers", type=int, help="parallel ping workers")
    parser.add_argument("--ports", help="ports to scan, e.g. 22,80,8000-8010")
    parser.add_argument("--iface", help="network interface for the ARP sweep (scapy)")
    parser.add_argument("--no-ports", action="store_true", help="skip the TCP port scan")
    parser.add_argument("--no-arp", action="store_true", help="skip the scapy ARP sweep")
    parser.add_argument("--no-names", action="store_true", help="skip hostname resolution")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress progress and summary lines")


def _settings(args: argparse.Namespace, config: dict) -> dict:
    if args.subnet:
        try:
            network = ipaddress.IPv4Network(args.subnet, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid subnet {args.subnet!r}: {exc}") from exc
    elif config.get("subnet"):
        try:
            network = ipaddress.IPv4Network(config["subnet"], strict=False)
        except ValueError:
            network = detect_subnet()
    else:
        network = detect_subnet()

    timeout = float(args.timeout if args.timeout is not None else config["timeout"])
    workers = int(args.workers if args.workers is not None else config["workers"])
    if timeout <= 0 or workers < 1:
        raise ValueError("timeout and workers must be positive")

    ports = parse_ports(args.ports) if args.ports else [int(port) for port in config["ports"]]
    iface = args.iface if args.iface is not None else config.get("iface")

    return {
        "network": network,
        "timeout": timeout,
        "workers": workers,
        "ports": ports,
        "iface": iface,
        "port_scan": not args.no_ports and bool(config["port_scan"]),
        "use_arp": not args.no_arp and bool(config["use_arp"]),
        "resolve_names": not args.no_names and bool(config["resolve_names"]),
    }


def _scan(settings: dict, progress=None) -> list[Device]:
    return scan_network(
        settings["network"],
        timeout=settings["timeout"],
        workers=settings["workers"],
        use_arp=settings["use_arp"],
        resolve_names=settings["resolve_names"],
        port_scan=settings["port_scan"],
        ports=settings["ports"],
        iface=settings["iface"],
        progress=progress,
    )


def _write_csv(path: Path, devices: list[Device]) -> None:
    fields = ["ip", "mac", "hostname", "vendor", "os_guess", "open_ports", "first_seen", "last_seen"]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for device in devices:
            writer.writerow(
                {
                    **{field: getattr(device, field) for field in fields if field != "open_ports"},
                    "open_ports": " ".join(map(str, device.open_ports)),
                }
            )


def cmd_scan(args: argparse.Namespace, config: dict) -> int:
    settings = _settings(args, config)
    network = settings["network"]
    store = Store(args.db or default_db_path())
    try:
        first_scan = store.scan_count() == 0
        if not args.quiet:
            print(f"Scanning {network} ...")
        started = now_stamp()
        clock = time.monotonic()
        devices = _scan(settings, progress=(print if args.verbose else None))
        elapsed = time.monotonic() - clock
        diff = store.record_scan(devices, str(network), started=started)
    finally:
        store.close()

    if args.json:
        print(json.dumps([device.to_dict() for device in devices], indent=2))
    else:
        print(render_table(devices))
        if not args.quiet:
            print(f"\n{len(devices)} device(s) online in {network} ({elapsed:.1f}s)")
            if not first_scan:
                for line in diff_lines(diff):
                    print("  " + line)

    if args.csv:
        _write_csv(args.csv, devices)
        print(f"Saved {len(devices)} row(s) to {args.csv}")
    return 0


def cmd_monitor(args: argparse.Namespace, config: dict) -> int:
    settings = _settings(args, config)
    interval = float(args.interval if args.interval is not None else config["interval"])
    if interval <= 0:
        raise ValueError("interval must be positive")
    if args.count is not None and args.count < 1:
        raise ValueError("count must be positive")

    store = Store(args.db or default_db_path())
    try:
        if not args.quiet:
            window = "forever" if args.count is None else f"{args.count} scan(s)"
            print(f"Monitoring {settings['network']} every {interval:g}s ({window}). Press Ctrl+C to stop.")
        return run_monitor(
            store,
            settings["network"],
            interval=interval,
            count=args.count,
            timeout=settings["timeout"],
            workers=settings["workers"],
            use_arp=settings["use_arp"],
            resolve_names=settings["resolve_names"],
            port_scan=settings["port_scan"],
            ports=settings["ports"],
            iface=settings["iface"],
            verbose=args.verbose,
        )
    finally:
        store.close()


def cmd_devices(args: argparse.Namespace, config: dict) -> int:
    store = Store(args.db or default_db_path())
    try:
        devices = store.devices(online_only=args.online)
        path = store.path
    finally:
        store.close()

    if args.json:
        print(json.dumps([device.to_dict() for device in devices], indent=2))
        return 0
    if not devices:
        print(f"No devices recorded in {path}. Run: hns scan")
        return 0
    print(render_table(devices, include_status=True))
    print(f"\n{len(devices)} device(s) in {path}")
    return 0


def cmd_export(args: argparse.Namespace, config: dict) -> int:
    fmt = args.format or ("json" if args.out.suffix.lower() == ".json" else "csv")
    store = Store(args.db or default_db_path())
    try:
        if fmt == "json":
            count = store.export_json(args.out, online_only=args.online)
        else:
            count = store.export_csv(args.out, online_only=args.online)
        path = store.path
    finally:
        store.close()
    print(f"Exported {count} device(s) from {path} to {args.out}")
    return 0


def cmd_events(args: argparse.Namespace, config: dict) -> int:
    store = Store(args.db or default_db_path())
    try:
        events = store.recent_events(max(1, args.limit))
    finally:
        store.close()
    if not events:
        print("No events recorded yet.")
        return 0
    for event in events:
        print(f"{event['ts']}  {event['kind']:<8} {event['detail'] or ''}")
    return 0


def cmd_oui(args: argparse.Namespace, config: dict) -> int:
    path, count = download_oui()
    print(f"Downloaded {count} vendor prefixes to {path}")
    return 0


def cmd_config(args: argparse.Namespace, config: dict) -> int:
    if args.assignments:
        for assignment in args.assignments:
            set_value(config, assignment)
        path = save_config(config)
        print(f"Updated {path}")
    print(json.dumps({key: config[key] for key in DEFAULTS}, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args, load_config())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

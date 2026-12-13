"""SQLite persistence and change detection between scans."""

from __future__ import annotations

import csv
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .device import Device

_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    "key"       TEXT PRIMARY KEY,
    mac         TEXT,
    ip          TEXT NOT NULL,
    hostname    TEXT,
    vendor      TEXT,
    os_guess    TEXT,
    open_ports  TEXT NOT NULL DEFAULT '[]',
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    online      INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip);
CREATE TABLE IF NOT EXISTS events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      TEXT NOT NULL,
    kind    TEXT NOT NULL,
    "key"   TEXT,
    detail  TEXT
);
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    started     TEXT NOT NULL,
    finished    TEXT NOT NULL,
    subnet      TEXT,
    found       INTEGER NOT NULL,
    new         INTEGER NOT NULL
);
"""


def default_db_path() -> Path:
    return Path.home() / ".home-network-scanner" / "scanner.db"


def now_stamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class ScanDiff:
    total: int = 0
    new: list[Device] = field(default_factory=list)
    offline: list[Device] = field(default_factory=list)
    moved: list[tuple[Device, str]] = field(default_factory=list)
    port_changes: list[tuple[Device, list[int], list[int]]] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.new or self.offline or self.moved or self.port_changes)


def _device_from_row(row: sqlite3.Row | dict) -> Device:
    data = dict(row)
    try:
        ports = json.loads(data.get("open_ports") or "[]")
    except (TypeError, ValueError):
        ports = []
    return Device(
        ip=data["ip"],
        mac=data.get("mac"),
        hostname=data.get("hostname"),
        vendor=data.get("vendor"),
        os_guess=data.get("os_guess"),
        open_ports=[int(port) for port in ports],
        first_seen=data.get("first_seen"),
        last_seen=data.get("last_seen"),
        online=bool(data.get("online")),
    )


class Store:
    """Device inventory backed by SQLite."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else default_db_path()
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        with self.conn:
            self.conn.executescript(_SCHEMA)

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    # -- reads ------------------------------------------------------------

    def devices(self, online_only: bool = False) -> list[Device]:
        query = 'SELECT * FROM devices ORDER BY ip'
        rows = self.conn.execute(query).fetchall()
        devices = [_device_from_row(row) for row in rows]
        if online_only:
            devices = [device for device in devices if device.online]
        return devices

    def device_count(self) -> int:
        return int(self.conn.execute('SELECT COUNT(*) FROM devices').fetchone()[0])

    def scan_count(self) -> int:
        return int(self.conn.execute('SELECT COUNT(*) FROM scans').fetchone()[0])

    def recent_events(self, limit: int = 20) -> list[dict]:
        rows = self.conn.execute(
            'SELECT ts, kind, "key", detail FROM events ORDER BY id DESC LIMIT ?', (limit,)
        ).fetchall()
        return [dict(row) for row in rows]

    # -- writes -----------------------------------------------------------

    def record_scan(self, devices: list[Device], subnet: str = "", started: str | None = None) -> ScanDiff:
        """Persist a scan and return what changed since the previous one."""
        timestamp = now_stamp()
        started = started or timestamp
        rows = {row["key"]: dict(row) for row in self.conn.execute('SELECT * FROM devices')}
        seen: set[str] = set()
        diff = ScanDiff(total=len(devices))

        with self.conn:
            for device in devices:
                if device.mac:
                    # A host first seen without a MAC (ping-only) is stored under
                    # "ip:<addr>".  Adopt that record once ARP reveals the MAC.
                    legacy_key = f"ip:{device.ip}"
                    legacy = rows.get(legacy_key)
                    if device.key not in rows and legacy is not None and not legacy["mac"]:
                        rows.pop(legacy_key)
                        self.conn.execute('DELETE FROM devices WHERE "key" = ?', (legacy_key,))
                        device.first_seen = device.first_seen or legacy["first_seen"]
                        device.hostname = device.hostname or legacy["hostname"]
                        device.vendor = device.vendor or legacy["vendor"]
                        rows[device.key] = legacy

                key = device.key
                previous = rows.get(key)
                device.last_seen = timestamp
                device.online = True

                if previous is None:
                    device.first_seen = device.first_seen or timestamp
                    self.conn.execute(
                        'INSERT OR REPLACE INTO devices '
                        '("key", mac, ip, hostname, vendor, os_guess, open_ports, first_seen, last_seen, online) '
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
                        (
                            key,
                            device.mac,
                            device.ip,
                            device.hostname,
                            device.vendor,
                            device.os_guess,
                            json.dumps(device.open_ports),
                            device.first_seen,
                            timestamp,
                        ),
                    )
                    diff.new.append(device)
                else:
                    device.first_seen = previous["first_seen"]
                    if previous["ip"] != device.ip:
                        diff.moved.append((device, previous["ip"]))
                    old_ports = set(json.loads(previous["open_ports"] or "[]"))
                    new_ports = set(device.open_ports)
                    if old_ports != new_ports:
                        diff.port_changes.append(
                            (device, sorted(old_ports - new_ports), sorted(new_ports - old_ports))
                        )
                    self.conn.execute(
                        'INSERT INTO devices '
                        '("key", mac, ip, hostname, vendor, os_guess, open_ports, first_seen, last_seen, online) '
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1) "
                        'ON CONFLICT("key") DO UPDATE SET mac = excluded.mac, ip = excluded.ip, '
                        "hostname = excluded.hostname, vendor = excluded.vendor, "
                        "os_guess = excluded.os_guess, open_ports = excluded.open_ports, "
                        "last_seen = excluded.last_seen, online = 1",
                        (
                            key,
                            device.mac,
                            device.ip,
                            device.hostname,
                            device.vendor,
                            device.os_guess,
                            json.dumps(device.open_ports),
                            device.first_seen,
                            timestamp,
                        ),
                    )
                seen.add(key)

            for key, previous in rows.items():
                if key in seen or not previous["online"]:
                    continue
                device = _device_from_row(previous)
                device.online = False
                diff.offline.append(device)
                self.conn.execute('UPDATE devices SET online = 0 WHERE "key" = ?', (key,))

            for device in diff.new:
                self._event(timestamp, "new", device.key, f"{device.ip} {device.mac or '-'}")
            for device, old_ip in diff.moved:
                self._event(timestamp, "moved", device.key, f"{old_ip} -> {device.ip}")
            for device, removed, added in diff.port_changes:
                parts = []
                if added:
                    parts.append("opened " + ",".join(map(str, added)))
                if removed:
                    parts.append("closed " + ",".join(map(str, removed)))
                self._event(timestamp, "ports", device.key, " ".join(parts))
            for device in diff.offline:
                self._event(timestamp, "offline", device.key, device.ip)

            self.conn.execute(
                "INSERT INTO scans (started, finished, subnet, found, new) VALUES (?, ?, ?, ?, ?)",
                (started, now_stamp(), subnet, len(devices), len(diff.new)),
            )

        return diff

    def _event(self, timestamp: str, kind: str, key: str | None, detail: str) -> None:
        self.conn.execute(
            'INSERT INTO events (ts, kind, "key", detail) VALUES (?, ?, ?, ?)',
            (timestamp, kind, key, detail),
        )

    # -- exports ----------------------------------------------------------

    def export_json(self, destination: str | Path, online_only: bool = False) -> int:
        devices = self.devices(online_only=online_only)
        Path(destination).write_text(
            json.dumps([device.to_dict() for device in devices], indent=2),
            encoding="utf-8",
        )
        return len(devices)

    def export_csv(self, destination: str | Path, online_only: bool = False) -> int:
        devices = self.devices(online_only=online_only)
        fields = [
            "ip",
            "mac",
            "hostname",
            "vendor",
            "os_guess",
            "open_ports",
            "first_seen",
            "last_seen",
            "online",
        ]
        with Path(destination).open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for device in devices:
                writer.writerow(
                    {
                        **{field: getattr(device, field) for field in fields if field != "open_ports"},
                        "open_ports": " ".join(map(str, device.open_ports)),
                    }
                )
        return len(devices)

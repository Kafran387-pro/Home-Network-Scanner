"""Device model and simple fingerprinting rules."""

from __future__ import annotations

from dataclasses import dataclass, field

from .portscan import describe_ports


@dataclass
class Device:
    ip: str
    mac: str | None = None
    hostname: str | None = None
    vendor: str | None = None
    os_guess: str | None = None
    open_ports: list[int] = field(default_factory=list)
    ttl: int | None = None
    first_seen: str | None = None
    last_seen: str | None = None
    online: bool = True

    @property
    def key(self) -> str:
        """Stable identity: the MAC when known, otherwise the IP."""
        return self.mac or f"ip:{self.ip}"

    @property
    def label(self) -> str:
        return self.hostname or self.vendor or self.mac or ""

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "mac": self.mac,
            "hostname": self.hostname,
            "vendor": self.vendor,
            "os_guess": self.os_guess,
            "open_ports": list(self.open_ports),
            "services": describe_ports(self.open_ports),
            "ttl": self.ttl,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "online": self.online,
        }


def guess_os(ttl: int | None, open_ports: list[int] | None, vendor: str | None = None) -> str | None:
    """Very rough OS hint from ports, vendor name and ping TTL."""
    ports = set(open_ports or ())
    vendor_name = (vendor or "").lower()

    if 62078 in ports:
        return "iOS"
    if 548 in ports or 7000 in ports:
        return "macOS / Apple"
    if 3389 in ports:
        return "Windows"
    if 445 in ports or 139 in ports:
        return "Windows / Samba"
    if ports & {515, 631, 9100}:
        return "Printer / embedded"
    if 5555 in ports:
        return "Android"
    if 1883 in ports:
        return "IoT device (MQTT)"
    if "apple" in vendor_name:
        return "Apple device"
    if "raspberry" in vendor_name:
        return "Linux (Raspberry Pi)"
    if ttl is None:
        return None
    if ttl <= 64:
        return "Linux / Unix / embedded"
    if ttl <= 128:
        return "Windows"
    return "Network device"

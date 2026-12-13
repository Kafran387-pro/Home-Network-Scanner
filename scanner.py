"""Scanning service used by the Home Network Scanner dashboard.

The heavy lifting (ICMP, ARP, name resolution, vendor lookup) lives in the
``hns`` package.  This module adds progress tracking, risk assessment and CSV
reporting for the web interface.
"""

from __future__ import annotations

import copy
import csv
import importlib.util
import io
import ipaddress
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any, Iterable

from hns.device import guess_os
from hns.netinfo import (
    arp_scan,
    arp_table,
    detect_subnet,
    expand_hosts,
    netbios_name,
    normalize_mac,
    own_mac,
    ping,
    primary_ip,
    reverse_dns,
)
from hns.portscan import COMMON_PORTS, DEFAULT_PORTS, is_open
from hns.vendor import load_vendor_db, lookup_vendor

MAX_HOSTS = 1024
MAX_PORTS = 256
DEFAULT_PING_TIMEOUT = 1.0
DEFAULT_PORT_TIMEOUT = 0.4
PING_WORKERS = 64
PORT_WORKERS = 128
NAME_WORKERS = 32

SCAPY_AVAILABLE = importlib.util.find_spec("scapy") is not None

RISK_HIGH = "high"
RISK_MEDIUM = "medium"
RISK_LOW = "low"
RISK_NONE = "none"
_RISK_RANK = {RISK_NONE: 0, RISK_LOW: 1, RISK_MEDIUM: 2, RISK_HIGH: 3}

SERVICE_NOTE = (
    "Service names are inferred from the default TCP assignment for each port. "
    "A different service can run on the same port, so treat the name as a hint."
)
EXPOSURE_NOTE = (
    "Exposure is based only on which TCP ports answered. Open ports do not prove "
    "that a device is compromised, infected or under attack."
)
COMPROMISE_LABEL = "No compromise inferred"
COMPROMISE_NOTE = (
    "This scanner does not check for malware, breaches or vulnerabilities. "
    "It only lists services that accepted a TCP connection, so it never labels "
    "a device as compromised from open ports alone."
)

# port -> profile.  Severity is about potential exposure, never about compromise.
# Every default port gets a reason, so the dashboard can explain each finding.
PORT_PROFILES: dict[int, dict[str, str]] = {
    21: {
        "risk": RISK_HIGH,
        "reason": (
            "FTP sends usernames, passwords and files without encryption, so other "
            "devices on the network can read them."
        ),
        "recommendation": "Disable FTP or replace it with SFTP/FTPS; restrict it to trusted hosts.",
    },
    22: {
        "risk": RISK_LOW,
        "reason": (
            "SSH is an encrypted remote shell. It is usually acceptable, but weak "
            "passwords or reused keys turn it into an entry point."
        ),
        "recommendation": "Use key authentication, disable password logins and stay updated.",
    },
    23: {
        "risk": RISK_HIGH,
        "reason": (
            "Telnet sends keystrokes, usernames and passwords in clear text, so anyone "
            "who can observe traffic can capture them."
        ),
        "recommendation": "Disable Telnet and use SSH instead.",
    },
    53: {
        "risk": RISK_LOW,
        "reason": (
            "DNS is expected on routers and DNS servers. An open resolver that is "
            "reachable from untrusted networks can be abused for traffic amplification."
        ),
        "recommendation": "Keep the resolver limited to your LAN and disable open recursion.",
    },
    80: {
        "risk": RISK_LOW,
        "reason": (
            "Plain HTTP is unencrypted; admin pages and credentials can be read by "
            "other devices on the local network."
        ),
        "recommendation": "Prefer HTTPS and protect the admin page with a strong password.",
    },
    110: {
        "risk": RISK_MEDIUM,
        "reason": (
            "POP3 without TLS sends mail credentials and message contents in clear text."
        ),
        "recommendation": "Use POP3S (port 995) or require TLS on the mail server.",
    },
    135: {
        "risk": RISK_MEDIUM,
        "service": "msrpc",
        "reason": (
            "The Windows RPC endpoint mapper answers remote procedure calls. It is "
            "normal for Windows file/printer sharing on a trusted LAN but is a common "
            "target if it is reachable from untrusted networks."
        ),
        "recommendation": "Block RPC at the router/firewall and keep Windows patched.",
    },
    139: {
        "risk": RISK_MEDIUM,
        "reason": (
            "The NetBIOS session service exposes legacy Windows file sharing and "
            "name-service details to the local network."
        ),
        "recommendation": "Disable NetBIOS if it is not needed and keep SMB patched.",
    },
    143: {
        "risk": RISK_MEDIUM,
        "reason": (
            "IMAP without TLS exposes mail credentials and message contents to anyone "
            "who can observe the connection."
        ),
        "recommendation": "Use IMAPS (port 993) or require TLS on the mail server.",
    },
    443: {
        "risk": RISK_LOW,
        "reason": (
            "HTTPS is encrypted and usually expected on routers, NAS boxes and "
            "cameras. The admin page is still only as safe as its password and firmware."
        ),
        "recommendation": "Keep firmware updated and use a unique admin password.",
    },
    445: {
        "risk": RISK_HIGH,
        "reason": (
            "SMB file sharing is a frequent ransomware and lateral-movement target "
            "when it is reachable from other devices. This can be completely normal "
            "for a Windows host on a trusted home LAN."
        ),
        "recommendation": (
            "Keep SMB inside the trusted LAN, disable SMBv1 and require strong accounts."
        ),
    },
    515: {
        "risk": RISK_LOW,
        "reason": (
            "The LPD print service is normally expected on network printers, though "
            "it has had command-injection issues in the past."
        ),
        "recommendation": "Keep printer firmware updated or disable LPD if IPP works.",
    },
    548: {
        "risk": RISK_LOW,
        "reason": (
            "Apple Filing Protocol is a legacy file service. Exposure is usually "
            "limited to the LAN, but the protocol is deprecated."
        ),
        "recommendation": "Prefer SMB file sharing and disable AFP if it is unused.",
    },
    631: {
        "risk": RISK_LOW,
        "reason": (
            "The IPP printer service is expected on network printers and usually "
            "offers a web admin page."
        ),
        "recommendation": "Set an admin password and keep printer firmware updated.",
    },
    1883: {
        "risk": RISK_MEDIUM,
        "reason": (
            "MQTT without TLS can expose smart-home commands and telemetry, and many "
            "brokers allow anonymous connections by default."
        ),
        "recommendation": "Enable authentication and TLS, and keep the broker on the LAN.",
    },
    3389: {
        "risk": RISK_HIGH,
        "reason": (
            "Remote Desktop grants interactive logon to the device. Exposed RDP is a "
            "common ransomware entry point and brute-force target."
        ),
        "recommendation": "Reach RDP through a VPN only, use strong accounts and enable NLA.",
    },
    5000: {
        "risk": RISK_MEDIUM,
        "reason": (
            "Port 5000 is used by UPnP and by development web servers, so a debug or "
            "admin interface may be reachable without authentication."
        ),
        "recommendation": "Identify the service and restrict it to the hosts that need it.",
    },
    5060: {
        "risk": RISK_MEDIUM,
        "reason": (
            "SIP is used by VoIP phones and PBXs. Exposed SIP endpoints can be probed "
            "for weak extensions or credentials."
        ),
        "recommendation": "Restrict SIP to your phone system and use strong secrets.",
    },
    5555: {
        "risk": RISK_HIGH,
        "reason": (
            "Android Debug Bridge over Wi-Fi allows shell-level access to a device when "
            "wireless debugging is enabled."
        ),
        "recommendation": "Turn off wireless debugging when it is not actively in use.",
    },
    5900: {
        "risk": RISK_HIGH,
        "reason": (
            "VNC remote desktop often uses a short password and does not encrypt the "
            "session, so exposed desktops can be controlled or observed."
        ),
        "recommendation": "Tunnel VNC through SSH/VPN and use a strong password.",
    },
    6379: {
        "risk": RISK_HIGH,
        "service": "redis",
        "reason": (
            "Redis commonly runs without authentication and allows data to be read or "
            "overwritten by anyone who can reach it."
        ),
        "recommendation": "Bind Redis to localhost, enable ACLs and never expose it.",
    },
    7000: {
        "risk": RISK_LOW,
        "reason": (
            "AirPlay is expected on Apple TVs and speakers and is normally limited to "
            "the local network."
        ),
        "recommendation": "Keep the device updated and on a trusted network.",
    },
    8008: {
        "risk": RISK_LOW,
        "reason": (
            "This alternate HTTP port is commonly used by Chromecast and development "
            "servers; the page may or may not require authentication."
        ),
        "recommendation": "Check whether the page is authenticated and stop unused servers.",
    },
    8080: {
        "risk": RISK_MEDIUM,
        "reason": (
            "Alternate HTTP admin interfaces often ship with default credentials and "
            "are frequently exposed by mistake."
        ),
        "recommendation": "Change default credentials, prefer HTTPS and restrict access.",
    },
    8443: {
        "risk": RISK_LOW,
        "reason": (
            "This alternate HTTPS port is encrypted, but it commonly serves an admin "
            "interface that depends on a strong password."
        ),
        "recommendation": "Use a unique admin password and keep the service patched.",
    },
    9100: {
        "risk": RISK_MEDIUM,
        "reason": (
            "Raw JetDirect printing usually accepts jobs without authentication and can "
            "be abused to print unwanted pages or read printer status."
        ),
        "recommendation": "Disable raw printing if it is unused and restrict printer access.",
    },
    9200: {
        "risk": RISK_HIGH,
        "service": "elasticsearch",
        "reason": (
            "Elasticsearch is unauthenticated in many default installations and can "
            "expose indexed data to anyone who can reach it."
        ),
        "recommendation": "Enable authentication and TLS, and never expose it to the LAN.",
    },
    27017: {
        "risk": RISK_HIGH,
        "service": "mongodb",
        "reason": (
            "MongoDB has historically allowed unauthenticated access, so exposed "
            "instances can be read or overwritten."
        ),
        "recommendation": "Enable authentication, bind to localhost and restrict access.",
    },
    62078: {
        "risk": RISK_LOW,
        "reason": (
            "The Apple lockdown service is used by iTunes/Finder for iOS syncing. It is "
            "expected on macOS and iOS devices but exposes pairing services to the LAN."
        ),
        "recommendation": "Keep Apple devices updated and pair only with trusted computers.",
    },
}

# Backwards-compatible view: port -> (severity, reason).
PORT_RISKS: dict[int, tuple[str, str]] = {
    port: (profile["risk"], profile["reason"]) for port, profile in PORT_PROFILES.items()
}


class ScanError(ValueError):
    """Raised for invalid scan requests."""


class ScanBusy(ScanError):
    """Raised when a scan is already running."""


class _ScanCancelled(Exception):
    """Internal signal used to stop a running scan."""


def _timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def validate_network(subnet: str | None) -> ipaddress.IPv4Network:
    """Validate a user supplied target, allowing private ranges only."""
    text = (subnet or "").strip()
    if not text:
        network = detect_subnet()
    else:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ScanError(f"Invalid subnet '{text}': {exc}") from exc

    if network.version != 4:
        raise ScanError("Only IPv4 networks are supported.")
    if not (network.is_private or network.is_loopback or network.is_link_local):
        raise ScanError(
            "Only private home networks may be scanned (RFC 1918, link-local, or loopback)."
        )
    hosts = network.num_addresses - 2
    if hosts < 1:
        raise ScanError("The subnet has no usable host addresses.")
    if hosts > MAX_HOSTS:
        raise ScanError(f"The subnet has {hosts} hosts; the safety limit is {MAX_HOSTS}.")
    return network


def _validate_timeout(value: Any) -> float:
    try:
        timeout = float(value)
    except (TypeError, ValueError) as exc:
        raise ScanError("Timeout must be a number of seconds.") from exc
    if not 0.1 <= timeout <= 5.0:
        raise ScanError("Timeout must be between 0.1 and 5 seconds.")
    return timeout


def parse_ports(value: str | Iterable[Any] | None) -> list[int]:
    """Parse the dashboard port field into a bounded, sorted list."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return list(DEFAULT_PORTS)
    if isinstance(value, str):
        chunks = value.split(",")
    elif isinstance(value, (list, tuple)):
        chunks = [str(item) for item in value]
    else:
        raise ScanError("Ports must be a comma separated string or a list of ports.")

    ports: set[int] = set()
    for chunk in chunks:
        entry = chunk.strip()
        if not entry:
            continue
        if "-" in entry:
            try:
                low_text, high_text = entry.split("-", 1)
                low, high = int(low_text), int(high_text)
            except ValueError as exc:
                raise ScanError(f"Invalid port range '{entry}'.") from exc
            if not 1 <= low <= high <= 65535:
                raise ScanError(f"Port range '{entry}' must stay between 1 and 65535.")
            if high - low + 1 > MAX_PORTS:
                raise ScanError(f"Port range '{entry}' is too large.")
            ports.update(range(low, high + 1))
        else:
            try:
                port = int(entry)
            except ValueError as exc:
                raise ScanError(f"Invalid port '{entry}'.") from exc
            if not 1 <= port <= 65535:
                raise ScanError(f"Port {port} must be between 1 and 65535.")
            ports.add(port)

    if not ports:
        raise ScanError("Provide at least one port to scan.")
    if len(ports) > MAX_PORTS:
        raise ScanError(f"{len(ports)} ports requested; the safety limit is {MAX_PORTS}.")
    return sorted(ports)


def describe_port(port: int) -> dict[str, Any]:
    """Return the service guess, risk level and rationale for one TCP port."""
    profile = PORT_PROFILES.get(port)
    if profile:
        severity = profile["risk"]
        reason = profile["reason"]
        recommendation = profile["recommendation"]
    else:
        severity = RISK_NONE
        reason = (
            "No bundled exposure profile matches this port. It may be a custom "
            "application, so verify what is listening before drawing conclusions."
        )
        recommendation = "Confirm the service is intentional and keep it updated."
    service = COMMON_PORTS.get(port) or (profile or {}).get("service") or "tcp"
    return {
        "port": port,
        "service": service,
        "risk": severity,
        "reason": reason,
        "note": reason,
        "recommendation": recommendation,
    }


def _risk_summary(entries: list[dict[str, Any]]) -> str:
    """Explain the device exposure using only the open ports."""
    if not entries:
        return (
            "No open TCP ports were detected among the scanned ports, so no exposure "
            "was inferred. This is not a full security audit."
        )

    elevated = [entry for entry in entries if entry["risk"] in (RISK_HIGH, RISK_MEDIUM)]
    if elevated:
        elevated.sort(key=lambda entry: (-_RISK_RANK[entry["risk"]], entry["port"]))
        listed = ", ".join(
            f"{entry['port']}/{entry['service']} ({entry['risk']})"
            for entry in elevated[:4]
        )
        extra = len(elevated) - 4
        suffix = f" and {extra} more" if extra > 0 else ""
        return (
            f"{len(elevated)} service(s) with elevated exposure: {listed}{suffix}. "
            "Exposure is potential, not proof of compromise."
        )

    low = [entry for entry in entries if entry["risk"] == RISK_LOW]
    if low:
        listed = ", ".join(
            f"{entry['port']}/{entry['service']}" for entry in low[:4]
        )
        return (
            f"Only low-exposure services answered: {listed}. "
            "Confirm each one is expected; low risk does not mean unused."
        )

    return (
        "No known exposure profile matched the open ports. They may be custom "
        "applications rather than the usual home-network services."
    )


def build_device(
    *,
    ip: str,
    mac: str | None,
    hostname: str | None,
    vendor: str | None,
    os_guess: str | None,
    ports: Iterable[int],
) -> dict[str, Any]:
    """Build the JSON friendly device record used by the dashboard."""
    entries = [describe_port(port) for port in sorted(set(ports))]
    risk = RISK_NONE
    for entry in entries:
        if _RISK_RANK[entry["risk"]] > _RISK_RANK[risk]:
            risk = entry["risk"]
    return {
        "ip": ip,
        "mac": mac,
        "hostname": hostname or None,
        "vendor": vendor or None,
        "os_guess": os_guess or None,
        "risk": risk,
        "risk_reason": _risk_summary(entries),
        "risk_counts": {
            level: sum(1 for entry in entries if entry["risk"] == level)
            for level in (RISK_HIGH, RISK_MEDIUM, RISK_LOW, RISK_NONE)
        },
        "ports": entries,
        "port_count": len(entries),
        "high_risk_ports": sum(1 for entry in entries if entry["risk"] == RISK_HIGH),
        "compromise": {
            "assessed": False,
            "label": COMPROMISE_LABEL,
            "note": COMPROMISE_NOTE,
        },
        "exposure_note": EXPOSURE_NOTE,
        "service_note": SERVICE_NOTE,
    }


def _device_sort_key(device: dict[str, Any]) -> tuple:
    try:
        ip_key: tuple[int, ...] = tuple(int(part) for part in device["ip"].split("."))
    except ValueError:
        ip_key = (999, 999, 999, 999)
    return (
        -_RISK_RANK[device["risk"]],
        -device.get("high_risk_ports", 0),
        -device.get("port_count", 0),
        ip_key,
    )


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def devices_to_csv(devices: list[dict[str, Any]], subnet: str = "", scanned_at: str = "") -> str:
    """Render devices as a spreadsheet-friendly CSV document."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(
        [
            "IP Address",
            "MAC Address",
            "Hostname",
            "Vendor",
            "OS Guess",
            "Risk",
            "Open Ports",
            "Risky Ports",
            "Port Details",
            "Risk Reasons",
            "Compromise Assessment",
            "Subnet",
            "Scan Time",
        ]
    )
    for device in devices:
        ports = device.get("ports", [])
        open_ports = " ".join(f"{entry['port']}/{entry['service']}" for entry in ports)
        risky = "; ".join(
            f"{entry['port']}/{entry['service']} ({entry['risk']})"
            for entry in ports
            if entry["risk"] != RISK_NONE
        )
        details = " | ".join(
            f"{entry['port']}/{entry['service']} [{entry['risk']}]: {entry['reason']}"
            for entry in ports
        )
        compromise = (device.get("compromise") or {}).get("label") or COMPROMISE_LABEL
        writer.writerow(
            [
                _csv_safe(device.get("ip")),
                _csv_safe(device.get("mac")),
                _csv_safe(device.get("hostname")),
                _csv_safe(device.get("vendor")),
                _csv_safe(device.get("os_guess")),
                _csv_safe(device.get("risk")),
                _csv_safe(open_ports),
                _csv_safe(risky),
                _csv_safe(details),
                _csv_safe(device.get("risk_reason")),
                _csv_safe(compromise),
                _csv_safe(subnet),
                _csv_safe(scanned_at),
            ]
        )
    return buffer.getvalue()


class ScannerService:
    """Run scans in the background and expose their progress."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancel = threading.Event()
        self._thread: threading.Thread | None = None
        self._state = "idle"
        self._progress = 0
        self._message = "Ready to scan. Only scan networks you own or manage."
        self._error: str | None = None
        self._devices: list[dict[str, Any]] = []
        self._subnet: str | None = None
        self._ports: list[int] = []
        self._started_at: str | None = None
        self._finished_at: str | None = None

    # -- public API -------------------------------------------------------

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "state": self._state,
                "progress": self._progress,
                "message": self._message,
                "error": self._error,
                "subnet": self._subnet,
                "ports_scanned": len(self._ports),
                "started_at": self._started_at,
                "finished_at": self._finished_at,
                "device_count": len(self._devices),
                "scapy_available": SCAPY_AVAILABLE,
                "max_hosts": MAX_HOSTS,
                "max_ports": MAX_PORTS,
            }

    def devices(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._devices)

    def start(self, subnet: str | None = None, ports: Any = None, timeout: Any = None) -> dict[str, Any]:
        network = validate_network(subnet)
        port_list = parse_ports(ports)
        ping_timeout = DEFAULT_PING_TIMEOUT if timeout is None else _validate_timeout(timeout)

        with self._lock:
            if self._state == "running":
                raise ScanBusy("A scan is already running. Stop it or wait for it to finish.")
            self._cancel.clear()
            self._state = "running"
            self._progress = 1
            self._message = f"Preparing scan of {network} ..."
            self._error = None
            self._devices = []
            self._subnet = str(network)
            self._ports = port_list
            self._started_at = _timestamp()
            self._finished_at = None
            self._thread = threading.Thread(
                target=self._scan_worker,
                args=(network, port_list, ping_timeout),
                name="hns-scan",
                daemon=True,
            )
            self._thread.start()
        return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            if self._state == "running":
                self._cancel.set()
                self._message = "Stopping scan ..."
        return self.status()

    # -- worker -----------------------------------------------------------

    def _scan_worker(
        self,
        network: ipaddress.IPv4Network,
        ports: list[int],
        timeout: float,
    ) -> None:
        try:
            devices = self._perform_scan(network, ports, timeout)
            devices.sort(key=_device_sort_key)
            with self._lock:
                self._devices = devices
                self._state = "done"
                self._progress = 100
                self._finished_at = _timestamp()
                if devices:
                    self._message = f"Scan complete: {len(devices)} device(s) found."
                else:
                    self._message = "Scan complete: no devices responded."
        except _ScanCancelled:
            with self._lock:
                self._state = "cancelled"
                self._progress = 0
                self._finished_at = _timestamp()
                self._message = "Scan stopped."
        except Exception as exc:  # pragma: no cover - defensive
            with self._lock:
                self._state = "error"
                self._progress = 0
                self._finished_at = _timestamp()
                self._error = str(exc) or exc.__class__.__name__
                self._message = "Scan failed."

    def _perform_scan(
        self,
        network: ipaddress.IPv4Network,
        ports: list[int],
        timeout: float,
    ) -> list[dict[str, Any]]:
        self._update(progress=2, message=f"Discovering devices on {network} ...")
        hosts = expand_hosts(network, limit=MAX_HOSTS)
        discovered: dict[str, dict[str, Any]] = {}

        arp_found: dict[str, str] = {}
        if SCAPY_AVAILABLE:
            self._update(progress=4, message="Sending ARP requests ...")
            try:
                arp_found = arp_scan(network, timeout=max(1.0, timeout))
            except Exception:
                arp_found = {}

        if arp_found:
            self._update(progress=38, message=f"ARP sweep found {len(arp_found)} device(s).")
            for ip, mac in arp_found.items():
                discovered[ip] = {
                    "ip": ip,
                    "mac": mac,
                    "hostname": None,
                    "vendor": None,
                    "ttl": None,
                    "ports": [],
                }
            self._add_local_host(discovered, network)
        else:
            self._update(progress=4, message=f"Pinging {len(hosts)} host(s) ...")
            for ip, ttl in self._ping_sweep(hosts, timeout):
                discovered[ip] = {
                    "ip": ip,
                    "mac": None,
                    "hostname": None,
                    "vendor": None,
                    "ttl": ttl,
                    "ports": [],
                }

        self._check_cancel()
        if not discovered:
            self._update(progress=96, message="No devices responded.")
            return []

        try:
            neighbours = arp_table()
        except Exception:
            neighbours = {}
        for ip, device in discovered.items():
            if not device["mac"]:
                device["mac"] = normalize_mac(neighbours.get(ip))

        self._update(progress=45, message=f"Identifying {len(discovered)} device(s) ...")
        self._resolve_names(discovered)
        self._check_cancel()

        self._update(
            progress=55,
            message=f"Scanning {len(ports)} port(s) on {len(discovered)} device(s) ...",
        )
        self._scan_ports(discovered, ports)
        self._check_cancel()

        self._update(progress=97, message="Assessing exposure ...")
        vendors = load_vendor_db()
        results: list[dict[str, Any]] = []
        for device in discovered.values():
            mac = device["mac"]
            vendor = lookup_vendor(mac, vendors) if mac else None
            device["vendor"] = vendor
            results.append(
                build_device(
                    ip=device["ip"],
                    mac=mac,
                    hostname=device["hostname"],
                    vendor=vendor,
                    os_guess=guess_os(device["ttl"], device["ports"], vendor),
                    ports=device["ports"],
                )
            )
        self._update(progress=99, message="Preparing results ...")
        return results

    def _add_local_host(
        self,
        discovered: dict[str, dict[str, Any]],
        network: ipaddress.IPv4Network,
    ) -> None:
        local_ip = primary_ip()
        try:
            inside = ipaddress.ip_address(local_ip) in network
        except ValueError:
            return
        if inside and local_ip not in discovered:
            discovered[local_ip] = {
                "ip": local_ip,
                "mac": own_mac(),
                "hostname": None,
                "vendor": None,
                "ttl": None,
                "ports": [],
            }

    def _ping_sweep(self, hosts: list[str], timeout: float) -> list[tuple[str, int | None]]:
        found: list[tuple[str, int | None]] = []
        total = len(hosts)
        if not total:
            return found
        completed = 0
        pool = ThreadPoolExecutor(max_workers=min(PING_WORKERS, total))
        try:
            pending = {pool.submit(ping, ip, timeout): ip for ip in hosts}
            for future in as_completed(pending):
                self._check_cancel()
                ip = pending[future]
                completed += 1
                try:
                    result = future.result()
                except Exception:
                    result = None
                if result is not None and result.alive:
                    found.append((ip, result.ttl))
                if completed == total or completed % 8 == 0:
                    self._update(
                        progress=4 + int(40 * completed / total),
                        message=f"Pinging hosts: {completed}/{total}",
                    )
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        return found

    def _resolve_names(self, devices: dict[str, dict[str, Any]]) -> None:
        ips = list(devices)
        total = len(ips)
        if not total:
            return
        pool = ThreadPoolExecutor(max_workers=min(NAME_WORKERS, total))
        try:
            pending = {pool.submit(netbios_name, ip): ip for ip in ips}
            completed = 0
            for future in as_completed(pending):
                self._check_cancel()
                ip = pending[future]
                completed += 1
                try:
                    name = future.result()
                except Exception:
                    name = None
                if name:
                    devices[ip]["hostname"] = name
                self._update(
                    progress=45 + int(5 * completed / total),
                    message=f"Resolving hostnames: {completed}/{total}",
                )
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        remaining = [ip for ip in ips if not devices[ip]["hostname"]]
        if not remaining:
            return
        self._update(progress=51, message=f"Reverse DNS for {len(remaining)} host(s) ...")
        pool = ThreadPoolExecutor(max_workers=min(NAME_WORKERS, len(remaining)))
        try:
            pending = {pool.submit(reverse_dns, ip): ip for ip in remaining}
            completed = 0
            for future in as_completed(pending):
                self._check_cancel()
                ip = pending[future]
                completed += 1
                try:
                    name = future.result()
                except Exception:
                    name = None
                if name:
                    devices[ip]["hostname"] = name
                self._update(
                    progress=51 + int(3 * completed / len(remaining)),
                    message=f"Reverse DNS: {completed}/{len(remaining)}",
                )
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    def _scan_ports(self, devices: dict[str, dict[str, Any]], ports: list[int]) -> None:
        jobs = [(ip, port) for ip in devices for port in ports]
        total = len(jobs)
        if not total:
            return
        completed = 0
        pool = ThreadPoolExecutor(max_workers=min(PORT_WORKERS, total))
        try:
            pending = {pool.submit(_probe, ip, port): (ip, port) for ip, port in jobs}
            for future in as_completed(pending):
                self._check_cancel()
                ip, port = pending[future]
                completed += 1
                try:
                    is_up = future.result()
                except Exception:
                    is_up = False
                if is_up:
                    devices[ip]["ports"].append(port)
                if completed % 16 == 0 or completed == total:
                    self._update(
                        progress=55 + int(40 * completed / total),
                        message=f"Port scan: {completed}/{total} probes",
                    )
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    # -- internals --------------------------------------------------------

    def _update(self, *, progress: int | None = None, message: str | None = None) -> None:
        with self._lock:
            if progress is not None:
                self._progress = max(0, min(100, int(progress)))
            if message is not None:
                self._message = message

    def _check_cancel(self) -> None:
        if self._cancel.is_set():
            raise _ScanCancelled


def _probe(ip: str, port: int) -> bool:
    try:
        return is_open(ip, port, DEFAULT_PORT_TIMEOUT)
    except OSError:
        return False

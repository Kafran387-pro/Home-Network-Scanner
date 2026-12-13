"""Low-level network helpers built on the Python standard library.

Everything here works without third-party packages.  If scapy is installed we
use it for a fast ARP sweep; otherwise discovery falls back to ICMP pings plus
the operating system ARP table.
"""

from __future__ import annotations

import ipaddress
import platform
import random
import re
import shutil
import socket
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

_WINDOWS = platform.system() == "Windows"
_DARWIN = platform.system() == "Darwin"
_NO_WINDOW = 0x08000000 if _WINDOWS else 0  # subprocess.CREATE_NO_WINDOW

# Refuse to sweep absurdly large networks by accident.
MAX_HOSTS = 4096

_IP = r"\d{1,3}(?:\.\d{1,3}){3}"
_MAC = r"[0-9a-fA-F]{1,2}(?:[:\-][0-9a-fA-F]{1,2}){5}"

# "ip neigh show" / BSD "arp -a" without "at"
_RE_NEIGH = re.compile(rf"^({_IP})\s+dev\s+\S+\s+lladdr\s+({_MAC})\b", re.MULTILINE)
# Windows "arp -a" and classic "arp -a" / "arp -an" output
_RE_ARP = re.compile(rf"\(?({_IP})\)?\s+(?:at\s+)?({_MAC})\b")


class ScapyUnavailable(RuntimeError):
    """Raised when scapy cannot be imported or used."""


@dataclass
class PingResult:
    alive: bool
    ttl: int | None = None


# ---------------------------------------------------------------------------
# Addresses and interfaces
# ---------------------------------------------------------------------------

def primary_ip() -> str:
    """Best-effort local IPv4 address of the default route."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        sock.close()


def detect_subnet(prefix: int = 24) -> ipaddress.IPv4Network:
    """Infer the local /24 (or given prefix) from the primary interface."""
    ip = primary_ip()
    try:
        network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    except ValueError:
        return ipaddress.ip_network("192.168.1.0/24")
    if network.is_loopback:
        return ipaddress.ip_network("192.168.1.0/24")
    return network


def expand_hosts(network: ipaddress.IPv4Network, limit: int = MAX_HOSTS) -> list[str]:
    """Return every usable host address, refusing oversized networks."""
    if network.num_addresses - 2 > limit:
        raise ValueError(
            f"{network} contains {network.num_addresses - 2} hosts, "
            f"which is above the safety limit of {limit}; pass a smaller subnet"
        )
    return [str(host) for host in network.hosts()]


# ---------------------------------------------------------------------------
# MAC addresses
# ---------------------------------------------------------------------------

def normalize_mac(value: str | None) -> str | None:
    """Return a lower-case colon separated MAC, or None when unparsable."""
    if not value:
        return None
    parts = re.split(r"[:\-]", value.strip())
    if len(parts) != 6:
        return None
    try:
        octets = [int(part, 16) for part in parts]
    except ValueError:
        return None
    if any(octet > 0xFF for octet in octets):
        return None
    return ":".join(f"{octet:02x}" for octet in octets)


def is_unicast_mac(mac: str) -> bool:
    first = int(mac.split(":", 1)[0], 16)
    return mac != "00:00:00:00:00:00" and not first & 0x01


def is_locally_administered(mac: str) -> bool:
    """True for randomized/privacy MACs handed out by phones and laptops."""
    return bool(int(mac.split(":", 1)[0], 16) & 0x02)


def parse_arp_text(text: str) -> dict[str, str]:
    """Parse ``ip neigh`` / ``arp -a`` output into {ip: mac}."""
    entries: dict[str, str] = {}
    for pattern in (_RE_NEIGH, _RE_ARP):
        for ip, raw in pattern.findall(text):
            mac = normalize_mac(raw)
            if mac and is_unicast_mac(mac):
                entries.setdefault(ip, mac)
    return entries


def _run(command: list[str], timeout: float = 10.0) -> str:
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="ignore",
            timeout=timeout,
            creationflags=_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout or ""


def own_mac() -> str | None:
    """MAC of this machine, when the platform can provide a real one."""
    import uuid

    node = uuid.getnode()
    mac = ":".join(f"{(node >> shift) & 0xFF:02x}" for shift in (40, 32, 24, 16, 8, 0))
    # uuid.getnode() sets the multicast bit when it falls back to a random value.
    if int(mac.split(":", 1)[0], 16) & 0x01:
        return None
    return mac


def arp_table() -> dict[str, str]:
    """Current ARP/neighbour table of the machine."""
    if not _WINDOWS and shutil.which("ip"):
        entries = parse_arp_text(_run(["ip", "neigh", "show"]))
        if entries:
            return entries
    if _WINDOWS or shutil.which("arp"):
        return parse_arp_text(_run(["arp", "-a"]))
    return {}


def arp_scan(network: ipaddress.IPv4Network, timeout: float = 2.0, iface: str | None = None) -> dict[str, str]:
    """Active ARP sweep using scapy.  Raises ScapyUnavailable without scapy."""
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore[import-not-found]
    except Exception as exc:  # pragma: no cover - depends on environment
        raise ScapyUnavailable(str(exc)) from exc

    answered, _ = srp(
        Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network)),
        timeout=timeout,
        iface=iface,
        verbose=False,
    )
    found: dict[str, str] = {}
    for _, reply in answered:
        mac = normalize_mac(reply.hwsrc)
        if mac and is_unicast_mac(mac):
            found[reply.psrc] = mac
    return found


# ---------------------------------------------------------------------------
# ICMP
# ---------------------------------------------------------------------------

def ping(ip: str, timeout: float = 1.0) -> PingResult:
    """Ping a single host and capture the reply TTL when available."""
    if _WINDOWS:
        command = ["ping", "-n", "1", "-w", str(max(100, int(timeout * 1000))), ip]
    elif _DARWIN:
        command = ["ping", "-c", "1", "-W", str(max(100, int(timeout * 1000))), ip]
    else:
        command = ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), ip]

    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="ignore",
            timeout=timeout + 2,
            creationflags=_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError):
        return PingResult(False)

    if proc.returncode != 0:
        return PingResult(False)
    output = proc.stdout or ""
    lowered = output.lower()
    if "unreachable" in lowered or "100% packet loss" in lowered or "100% loss" in lowered:
        return PingResult(False)
    match = re.search(r"ttl[=:\s](\d+)", output, re.IGNORECASE)
    return PingResult(True, int(match.group(1)) if match else None)


def ping_sweep(hosts: list[str], timeout: float = 1.0, workers: int = 64) -> dict[str, PingResult]:
    """Ping many hosts in parallel, returning the ones that answered."""
    if not hosts:
        return {}
    workers = max(1, min(workers, len(hosts)))
    results: dict[str, PingResult] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        pending = {pool.submit(ping, ip, timeout): ip for ip in hosts}
        for future in as_completed(pending):
            ip = pending[future]
            try:
                result = future.result()
            except Exception:
                continue
            if result.alive:
                results[ip] = result
    return results


# ---------------------------------------------------------------------------
# Name resolution
# ---------------------------------------------------------------------------

def reverse_dns(ip: str) -> str | None:
    """PTR lookup.  Returns a trimmed hostname or None."""
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (OSError, socket.herror, socket.gaierror):
        return None
    name = (name or "").strip().rstrip(".")
    if not name or name == ip:
        return None
    return name


def netbios_name(ip: str, timeout: float = 0.6) -> str | None:
    """Ask a Windows host for its NetBIOS name (UDP 137 node status)."""
    encoded = bytearray()
    for byte in b"*" + b"\x00" * 15:
        encoded.append(0x41 + (byte >> 4))
        encoded.append(0x41 + (byte & 0x0F))

    transaction = random.randint(0, 0xFFFF)
    packet = (
        struct.pack(">HHHHHH", transaction, 0x0000, 1, 0, 0, 0)
        + b"\x20"
        + bytes(encoded)
        + b"\x00"
        + struct.pack(">HH", 0x0021, 0x0001)  # NBSTAT, IN
    )

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (ip, 137))
        data, _ = sock.recvfrom(2048)
    except OSError:
        return None
    finally:
        sock.close()
    return _parse_nbstat(data)


def _skip_dns_name(data: bytes, offset: int) -> int:
    while offset < len(data) and data[offset] != 0:
        offset += data[offset] + 1
    return offset + 1


def _parse_nbstat(data: bytes) -> str | None:
    if len(data) < 12:
        return None
    try:
        questions, answers = struct.unpack(">HH", data[4:8])
        offset = 12
        for _ in range(questions):
            offset = _skip_dns_name(data, offset) + 4
        for _ in range(answers):
            offset = _skip_dns_name(data, offset)
            if offset + 10 > len(data):
                return None
            record_type, _, _, rd_length = struct.unpack(">HHIH", data[offset : offset + 10])
            offset += 10
            if record_type == 0x0021 and rd_length > 0 and offset < len(data):
                name = _nbstat_first_name(data[offset : offset + rd_length])
                if name:
                    return name
            offset += rd_length
    except (struct.error, IndexError):
        return None
    return None


def _nbstat_first_name(rdata: bytes) -> str | None:
    if not rdata:
        return None
    count = rdata[0]
    position = 1
    fallback: str | None = None
    for _ in range(count):
        if position + 18 > len(rdata):
            break
        raw_name = rdata[position : position + 15]
        suffix = rdata[position + 15]
        flags = struct.unpack(">H", rdata[position + 16 : position + 18])[0]
        position += 18
        if flags & 0x8000:  # group name
            continue
        name = raw_name.decode("ascii", "ignore").strip().strip("\x00")
        if not name or name.isdigit():
            continue
        if suffix == 0x00:  # workstation service: the name we want
            return name
        fallback = fallback or name
    return fallback

"""TCP connect port scanning using threads."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

# A compact set of ports that are meaningful on a home network.
COMMON_PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    53: "dns",
    80: "http",
    110: "pop3",
    139: "netbios",
    143: "imap",
    443: "https",
    445: "smb",
    515: "lpd",
    548: "afp",
    631: "ipp",
    1883: "mqtt",
    3389: "rdp",
    5000: "http-alt",
    5060: "sip",
    5555: "adb",
    5900: "vnc",
    7000: "airplay",
    8008: "http-alt",
    8080: "http-alt",
    8443: "https-alt",
    9100: "jetdirect",
    62078: "ios-lockdown",
}

DEFAULT_PORTS: list[int] = sorted(COMMON_PORTS)


def parse_ports(text: str) -> list[int]:
    """Parse ``22,80,8000-8010`` into a sorted list of ports."""
    ports: set[int] = set()
    for chunk in text.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            low, high = chunk.split("-", 1)
            start, end = int(low), int(high)
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"invalid port range: {chunk}")
            ports.update(range(start, end + 1))
        else:
            port = int(chunk)
            if not 1 <= port <= 65535:
                raise ValueError(f"invalid port: {chunk}")
            ports.add(port)
    if not ports:
        raise ValueError("no ports given")
    return sorted(ports)


def describe_ports(ports: list[int] | None) -> str:
    """Render ``[22, 80]`` as ``22/ssh 80/http``."""
    if not ports:
        return ""
    return " ".join(f"{port}/{COMMON_PORTS.get(port, 'tcp')}" for port in ports)


def is_open(ip: str, port: int, timeout: float = 0.35) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((ip, port)) == 0


def scan_ports(
    ips: list[str],
    ports: list[int],
    timeout: float = 0.35,
    workers: int = 128,
) -> dict[str, list[int]]:
    """Connect-scan every (ip, port) pair and return open ports per host."""
    results: dict[str, list[int]] = {ip: [] for ip in ips}
    if not ips or not ports:
        return results

    jobs = [(ip, port) for ip in ips for port in ports]
    pool_size = max(1, min(workers, len(jobs)))
    with ThreadPoolExecutor(max_workers=pool_size) as pool:
        pending = {pool.submit(is_open, ip, port, timeout): (ip, port) for ip, port in jobs}
        for future in pending:
            ip, port = pending[future]
            try:
                if future.result():
                    results[ip].append(port)
            except Exception:
                continue
    return {ip: sorted(found) for ip, found in results.items()}

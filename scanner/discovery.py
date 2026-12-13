"""Discovery pipeline: find live hosts, name them, fingerprint them."""

from __future__ import annotations

import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed

from .device import Device, guess_os
from .netinfo import (
    ScapyUnavailable,
    arp_scan,
    arp_table,
    expand_hosts,
    netbios_name,
    own_mac,
    ping_sweep,
    primary_ip,
    reverse_dns,
)
from .portscan import DEFAULT_PORTS, scan_ports
from .vendor import load_vendor_db, lookup_vendor


def scan_network(
    network: ipaddress.IPv4Network,
    *,
    timeout: float = 1.0,
    workers: int = 64,
    use_arp: bool = True,
    resolve_names: bool = True,
    port_scan: bool = True,
    ports: list[int] | None = None,
    iface: str | None = None,
    progress=None,
) -> list[Device]:
    """Scan ``network`` and return the devices that responded.

    ``progress`` is an optional callable receiving human readable status
    messages.  Returns an empty list when nothing answers.
    """
    log = progress or (lambda _message: None)
    hosts = expand_hosts(network)
    devices: dict[str, Device] = {}

    arp_found: dict[str, str] = {}
    if use_arp:
        try:
            arp_found = arp_scan(network, timeout=max(1.0, timeout), iface=iface)
        except ScapyUnavailable:
            log("scapy not installed - falling back to ICMP ping sweep")
        except Exception as exc:  # missing Npcap, no route, etc.
            log(f"ARP sweep failed ({type(exc).__name__}) - falling back to ICMP ping sweep")
        if arp_found:
            log(f"ARP sweep found {len(arp_found)} host(s)")

    if arp_found:
        for ip, mac in arp_found.items():
            devices[ip] = Device(ip=ip, mac=mac)
        # Fill in TTLs for the hosts ARP already found.
        for ip, result in ping_sweep(list(devices), timeout=timeout, workers=workers).items():
            devices[ip].ttl = result.ttl
    else:
        log(f"Pinging {len(hosts)} host(s)...")
        for ip, result in ping_sweep(hosts, timeout=timeout, workers=workers).items():
            devices[ip] = Device(ip=ip, ttl=result.ttl)

    if not devices:
        log("No hosts responded")
        return []

    try:
        neighbours = arp_table()
    except Exception:
        neighbours = {}
    for ip, device in devices.items():
        if not device.mac:
            device.mac = neighbours.get(ip)
    local = primary_ip()
    if local in devices and not devices[local].mac:
        devices[local].mac = own_mac()

    if resolve_names:
        _resolve_names(devices, log)

    vendors = load_vendor_db()
    for device in devices.values():
        if device.mac:
            device.vendor = lookup_vendor(device.mac, vendors)

    if port_scan:
        port_list = list(ports or DEFAULT_PORTS)
        log(f"Scanning {len(port_list)} port(s) on {len(devices)} host(s)")
        open_ports = scan_ports(list(devices), port_list)
        for ip, device in devices.items():
            device.open_ports = open_ports.get(ip, [])

    for device in devices.values():
        device.os_guess = guess_os(device.ttl, device.open_ports, device.vendor)

    return sorted(devices.values(), key=_ip_sort_key)


def _ip_sort_key(device: Device) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in device.ip.split("."))
    except ValueError:
        return (999, 999, 999, 999)


def _resolve_names(devices: dict[str, Device], log) -> None:
    ips = list(devices)

    with ThreadPoolExecutor(max_workers=min(32, len(ips))) as pool:
        pending = {pool.submit(netbios_name, ip): ip for ip in ips}
        for future in as_completed(pending):
            ip = pending[future]
            try:
                name = future.result()
            except Exception:
                name = None
            if name:
                devices[ip].hostname = name

    remaining = [ip for ip in ips if not devices[ip].hostname]
    if not remaining:
        return
    log(f"Resolving hostnames for {len(remaining)} host(s)")
    with ThreadPoolExecutor(max_workers=min(32, len(remaining))) as pool:
        pending = {pool.submit(reverse_dns, ip): ip for ip in remaining}
        for future in as_completed(pending):
            ip = pending[future]
            try:
                name = future.result()
            except Exception:
                name = None
            if name:
                devices[ip].hostname = name

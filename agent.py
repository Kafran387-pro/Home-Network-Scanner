#!/usr/bin/env python3
"""Home Network Scanner - Local Agent
======================================
Runs on YOUR computer and gives the static GitHub Pages frontend
real LAN scan results over a local HTTP API at http://127.0.0.1:5000.

Features
  - Discovers devices on your authorized local network (ARP table + ping sweep)
  - Shows IP address, MAC address (when available), hostname, vendor guess
  - Safe TCP connect checks on common ports (nothing is sent to the services)
  - Portfolio-style risk assessment from open ports
  - Start / Stop / Refresh / History endpoints

Requirements: Python 3.8+ (standard library only - no pip installs needed).

Usage (Windows PowerShell):
    py agent.py
Then open the website and click "Switch to Live".

Only scan networks you own or have explicit permission to test.
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import hashlib
import ipaddress
import itertools
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit

# ------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------
HOST = '127.0.0.1'          # local only - never exposed to the network
PORT = 5000
USE_HTTPS = False           # set to True with --https to serve over HTTPS
SSL_CERT_FILE = 'agent-cert.pem'
SSL_KEY_FILE = 'agent-key.pem'

# Security: when the agent is reachable from the LAN (--lan / --host 0.0.0.0)
# every API call requires a per-run access code. The agent injects the code
# into the dashboard it serves, so the same-origin page needs no typing; other
# pages (e.g. the https GitHub Pages tab) must paste it into the Live panel.
AUTH_REQUIRED = False
ACCESS_TOKEN = ''
PAGES_ORIGIN = 'https://kafran387-pro.github.io'

# The agent also serves the dashboard itself, so a phone can open
# http://<pc-ip>:5000/ or https://<pc-ip>:5000/ and get the page AND the API
# from the same origin. That avoids the mixed-content block that stops an
# https:// GitHub Pages tab from calling an http:// LAN agent. Only these files
# are exposed: no directory listing, no path traversal, no Python requirement.
SITE_ROOT = os.path.dirname(os.path.abspath(__file__))
STATIC_FILES = {
    '/': ('index.html', 'text/html; charset=utf-8'),
    '/index.html': ('index.html', 'text/html; charset=utf-8'),
    '/css/style.css': ('css/style.css', 'text/css; charset=utf-8'),
    '/js/script.js': ('js/script.js', 'application/javascript; charset=utf-8'),
    '/images/favicon.svg': ('images/favicon.svg', 'image/svg+xml'),
    '/favicon.svg': ('images/favicon.svg', 'image/svg+xml'),
}
MAX_HOSTS = 256            # never sweep more than 256 hosts on initial sweep
SUBNET_SWEEP_STRATEGY = 'smart'  # 'smart' | 'full' - 'smart' uses ARP + probes
PING_TIMEOUT_MS = 400       # per-host ping timeout
PORT_TIMEOUT = 0.25         # per-port TCP timeout
PROBE_TIMEOUT = 0.15        # quick TCP probe timeout for ping-blocking hosts
PROBE_PORTS = (80, 443, 445, 22)   # tried when ICMP is blocked
MAX_PING_WORKERS = 32
MAX_PORT_WORKERS = 8

# Common TCP ports checked (safe connect() checks only)
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 515, 548,
    631, 1883, 3306, 3389, 5000, 5060, 5432, 5555, 5900, 6379,
    8080, 8443, 9100, 27017,
]

SERVICE_NAMES = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns',
    80: 'http', 110: 'pop3', 135: 'msrpc', 139: 'netbios', 143: 'imap',
    443: 'https', 445: 'smb', 515: 'lpd', 548: 'afp', 631: 'ipp',
    1883: 'mqtt', 3306: 'mysql', 3389: 'rdp', 5000: 'http-alt',
    5060: 'sip', 5432: 'postgres', 5555: 'adb', 5900: 'vnc',
    6379: 'redis', 7000: 'airplay', 8008: 'http-alt', 8080: 'http-alt',
    9100: 'jetdirect', 9200: 'elasticsearch', 27017: 'mongodb',
}

RISK_HIGH = {21, 23, 135, 139, 445, 3306, 3389, 5432, 5555, 5900, 6379, 27017}
RISK_MEDIUM = {22, 25, 110, 143, 515, 548, 1883, 5000, 5060, 8080, 9100}
RISK_LOW = {53, 80, 443, 631, 8443}

# Small OUI table (first 3 octets) for common home-network vendors.
# This is a curated subset, not the full IEEE registry: an unknown prefix is
# reported honestly as "Unknown" rather than guessed.
OUI_VENDORS = {
    'B8:27:EB': 'Raspberry Pi Foundation',
    'DC:A6:32': 'Raspberry Pi Trading',
    'E4:5F:01': 'Raspberry Pi Trading',
    '3C:5A:B4': 'Google',
    'B4:D3:6E': 'Samsung',
    'FC:CC:DB': 'Espressif',
    'AC:22:0B': 'ASUS',
    '00:50:56': 'VMware',
    '00:0C:29': 'VMware',
    '00:1C:42': 'Parallels',
    # Apple
    'F0:18:98': 'Apple',
    'A4:83:E7': 'Apple',
    '3C:AB:8E': 'Apple',
    'D0:81:7A': 'Apple',
    # Intel
    '3C:97:0E': 'Intel',
    'A4:BB:6D': 'Intel',
    '8C:16:45': 'Intel',
    # Routers / networking
    '50:C7:BF': 'TP-Link',
    'EC:08:6B': 'TP-Link',
    'C0:3F:0E': 'Netgear',
    'A0:40:A0': 'Netgear',
    '14:91:82': 'D-Link',
    '00:1E:58': 'D-Link',
    '00:24:B2': 'Netgear',
    'F8:1A:67': 'TP-Link',
    # Phones / consumer
    '64:CC:2E': 'Xiaomi',
    '34:CE:00': 'Xiaomi',
    '78:02:F8': 'Xiaomi',
    '00:9E:C8': 'Xiaomi',
    'D8:9E:F3': 'Huawei',
    'F4:9F:F3': 'Huawei',
    '48:8E:EF': 'Huawei',
    '00:1A:11': 'Google',
    # IoT
    '44:65:0D': 'Amazon',
    '74:C2:46': 'Amazon',
    'FC:65:DE': 'Amazon',
    '18:B4:30': 'Nest Labs',
    'D8:F1:5B': 'Espressif',
    '24:0A:C4': 'Espressif',
    '84:0D:8E': 'Espressif',
    # Chipsets / NICs
    '00:1B:21': 'Intel',
    '00:1C:C0': 'Intel',
    '00:E0:4C': 'Realtek',
    '52:54:00': 'QEMU/KVM',
    '00:15:5D': 'Microsoft Hyper-V',
    '00:16:3E': 'Xen',
}

# ------------------------------------------------------------------
# Shared state (guarded by state_lock)
# ------------------------------------------------------------------
state_lock = threading.Lock()
is_scanning = False
stop_requested = False
target_cidr = None          # set on first use via auto-detection
scans = []                 # list of scan entries, newest last (max 5)
latest_devices = []        # devices from the most recent scan
scan_progress = {          # live progress snapshot for /status
    'active': False,
    'percent': 0,
    'phase': 'idle',
    'detail': 'Ready to scan',
    'current': 0,
    'total': 0,
    'devices': 0,
    'started_at': None,
}


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------
def detect_local_subnet():
    """Best-effort detection of the local IPv4 subnet (e.g. 192.168.1.0/24).

    IPv4 is preferred because it can actually be swept. IPv6 is only used as a
    fallback and relies on the OS neighbour cache instead of address sweeping.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # No packets are sent - connect() on UDP only resolves the route.
            s.connect(('8.8.8.8', 80))
            local_ip = s.getsockname()[0]
        finally:
            s.close()
        if '.' in local_ip and not local_ip.startswith('127.'):
            return str(ipaddress.ip_network(local_ip + '/24', strict=False))
    except Exception:
        pass

    # IPv6 fallback - use a global target so we do not pick loopback (::1).
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            s.connect(('2001:4860:4860::8888', 80))
            local_ip = s.getsockname()[0]
        finally:
            s.close()
        addr = ipaddress.ip_address(local_ip)
        if addr.version == 6 and not addr.is_loopback and not addr.is_link_local:
            return str(ipaddress.ip_network(local_ip + '/64', strict=False))
    except Exception:
        pass

    return '192.168.1.0/24'


def get_target_cidr():
    global target_cidr
    with state_lock:
        if target_cidr is None:
            target_cidr = detect_local_subnet()
        return target_cidr


def set_scan_progress(**updates):
    """Thread-safe update of the scan progress snapshot returned by /status."""
    if 'percent' in updates:
        try:
            updates['percent'] = max(0, min(100, int(updates['percent'])))
        except (TypeError, ValueError):
            updates['percent'] = 0
    with state_lock:
        scan_progress.update(updates)
        return dict(scan_progress)


MAC_IGNORE_PREFIXES = ('FF:FF:FF:FF:FF:FF', '00:00:00:00:00:00',
                       '01:00:5E', '33:33', '01:80:C2', 'FF:FF:FF')

IPV4_IP_MAC = re.compile(
    r'(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})')
IPV6_IP_MAC = re.compile(
    r'([0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7})\s+'
    r'([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})')


def _clean_mac(raw):
    mac = raw.upper().replace('-', ':')
    if mac.startswith(MAC_IGNORE_PREFIXES):
        return None
    return mac


def _parse_neighbor_text(text, table, counts=None):
    """Merge IP -> MAC pairs from ARP / neighbour command output.

    `counts` records how many times each IP was seen so duplicate/conflicting
    ARP entries can be reported to the frontend.
    """
    for line in text.splitlines():
        for pattern, is_v6 in ((IPV4_IP_MAC, False), (IPV6_IP_MAC, True)):
            match = pattern.search(line)
            if not match:
                continue
            ip, raw_mac = match.group(1), match.group(2)
            if is_v6 and '.' in ip:
                continue
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            mac = _clean_mac(raw_mac)
            if mac:
                table[ip] = mac
                if counts is not None:
                    counts[ip] = counts.get(ip, 0) + 1
            break


def arp_table_with_conflicts():
    """Return (ip -> mac, duplicate_entries).

    IPv4 entries come from `arp -a`; IPv6 entries come from the OS neighbour
    cache because `arp -a` does not list them on modern systems.
    """
    table = {}
    counts = {}
    commands = []
    if sys.platform == 'win32':
        commands.append(['arp', '-a'])
        commands.append(['netsh', 'interface', 'ipv6', 'show', 'neighbors'])
    elif sys.platform == 'darwin':
        commands.append(['arp', '-an'])
        commands.append(['ndp', '-an'])
    else:
        commands.append(['arp', '-an'])
        commands.append(['ip', '-6', 'neigh'])

    for cmd in commands:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if proc.stdout:
                _parse_neighbor_text(proc.stdout, table, counts)
        except Exception:
            continue

    duplicates = [{'ip': ip, 'entries': n}
                  for ip, n in counts.items() if n > 1]
    return table, duplicates


def arp_table():
    """Parse the OS IPv4 ARP table and IPv6 neighbour cache: {ip: mac}."""
    return arp_table_with_conflicts()[0]


def _socket_family(ip):
    return socket.AF_INET6 if ':' in ip else socket.AF_INET


def ping_host(ip):
    """Single ICMP ping. Returns True if the host answered."""
    try:
        if sys.platform == 'win32':
            cmd = ['ping', '-n', '1', '-w', str(PING_TIMEOUT_MS), ip]
        else:
            cmd = ['ping', '-6' if ':' in ip else '-4', '-c', '1', '-W', '1', ip]
        result = subprocess.run(cmd, capture_output=True,
                                timeout=PING_TIMEOUT_MS / 1000 + 2)
        return result.returncode == 0
    except Exception:
        return False


def probe_host(ip, arp):
    """Host liveness: neighbour entry, ICMP answer, or a quick TCP handshake.
    Many devices block ICMP but still accept TCP connections."""
    if ip in arp:
        return True
    if ':' not in ip and ping_host(ip):
        return True
    for port in PROBE_PORTS:
        if stop_requested:
            return False
        try:
            with socket.socket(_socket_family(ip), socket.SOCK_STREAM) as sock:
                sock.settimeout(PROBE_TIMEOUT)
                if sock.connect_ex((ip, port)) == 0:
                    return True
        except Exception:
            pass
    return False


def resolve_hostname(ip):
    """Reverse DNS lookup with a short timeout."""
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(0.5)
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return 'unknown'
    finally:
        socket.setdefaulttimeout(old_timeout)


def scan_ports(ip):
    """Safe TCP connect checks on COMMON_PORTS."""
    open_ports = []
    family = _socket_family(ip)
    for port in COMMON_PORTS:
        if stop_requested:
            break
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(PORT_TIMEOUT)
                if sock.connect_ex((ip, port)) == 0:
                    open_ports.append(port)
        except Exception:
            pass
    return open_ports


def assess_risk(open_ports):
    """Simple exposure score from open ports. Not proof of compromise."""
    score = 0
    details = []
    for port in open_ports:
        name = SERVICE_NAMES.get(port, 'tcp')
        if port in RISK_HIGH:
            score += 3
            details.append(f'{port}/{name}: high-risk service exposed')
        elif port in RISK_MEDIUM:
            score += 2
            details.append(f'{port}/{name}: medium-risk service reachable')
        elif port in RISK_LOW:
            score += 1
            details.append(f'{port}/{name}: common service')
    level = 'High' if score >= 5 else 'Medium' if score >= 2 else 'Low'
    return level, details


def vendor_for_mac(mac):
    if not mac:
        return 'Unknown'
    return OUI_VENDORS.get(mac.upper()[:8], 'Unknown')


# ------------------------------------------------------------------
# HTTPS certificate generation
# ------------------------------------------------------------------
def generate_self_signed_cert(cert_file, key_file, hostname):
    """Generate a self-signed certificate and private key for HTTPS.

    Uses Python's cryptography library if available, otherwise falls back
    to openssl. The certificate is valid for 365 days and covers the
    given hostname plus localhost.
    """
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption, PublicFormat
        import cryptography

        # Generate private key
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        # Subject and issuer
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, 'US'),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, 'Local'),
            x509.NameAttribute(NameOID.LOCALITY_NAME, 'Local'),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Home Network Scanner'),
            x509.NameAttribute(NameOID.COMMON_NAME, hostname),
        ])

        # Build certificate
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(secrets.randbelow(2**64))
            .not_valid_before(datetime.utcnow())
            .not_valid_after(datetime.utcnow() + __import__('datetime').timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName(hostname),
                x509.DNSName('localhost'),
                x509.IPAddress(ipaddress.ip_address('127.0.0.1')),
            ]), critical=False)
            .sign(key, hashes.SHA256())
        )

        # Write key
        with open(key_file, 'wb') as f:
            f.write(key.private_bytes(
                encoding=Encoding.PEM,
                format=PrivateFormat.PKCS8,
                encryption_algorithm=NoEncryption(),
            ))

        # Write cert
        with open(cert_file, 'wb') as f:
            f.write(cert.public_bytes(Encoding.PEM))

        # Compute SHA-256 fingerprint for display
        fingerprint = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
        fingerprint_formatted = ':'.join(fingerprint[i:i+2] for i in range(0, len(fingerprint), 2))

        return fingerprint_formatted

    except ImportError:
        # cryptography not available - fall back to openssl
        import subprocess
        subprocess.run([
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048',
            '-keyout', key_file,
            '-out', cert_file,
            '-days', '365',
            '-nodes',
            '-subj', f'/C=US/ST=Local/L=Local/O=Home Network Scanner/CN={hostname}',
            '-addext', f'subjectAltName=DNS:{hostname},DNS:localhost,IP:127.0.0.1',
        ], check=True, capture_output=True)

        # Compute fingerprint
        result = subprocess.run(
            ['openssl', 'x509', '-in', cert_file, '-noout', '-fingerprint', '-sha256'],
            capture_output=True, text=True, check=True)
        fingerprint_line = result.stdout.strip()
        fingerprint_formatted = fingerprint_line.split('=', 1)[1] if '=' in fingerprint_line else fingerprint_line

        return fingerprint_formatted


# ------------------------------------------------------------------
# Scan worker
# ------------------------------------------------------------------
def run_scan(cidr):
    global is_scanning, latest_devices, stop_requested
    error = None
    stopped = False
    set_scan_progress(
        active=True, percent=2, phase='starting',
        detail='Preparing network scan',
        current=0, total=0, devices=0,
        started_at=datetime.now().isoformat(timespec='seconds'))
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        if net.version == 4 and not (net.is_private or net.is_loopback):
            net = ipaddress.ip_network(detect_local_subnet(), strict=False)

        is_v6 = net.version == 6
        set_scan_progress(
            percent=5, phase='discovering',
            detail=f'Reading the neighbour table for {net}')
        neighbours, duplicate_entries = arp_table_with_conflicts()

        def in_net(ip):
            try:
                return ipaddress.ip_address(ip) in net
            except ValueError:
                return False

        # Neighbour-cache entries that belong to the requested network.
        candidates = {ip: mac for ip, mac in neighbours.items() if in_net(ip)}
        if not candidates:
            # Subnet detection can be imprecise with VPNs / several adapters.
            # Fall back to every neighbour the OS has actually seen - these are
            # still real devices this machine has talked to.
            candidates = dict(neighbours)

        discovered = dict(candidates)   # ip -> mac ('' when unknown)

        if is_v6:
            # IPv6 subnets (/64) cannot be swept address by address. The OS
            # neighbour cache is the reliable source of real IPv6 devices.
            print(f'[scan] IPv6: using neighbour cache for {net} '
                  f'({len(discovered)} entr(y/ies))')
            set_scan_progress(
                percent=42, phase='discovering',
                detail=f'Using the neighbour cache for {net}',
                current=len(discovered), total=len(discovered),
                devices=len(discovered))
        else:
            print(f'[scan] sweeping {net} (max {MAX_HOSTS} hosts)...')
            hosts = [str(h) for h in itertools.islice(net.hosts(), MAX_HOSTS)]
            total_hosts = len(hosts)
            report_every = max(1, total_hosts // 25) if total_hosts else 1
            set_scan_progress(
                percent=8, phase='sweeping',
                detail=f'Probing {total_hosts} addresses on {net}',
                current=0, total=total_hosts, devices=len(discovered))
            with ThreadPoolExecutor(max_workers=MAX_PING_WORKERS) as pool:
                for index, (ip, ok) in enumerate(zip(
                        hosts, pool.map(lambda h: probe_host(h, neighbours), hosts)), 1):
                    if stop_requested:
                        stopped = True
                        break
                    if ok and ip not in discovered:
                        discovered[ip] = ''
                    if index == total_hosts or index % report_every == 0:
                        set_scan_progress(
                            percent=8 + int(36 * index / max(1, total_hosts)),
                            phase='sweeping',
                            detail=f'Probing addresses ({index}/{total_hosts})',
                            current=index, total=total_hosts,
                            devices=len(discovered))
            # Hosts usually answer the sweep at ARP level; re-read the table so
            # real MAC addresses can be attached to them.
            refreshed = arp_table()
            for ip in list(discovered):
                if not discovered[ip] and ip in refreshed:
                    discovered[ip] = refreshed[ip]
                elif ip not in discovered and ip in refreshed:
                    discovered[ip] = refreshed[ip]

        # Port checks - capped for performance. Works for IPv4 and IPv6.
        ips = list(discovered.keys())[:24]
        devices = []
        if ips and not stop_requested:
            set_scan_progress(
                percent=48, phase='ports',
                detail=f'Checking common ports on {len(ips)} device(s)',
                current=0, total=len(ips), devices=0)
            with ThreadPoolExecutor(max_workers=MAX_PORT_WORKERS) as pool:
                port_results = list(pool.map(scan_ports, ips))
            total_ips = len(ips)
            for index, (ip, ports) in enumerate(zip(ips, port_results), 1):
                if stop_requested:
                    stopped = True
                    break
                mac = discovered.get(ip) or ''
                level, details = assess_risk(ports)
                devices.append({
                    'ip': ip,
                    'mac': mac if mac else 'unavailable',
                    'hostname': resolve_hostname(ip),
                    'vendor': vendor_for_mac(mac) if mac else 'Unknown',
                    'open_ports': ports,
                    'risk_level': level,
                    'risk_details': details,
                    'is_demo': False,
                })
                set_scan_progress(
                    percent=48 + int(47 * index / max(1, total_ips)),
                    phase='ports',
                    detail=f'Checking ports ({index}/{total_ips})',
                    current=index, total=total_ips, devices=len(devices))
        elif not stop_requested:
            set_scan_progress(
                percent=92, phase='finalizing',
                detail='No responsive devices to port-check',
                current=0, total=0, devices=0)

        if stopped or stop_requested:
            stopped = True
        else:
            set_scan_progress(
                percent=96, phase='finalizing',
                detail=f'Saving results for {len(devices)} device(s)',
                current=len(devices), total=len(devices),
                devices=len(devices))

        entry = {
            'timestamp': datetime.now().isoformat(timespec='seconds'),
            'subnet': str(net),
            'ip_version': net.version,
            'demo': False,
            'duplicates': duplicate_entries,
            'devices': devices,
        }
        with state_lock:
            scans.append(entry)
            del scans[:-5]
            latest_devices = devices
        print(f'[scan] done - {len(devices)} device(s) found '
              f'({sum(1 for d in devices if d["mac"] != "unavailable")} with MAC)')
        if stopped:
            set_scan_progress(
                active=False, phase='stopped',
                detail=f'Scan stopped - {len(devices)} device(s) kept',
                devices=len(devices))
        else:
            set_scan_progress(
                active=False, percent=100, phase='complete',
                detail=f'Scan complete - {len(devices)} device(s) found',
                current=len(ips), total=len(ips), devices=len(devices))
    except Exception as exc:
        error = exc
        print(f'[scan] error: {exc}')
    finally:
        with state_lock:
            is_scanning = False
            stop_requested = False
            if error is not None:
                scan_progress.update({
                    'active': False,
                    'phase': 'error',
                    'detail': f'Scan failed: {error}',
                })
            elif not scan_progress['active'] and scan_progress.get('phase') in (
                    'starting', 'discovering', 'sweeping', 'ports', 'finalizing'):
                # Defensive: an unexpected early exit should not leave the UI
                # showing an active progress bar.
                scan_progress.update({
                    'active': False,
                    'percent': 100,
                    'phase': 'complete',
                    'detail': 'Scan finished',
                })


# ------------------------------------------------------------------
# HTTP API
# ------------------------------------------------------------------
class AgentHandler(BaseHTTPRequestHandler):
    server_version = 'HNS-Agent/2.0'

    def log_message(self, fmt, *args):  # silence per-request logging
        pass

    def _origin_allowed(self, origin):
        """Allow same-origin, the public dashboard, and local-network pages.

        A private/loopback origin (e.g. a static copy served at
        http://192.168.1.10:8081) is allowed so the dashboard can talk to the
        agent from the same LAN. In LAN mode every API call still needs the
        access code, so the token - not CORS - is the security boundary.

        `Origin: null` is sent by browsers for file:// pages; allow it so a
        user who opens index.html directly can reach the local agent.
        """
        # file:// pages send Origin: null or about:blank - allow local file
        # access to the loopback agent. The access token (LAN mode) is the
        # security boundary, not CORS.
        if origin in ('null', 'about:blank'):
            return True
        try:
            parsed = urlsplit(origin)
        except ValueError:
            return False
        if parsed.scheme not in ('http', 'https') or not parsed.hostname:
            return False
        host_header = (self.headers.get('Host') or '').strip().lower()
        if host_header and parsed.netloc.lower() == host_header:
            return True
        if origin == PAGES_ORIGIN:
            return True
        host = parsed.hostname
        if host == 'localhost':
            return True
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return ip.is_loopback or ip.is_private or ip.is_link_local

    def _cors_headers(self):
        # Never send a wildcard: only the agent's own page, the public
        # dashboard and loopback dev servers may read API responses.
        origin = self.headers.get('Origin')
        # Handle missing Origin (some browsers/protocols like oc-preview
        # don't send it) and special file:// origins (null, about:blank).
        # The access token (LAN mode) is the security boundary, not CORS.
        if origin is None or origin in ('null', 'about:blank'):
            origin_echo = origin or '*'
        else:
            try:
                parsed = urlsplit(origin)
            except ValueError:
                return
            if parsed.scheme not in ('http', 'https') or not parsed.hostname:
                return
            host_header = (self.headers.get('Host') or '').strip().lower()
            if host_header and parsed.netloc.lower() == host_header:
                origin_echo = origin
            elif origin == PAGES_ORIGIN:
                origin_echo = origin
            else:
                host = parsed.hostname
                if host == 'localhost':
                    origin_echo = origin
                else:
                    try:
                        ip = ipaddress.ip_address(host)
                    except ValueError:
                        return
                    if not (ip.is_loopback or ip.is_private or ip.is_link_local):
                        return
                    origin_echo = origin

        self.send_header('Access-Control-Allow-Origin', origin_echo)
        self.send_header('Vary', 'Origin')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers',
                         'Content-Type, X-HNS-Token')
        # Chrome's Private Network Access preflight (HTTPS -> localhost).
        self.send_header('Access-Control-Allow-Private-Network', 'true')
        self.send_header('Access-Control-Max-Age', '600')

    def _authorized(self):
        """LAN mode needs the per-run access code; loopback-only mode does not."""
        if not AUTH_REQUIRED:
            return True
        supplied = self.headers.get('X-HNS-Token') or ''
        if not supplied:
            supplied = (parse_qs(urlsplit(self.path).query).get('token') or [''])[0]
        return secrets.compare_digest(str(supplied), ACCESS_TOKEN)

    def _deny(self):
        self._json({
            'error': 'unauthorized',
            'auth_required': True,
            'hint': 'Enter the access code printed by the agent.',
        }, 401)

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def _js_string(value):
        # Safe inside <script>: json.dumps escapes quotes, and '</' is split so
        # a crafted Host header can never break out of the script element.
        return json.dumps(str(value)).replace('</', '<\\/')

    def _send_static(self, relpath, content_type):
        """Serve one whitelisted dashboard file from the repository root."""
        full = os.path.join(SITE_ROOT, relpath)
        try:
            with open(full, 'rb') as fh:
                body = fh.read()
        except OSError:
            self._json({'error': 'not found',
                        'hint': f'Missing dashboard file: {relpath}'}, 404)
            return

        # The page is served by the agent itself: tell the frontend its own
        # origin (never a hardcoded localhost/laptop IP) and, in LAN mode, the
        # access code. Same-origin requests then need no CORS and no typing.
        if relpath == 'index.html':
            host_header = (self.headers.get('Host') or '').strip()
            origin = ''
            if re.match(r'^[A-Za-z0-9.\-:\[\]]+$', host_header):
                origin = 'http://' + host_header
            token = ACCESS_TOKEN if AUTH_REQUIRED else ''
            marker = (
                '<script>'
                'window.__HNS_AGENT_ORIGIN__=' + self._js_string(origin) + ';'
                'window.__HNS_AGENT_TOKEN__=' + self._js_string(token) + ';'
                '</script>\n</head>'
            ).encode('utf-8')
            body = body.replace(b'</head>', marker, 1)

        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'SAMEORIGIN')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors_headers()
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_GET(self):
        path = self.path.split('?')[0]

        if path in STATIC_FILES:
            relpath, content_type = STATIC_FILES[path]
            self._send_static(relpath, content_type)
            return

        if not self._authorized():
            self._deny()
            return

        if path == '/status':
            cidr = get_target_cidr()  # acquires the lock itself
            with state_lock:
                payload = {
                    'agent': 'online',
                    'scanning': is_scanning,
                    'devices': len(latest_devices),
                    'scans': len(scans),
                    'subnet': cidr,
                    'progress': dict(scan_progress),
                    'timestamp': datetime.now().isoformat(timespec='seconds'),
                }
            self._json(payload)

        elif path == '/scan':
            self._handle_scan()

        elif path == '/stop':
            self._handle_stop()

        elif path == '/results':
            cidr = get_target_cidr()  # acquires the lock itself
            with state_lock:
                last = scans[-1] if scans else {
                    'timestamp': None, 'subnet': cidr,
                    'demo': False, 'devices': []}
            self._json(last)

        elif path == '/history':
            with state_lock:
                history = [{
                    'timestamp': s['timestamp'],
                    'subnet': s['subnet'],
                    'device_count': len(s['devices']),
                    'risky': sum(1 for d in s['devices']
                                 if d['risk_level'] in ('High', 'Medium')),
                    'demo': False,
                } for s in scans]
            self._json({'history': history})

        else:
            self._json({'error': 'not found'}, 404)

    def _handle_scan(self):
        global is_scanning
        with state_lock:
            already = is_scanning
            if not already:
                is_scanning = True
        if already:
            self._json({'status': 'already_scanning'})
            return
        cidr = get_target_cidr()
        threading.Thread(target=run_scan, args=(cidr,), daemon=True).start()
        self._json({'status': 'started', 'subnet': cidr})

    def _handle_stop(self):
        global stop_requested
        with state_lock:
            stop_requested = True
        self._json({'status': 'stopping'})

    # ---------- POST endpoints ----------
    def do_POST(self):
        global target_cidr

        # Read the body first. Denying an authorized request before draining
        # its body makes Windows reset the connection, so the browser would see
        # a network error instead of the real 401/400 response.
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            length = 0
        if length > 64 * 1024:
            self._json({'error': 'request too large'}, 413)
            return
        body = self.rfile.read(length) if length > 0 else b''

        if not self._authorized():
            self._deny()
            return
        path = self.path.split('?')[0]
        if path != '/subnet':
            self._json({'error': 'not found'}, 404)
            return

        try:
            data = json.loads(body.decode('utf-8') or '{}')
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._json({'error': 'invalid JSON'}, 400)
            return

        cidr = str(data.get('cidr', '')).strip()
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            self._json({'valid': False, 'reason': 'Invalid CIDR notation',
                        'cidr': get_target_cidr()})
            return

        if net.version == 4 and not (net.is_private or net.is_loopback):
            self._json({'valid': False,
                        'reason': 'Only private/local IPv4 networks are allowed',
                        'cidr': get_target_cidr()})
            return
        # IPv6 is read from the on-link neighbour cache only (no address
        # sweeping), so a home /64 with global addresses is accepted.
        if net.version == 4 and net.num_addresses > 1024:
            self._json({'valid': False,
                        'reason': 'Network too large - use /22 or smaller',
                        'cidr': get_target_cidr()})
            return
        if net.version == 6 and net.prefixlen < 64:
            self._json({'valid': False,
                        'reason': 'IPv6 range too large - use /64 or smaller',
                        'cidr': get_target_cidr()})
            return

        with state_lock:
            target_cidr = str(net)
            current = target_cidr
        self._json({'valid': True, 'cidr': current})


# ------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------
def lan_addresses():
    """Best-effort list of this machine's LAN IPv4 addresses (for the banner)."""
    found = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith('127.'):
                found.add(ip)
    except OSError:
        pass
    try:
        # No packets are sent; the OS only reports the preferred source IP.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(('8.8.8.8', 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith('127.'):
                found.add(ip)
    except OSError:
        pass
    return sorted(found)


def main():
    global HOST, PORT, AUTH_REQUIRED, ACCESS_TOKEN

    import argparse
    parser = argparse.ArgumentParser(
        description='Home Network Scanner - local agent')
    parser.add_argument('--lan', action='store_true',
                        help='bind to 0.0.0.0 so phones on the same Wi-Fi can connect')
    parser.add_argument('--host', default=None,
                        help='bind address (default 127.0.0.1, or 0.0.0.0 with --lan)')
    parser.add_argument('--port', type=int, default=PORT,
                        help=f'port to listen on (default {PORT})')
    parser.add_argument('--token', default=None,
                        help='fixed access code for LAN mode (default: random per run)')
    parser.add_argument('--https', action='store_true',
                        help='serve over HTTPS with a self-signed certificate')
    args = parser.parse_args()

    if args.host:
        HOST = args.host
    elif args.lan:
        HOST = '0.0.0.0'
    PORT = args.port
    USE_HTTPS = args.https

    # Generate self-signed certificate for HTTPS mode
    ssl_context = None
    cert_fingerprint = ''
    if USE_HTTPS:
        if not (os.path.exists(SSL_CERT_FILE) and os.path.exists(SSL_KEY_FILE)):
            hostname = socket.gethostname()
            try:
                cert_fingerprint = generate_self_signed_cert(
                    SSL_CERT_FILE, SSL_KEY_FILE, hostname)
                print(f'Generated self-signed certificate: {SSL_CERT_FILE}')
                print(f'Certificate SHA-256 fingerprint: {cert_fingerprint}')
            except Exception as exc:
                print(f'\nERROR: could not generate HTTPS certificate: {exc}')
                print('Run generate-cert.ps1 (PowerShell) to create agent-cert.pem and agent-key.pem,')
                print('then start the agent again with --https.')
                USE_HTTPS = False
                ssl_context = None
        else:
            # Compute fingerprint of existing cert
            try:
                from cryptography import x509
                from cryptography.hazmat.primitives.serialization import Encoding
                with open(SSL_CERT_FILE, 'rb') as f:
                    cert = x509.load_pem_x509_certificate(f.read())
                fingerprint = hashlib.sha256(
                    cert.public_bytes(Encoding.DER)).hexdigest()
                cert_fingerprint = ':'.join(
                    fingerprint[i:i+2] for i in range(0, len(fingerprint), 2))
            except Exception:
                cert_fingerprint = 'unknown'

        if USE_HTTPS:
            ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_context.load_cert_chain(SSL_CERT_FILE, SSL_KEY_FILE)

    # Loopback-only use stays frictionless; anything reachable from the LAN
    # gets a per-run access code (the served dashboard receives it inline).
    AUTH_REQUIRED = HOST not in ('127.0.0.1', 'localhost', '::1')
    ACCESS_TOKEN = (args.token or secrets.token_urlsafe(9)) if AUTH_REQUIRED else ''

    scheme = 'https' if USE_HTTPS else 'http'
    shown = '127.0.0.1' if HOST in ('127.0.0.1', 'localhost') else HOST
    lan_warning = ''
    if HOST == '0.0.0.0':
        lan_ips = lan_addresses()
        lan_lines = ''.join(
            f'  Phone / LAN dashboard: {scheme}://{ip}:{PORT}/\n' for ip in lan_ips)
        lan_warning = (
            '\n  LAN MODE: the dashboard and API are reachable by any device on\n'
            '  your network. Every API call needs the access code shown above.\n'
            '  Use only on networks you trust, and stop the agent when done.\n'
            + lan_lines)

    auth_line = (ACCESS_TOKEN if AUTH_REQUIRED
                 else 'not required (loopback only)')

    cert_note = ''
    if USE_HTTPS:
        cert_note = (
            f'\n  HTTPS certificate fingerprint: {cert_fingerprint}\n'
            '  Browsers will show a security warning for the self-signed\n'
            '  certificate - click "Advanced" / "Proceed" to continue.\n')

    print(r"""
+-------------------------------------------------------------------+
|  Home Network Security Scanner - Local Agent                      |
|  ====================================                             |
|  Agent URL : {scheme}://{host}:{port}
|  Access code: {auth:<51}|
|  Dashboard : {scheme}://{host}:{port}/   (serves the same page)        |
|  Frontend  : https://kafran387-pro.github.io/Home-Network-Scanner/ |
|  ====================================                             |
|  Endpoints:                                                       |
|    GET  /         -> dashboard (same page + API on one origin)     |
|    GET  /status   -> agent + scan status                           |
|    GET  /scan     -> start a scan                                  |
|    GET  /stop     -> stop the running scan                         |
|    GET  /results  -> devices from the last scan                    |
|    GET  /history  -> summary of the last 5 scans                   |
|    POST /subnet   -> {{"cidr": "192.168.1.0/24"}}                  |
|  ====================================                             |
|  Notes:                                                           |
|   - Default bind is 127.0.0.1 only (this machine)                  |
|   - Start with --lan to allow phones on the same Wi-Fi             |
|   - Start with --https to serve over HTTPS for GitHub Pages        |
|   - --lan requires the access code above on every API call         |
|   - Phones: open {scheme}://<pc-ip>:{port}/ for Live Mode          |
|   - Standard library only - no pip installs needed                 |
|   - Windows Firewall may ask: allow on Private network             |
|   - Only scan networks you own or have permission to test          |
|  Press Ctrl+C to stop.                                             |
+-------------------------------------------------------------------+
{lan}{cert}""".format(
        scheme=scheme, host=shown, port=PORT, auth=auth_line,
        lan=lan_warning, cert=cert_note))
    try:
        server = HTTPServer((HOST, PORT), AgentHandler)
        if ssl_context:
            server.socket = ssl_context.wrap_socket(
                server.socket, server_side=True)
    except OSError as exc:
        print(f'ERROR: cannot bind to {HOST}:{PORT} - {exc}')
        print('Is another agent already running? Close it and retry.')
        sys.exit(1)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nShutting down agent...')
        server.server_close()


if __name__ == '__main__':
    main()
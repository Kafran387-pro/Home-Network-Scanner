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
import ipaddress
import itertools
import json
import re
import socket
import subprocess
import sys
import threading
import time

# ------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------
HOST = '127.0.0.1'          # local only - never exposed to the network
PORT = 5000
MAX_HOSTS = 256            # never sweep more than 256 hosts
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
    6379: 'redis', 8080: 'http-alt', 8443: 'https-alt',
    9100: 'jetdirect', 27017: 'mongodb',
}

RISK_HIGH = {21, 23, 135, 139, 445, 3306, 3389, 5432, 5555, 5900, 6379, 27017}
RISK_MEDIUM = {22, 25, 110, 143, 515, 548, 1883, 5000, 5060, 8080, 9100}
RISK_LOW = {53, 80, 443, 631, 8443}

# Small OUI table (first 3 octets) for common vendors
OUI_VENDORS = {
    'B8:27:EB': 'Raspberry Pi Foundation',
    'DC:A6:32': 'Raspberry Pi Trading',
    'E4:5F:01': 'Raspberry Pi Trading',
    'F0:18:98': 'Google',
    'B4:D3:6E': 'Samsung',
    'FC:CC:DB': 'Espressif',
    'AC:22:0B': 'ASUS',
    '00:50:56': 'VMware',
    '00:0C:29': 'VMware',
    '00:1C:42': 'Parallels',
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


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------
def detect_local_subnet():
    """Best-effort detection of the local subnet (e.g. 192.168.1.0/24)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # No packets are sent - connect() on UDP only resolves the route.
            s.connect(('8.8.8.8', 80))
            local_ip = s.getsockname()[0]
        finally:
            s.close()
        return str(ipaddress.ip_network(local_ip + '/24', strict=False))
    except Exception:
        return '192.168.1.0/24'


def get_target_cidr():
    global target_cidr
    with state_lock:
        if target_cidr is None:
            target_cidr = detect_local_subnet()
        return target_cidr


def arp_table():
    """Parse the OS ARP table: {ip: mac}."""
    table = {}
    try:
        if sys.platform == 'win32':
            out = subprocess.run(['arp', '-a'], capture_output=True,
                                 text=True, timeout=10).stdout
        else:
            out = subprocess.run(['arp', '-an'], capture_output=True,
                                 text=True, timeout=10).stdout
        pattern = re.compile(
            r'(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})')
        for line in out.splitlines():
            match = pattern.search(line)
            if match:
                mac = match.group(2).upper().replace('-', ':')
                if mac != 'FF:FF:FF:FF:FF:FF':
                    table[match.group(1)] = mac
    except Exception:
        pass
    return table


def ping_host(ip):
    """Single ICMP ping. Returns True if the host answered."""
    try:
        if sys.platform == 'win32':
            cmd = ['ping', '-n', '1', '-w', str(PING_TIMEOUT_MS), ip]
        else:
            cmd = ['ping', '-c', '1', '-W', '1', ip]
        result = subprocess.run(cmd, capture_output=True,
                                timeout=PING_TIMEOUT_MS / 1000 + 2)
        return result.returncode == 0
    except Exception:
        return False


def probe_host(ip, arp):
    """Host liveness: ARP entry, ICMP answer, or a quick TCP handshake.
    Many devices block ICMP but still accept TCP connections."""
    if ip in arp or ping_host(ip):
        return True
    for port in PROBE_PORTS:
        if stop_requested:
            return False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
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
    for port in COMMON_PORTS:
        if stop_requested:
            break
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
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
# Scan worker
# ------------------------------------------------------------------
def run_scan(cidr):
    global is_scanning, latest_devices, stop_requested
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        if not (net.is_private or net.is_loopback):
            net = ipaddress.ip_network(detect_local_subnet(), strict=False)

        print(f'[scan] sweeping {net} (max {MAX_HOSTS} hosts)...')
        arp = arp_table()
        hosts = [str(h) for h in itertools.islice(net.hosts(), MAX_HOSTS)]

        # Parallel sweep: ARP table + ICMP + TCP probes
        alive = []
        with ThreadPoolExecutor(max_workers=MAX_PING_WORKERS) as pool:
            results = pool.map(lambda ip: probe_host(ip, arp), hosts)
            for ip, ok in zip(hosts, results):
                if stop_requested:
                    break
                if ok:
                    alive.append(ip)

        # Port checks for responsive hosts only
        devices = []
        with ThreadPoolExecutor(max_workers=MAX_PORT_WORKERS) as pool:
            port_futures = {ip: pool.submit(scan_ports, ip)
                            for ip in alive[:24]}
            for ip, future in port_futures.items():
                if stop_requested:
                    break
                try:
                    ports = future.result(timeout=30)
                except Exception:
                    ports = []
                level, details = assess_risk(ports)
                mac = arp.get(ip, '')
                devices.append({
                    'ip': ip,
                    'mac': mac or 'unavailable',
                    'hostname': resolve_hostname(ip),
                    'vendor': vendor_for_mac(mac),
                    'open_ports': ports,
                    'risk_level': level,
                    'risk_details': details,
                    'is_demo': False,
                })

        entry = {
            'timestamp': datetime.now().isoformat(timespec='seconds'),
            'subnet': str(net),
            'demo': False,
            'devices': devices,
        }
        with state_lock:
            scans.append(entry)
            del scans[:-5]
            latest_devices = devices
        print(f'[scan] done - {len(devices)} device(s) found')
    except Exception as exc:
        print(f'[scan] error: {exc}')
    finally:
        with state_lock:
            is_scanning = False
            stop_requested = False  # noqa: F841 (reset for next run)


# ------------------------------------------------------------------
# HTTP API
# ------------------------------------------------------------------
class AgentHandler(BaseHTTPRequestHandler):
    server_version = 'HNS-Agent/2.0'

    def log_message(self, fmt, *args):  # silence per-request logging
        pass

    # ---------- plumbing ----------
    def _cors_headers(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors_headers()
        self.send_header('Content-Length', '0')
        self.end_headers()

    # ---------- GET endpoints ----------
    def do_GET(self):
        path = self.path.split('?')[0]

        if path in ('/', '/status'):
            cidr = get_target_cidr()  # acquires the lock itself
            with state_lock:
                payload = {
                    'agent': 'online',
                    'scanning': is_scanning,
                    'devices': len(latest_devices),
                    'scans': len(scans),
                    'subnet': cidr,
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
        path = self.path.split('?')[0]
        if path != '/subnet':
            self._json({'error': 'not found'}, 404)
            return

        length = int(self.headers.get('Content-Length') or 0)
        try:
            data = json.loads(self.rfile.read(length).decode('utf-8') or '{}')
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

        if not (net.is_private or net.is_loopback):
            self._json({'valid': False,
                        'reason': 'Only private/local networks are allowed',
                        'cidr': get_target_cidr()})
            return
        if net.num_addresses > 1024:
            self._json({'valid': False,
                        'reason': 'Network too large - use /22 or smaller',
                        'cidr': get_target_cidr()})
            return

        with state_lock:
            target_cidr = str(net)
            current = target_cidr
        self._json({'valid': True, 'cidr': current})


# ------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------
def main():
    print(r"""
+-------------------------------------------------------------------+
|  Home Network Scanner - Local Agent                               |
|  ====================================                             |
|  Agent URL : http://127.0.0.1:5000                                 |
|  Frontend  : https://kafran387-pro.github.io/Home-Network-Scanner/ |
|  ====================================                             |
|  Endpoints:                                                       |
|    GET  /status   -> agent + scan status                           |
|    GET  /scan     -> start a scan                                  |
|    GET  /stop     -> stop the running scan                         |
|    GET  /results  -> devices from the last scan                    |
|    GET  /history  -> summary of the last 5 scans                   |
|    POST /subnet   -> {"cidr": "192.168.1.0/24"}                    |
|  ====================================                             |
|  Notes:                                                           |
|   - Binds to 127.0.0.1 only (not reachable from the LAN)           |
|   - Standard library only - no pip installs needed                 |
|   - Windows Firewall may ask: allow on Private network             |
|   - Only scan networks you own or have permission to test          |
|  Press Ctrl+C to stop.                                             |
+-------------------------------------------------------------------+
""")
    try:
        server = HTTPServer((HOST, PORT), AgentHandler)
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

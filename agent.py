#!/usr/bin/env python3
"""Home Network Scanner - Local Python Agent
Runs on your Windows machine and provides real network scanning data
to the GitHub Pages frontend via HTTP.

IMPORTANT: Only scan networks you own or have explicit permission to test.
This agent uses safe, non-intrusive scanning methods.
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
import threading
import json
import time
import os
import sys
import ipaddress
import socket
import struct
import fcntl
import netifaces
import subprocess
import re
from datetime import datetime, timedelta

# Configuration
HOST = '127.0.0.1'
PORT = 5000
SCAN_TIMEOUT = 3
NETWORK_CIDR = '192.168.1.0/24'
MAX_SCAN_DURATION = 10  # seconds
is_scanning = False
scan_results = []
scan_lock = threading.Lock()

# Session tracking
session_active = False
session_start_time = None


def get_local_ip():
    """Get the local machine's IP address on the local network."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return '127.0.0.1'


def get_interfaces():
    """Get available network interfaces."""
    try:
        interfaces = netifaces.interfaces()
        result = []
        iface = netifaces.ifaddresses(HOST)
        if netifaces.AF_INET in iface:
            for addr in iface[netifaces.AF_INET]:
                result.append({
                    'interface': HOST,
                    'address': addr.get('addr', ''),
                    'netmask': addr.get('netmask', '')
                })
        return result
    except Exception:
        return []


def get_subnet_info(cidr_str):
    """Parse CIDR and return network info."""
    try:
        network = ipaddress.ip_network(cidr_str, strict=False)
        return {
            'network': str(network.network_address),
            'broadcast': str(network.broadcast_address),
            'prefix': network.prefixlen,
            'num_addresses': network.num_addresses
        }
    except ValueError:
        return None


def is_valid_ip(ip_str):
    """Check if string is a valid IPv4 address."""
    try:
        ipaddress.IPv4Address(ip_str)
        return True
    except ValueError:
        return False


def get_mac_address(ip):
    """Attempt to get MAC address for an IP using ARP table."""
    try:
        # Method 1: Parse ARP table (Windows)
        if sys.platform == 'win32':
            result = subprocess.run(
                ['arp', '-a', ip],
                capture_output=True, text=True, timeout=2
            )
            output = result.stdout
            # Parse ARP output for static entries
            if ' dynamic' in output.lower() or 'inet' in output.lower():
                # Try to extract MAC
                patterns = re.findall(r'([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}', output)
                if patterns:
                    return patterns[0].upper().replace(':', '-')
        
        # Method 2: Try using socket/getaddrinfo
        # This is limited but works in some cases
        return None
    except Exception:
        return None


def get_hostname(ip):
    """Try to get hostname for an IP address."""
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except Exception:
        return None


def get_open_ports(ip, port_range=(1, 1024)):
    """Scan for open TCP ports on a given IP."""
    open_ports = []
    for port in range(port_range[0], min(port_range[1], 1025)):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            result = sock.connect_ex((ip, port))
            if result == 0:
                open_ports.append(port)
            sock.close()
        except Exception:
            pass
    return open_ports


def get_service_name(port):
    """Get service name for a port number."""
    services = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 53: 'DNS',
        69: 'TFTP', 80: 'HTTP', 110: 'POP3', 123: 'NTP',
        143: 'IMAP', 443: 'HTTPS', 993: 'IMAPS', 995: 'POP3S',
        194: 'IRC', 445: 'SMB', 990: 'FTPS', 3389: 'RDP',
        5900: 'VNC', 5432: 'PostgreSQL', 6379: 'Redis', 27017: 'MongoDB'
    }
    return services.get(port, f'Port {port}/tcp')


def assess_risk(open_ports, risk_levels=None):
    """Assess security risk based on open ports."""
    if risk_levels is None:
        risk_levels = {
            'high': [21, 23, 135, 445, 3389, 5900],
            'medium': [22, 25, 110, 143, 993, 995, 8080, 8443],
            'low': [53, 80, 443, 8080, 389, 636]
        }
    
    risk_score = 0
    detected_risks = []
    
    for port in open_ports:
        if port in risk_levels['high']:
            risk_score += 3
            detected_risks.append(f'Port {port}: {get_service_name(port)} - High risk service exposed')
        elif port in risk_levels['medium']:
            risk_score += 2
            detected_risks.append(f'Port {port}: {get_service_name(port)} - Medium risk service')
        elif port in risk_levels['low']:
            risk_score += 1
            detected_risks.append(f'Port {port}: {get_service_name(port)} - Common service')
    
    if risk_score >= 5:
        return 'High', detected_risks
    elif risk_score >= 2:
        return 'Medium', detected_risks
    else:
        return 'Low', detected_risks


def scan_network_subnet(network_cidr=None):
    """Scan a network subnet and return device information."""
    global scan_results
    
    if network_cidr is None:
        network_cidr = NETWORK_CIDR
    
    results = []
    subnet_info = get_subnet_info(network_cidr)
    
    if subnet_info is None:
        return []
    
    network_addr = ipaddress.ip_network(network_cidr, strict=False)
    network_part = str(network_addr.network_address)
    
    # Extract first 3 octets for subnet
    try:
        base_ip = ipaddress.ip_address(network_part.split('.')[0] + '.' + 
                                       network_part.split('.')[1] + '.' + 
                                       network_part.split('.')[2] + '.')
    except:
        base_ip = ipaddress.ip_address('192.168.1.')
    
    # Scan a subset of IPs (not all, to be safe)
    # Scan IPs from .1 to .10 (common devices)
    for i in range(1, 11):
        test_ip = f"{base_ip}{i}"
        ip_str = str(test_ip)
        
        try:
            # Basic connectivity check
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(SCAN_TIMEOUT)
            result = sock.connect_ex((ip_str, 80))  # Check port 80
            sock.close()
            
            if result == 0 or i <= 2:  # Include first few IPs even if no response
                mac = get_mac_address(ip_str)
                hostname = get_hostname(ip_str)
                
                # Get open ports (limited scan)
                open_ports = get_open_ports(ip_str, (1, 100))
                risk_level, risk_details = assess_risk(open_ports)
                
                device = {
                    'ip': ip_str,
                    'mac': mac if mac else '00:00:00:00:00:00',
                    'hostname': hostname if hostname else 'unknown',
                    'vendor': get_vendor_from_mac(mac),
                    'open_ports': open_ports[:8],  # Limit to 8 ports
                    'open_ports_display': open_ports[:8],
                    'risk_level': risk_level,
                    'risk_details': risk_details,
                    'ttl': 64,
                    'is_demo': False,
                    'scanned_at': datetime.now().isoformat()
                }
                results.append(device)
        except Exception:
            continue
    
    return results


def get_vendor_from_mac(mac):
    """Attempt to determine vendor from MAC address OUI."""
    if not mac or mac == '00:00:00:00:00:00':
        return 'Unknown'
    
    # Common OUIs (first 6 hex chars)
    oui_map = {
        '00:11:22': 'TP-Link',
        'AA:BB:CC': 'Dell',
        '11:22:33': 'HP',
        '00:A0:C9': 'Amazon',
        'B8:27:EB': 'Raspberry Pi',
        'FC:CC:DB': 'Espressif',
        'F0:18:98': 'Google',
        'B4:D3:6E': 'Samsung',
    }
    
    oui = mac.upper()[:8].replace(':', '').replace('-', '')
    return oui_map.get(oui, 'Unknown')


class ScanHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the scanner agent."""
    
    def log_message(self, format, *args):
        """Reduce log noise."""
        pass
    
    def do_GET(self):
        global is_scanning, scan_results, session_active
        
        parsed_path = self.path
        
        if parsed_path == '/':
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            
            with scan_lock:
                status = {
                    'active': is_scanning,
                    'results_count': len(scan_results),
                    'demo_mode': True if not session_active else False
                }
            self.wfile.write(json.dumps(status).encode())
            
        elif parsed_path == '/status':
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            
            with scan_lock:
                status = {
                    'scanning': is_scanning,
                    'devices': len(scan_results),
                    'demo': not session_active,
                    'timestamp': datetime.now().isoformat()
                }
            self.wfile.write(json.dumps(status).encode())
            
        elif parsed_path == '/scan':
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            
            with scan_lock:
                if is_scanning:
                    response = {'status': 'already_scanning', 'devices': len(scan_results)}
                else:
                    is_scanning = True
                    session_active = True
                    scan_thread = threading.Thread(target=perform_scan)
                    scan_thread.daemon = True
                    scan_thread.start()
                    response = {'status': 'started', 'devices': 0}
            self.wfile.write(json.dumps(response).encode())
            
        elif parsed_path == '/stop':
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            
            with scan_lock:
                is_scanning = False
                session_active = False
                response = {'status': 'stopped', 'devices': len(scan_results)}
            self.wfile.write(json.dumps(response).encode())
            
        elif parsed_path == '/refresh':
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            
            with scan_lock:
                # Refresh scan results
                new_results = scan_network_subnet()
                scan_results = new_results
                response = {'status': 'refreshed', 'devices': len(scan_results)}
            self.wfile.write(json.dumps(response).encode())
            
        elif parsed_path == '/history':
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            
            with scan_lock:
                history = scan_results[-5:] if scan_results else []
                response = {'history': history, 'total': len(scan_results)}
            self.wfile.write(json.dumps(response).encode())
            
        else:
            self.send_response(404)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': 'endpoint not found'}).encode())
    
    def do_POST(self):
        global is_scanning
        
        parsed_path = self.path
        
        if parsed_path == '/subnet':
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = self.rfile.read(content_length)
            
            try:
                data = json.loads(post_data.decode('utf-8'))
                cidr = data.get('cidr', NETWORK_CIDR)
                
                # Validate subnet
                try:
                    ipaddress.ip_network(cidr, strict=False)
                    valid = True
                except ValueError:
                    valid = False
                
                with scan_lock:
                    global NETWORK_CIDR
                    NETWORK_CIDR = cidr if valid else NETWORK_CIDR
                
                self.send_response(200)
                self.send_header('Content-type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'valid': valid, 'cidr': NETWORK_CIDR}).encode())
                
            except json.JSONDecodeError:
                self.send_response(400)
                self.send_header('Content-type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'error': 'invalid JSON'}).encode())
        else:
            self.send_response(404)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': 'endpoint not found'}).encode())
    
    def log_message(self, format, *args):
        """Suppress default logging for cleaner output."""
        pass


def perform_scan():
    """Perform the actual network scan in a background thread."""
    global is_scanning, scan_results
    
    try:
        # Scan the configured subnet
        results = scan_network_subnet(NETWORK_CIDR)
        
        with scan_lock:
            scan_results = results
            is_scanning = False
            
        # Auto-stop after scan completes
        time.sleep(1)
        if is_scanning:
            is_scanning = False
            
    except Exception as e:
        with scan_lock:
            is_scanning = False
        print(f"Scan error: {e}")


def start_agent():
    """Start the Python agent server."""
    server = HTTPServer((HOST, PORT), ScanHandler)
    
    print(f"""
╔════════════════════════════════════════════════════════════════════════╗
║  Home Network Scanner - Local Agent                                          ║
║  ==================================                                          ║
║  Agent URL:     http://{HOST}:{PORT}                                    ║
║  Frontend:      https://kafran387-pro.github.io/Home-Network-Scanner/    ║
║  ==================================                                          ║
║  API Endpoints:                                                            ║
║    GET  /          -> Agent status                                           ║
║    GET  /status    -> Scanning status + device count                       ║
║    GET  /scan      -> Start a new scan                                       ║
║    GET  /stop      -> Stop current scan                                      ║
║    GET  /refresh   -> Refresh scan results                                   ║
║    GET  /history   -> Last scan history                                      ║
║    GET  /demo      -> Switch to demo mode                                    ║
║    POST /subnet    -> Change target subnet                                   ║
║  ==================================                                          ║
║  SCANNING RESTRICTIONS:                                                     ║
║  - Only scan networks you own or have permission to test                   ║
║  - Agent restricted to 127.0.0.1 binding (local only)                      ║
║  - Real ARP scanning requires Administrator privileges (Windows)           ║
║  - Uses safe TCP connect scans only                                        ║
║  - Demo mode available when agent is offline                               ║
╚═════════════════════════════════════════════════════════════════════════╝
""")
    
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nAgent shutting down...")
        server.shutdown()


if __name__ == '__main__':
    print("Starting Home Network Scanner Agent...")
    print(f"Binding to {HOST}:{PORT}")
    print("Press Ctrl+C to stop\n")
    
    # Verify we can bind to the port
    try:
        start_agent()
    except OSError as e:
        print(f"Error: Cannot bind to port {PORT}. Is another agent running?")
        print(f"Details: {e}")
        sys.exit(1)
// Home Network Scanner - Static Website JavaScript
// GitHub Pages deployment - client-side only
// Real network scanning from browser is restricted by security policies
// This scanner uses demo data to demonstrate capabilities safely

// Demo data - sample devices to demonstrate scanner capabilities
// These are example devices, NOT real network scan results
const demoDevices = [
  {
    ip: '192.168.1.1',
    mac: '00:11:22:33:44:55',
    hostname: 'router',
    vendor: 'TP-Link Technologies Co.',
    openPorts: [80, 443],
    riskLevel: 'Low',
    riskLabel: 'Low',
    ttl: 64,
    isDemo: true  // Mark as demo data
  },
  {
    ip: '192.168.1.10',
    mac: 'AA:BB:CC:DD:EE:FF',
    hostname: 'laptop',
    vendor: 'Dell Inc.',
    openPorts: [22, 135, 445],
    riskLevel: 'Medium',
    riskLabel: 'Medium',
    ttl: 128,
    isDemo: true
  },
  {
    ip: '192.168.1.25',
    mac: '11:22:33:44:55:66',
    hostname: 'printer',
    vendor: 'HP Inc.',
    openPorts: [9100],
    riskLevel: 'Medium',
    riskLabel: 'Medium',
    ttl: 64,
    isDemo: true
  },
  {
    ip: '192.168.1.50',
    mac: '00:A0:C9:14:C8:29',
    hostname: 'iot-speaker',
    vendor: 'Amazon.com',
    openPorts: [5555, 1883],
    riskLevel: 'High',
    riskLabel: 'High',
    ttl: 32,
    isDemo: true
  }
];

// State management
let scanned = false;
let scanHistory = [];

// DOM Elements - initialized after DOMContentLoad
let dom = {
  scanBtn: null,
  stopBtn: null,
  subnetInput: null,
  deviceBody: null,
  noDevices: null,
  devicesTable: null,
  riskStats: null,
  highCount: null,
  mediumCount: null,
  lowCount: null,
  exportBtn: null
};

// Initialize the website
document.addEventListener('DOMContentLoaded', () => {
  // Cache DOM elements
  dom = {
    scanBtn: document.getElementById('scanBtn'),
    stopBtn: document.getElementById('stopBtn'),
    subnetInput: document.getElementById('subnetInput'),
    deviceBody: document.getElementById('deviceBody'),
    noDevices: document.getElementById('noDevices'),
    devicesTable: document.getElementById('devicesTable'),
    riskStats: document.getElementById('riskStats'),
    highCount: document.getElementById('highCount'),
    mediumCount: document.getElementById('mediumCount'),
    lowCount: document.getElementById('lowCount'),
    exportBtn: document.getElementById('exportBtn')
  };
  
  // Set default subnet (will be interactive but validated)
  dom.subnetInput.value = '192.168.1.0/24';
  
  // Initialize risk stats
  updateRiskStats(0, 0, 0);
  
  // Load scan history from localStorage
  loadScanHistory();
  
  // Initialize form validation
  initFormValidation();
});

// Validate subnet CIDR notation
function validateSubnet(subnet) {
  if (!subnet) return true; // Allow empty for default
  const cidrPattern = /^(\d{1,3}\.){3}\d{1,3}\/(\d{1,2})$/;
  if (!cidrPattern.test(subnet)) return false;
  
  const [, ...parts, prefix] = subnet.split('/');
  const octets = parts.map(o => parseInt(o, 10));
  const prefixNum = parseInt(prefix, 10);
  
  // Check octets are valid (0-255)
  if (octets.some(o => o < 0 || o > 255)) return false;
  
  // Check prefix is valid (0-32 for IPv4)
  if (prefixNum < 0 || prefixNum > 32) return false;
  
  // For private networks, check common ranges
  const firstOctet = octets[0];
  if (firstOctet === 10) return true; // 10.0.0.0/8
  if (firstOctet === 172 && octets[1] >= 16 && octets[1] <= 31) return true; // 172.16.0.0/12
  if (firstOctet === 192 && octets[1] === 168) return true; // 192.168.0.0/16
  
  // Allow any private network
  return octets[0] === 10 || 
         (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
         (octets[0] === 192 && octets[1] === 168) ||
         subnet === '127.0.0.0/8' || // loopback
         subnet === '169.254.0.0/16'; // link-local
}

// Scan network (demo mode with proper interaction)
function scanNetwork() {
  // Show scanning state
  if (dom.scanBtn) {
    dom.scanBtn.disabled = true;
    dom.stopBtn.style.display = 'inline-block';
    dom.scanBtn.style.display = 'none';
  }
  dom.deviceBody.innerHTML = '';
  dom.noDevices.style.display = 'none';
  dom.devicesTable.style.display = 'table';
  dom.riskStats.style.display = 'grid';
  dom.exportBtn.disabled = true;
  
  // Simulate scan delay
  setTimeout(() => {
    performDemoScan();
    
    // Reset button state
    if (dom.scanBtn) {
      dom.scanBtn.disabled = false;
      dom.stopBtn.style.display = 'none';
      dom.scanBtn.style.display = 'inline-block';
    }
  }, 1500);
}

// Perform the demo scan with proper device rendering
function performDemoScan() {
  // Get subnet from user input (for validation display only)
  const subnet = dom ? dom.subnetInput.value : '192.168.1.0/24';
  const isValidSubnet = validateSubnet(subnet);
  
  // Generate demo devices (randomize which ones appear)
  const numDevices = Math.floor(Math.random() * 3) + 1; // 1-3 devices
  const devices = [];
  
  // Select random demo devices
  const shuffled = [...demoDevices].sort(() => 0.5 - Math.random());
  const selected = shuffled.slice(0, numDevices);
  
  selected.forEach(device => {
    const portCount = Math.floor(Math.random() * 4); // 0-3 ports
    const ports = [];
    const portChoices = [80, 443, 22, 135, 445, 3389];
    
    for (let i = 0; i < portCount; i++) {
      ports.push(portChoices[i] || 80);
    }
    
    devices.push({
      ...device,
      openPorts: ports,
      demo: true  // Mark as demo data
    });
  });
  
  // If no devices selected, show none
  if (devices.length === 0) {
    showNoDevices();
    return;
  }
  
  // Render devices with proper information
  dom.deviceBody.innerHTML = '';
  devices.forEach(device => {
    const row = document.createElement('tr');
    
    // Determine risk class
    let riskClass = 'low';
    if (device.riskLevel === 'High') riskClass = 'high';
    else if (device.riskLevel === 'Medium') riskClass = 'medium';
    
    // Build open ports HTML with service names
    const openPortsHtml = device.openPorts.map(port => {
      const service = getServiceName(port);
      return `<span class="port-chip" title="${getPortReason(port)}">${port}/${service}</span>`;
    }).join(' ');
    
    row.innerHTML = `
      <td class="ip">${device.ip}</td>
      <td>${device.mac}</td>
      <td>${device.hostname}</td>
      <td>${device.vendor}</td>
      <td><span class="risk ${riskClass}" title="${getRiskReason(device.riskLevel)}">${riskClass}</span></td>
      <td>${openPortsHtml}</td>
    `;
    
    dom.deviceBody.appendChild(row);
  });
  
  // Update stats
  const high = devices.filter(d => d.riskLevel === 'High').length;
  const medium = devices.filter(d => d.riskLevel === 'Medium').length;
  const low = devices.filter(d => d.riskLevel === 'Low').length;
  updateRiskStats(high, medium, low);
  
  scanned = true;
  dom.exportBtn.disabled = false;
  
  // Store scan in history with subnet info
  addToHistory(devices.length, high + medium + low, subnet, devices);
}

// Get service name for a port
function getServiceName(port) {
  const services = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 53: 'dns',
    80: 'http', 110: 'pop3', 135: 'msrpc', 139: 'netbios',
    143: 'imap', 443: 'https', 445: 'smb', 515: 'lpd',
    548: 'afp', 631: 'ipp', 1883: 'mqtt', 3389: 'rdp',
    5000: 'http-alt', 5060: 'sip', 5555: 'adb', 5900: 'vnc',
    6379: 'redis', 7000: 'airplay', 8008: 'http-alt', 8080: 'http-alt',
    9100: 'jetdirect', 9200: 'elasticsearch', 27017: 'mongodb'
  };
  return services[port] || 'tcp';
}

// Get risk reason for a port
function getPortReason(port) {
  const reasons = {
    21: 'FTP sends credentials in clear text',
    22: 'SSH is reachable; use strong keys',
    23: 'Telnet is unencrypted remote shell',
    80: 'Unencrypted HTTP service',
    135: 'Windows RPC endpoint is exposed',
    445: 'SMB file sharing is exposed; ransomware target',
    3389: 'Remote Desktop is exposed to network'
  };
  return reasons[port] || 'Service exposed';
}

// Get risk reason
function getRiskReason(riskLevel) {
  const reasons = {
    'High': 'Open ports may expose services to unauthorized access',
    'Medium': 'Services accessible on network, verify they are intended',
    'Low': 'Services are common and typically safe'
  };
  return reasons[riskLevel] || 'Unknown risk level';
}

// Update risk statistics display
function updateRiskStats(high, medium, low) {
  if (dom.highCount) dom.highCount.textContent = high;
  if (dom.mediumCount) dom.mediumCount.textContent = medium;
  if (dom.lowCount) dom.lowCount.textContent = low;
  
  // Update legend visibility
  const total = high + medium + low;
  if (dom.riskStats) {
    dom.riskStats.style.display = total > 0 ? 'grid' : 'none';
  }
}

// Show no devices message
function showNoDevices() {
  if (dom.deviceBody) dom.deviceBody.innerHTML = '';
  if (dom.noDevices) dom.noDevices.style.display = 'block';
  if (dom.devicesTable) dom.devicesTable.style.display = 'none';
  if (dom.exportBtn) dom.exportBtn.disabled = true;
  scanned = false;
}

// Export CSV
function exportCSV() {
  if (!scanned) {
    showError('No scan data to export. Run a scan first.');
    return;
  }
  
  // Get all device rows
  const rows = dom.deviceBody.querySelectorAll('tr');
  if (rows.length === 0) return;
  
  // CSV Header
  let csv = 'IP Address,MAC Address,Hostname,Vendor,Risk Level,Open Ports\n';
  
  rows.forEach(row => {
    const cells = row.querySelectorAll('td');
    if (cells.length < 6) return;
    
    const ip = cells[0].textContent.trim();
    const mac = cells[1].textContent.trim();
    const hostname = cells[2].textContent.trim();
    const vendor = cells[3].textContent.trim();
    const risk = cells[4].querySelector('.risk')?.textContent.trim() || 'Low';
    const ports = cells[5].querySelectorAll('.port-chip')
      .map(p => p.textContent.trim())
      .join('; ');
    
    csv += `${ip},${mac},${hostname},${vendor},${risk},${ports}\n`;
  });
  
  // Trigger download with demo indicator
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'home-network-scan-demo-' + new Date().toISOString().split('T')[0] + '.csv';
  a.click();
  URL.revokeObjectURL(url);
  
  showScanInfo('CSV export completed. This report contains demo data.');
}

// Show error message
function showError(message) {
  // Create a simple error notification
  const notification = document.createElement('div');
  notification.style.position = 'fixed';
  notification.style.bottom = '20px';
  notification.style.right = '20px';
  notification.style.background = 'rgba(244, 63, 94, 0.9)';
  notification.style.color = 'white';
  notification.style.padding = '1rem 1.5rem';
  notification.style.borderRadius = '8px';
  notification.style.zIndex = '1000';
  notification.style.boxShadow = '0 4px 12px rgba(0,0,0,0.15)';
  notification.textContent = message;
  document.body.appendChild(notification);
  
  setTimeout(() => {
    document.body.removeChild(notification);
  }, 5000);
}

// Show scan info message
function showScanInfo(message) {
  const notification = document.createElement('div');
  notification.style.position = 'fixed';
  notification.style.bottom = '20px';
  notification.style.right = '20px';
  notification.style.background = 'rgba(34, 197, 94, 0.9)';
  notification.style.color = 'white';
  notification.style.padding = '1rem 1.5rem';
  notification.style.borderRadius = '8px';
  notification.style.zIndex = '1000';
  notification.style.boxShadow = '0 4px 12px rgba(0,0,0,0.15)';
  notification.innerHTML = `<strong>Scan Info:</strong> ${message}`;
  document.body.appendChild(notification);
  
  setTimeout(() => {
    document.body.removeChild(notification);
  }, 5000);
}

// Load scan history from localStorage
function loadScanHistory() {
  const history = localStorage.getItem('hns_scan_history');
  if (history) {
    try {
      scanHistory = JSON.parse(history);
      displayScanHistory();
    } catch (e) {
      console.error('Failed to parse scan history:', e);
      scanHistory = [];
    }
  }
}

// Display scan history
function displayScanHistory() {
  const historyList = document.createElement('div');
  historyList.style.marginTop = '1rem';
  historyList.style.paddingTop = '1rem';
  historyList.style.borderTop = '1px solid var(--border)';
  historyList.style.fontSize = '0.75rem';
  historyList.style.color = var(--text-secondary);
  
  if (scanHistory.length === 0) {
    historyList.innerHTML = '<p>No previous scans.</p>';
  } else {
    scanHistory.slice(0, 5).forEach(entry => {
      const date = entry.date;
      const deviceCount = entry.devices;
      const riskCount = entry.risky || 0;
      const subnet = entry.subnet || 'unknown';
      const historyItem = document.createElement('p');
      historyItem.style.margin = '2px 0';
      historyItem.innerHTML = `<strong>${date}</strong>: ${deviceCount} device${deviceCount !== 1 ? 's' : ''}, ${riskCount} risky, Subnet: ${subnet}`;
      historyList.appendChild(historyItem);
    });
  }
  
  // Insert after the scan section
  const scanSection = document.querySelector('.hero-content');
  if (scanSection && !document.querySelector('.scan-history')) {
    historyList.className = 'scan-history';
    scanSection.appendChild(historyList);
  }
}

// Add scan to history
function addToHistory(deviceCount, totalRisk, subnet, devices) {
  const demoFlag = devices && devices.some(d => d.isDemo);
  
  scanHistory.unshift({
    date: new Date().toLocaleDateString(),
    devices: deviceCount,
    risky: totalRisk,
    subnet: subnet || '192.168.1.0/24 (demo)',
    demo: demoFlag
  });
  
  // Keep only last 5 scans
  if (scanHistory.length > 5) scanHistory = scanHistory.slice(0, 5);
  
  localStorage.setItem('hns_scan_history', JSON.stringify(scanHistory));
  displayScanHistory();
}

// Form validation initialization
function initFormValidation() {
  if (!dom.subnetInput) return;
  
  // Allow user to edit subnet but validate on scan
  dom.subnetInput.addEventListener('keypress', (e) => {
    // Allow numbers, dots, and slash
    const key = e.keyCode || e.which;
    if (key === 13) { // Enter key
      e.preventDefault();
      if (validateSubnet(dom.subnetInput.value)) {
        scanNetwork();
      } else {
        showError('Please enter a valid IPv4 CIDR subnet (e.g., 192.168.1.0/24)');
      }
    }
  });
  
  // Add real-time validation feedback
  dom.subnetInput.addEventListener('blur', () => {
    if (dom.subnetInput.value && !validateSubnet(dom.subnetInput.value)) {
      dom.subnetInput.style.borderColor = 'rgba(244, 63, 94, 0.3)';
    } else {
      dom.subnetInput.style.borderColor = '';
    }
  });
  
  // Focus effect
  dom.subnetInput.addEventListener('focus', () => {
    dom.subnetInput.style.borderColor = 'var(--accent)';
  });
}

// Keyboard accessibility
document.addEventListener('keydown', (e) => {
  // Allow Esc to stop scanning
  if (e.key === 'Escape') {
    if (dom.stopBtn && dom.stopBtn.style.display !== 'none') {
      dom.scanBtn.disabled = false;
      dom.stopBtn.style.display = 'none';
      dom.scanBtn.style.display = 'inline-block';
    }
  }
});
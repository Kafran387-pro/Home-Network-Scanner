// Home Network Scanner - Static Website JavaScript
// All functionality runs client-side in browser
// Real network scanning from browser is restricted - see demo mode notice

// Demo data - sample devices to demonstrate scanner capabilities
const demoDevices = [
  {
    ip: '192.168.1.1',
    mac: '00:11:22:33:44:55',
    hostname: 'router',
    vendor: 'TP-Link Technologies Co.',
    openPorts: [80, 443],
    risk: 'low',
    riskLevel: 'Low',
    ttl: 64
  },
  {
    ip: '192.168.1.10',
    mac: 'AA:BB:CC:DD:EE:FF',
    hostname: 'laptop',
    vendor: 'Dell Inc.',
    openPorts: [22, 135, 445],
    risk: 'medium',
    riskLevel: 'Medium',
    ttl: 128
  },
  {
    ip: '192.168.1.25',
    mac: '11:22:33:44:55:66',
    hostname: 'printer',
    vendor: 'HP Inc.',
    openPorts: [9100],
    risk: 'medium',
    riskLevel: 'Medium',
    ttl: 64
  },
  {
    ip: '192.168.1.50',
    mac: '00:A0:C9:14:C8:29',
    hostname: 'iot-speaker',
    vendor: 'Amazon.com',
    openPorts: [5555, 1883],
    risk: 'high',
    riskLevel: 'High'
  }
];

// State management
let scanned = false;
let currentScanId = null;

// DOM Elements
const scanBtn = document.getElementById('scanBtn');
const stopBtn = document.getElementById('stopBtn');
const subnetInput = document.getElementById('subnetInput');
const deviceBody = document.getElementById('deviceBody');
const noDevices = document.getElementById('noDevices');
const devicesTable = document.getElementById('devicesTable');
const riskStats = document.getElementById('riskStats');
const highCount = document.getElementById('highCount');
const mediumCount = document.getElementById('mediumCount');
const lowCount = document.getElementById('lowCount');
exportBtn = document.getElementById('exportBtn');

// Initialize the website
document.addEventListener('DOMContentLoaded', () => {
  // Set default subnet (will be readonly)
  subnetInput.value = '192.168.1.0/24';
  
  // Initialize risk stats
  updateRiskStats(0, 0, 0);
  
  // Check for any stored scan history
  loadScanHistory();
});

// Scan network (demo mode)
function scanNetwork() {
  // Show scanning state
  scanBtn.disabled = true;
  stopBtn.style.display = 'inline-block';
  scanBtn.style.display = 'none';
  deviceBody.innerHTML = '';
  noDevices.style.display = 'none';
  devicesTable.style.display = 'table';
  riskStats.style.display = 'grid';
  exportBtn.disabled = true;
  
  // Simulate scan delay
  setTimeout(() => {
    performDemoScan();
    
    // Reset button state
    scanBtn.disabled = false;
    stopBtn.style.display = 'none';
    scanBtn.style.display = 'inline-block';
  }, 1500);
}

// Perform the demo scan
function performDemoScan() {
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
      openPorts: ports
    });
  });
  
  // If no devices selected, show none
  if (devices.length === 0) {
    showNoDevices();
    return;
  }
  
  // Render devices
  deviceBody.innerHTML = '';
  devices.forEach(device => {
    const row = document.createElement('tr');
    
    // Determine risk class
    let riskClass = 'low';
    if (device.riskLevel === 'High') riskClass = 'high';
    else if (device.riskLevel === 'Medium') riskClass = 'medium';
    
    const openPortsHtml = device.openPorts.map(port => `<span class="port-chip">${port}/tcp</span>`).join(' ');
    
    row.innerHTML = `
      <td class="ip">${device.ip}</td>
      <td>${device.mac}</td>
      <td>${device.hostname}</td>
      <td>${device.vendor}</td>
      <td><span class="risk ${riskClass}">${riskClass}</span></td>
      <td>${openPortsHtml}</td>
    `;
    
    deviceBody.appendChild(row);
  });
  
  // Update stats
  const high = devices.filter(d => d.riskLevel === 'High').length;
  const medium = devices.filter(d => d.riskLevel === 'Medium').length;
  const low = devices.filter(d => d.riskLevel === 'Low').length;
  updateRiskStats(high, medium, low);
  
  scanned = true;
  exportBtn.disabled = false;
  
  // Store scan in history
  addToHistory(devices.length, high + medium + low);
}

// Update risk statistics display
function updateRiskStats(high, medium, low) {
  highCount.textContent = high;
  mediumCount.textContent = medium;
  lowCount.textContent = low;
  
  // Update legend visibility
  const total = high + medium + low;
  if (total > 0) {
    riskStats.style.display = 'grid';
  } else {
    riskStats.style.display = 'none';
  }
}

// Show no devices message
function showNoDevices() {
  deviceBody.innerHTML = '';
  noDevices.style.display = 'block';
  devicesTable.style.display = 'none';
  riskStats.style.display = 'none';
  exportBtn.disabled = true;
  scanned = false;
}

// Export CSV
function exportCSV() {
  if (!scanned) return;
  
  // Get all device rows
  const rows = deviceBody.querySelectorAll('tr');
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
  
  // Trigger download
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'home-network-scan-' + new Date().toISOString().split('T')[0] + '.csv';
  a.click();
  URL.revokeObjectURL(url);
}

// Load scan history from localStorage
function loadScanHistory() {
  const history = JSON.parse(localStorage.getItem('hns_scan_history') || '[]');
  if (history.length > 0) {
    // Could display recent scans here
    console.log('Scan history loaded:', history.length, 'scans');
  }
}

// Add scan to history
function addToHistory(deviceCount, totalRisk) {
  let history = JSON.parse(localStorage.getItem('hns_scan_history') || '[]');
  history.unshift({
    date: new Date().toLocaleDateString(),
    devices: deviceCount,
    risky: currentScanId || 0
  });
  // Keep only last 5 scans
  if (history.length > 5) history = history.slice(0, 5);
  localStorage.setItem('hns_scan_history', JSON.stringify(history));
}

// Event listeners
scanBtn.addEventListener('click', scanNetwork);
stopBtn.addEventListener('click', () => {
  scanBtn.disabled = false;
  stopBtn.style.display = 'none';
  scanBtn.style.display = 'inline-block';
});
exportBtn.addEventListener('click', exportCSV);

// Make subnet input readonly but interactive
subnetInput.readOnly = true;
subnetInput.style.cursor = 'text';

// Initial state check
updateRiskStats(0, 0, 0);
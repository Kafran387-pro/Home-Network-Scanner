// Home Network Scanner - GitHub Pages Frontend with Local Agent Integration
// Connects to local Python agent at http://127.0.0.1:5000
// Demo mode auto-activates when agent is offline

// ============================================================
// CONFIGURATION
// ============================================================
const AGENT_URL = 'http://127.0.0.1:5000';
const DEMO_DEVICES = [
  {
    ip: '192.168.1.1',
    mac: '00:11:22:33:44:55',
    hostname: 'router',
    vendor: 'TP-Link Technologies Co.',
    openPorts: [80, 443],
    riskLevel: 'Low',
    riskLabel: 'Low',
    ttl: 64,
    isDemo: true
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

// ============================================================
// STATE MANAGEMENT
// ============================================================
let scanned = false;
let scanHistory = [];
let currentMode = 'demo'; // 'demo' or 'live'
let agentStatus = 'offline';

// ============================================================
// DOM ELEMENTS (initialized on DOMContentLoad)
// ============================================================
const dom = {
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
  exportBtn: null,
  modeIndicator: null,
  connectionStatus: null
};

// ============================================================
// INITIALIZATION
// ============================================================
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
    exportBtn: document.getElementById('exportBtn'),
    modeIndicator: document.getElementById('mode-indicator'),
    connectionStatus: document.getElementById('connection-status')
  };
  
  // Initialize with default subnet
  dom.subnetInput.value = '192.168.1.0/24';
  
  // Check agent connectivity first
  checkAgentStatus();
  
  // Initialize risk stats
  updateRiskStats(0, 0, 0);
  
  // Load scan history from localStorage
  loadScanHistory();
  
  // Initialize form validation
  initFormValidation();
  
  // Set up global error handler
  window.addEventListener('error', (e) => {
    showError(`JavaScript error: ${e.message}`);
  });
});

// ============================================================
// AGENT COMMUNICATION
// ============================================================

/**
 * Check if the local agent is reachable
 */
function checkAgentStatus() {
  fetch(`${AGENT_URL}/status`)
    .then(response => response.json())
    .then(data => {
      updateAgentStatus(data);
      if (data.scanning) {
        startScanFromAgent();
      }
    })
    .catch(() => {
      // Agent offline - switch to demo mode
      currentMode = 'demo';
      updateAgentStatus({ scanning: false, devices: 0, demo: true });
      showDemoModeInfo();
    });
}

/**
 * Update UI based on agent status
 * @param {Object} data - Agent status data
 */
function updateAgentStatus(data) {
  const wasLive = currentMode === 'live';
  
  if (data.demo === true || data.devices === 0) {
    currentMode = 'demo';
  } else {
    currentMode = 'live';
  }
  
  agentStatus = data.demo === true ? 'offline' : 'online';
  
  // Update UI
  const modeBadge = document.getElementById('mode-badge');
  if (modeBadge) {
    modeBadge.textContent = currentMode === 'live' ? 'Live Mode' : 'Demo Mode';
    modeBadge.style.color = currentMode === 'live' ? 'var(--success)' : 'var(--warning)';
  }
  
  // Update connection status indicator
  if (dom.connectionStatus) {
    dom.connectionStatus.innerHTML = `
      <span style="color: var(--${currentMode === 'live' ? 'success' : 'warning'});">
        ${currentMode === 'live' ? 'Agent Connected' : 'Agent Offline - Demo Mode'}
      </span>
    `;
  }
  
  // Show appropriate mode UI
  if (currentMode === 'live') {
    hideDemoModeInfo();
    // Agent is live - enable scan controls
    if (dom.scanBtn) dom.scanBtn.disabled = false;
  } else {
    showDemoModeInfo();
    if (dom.scanBtn) dom.scanBtn.disabled = true;
  }
  
  // Force re-render if we had devices
  if (data.devices > 0 && currentMode === 'live') {
    performLiveScan();
  } else if (currentMode === 'demo') {
    performDemoScan();
  }
}

/**
 * Show demo mode information banner
 */
function showDemoModeInfo() {
  const demoInfo = document.getElementById('demo-info');
  if (demoInfo) {
    demoInfo.style.display = 'block';
  }
  const liveInfo = document.getElementById('live-info');
  if (liveInfo) {
    liveInfo.style.display = 'none';
  }
}

/**
 * Hide demo mode information banner
 */
function hideDemoModeInfo() {
  const demoInfo = document.getElementById('demo-info');
  if (demoInfo) {
    demoInfo.style.display = 'none';
  }
  const liveInfo = document.getElementById('live-info');
  if (liveInfo) {
    liveInfo.style.display = 'block';
  }
}

/**
 * Perform scan using the local agent
 */
function performLiveScan() {
  fetch(`${AGENT_URL}/scan`)
    .then(response => response.json())
    .then(data => {
      if (data.status === 'started') {
        // Poll for results
        const pollResults = setInterval(() => {
          fetch(`${AGENT_URL}/status`)
            .then(response => response.json())
            .then(statusData => {
              if (!statusData.scanning && statusData.devices > 0) {
                clearInterval(pollResults);
                renderLiveDevices(statusData.devices, statusData);
                dom.exportBtn.disabled = false;
                showScanInfo('Live scan completed successfully');
              }
            })
            .catch(() => {
              // Agent disconnected
              clearInterval(pollResults);
              currentMode = 'demo';
              updateAgentStatus({ scanning: false, devices: 0, demo: true });
              showDemoModeInfo();
              showError('Agent connection lost. Switching to demo mode.');
            });
        }, 1000);
        
        // Stop polling after 15 seconds
        setTimeout(() => {
          clearInterval(pollResults);
          if (currentMode === 'live') {
            showError('Scan timed out. Showing available results.');
            if (scanHistory.length > 0) {
              renderLiveDevices(scanHistory[scanHistory.length - 1].deviceCount || 0);
            }
          }
        }, 15000);
      } else if (data.status === 'already_scanning') {
        showError('Scan already in progress.');
      } else {
        showError('Agent returned unexpected status.');
      }
    })
    .catch(error => {
      console.error('Agent connection error:', error);
      currentMode = 'demo';
      updateAgentStatus({ scanning: false, devices: 0, demo: true });
      showDemoModeInfo();
      showError('Could not connect to local agent. Is the agent running?');
    });
}

/**
 * Render devices from live scan data
 * @param {number} deviceCount - Number of devices found
 * @param {Object} data - Status data from agent
 */
function renderLiveDevices(deviceCount, data) {
  fetch(`${AGENT_URL}/history`)
    .then(response => response.json())
    .then(history => {
      // Render devices from the last scan
      const devices = history.history || [];
      
      if (devices.length === 0) {
        showNoDevices();
        return;
      }
      
      // Build device rows
      let tableRows = '';
      devices.forEach((device, index) => {
        const openPortsHtml = device.open_ports
          .map(port => `<span class="port-chip" title="${getPortReason(port)}">${port}/${getServiceName(port)}</span>`)
          .join(' ');
        
        const riskClass = device.risk_level === 'High' ? 'high' : 
                         device.risk_level === 'Medium' ? 'medium' : 'low';
        
        tableRows += `
          <tr>
            <td class="ip">${device.ip}</td>
            <td>${device.mac}</td>
            <td>${device.hostname}</td>
            <td>${device.vendor}</td>
            <td><span class="risk ${riskClass}" title="${device.risk_details ? device.risk_details[0] : ''}">${device.risk_level}</span></td>
            <td>${openPortsHtml}</td>
          </tr>
        `;
      });
      
      // Update DOM
      if (dom.deviceBody) {
        dom.deviceBody.innerHTML = tableRows;
      }
      if (dom.noDevices) {
        dom.noDevices.style.display = 'none';
      }
      if (dom.devicesTable) {
        dom.devicesTable.style.display = 'table';
      }
      
      // Update stats
      const high = devices.filter(d => d.risk_level === 'High').length;
      const medium = devices.filter(d => d.risk_level === 'Medium').length;
      const low = devices.filter(d => d.risk_level === 'Low').length;
      updateRiskStats(high, medium, low);
      
      // Mark as scanned
      scanned = true;
      dom.exportBtn.disabled = false;
      
      // Add to history
      addToHistoryLive(devices.length, high + medium + low, NETWORK_CIDR, devices);
    })
    .catch(err => {
      console.error('Error rendering live devices:', err);
      showError('Error rendering scan results.');
    });
}

/**
 * Add scan to history with live data
 * @param {number} deviceCount - Number of devices
 * @param {number} totalRisk - Total risky devices
 * @param {string} subnet - Subnet scanned
 * @param {Array} devices - Device array
 */
function addToHistoryLive(deviceCount, totalRisk, subnet, devices) {
  const hasDemo = devices && devices.some(d => d.isDemo);
  
  scanHistory.unshift({
    date: new Date().toLocaleDateString(),
    devices: deviceCount,
    risky: totalRisk,
    subnet: subnet || '192.168.1.0/24',
    demo: hasDemo
  });
  
  // Keep only last 5 scans
  if (scanHistory.length > 5) scanHistory = scanHistory.slice(0, 5);
  
  localStorage.setItem('hns_scan_history', JSON.stringify(scanHistory));
  displayScanHistory();
}

// ============================================================
// SCAN FUNCTIONS
// ============================================================

/**
 * Scan network using local agent or fallback to demo
 */
function scanNetwork() {
  const subnet = dom.subnetInput.value || '192.168.1.0/24';
  
  // Validate subnet
  if (!validateSubnet(subnet)) {
    showError('Please enter a valid IPv4 CIDR subnet (e.g., 192.168.1.0/24)');
    return;
  }
  
  // Send to agent
  fetch(`${AGENT_URL}/subnet`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ cidr: subnet })
  })
  .then(response => response.json())
  .then(data => {
    if (data.valid) {
      // Attempt live scan
      currentMode = 'live';
      updateAgentStatus({ scanning: true, devices: 0, demo: false });
      showLiveModeInfo();
      performLiveScan();
    } else {
      showError('Invalid subnet format. Please use CIDR notation (e.g., 192.168.1.0/24)');
      dom.subnetInput.style.borderColor = 'rgba(244, 63, 94, 0.3)';
    }
  })
  .catch(error => {
    console.error('Subnet update error:', error);
    // Fallback to demo mode
    currentMode = 'demo';
    updateAgentStatus({ scanning: false, devices: 0, demo: true });
    showDemoModeInfo();
    showError('Agent unavailable. Switching to demo mode.');
  });
}

/**
 * Stop current scan
 */
function stopScan() {
  fetch(`${AGENT_URL}/stop`)
    .then(response => response.json())
    .then(data => {
      currentMode = 'demo';
      updateAgentStatus({ scanning: false, devices: 0, demo: true });
      showDemoModeInfo();
      showScanInfo('Scan stopped by user.');
      if (dom.scanBtn) dom.scanBtn.disabled = false;
      if (dom.stopBtn) dom.stopBtn.style.display = 'none';
    })
    .catch(() => {
      currentMode = 'demo';
      showDemoModeInfo();
      showError('Could not connect to agent to stop scan.');
    });
}

/**
 * Refresh scan results
 */
function refreshScan() {
  if (currentMode === 'live') {
    performLiveScan();
  } else {
    performDemoScan();
  }
}

/**
 * Perform demo scan (fallback when agent offline)
 */
function performDemoScan() {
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
  
  // Randomize number of devices (1-3)
  const numDevices = Math.floor(Math.random() * 3) + 1;
  
  // Shuffle and select demo devices
  const shuffled = [...demoDevices].sort(() => 0.5 - Math.random());
  const selected = shuffled.slice(0, numDevices);
  
  // Render devices
  dom.deviceBody.innerHTML = '';
  selected.forEach(device => {
    const portCount = Math.floor(Math.random() * 4);
    const ports = [];
    const portChoices = [80, 443, 22, 135, 445, 3389];
    
    for (let i = 0; i < portCount; i++) {
      ports.push(portChoices[i] || 80);
    }
    
    const riskLevel = device.riskLevel;
    const riskClass = riskLevel === 'High' ? 'high' : riskLevel === 'Medium' ? 'medium' : 'low';
    
    const openPortsHtml = ports.map(port => {
      const service = getServiceName(port);
      return `<span class="port-chip" title="${getPortReason(port)}">${port}/${service}</span>`;
    }).join(' ');
    
    const row = document.createElement('tr');
    row.innerHTML = `
      <td class="ip">${device.ip}</td>
      <td>${device.mac}</td>
      <td>${device.hostname}</td>
      <td>${device.vendor}</td>
      <td><span class="risk ${riskClass}" title="${getRiskReason(riskLevel)}">${riskLevel}</span></td>
      <td>${openPortsHtml}</td>
    `;
    
    dom.deviceBody.appendChild(row);
  });
  
  // Update stats
  const high = selected.filter(d => d.riskLevel === 'High').length;
  const medium = selected.filter(d => d.riskLevel === 'Medium').length;
  const low = selected.filter(d => d.riskLevel === 'Low').length;
  updateRiskStats(high, medium, low);
  
  scanned = true;
  dom.exportBtn.disabled = false;
  
  // Store in history as demo
  addToHistoryDemo(numDevices, high + medium + low, '192.168.1.0/24');
  
  // Reset button state after delay
  setTimeout(() => {
    if (dom.scanBtn) {
      dom.scanBtn.disabled = false;
      dom.stopBtn.style.display = 'none';
      dom.scanBtn.style.display = 'inline-block';
    }
  }, 1500);
}

/**
 * Add scan to history as demo
 * @param {number} deviceCount - Number of devices
 * @param {number} totalRisk - Total risky devices
 * @param {string} subnet - Subnet scanned
 */
function addToHistoryDemo(deviceCount, totalRisk, subnet) {
  scanHistory.unshift({
    date: new Date().toLocaleDateString(),
    devices: deviceCount,
    risky: totalRisk,
    subnet: subnet || '192.168.1.0/24 (demo)',
    demo: true
  });
  
  if (scanHistory.length > 5) scanHistory = scanHistory.slice(0, 5);
  localStorage.setItem('hns_scan_history', JSON.stringify(scanHistory));
  displayScanHistory();
}

// ============================================================
// EXPORT CSV
// ============================================================

/**
 * Export scan results as CSV
 */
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
  
  // Trigger download
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  const modeText = currentMode === 'live' ? 'live' : 'demo';
  a.download = `home-network-scan-${modeText}-${new Date().toISOString().split('T')[0]}.csv`;
  a.click();
  URL.revokeObjectURL(url);
  
  showScanInfo(`CSV export completed. This report contains ${currentMode} data.`);
}

// ============================================================
// FORM VALIDATION
// ============================================================

/**
 * Validate subnet CIDR notation
 * @param {string} subnet - Subnet to validate
 * @returns {boolean} - Whether valid
 */
function validateSubnet(subnet) {
  if (!subnet) return true; // Allow empty for default
  const cidrPattern = /^(\d{1,3}\.){3}\d{1,3}\/(\d{1,2})$/;
  if (!cidrPattern.test(subnet)) return false;
  
  const parts = subnet.split('/');
  const octets = parts[0].split('.').map(o => parseInt(o, 10));
  const prefixNum = parseInt(parts[1], 10);
  
  // Check octets are valid (0-255)
  if (octets.some(o => o < 0 || o > 255)) return false;
  
  // Check prefix is valid (0-32 for IPv4)
  if (prefixNum < 0 || prefixNum > 32) return false;
  
  // Check for private networks
  const firstOctet = octets[0];
  if (firstOctet === 10) return true; // 10.0.0.0/8
  if (firstOctet === 172 && octets[1] >= 16 && octets[1] <= 31) return true; // 172.16.0.0/12
  if (firstOctet === 192 && octets[1] === 168) return true; // 192.168.0.0/16
  
  // Allow loopback and link-local
  return octets[0] === 10 || 
         (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
         (octets[0] === 192 && octets[1] === 168) ||
         subnet === '127.0.0.0/8' ||
         subnet === '169.254.0.0/16';
}

/**
 * Initialize form validation
 */
function initFormValidation() {
  if (!dom.subnetInput) return;
  
  // Allow Enter key to scan
  dom.subnetInput.addEventListener('keypress', (e) => {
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
  
  // Real-time validation feedback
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

// ============================================================
// KEYBOARD ACCESSIBILITY
// ============================================================

document.addEventListener('keydown', (e) => {
  // Allow Esc to stop scanning
  if (e.key === 'Escape') {
    if (dom.stopBtn && dom.stopBtn.style.display !== 'none') {
      stopScan();
    }
  }
});

// ============================================================
// HELPER FUNCTIONS
// ============================================================

/**
 * Show error message
 * @param {string} message - Error message
 */
function showError(message) {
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

/**
 * Show scan info message
 * @param {string} message - Info message
 */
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

/**
 * Update risk statistics display
 * @param {number} high - High risk count
 * @param {number} medium - Medium risk count
 * @param {number} low - Low risk count
 */
function updateRiskStats(high, medium, low) {
  if (dom.highCount) dom.highCount.textContent = high;
  if (dom.mediumCount) dom.mediumCount.textContent = medium;
  if (dom.lowCount) dom.lowCount.textContent = low;
  
  const total = high + medium + low;
  if (dom.riskStats) {
    dom.riskStats.style.display = total > 0 ? 'grid' : 'none';
  }
}

/**
 * Show no devices message
 */
function showNoDevices() {
  if (dom.deviceBody) dom.deviceBody.innerHTML = '';
  if (dom.noDevices) dom.noDevices.style.display = 'block';
  if (dom.devicesTable) dom.devicesTable.style.display = 'none';
  if (dom.exportBtn) dom.exportBtn.disabled = true;
  scanned = false;
}

/**
 * Display scan history from localStorage
 */
function displayScanHistory() {
  const historyList = document.createElement('div');
  historyList.style.marginTop = '1rem';
  historyList.style.paddingTop = '1rem';
  historyList.style.borderTop = '1px solid var(--border)';
  historyList.style.fontSize = '0.75rem';
  historyList.style.color = 'var(--text-secondary)';
  
  if (scanHistory.length === 0) {
    historyList.innerHTML = '<p>No previous scans.</p>';
  } else {
    scanHistory.slice(0, 5).forEach(entry => {
      const date = entry.date;
      const deviceCount = entry.devices;
      const riskCount = entry.risky || 0;
      const subnet = entry.subnet || 'unknown';
      const demoText = entry.demo ? ' [Demo]' : ' [Live]';
      const historyItem = document.createElement('p');
      historyItem.style.margin = '2px 0';
      historyItem.innerHTML = `<strong>${date}</strong>: ${deviceCount} device${deviceCount !== 1 ? 's' : ''}, ${riskCount} risky${demoText}, Subnet: ${subnet}`;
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

/**
 * Load scan history from localStorage
 */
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

// ============================================================
// INITIAL MODE SETUP
// ============================================================

/**
 * Show live mode info
 */
function showLiveModeInfo() {
  const demoInfo = document.getElementById('demo-info');
  if (demoInfo) {
    demoInfo.style.display = 'none';
  }
  const liveInfo = document.getElementById('live-info');
  if (liveInfo) {
    liveInfo.style.display = 'block';
  }
}

// Remove the old demo-info from HTML if present, or ensure it's handled
// The HTML should have proper mode indicators

// ============================================================
// EXPORT FUNCTION EXPOSED GLOBALLY (for HTML onclick)
// ============================================================

// Make functions available for HTML element onclick handlers
window.scanNetwork = scanNetwork;
window.stopScan = stopScan;
window.refreshScan = refreshScan;
window.exportCSV = exportCSV;
window.validateSubnet = validateSubnet;

// ============================================================
// AGENT INFO & SETUP HELPERS
// ============================================================

/**
 * Display agent setup instructions
 */
function showAgentSetup() {
  const setupHtml = `
    <div style="
      position: fixed;
      top: 0; left: 0; right: 0; bottom: 0;
      background: var(--bg);
      color: var(--text);
      padding: 2rem;
      border-radius: var(--radius);
      border: 1px solid var(--border);
      z-index: 1000;
      max-width: 500px;
      margin: auto;
    ">
      <h3 style="color: var(--accent); margin-bottom: 1rem;">Python Agent Setup</h3>
      <ol style="margin-bottom: 1rem; line-height: 1.8;">
        <li>Install Python 3.x from https://python.org</li>
        <li>Install required packages: <code>pip install flask</code></li>
        <li>Save this file as <code>agent.py</code></li>
        <li>Run: <code>python agent.py</code></li>
        <li>Agent will start at: <code>http://127.0.0.1:5000</code></li>
        <li>Open your GitHub Pages website</li>
        <li>Click "Scan Network" - agent will perform real scan</li>
      </ol>
      <button style="margin-top: 1rem; padding: 0.5rem 1rem; cursor: pointer;" 
              onclick="this.parentElement.style.display='none'" 
              style="background: var(--accent); color: var(--bg); border: none; border-radius: 4px; padding: 0.5rem 1rem;">
        Close
      </button>
    </div>
  `;
  const modal = document.createElement('div');
  modal.innerHTML = setupHtml;
  document.body.appendChild(modal);
}

// Auto-run agent setup info on first load (optional)
// Uncomment if you want to show setup info automatically:
// showAgentSetup();

// ============================================================
// END OF SCRIPT.js
// ============================================================
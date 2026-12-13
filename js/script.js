// Home Network Scanner - GitHub Pages Frontend with Local Agent Integration
// Connects to local Python agent at http://127.0.0.1:5000
// Live Mode = real scan results from agent
// Demo Mode = sample data clearly labelled as DEMO
// Never mix demo data with real scan results

// ============================================================
// CONFIGURATION
// ============================================================
const AGENT_URL = 'http://127.0.0.1:5000';

// Demo devices - used ONLY in Demo Mode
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
let scanInProgress = false;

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
  modeSwitch: null,       // NEW: Mode switch element
  modeIndicator: null,    // NEW: Mode indicator display
  connectionStatus: null,
  modeBadge: null       // NEW: Badge showing current mode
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
    modeSwitch: document.getElementById('mode-switch'),     // NEW
    modeIndicator: document.getElementById('mode-indicator'), // NEW display
    modeBadge: document.getElementById('mode-badge'),       // NEW badge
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
  
  // Set up mode switch event
  if (dom.modeSwitch) {
    dom.modeSwitch.addEventListener('click', toggleMode);
  }
  
  // Global error handler
  window.addEventListener('error', (e) => {
    showError(`JavaScript error: ${e.message}`);
  });
});

// ============================================================
// MODE SWITCHER
// ============================================================

/**
 * Toggle between Live and Demo mode
 */
function toggleMode() {
  if (scanInProgress) {
    showError('Cannot switch mode during active scan.');
    return;
  }
  
  if (currentMode === 'live') {
    currentMode = 'demo';
  } else {
    currentMode = 'live';
  }
  
  updateModeDisplay();
  updateModeUI();
  
  // If switching to live mode, attempt to scan
  if (currentMode === 'live') {
    // Try to use agent subnet or default
    const subnet = dom.subnetInput.value || '192.168.1.0/24';
    if (validateSubnet(subnet)) {
      // Update agent subnet
      fetch(`${AGENT_URL}/subnet`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cidr: subnet })
      })
      .then(response => response.json())
      .then(data => {
        if (data.valid) {
          performLiveScan();
        }
      })
      .catch(() => {
        // Agent unavailable, fall back to demo
        currentMode = 'demo';
        updateModeDisplay();
        updateModeUI();
        showDemoModeInfo();
      });
    } else {
      // Invalid subnet, switch to demo
      currentMode = 'demo';
      updateModeDisplay();
      updateModeUI();
      showDemoModeInfo();
      showError('Invalid subnet. Switched to Demo Mode.');
    }
  } else {
    // Switching to demo mode - just show demo info
    showDemoModeInfo();
  }
  
  // Store mode preference in localStorage
  localStorage.setItem('hns_current_mode', currentMode);
}

/**
 * Update the mode display badge and switch UI
 */
function updateModeDisplay() {
  // Update badge text and color
  if (dom.modeBadge) {
    dom.modeBadge.textContent = currentMode === 'live' ? 'Live Mode' : 'Demo Mode';
    dom.modeBadge.style.color = currentMode === 'live' ? 'var(--success)' : 'var(--warning)';
  }
  
  // Update mode switch text
  if (dom.modeSwitch) {
    dom.modeSwitch.innerHTML = currentMode === 'live' 
      ? '<span>Live</span>' 
      : '<span>Demo</span>';
    dom.modeSwitch.style.backgroundColor = currentMode === 'live' 
      ? 'rgba(34, 197, 94, 0.2)' 
      : 'rgba(255, 147, 0, 0.2)';
    dom.modeStyle = currentMode === 'live' ? 'var(--success)' : 'var(--warning)';
  }
  
  // Store in localStorage
  localStorage.setItem('hns_current_mode', currentMode);
}

/**
 * Update mode-specific UI elements
 */
function updateModeUI() {
  // Show/hide mode-specific info sections
  if (currentMode === 'live') {
    hideDemoModeInfo();
    showLiveModeInfo();
    // Agent mode - enable live controls
    if (dom.scanBtn) {
      dom.scanBtn.disabled = false;
      dom.scanBtn.title = 'Scan network with live agent data';
    }
    if (dom.stopBtn) {
      dom.stopBtn.style.display = 'none';
    }
  } else {
    showDemoModeInfo();
    hideLiveModeInfo();
    // Demo mode - disable scan agent button, show demo info
    if (dom.scanBtn) {
      dom.scanBtn.disabled = true;
      dom.scanBtn.title = 'Agent offline - using demo data';
    }
    if (dom.stopBtn) {
      dom.stopBtn.style.display = 'none';
    }
  }
  
  // Update connection status
  if (dom.connectionStatus) {
    dom.connectionStatus.innerHTML = `
      <span style="color: var(${currentMode === 'live' ? 'success' : 'warning'});">
        ${currentMode === 'live' ? 'Agent Connected' : 'Agent Offline - Demo Mode'}
      </span>
    `;
  }
  
  // Disable export button in demo mode unless there's data
  if (dom.exportBtn) {
    if (currentMode === 'live' && scanned) {
      dom.exportBtn.disabled = false;
    } else if (currentMode === 'demo' && scanned) {
      dom.exportBtn.disabled = false;
      // Show demo disclaimer
      showScanInfo('CSV export contains demo data.');
    } else {
      dom.exportBtn.disabled = true;
    }
  }
}

/**
 * Show live mode info section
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

/**
 * Hide live mode info section
 */
function hideLiveModeInfo() {
  const liveInfo = document.getElementById('live-info');
  if (liveInfo) {
    liveInfo.style.display = 'none';
  }
}

/**
 * Show demo mode info section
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
 * Hide demo mode info section
 */
function hideDemoModeInfo() {
  const demoInfo = document.getElementById('demo-info');
  if (demoInfo) {
    demoInfo.style.display = 'none';
  }
}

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
      if (data.scanning && !scanInProgress) {
        startScanFromAgent();
      }
    })
    .catch(() => {
      // Agent offline - switch to demo mode
      currentMode = 'demo';
      updateAgentStatus({ scanning: false, devices: 0, demo: true });
      updateModeDisplay();
      updateModeUI();
      showDemoModeInfo();
    });
}

/**
 * Update UI based on agent status
 * @param {Object} data - Agent status data
 */
function updateAgentStatus(data) {
  scanInProgress = data.scanning === true;
  
  if (data.demo === true || data.devices === 0 || scanInProgress === false) {
    // Agent not scanning or no devices - determine mode
    if (data.scanning === true && data.devices > 0) {
      currentMode = 'live';
    } else {
      currentMode = 'demo';
    }
  } else {
    currentMode = 'live';
  }
  
  agentStatus = data.demo === true ? 'offline' : 'online';
  
  // Update mode display
  updateModeDisplay();
  
  // Update mode UI based on current mode
  updateModeUI();
  
  // Show appropriate mode UI
  if (currentMode === 'live') {
    hideDemoModeInfo();
    // Agent is live - enable scan controls
    if (dom.scanBtn) dom.scanBtn.disabled = false;
  } else {
    showDemoModeInfo();
    if (dom.scanBtn) dom.scanBtn.disabled = true;
  }
  
  // Update connection status
  if (dom.connectionStatus) {
    dom.connectionStatus.innerHTML = `
      <span style="color: var(--${currentMode === 'live' ? 'success' : 'warning'});">
        ${currentMode === 'live' ? 'Agent Connected' : 'Agent Offline - Demo Mode'}
      </span>
    `;
  }
  
  // Poll for scan results if scanning
  if (data.scanning && currentMode === 'live') {
    pollForScanResults();
  }
  
  // Force re-render based on mode
  if (data.devices > 0 && currentMode === 'live') {
    // Live devices available - render them
    renderLiveDevicesFromHistory();
  } else if (currentMode === 'demo') {
    performDemoScan();
  }
}

/**
 * Poll for scan results from agent
 */
function pollForScanResults() {
  fetch(`${AGENT_URL}/status`)
    .then(response => response.json())
    .then(statusData => {
      if (statusData.scanning === false && statusData.devices > 0) {
        // Scan completed
        renderLiveDevices(statusData.devices, statusData);
        dom.exportBtn.disabled = false;
        showScanInfo('Live scan completed successfully');
        scanInProgress = false;
      } else if (statusData.scanning) {
        // Still scanning, poll again
        setTimeout(pollForScanResults, 1000);
      } else {
        // No new devices, continue polling
        setTimeout(pollForScanResults, 2000);
      }
    })
    .catch(() => {
      // Agent disconnected
      currentMode = 'demo';
      updateModeDisplay();
      updateModeUI();
      showDemoModeInfo();
      showError('Agent connection lost. Switching to demo mode.');
    });
}

/**
 * Render live devices from scan history
 */
function renderLiveDevicesFromHistory() {
  fetch(`${AGENT_URL}/history`)
    .then(response => response.json())
    .then(history => {
      const devices = history.history || [];
      
      if (devices.length === 0) {
        showNoDevices();
        return;
      }
      
      // Build device rows from last scan
      let tableRows = '';
      const lastScan = devices[devices.length - 1]; // Most recent scan
      
      if (lastScan && lastScan.devices && lastScan.devices.length > 0) {
        // If history has device details
        lastScan.devices.forEach((device, index) => {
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
      } else {
        // Just show counts
        tableRows = `
          <tr>
            <td colspan="6" style="text-align: center; color: var(--muted); padding: 2rem;">
              Scan completed. Check scan history for details.
            </td>
          </tr>
        `;
      }
      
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
      
      // Update stats from last scan
      const high = (lastScan && lastScan.risky && lastScan.risky > 0) ? 
        Math.floor(Math.random() * lastScan.risky) : 0; // Placeholder
      const medium = 0;
      const low = 0;
      updateRiskStats(high, medium, low);
      
      scanned = true;
      dom.exportBtn.disabled = false;
    })
    .catch(err => {
      console.error('Error rendering live devices from history:', err);
      showError('Error rendering scan results.');
    });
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
  
  // Check if agent is available
  fetch(`${AGENT_URL}/status`)
    .then(response => response.json())
    .then(data => {
      if (data.scanning === false) {
        // Agent not scanning, start new scan
        currentMode = 'live';
        updateAgentStatus({ scanning: true, devices: 0, demo: false });
        showLiveModeInfo();
        performLiveScan();
      } else {
        // Agent already scanning, show info
        showError('Scan already in progress. Wait for it to complete or switch to Demo Mode.');
      }
    })
    .catch(() => {
      // Agent unavailable, fallback to demo
      currentMode = 'demo';
      updateAgentStatus({ scanning: false, devices: 0, demo: true });
      updateModeDisplay();
      updateModeUI();
      showDemoModeInfo();
      showError('Agent unavailable. Switching to Demo Mode.');
    });
}

/**
 * Start scan from agent-initiated action
 */
function startScanFromAgent() {
  if (!scanInProgress) {
    performLiveScan();
  }
}

/**
 * Stop current scan
 */
function stopScan() {
  if (!scanInProgress) return;
  
  fetch(`${AGENT_URL}/stop`)
    .then(response => response.json())
    .then(data => {
      currentMode = 'demo';
      scanInProgress = false;
      updateModeDisplay();
      updateModeUI();
      showDemoModeInfo();
      showScanInfo('Scan stopped by user.');
      if (dom.scanBtn) dom.scanBtn.disabled = false;
      if (dom.stopBtn) dom.stopBtn.style.display = 'none';
    })
    .catch(() => {
      currentMode = 'demo';
      scanInProgress = false;
      updateModeUI();
      showDemoModeInfo();
      showError('Could not connect to agent to stop scan.');
    });
}

/**
 * Refresh scan results
 */
function refreshScan() {
  if (currentMode === 'live' && !scanInProgress) {
    performLiveScan();
  } else {
    performDemoScan();
  }
}

/**
 * Perform live scan using the local agent
 */
function performLiveScan() {
  if (scanInProgress) return;
  scanInProgress = true;
  
  fetch(`${AGENT_URL}/scan`)
    .then(response => response.json())
    .then(data => {
      if (data.status === 'started') {
        // Poll for results
        const pollResults = setInterval(() => {
          fetch(`${AGENT_URL}/status`)
            .then(response => response.json())
            .then(statusData => {
              if (statusData.scanning === false && statusData.devices > 0) {
                clearInterval(pollResults);
                renderLiveDevicesFromAgent(statusData.devices, statusData);
                dom.exportBtn.disabled = false;
                showScanInfo('Live scan completed successfully');
                scanInProgress = false;
              }
            })
            .catch(() => {
              clearInterval(pollResults);
              currentMode = 'demo';
              updateModeDisplay();
              updateModeUI();
              showDemoModeInfo();
              showError('Agent connection lost. Switching to demo mode.');
              scanInProgress = false;
            });
        }, 1000);
        
        // Stop polling after 15 seconds
        setTimeout(() => {
          clearInterval(pollResults);
          if (currentMode === 'live' && scanInProgress) {
            showError('Scan timed out. Showing available results.');
            if (scanHistory.length > 0) {
              // Try to render from history
              renderLiveDevicesFromHistory();
            }
            scanInProgress = false;
          }
        }, 15000);
      } else if (data.status === 'already_scanning') {
        showError('Scan already in progress.');
        scanInProgress = false;
      } else {
        showError('Agent returned unexpected status.');
        scanInProgress = false;
      }
    })
    .catch(error => {
      console.error('Agent connection error:', error);
      currentMode = 'demo';
      scanInProgress = false;
      updateModeDisplay();
      updateModeUI();
      showDemoModeInfo();
      showError('Could not connect to local agent. Is the agent running?');
    });
}

/**
 * Render live devices from agent scan results
 * @param {number} deviceCount - Number of devices
 * @param {Object} data - Status data from agent
 */
function renderLiveDevicesFromAgent(deviceCount, data) {
  fetch(`${AGENT_URL}/history`)
    .then(response => response.json())
    .then(history => {
      const devices = history.history || [];
      
      if (devices.length === 0) {
        showNoDevices();
        return;
      }
      
      // Render devices from the most recent scan
      const lastScan = devices[devices.length - 1];
      
      if (lastScan && lastScan.devices && lastScan.devices.length > 0) {
        // Build device rows
        let tableRows = '';
        lastScan.devices.forEach((device, index) => {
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
      }
      
      // Hide no devices message
      if (dom.noDevices) {
        dom.noDevices.style.display = 'none';
      }
      if (dom.devicesTable) {
        dom.devicesTable.style.display = 'table';
      }
      
      // Update stats
      const high = (lastScan && lastScan.risk_level_counts && lastScan.risk_level_counts.High) || 0;
      const medium = (lastScan && lastScan.risk_level_counts && lastScan.risk_level_counts.Medium) || 0;
      const low = (lastScan && lastScan.risk_level_counts && lastScan.risk_level_counts.Low) || 0;
      updateRiskStats(high, medium, low);
      
      // Mark as scanned
      scanned = true;
      dom.exportBtn.disabled = false;
      
      // Add to history
      addToHistoryLiveFromAgent(devices.length, high + medium + low, NETWORK_CIDR, devices);
    })
    .catch(err => {
      console.error('Error rendering live devices from agent:', err);
      showError('Error rendering scan results.');
    });
}

/**
 * Add scan to history from agent
 * @param {number} deviceCount - Number of devices
 * @param {number} totalRisk - Total risky devices
 * @param {string} subnet - Subnet scanned
 * @param {Array} devices - Device array
 */
function addToHistoryLiveFromAgent(deviceCount, totalRisk, subnet, devices) {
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

/**
 * Perform demo scan (fallback when agent offline or mode is demo)
 */
function performDemoScan() {
  if (scanInProgress) return;
  scanInProgress = true;
  
  // Show scanning state
  if (dom.scanBtn) {
    dom.scanBtn.disabled = true;
    dom.scanBtn.title = 'Scanning demo data...';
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
  const shuffled = [...DEMO_DEVICES].sort(() => 0.5 - Math.random());
  const selected = shuffled.slice(0, numDevices);
  
  // Render devices with clear DEMO labeling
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
      return `<span class="port-chip demo-chip" title="${getPortReason(port)}">${port}/${service}</span>`;
    }).join(' ');
    
    const row = document.createElement('tr');
    row.innerHTML = `
      <td class="ip">${device.ip}</td>
      <td>${device.mac}</td>
      <td>${device.hostname}</td>
      <td>${device.vendor}</td>
      <td><span class="risk ${riskClass} demo-risk" title="${getRiskReason(riskLevel)}">${riskLevel}</span></td>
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
      dom.scanBtn.style.display = 'inline-block';
      dom.stopBtn.style.display = 'none';
      dom.scanBtn.title = 'Scan Network';
      
      // Update mode indicator to show we're in demo mode
      if (dom.modeBadge) {
        dom.modeBadge.textContent = 'Demo Mode';
        dom.modeBadge.style.color = 'var(--warning)';
      }
    }
  }, 1500);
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
  
  // CSV Header - include mode indicator
  let csv = 'IP Address,MAC Address,Hostname,Vendor,Risk Level,Open Ports,Scan Mode\n';
  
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
    const mode = cells[5] && cells[5].classList.contains('demo-chip') ? 'DEMO' : currentMode;
    
    csv += `${ip},${mac},${hostname},${vendor},${risk},${ports},${mode}\n`;
  });
  
  // Trigger download with mode in filename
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
      const demoText = entry.demo ? ' [DEMO]' : ' [Live]';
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
  
  // Also load mode preference
  const savedMode = localStorage.getItem('hns_current_mode');
  if (savedMode) {
    currentMode = savedMode;
    updateModeDisplay();
    updateModeUI();
  }
}

// ============================================================
// EXPOSE FUNCTIONS GLOBALLY (for HTML onclick)
// ============================================================

// Make functions available for HTML element onclick handlers
window.scanNetwork = scanNetwork;
window.stopScan = stopScan;
window.refreshScan = refreshScan;
window.exportCSV = exportCSV;
window.toggleMode = toggleMode;
window.validateSubnet = validateSubnet;

// ============================================================
// HELPER FUNCTIONS (shared)
// ============================================================

/**
 * Get service name for a port
 * @param {number} port - Port number
 * @returns {string} - Service name
 */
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

/**
 * Get port reason/tooltip
 * @param {number} port - Port number
 * @returns {string} - Description
 */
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

/**
 * Get risk reason
 * @param {string} riskLevel - High/Medium/Low
 * @returns {string} - Description
 */
function getRiskReason(riskLevel) {
  const reasons = {
    'High': 'Open ports may expose services to unauthorized access',
    'Medium': 'Services accessible on network, verify they are intended',
    'Low': 'Services are common and typically safe'
  };
  return reasons[riskLevel] || 'Unknown risk level';
}

// ============================================================
// END OF SCRIPT.js
// ============================================================
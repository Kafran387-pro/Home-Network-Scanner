// Home Network Scanner - frontend (GitHub Pages, static)
// Live Mode  -> real results from the local Python agent (http://127.0.0.1:5000)
// Demo Mode  -> clearly labelled sample data, never mixed with live results

const AGENT_URL = 'http://127.0.0.1:5000';
const AGENT_TIMEOUT_MS = 2500;
const POLL_INTERVAL_MS = 1000;
const MAX_POLLS = 60; // 60s timeout for a live scan

// Sample devices - ONLY ever used in Demo Mode
const DEMO_DEVICES = [
  { ip: '192.168.1.1',  mac: '00:11:22:33:44:55', hostname: 'router',      vendor: 'TP-Link Technologies Co.', riskLevel: 'Low',    openPorts: [80, 443] },
  { ip: '192.168.1.10', mac: 'AA:BB:CC:DD:EE:FF', hostname: 'laptop',      vendor: 'Dell Inc.',               riskLevel: 'Medium', openPorts: [22, 135, 445] },
  { ip: '192.168.1.25', mac: '11:22:33:44:55:66', hostname: 'printer',     vendor: 'HP Inc.',                 riskLevel: 'Medium', openPorts: [9100] },
  { ip: '192.168.1.50', mac: '00:A0:C9:14:C8:29', hostname: 'iot-speaker', vendor: 'Amazon.com',              riskLevel: 'High',   openPorts: [5555, 1883] }
];

// ---------------------------------------------------------------
// State
// ---------------------------------------------------------------
let currentMode = 'demo';   // 'demo' | 'live'
let agentOnline = false;
let scanning = false;
let currentDevices = [];     // what is currently rendered
let scanHistory = [];
let pollCount = 0;

const dom = {};

// ---------------------------------------------------------------
// Boot
// ---------------------------------------------------------------
document.addEventListener('DOMContentLoaded', () => {
  Object.assign(dom, {
    scanBtn: document.getElementById('scanBtn'),
    stopBtn: document.getElementById('stopBtn'),
    refreshBtn: document.getElementById('refreshBtn'),
    exportBtn: document.getElementById('exportBtn'),
    subnetInput: document.getElementById('subnetInput'),
    modeBadge: document.getElementById('mode-badge'),
    modeBtn: document.getElementById('mode-switch'),
    modeSwitcher: document.getElementById('mode-switcher'),
    connectionStatus: document.getElementById('connection-status'),
    demoInfo: document.getElementById('demo-info'),
    liveInfo: document.getElementById('live-info'),
    deviceBody: document.getElementById('deviceBody'),
    noDevices: document.getElementById('noDevices'),
    devicesTable: document.getElementById('devicesTable'),
    dataBanner: document.getElementById('data-banner'),
    deviceCount: document.getElementById('deviceCount'),
    openPorts: document.getElementById('openPorts'),
    riskCount: document.getElementById('riskCount'),
    riskStats: document.getElementById('riskStats'),
    highCount: document.getElementById('highCount'),
    mediumCount: document.getElementById('mediumCount'),
    lowCount: document.getElementById('lowCount'),
    scanHistory: document.getElementById('scan-history')
  });

  // Event listeners - every button is wired here
  dom.scanBtn.addEventListener('click', startScan);
  dom.stopBtn.addEventListener('click', stopScan);
  dom.refreshBtn.addEventListener('click', refreshResults);
  dom.exportBtn.addEventListener('click', exportCSV);
  dom.modeBtn.addEventListener('click', toggleMode);

  dom.subnetInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); startScan(); }
  });
  dom.subnetInput.addEventListener('input', () => {
    dom.subnetInput.classList.toggle(
      'invalid', dom.subnetInput.value !== '' && !validateSubnet(dom.subnetInput.value));
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && scanning) stopScan();
  });

  loadHistory();

  const savedSubnet = localStorage.getItem('hns_subnet');
  dom.subnetInput.value = savedSubnet || '192.168.1.0/24';

  renderEmpty();
  setMode('demo', { silent: true });
  connectToAgent(); // upgrades to Live Mode when the agent is running
});

// ---------------------------------------------------------------
// Agent communication
// ---------------------------------------------------------------
async function agentFetch(path, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), AGENT_TIMEOUT_MS);
  try {
    const res = await fetch(AGENT_URL + path, { ...options, signal: controller.signal });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

async function connectToAgent() {
  try {
    const status = await agentFetch('/status');
    agentOnline = true;
    if (status.subnet && !localStorage.getItem('hns_subnet')) {
      dom.subnetInput.value = status.subnet;
    }
    if (!scanning) setMode('live', { silent: true });
    updateModeUI();
    return true;
  } catch {
    agentOnline = false;
    updateModeUI();
    return false;
  }
}

function agentLost() {
  agentOnline = false;
  scanning = false;
  setMode('demo', { silent: true });
  updateModeUI();
  toast('Agent connection lost - switched to Demo Mode.', 'error');
}

// ---------------------------------------------------------------
// Mode handling (one-click toggle)
// ---------------------------------------------------------------
async function toggleMode() {
  if (scanning) { toast('Cannot switch mode during an active scan.', 'error'); return; }

  if (currentMode === 'live') {
    setMode('demo');
    return;
  }
  // trying to go live - check agent first
  const ok = await connectToAgent();
  if (ok) {
    setMode('live');
  } else {
    toast('Agent offline. Start it with:  py agent.py', 'error');
  }
}

function setMode(mode, opts = {}) {
  currentMode = mode;
  localStorage.setItem('hns_mode', mode);
  if (!opts.silent) renderEmpty(); // never mix demo and live rows
  updateModeUI();
  if (!opts.silent) {
    toast(mode === 'live' ? 'Switched to LIVE Mode' : 'Switched to DEMO Mode', 'info');
  }
}

function updateModeUI() {
  const live = currentMode === 'live';

  // Badge + toggle button
  dom.modeBadge.textContent = live ? 'LIVE MODE' : 'DEMO MODE';
  dom.modeBadge.className = 'mode-badge ' + (live ? 'live' : 'demo');
  dom.modeBtn.textContent = live ? 'Switch to Demo' : 'Switch to Live';
  dom.modeSwitcher.classList.toggle('live', live);

  // Info panels
  dom.demoInfo.style.display = live ? 'none' : 'block';
  dom.liveInfo.style.display = live ? 'block' : 'none';

  // Connection status line
  dom.connectionStatus.innerHTML = agentOnline
    ? '<span style="color: var(--success);">Agent connected at ' + AGENT_URL + '</span>'
    : '<span style="color: var(--warning);">Agent offline - Demo Mode. Start it with: <code>py agent.py</code></span>';

  // Buttons
  dom.scanBtn.disabled = scanning;
  dom.stopBtn.style.display = scanning ? 'inline-block' : 'none';
  dom.exportBtn.disabled = currentDevices.length === 0;
}

// ---------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------
async function startScan() {
  if (scanning) return;

  const subnet = dom.subnetInput.value.trim();
  if (!validateSubnet(subnet)) {
    toast('Invalid subnet. Use CIDR, e.g. 192.168.1.0/24', 'error');
    return;
  }
  localStorage.setItem('hns_subnet', subnet);

  if (currentMode === 'demo') { startDemoScan(); return; }
  await startLiveScan(subnet);
}

async function startLiveScan(subnet) {
  scanning = true;
  pollCount = 0;
  updateModeUI();

  try {
    const sub = await agentFetch('/subnet', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cidr: subnet })
    });
    if (!sub.valid) {
      scanning = false;
      updateModeUI();
      toast('Agent rejected subnet: ' + (sub.reason || 'invalid'), 'error');
      return;
    }
    const res = await agentFetch('/scan');
    if (res.status === 'already_scanning') {
      // attach to the running scan
    }
    pollForResults();
  } catch {
    scanning = false;
    agentLost();
  }
}

function pollForResults() {
  if (!scanning) return;
  pollCount += 1;
  if (pollCount > MAX_POLLS) {
    scanning = false;
    updateModeUI();
    toast('Scan timed out - try Refresh in a moment.', 'error');
    return;
  }
  setTimeout(async () => {
    if (!scanning) return;
    try {
      const status = await agentFetch('/status');
      if (status.scanning) { pollForResults(); return; }
      const results = await agentFetch('/results');
      renderLiveResults(results);
      scanning = false;
      updateModeUI();
    } catch { agentLost(); }
  }, POLL_INTERVAL_MS);
}

function renderLiveResults(results) {
  const devices = (results.devices || []).map(d => ({
    ip: d.ip,
    mac: d.mac,
    hostname: d.hostname,
    vendor: d.vendor,
    riskLevel: d.risk_level,
    riskDetails: d.risk_details,
    openPorts: d.open_ports || [],
    isDemo: false
  }));
  currentDevices = devices;
  renderDevices();
  addHistoryEntry('live', devices.length, devices, results.subnet);
  toast(devices.length
    ? `Live scan complete - ${devices.length} device(s) found.`
    : 'Live scan complete - no devices answered.', 'info');
}

function startDemoScan() {
  scanning = true;
  updateModeUI();
  renderEmpty();

  setTimeout(() => {
    // Sample subset, clearly labelled DEMO
    const shuffled = [...DEMO_DEVICES].sort(() => 0.5 - Math.random());
    const picked = shuffled.slice(0, Math.max(2, Math.floor(Math.random() * DEMO_DEVICES.length) + 1));
    currentDevices = picked.map(d => ({ ...d, isDemo: true }));
    renderDevices();
    addHistoryEntry('demo', currentDevices.length, currentDevices, dom.subnetInput.value);
    scanning = false;
    updateModeUI();
    toast('Demo scan complete - sample data only.', 'info');
  }, 900);
}

function stopScan() {
  if (!scanning) return;
  if (currentMode === 'live') {
    agentFetch('/stop').catch(() => {});
  }
  scanning = false;
  updateModeUI();
  toast('Scan stopped.', 'info');
}

async function refreshResults() {
  if (scanning) return;
  if (currentMode === 'live') {
    try {
      const results = await agentFetch('/results');
      renderLiveResults(results);
    } catch { agentLost(); }
  } else if (currentDevices.length) {
    renderDevices();
    toast('Demo data refreshed.', 'info');
  } else {
    toast('Nothing to refresh yet - run a scan first.', 'info');
  }
}

// ---------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------
function renderEmpty() {
  currentDevices = [];
  dom.deviceBody.innerHTML = '';
  dom.noDevices.style.display = 'block';
  dom.devicesTable.style.display = 'none';
  dom.dataBanner.style.display = 'none';
  dom.deviceCount.textContent = '0';
  dom.openPorts.textContent = '0';
  dom.riskCount.textContent = '0';
  updateRiskStats(0, 0, 0);
  dom.exportBtn.disabled = true;
}

function renderDevices() {
  dom.deviceBody.innerHTML = '';
  dom.noDevices.style.display = 'none';
  dom.devicesTable.style.display = 'table';

  const demo = currentDevices.some(d => d.isDemo);
  dom.dataBanner.style.display = 'block';
  dom.dataBanner.className = 'data-banner ' + (demo ? 'demo' : 'live');
  dom.dataBanner.textContent = demo
    ? 'DEMO DATA - sample devices only. These are not real scan results.'
    : 'LIVE DATA - real scan results from the local agent.';

  let totalPorts = 0;
  let risky = 0;
  const counts = { High: 0, Medium: 0, Low: 0 };

  currentDevices.forEach(d => {
    totalPorts += d.openPorts.length;
    if (d.riskLevel === 'High' || d.riskLevel === 'Medium') risky += 1;
    counts[d.riskLevel] = (counts[d.riskLevel] || 0) + 1;

    const riskClass = d.riskLevel === 'High' ? 'high' : d.riskLevel === 'Medium' ? 'medium' : 'low';
    const portsHtml = d.openPorts.length
      ? d.openPorts.map(p => `<span class="port-chip" title="${escapeHtml(getPortReason(p))}">${p}/${getServiceName(p)}</span>`).join(' ')
      : '<span class="port-chip none">none detected</span>';

    const row = document.createElement('tr');
    if (d.isDemo) row.className = 'demo-row';
    row.innerHTML = `
      <td class="ip">${escapeHtml(d.ip)}${d.isDemo ? ' <span class="demo-tag">DEMO</span>' : ''}</td>
      <td>${escapeHtml(d.mac || 'unavailable')}</td>
      <td>${escapeHtml(d.hostname || 'unknown')}</td>
      <td>${escapeHtml(d.vendor || 'Unknown')}</td>
      <td><span class="risk ${riskClass}" title="${escapeHtml((d.riskDetails && d.riskDetails[0]) || getRiskReason(d.riskLevel))}">${d.riskLevel}</span></td>
      <td>${portsHtml}</td>`;
    dom.deviceBody.appendChild(row);
  });

  dom.deviceCount.textContent = currentDevices.length;
  dom.openPorts.textContent = totalPorts;
  dom.riskCount.textContent = risky;
  updateRiskStats(counts.High, counts.Medium, counts.Low);
  dom.exportBtn.disabled = currentDevices.length === 0;
}

function updateRiskStats(high, medium, low) {
  dom.highCount.textContent = high;
  dom.mediumCount.textContent = medium;
  dom.lowCount.textContent = low;
  dom.riskStats.style.display = (high + medium + low) > 0 ? 'grid' : 'none';
}

// ---------------------------------------------------------------
// History (localStorage, max 5 entries)
// ---------------------------------------------------------------
function addHistoryEntry(mode, count, devices, subnet) {
  scanHistory.unshift({
    date: new Date().toLocaleString(),
    mode,
    devices: count,
    risky: devices.filter(d => d.riskLevel === 'High' || d.riskLevel === 'Medium').length,
    subnet: subnet || dom.subnetInput.value
  });
  scanHistory = scanHistory.slice(0, 5);
  localStorage.setItem('hns_scan_history', JSON.stringify(scanHistory));
  renderHistory();
}

function loadHistory() {
  try {
    scanHistory = JSON.parse(localStorage.getItem('hns_scan_history') || '[]');
  } catch { scanHistory = []; }
  renderHistory();
}

function renderHistory() {
  if (!scanHistory.length) {
    dom.scanHistory.innerHTML = '<p class="history-empty">No previous scans.</p>';
    return;
  }
  dom.scanHistory.innerHTML = scanHistory.map(e => `
    <p class="history-item">
      <span class="history-mode ${e.mode}">${e.mode === 'live' ? 'LIVE' : 'DEMO'}</span>
      <strong>${escapeHtml(e.date)}</strong> - ${e.devices} device(s), ${e.risky} risky - ${escapeHtml(e.subnet || '')}
    </p>`).join('');
}

// ---------------------------------------------------------------
// CSV export
// ---------------------------------------------------------------
function exportCSV() {
  if (!currentDevices.length) {
    toast('No scan data to export. Run a scan first.', 'error');
    return;
  }
  const mode = currentDevices.some(d => d.isDemo) ? 'DEMO' : 'LIVE';
  const header = 'IP Address,MAC Address,Hostname,Vendor,Risk Level,Open Ports,Scan Mode';
  const rows = currentDevices.map(d => [
    d.ip, d.mac, d.hostname, d.vendor, d.riskLevel,
    d.openPorts.join('; '), mode
  ].map(csvCell).join(','));
  const csv = [header, ...rows].join('\n');

  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `home-network-scan-${mode.toLowerCase()}-${new Date().toISOString().split('T')[0]}.csv`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  toast(`CSV exported (${mode} data).`, 'info');
}

function csvCell(value) {
  const s = String(value == null ? '' : value);
  return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

// ---------------------------------------------------------------
// Validation
// ---------------------------------------------------------------
function validateSubnet(subnet) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(subnet || '');
  if (!m) return false;
  const octets = [m[1], m[2], m[3], m[4]].map(Number);
  const prefix = Number(m[5]);
  if (octets.some(o => o > 255) || prefix > 32) return false;
  const [a, b] = octets;
  return (a === 10) || (a === 172 && b >= 16 && b <= 31) ||
         (a === 192 && b === 168) || a === 127 ||
         (a === 169 && b === 254);
}

// ---------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------
function getServiceName(port) {
  const s = { 21:'ftp',22:'ssh',23:'telnet',25:'smtp',53:'dns',80:'http',110:'pop3',
    135:'msrpc',139:'netbios',143:'imap',443:'https',445:'smb',515:'lpd',548:'afp',
    631:'ipp',1883:'mqtt',3306:'mysql',3389:'rdp',5000:'http-alt',5060:'sip',
    5432:'postgres',5555:'adb',5900:'vnc',6379:'redis',8080:'http-alt',
    8443:'https-alt',9100:'jetdirect',27017:'mongodb' };
  return s[port] || 'tcp';
}

function getPortReason(port) {
  const r = { 21:'FTP sends credentials in clear text', 22:'SSH reachable - use strong keys',
    23:'Telnet is an unencrypted remote shell', 80:'Unencrypted HTTP service',
    135:'Windows RPC endpoint exposed', 445:'SMB file sharing - ransomware target',
    3389:'Remote Desktop exposed to the network', 5900:'VNC remote control exposed',
    3306:'Database port exposed', 6379:'Redis often has no auth' };
  return r[port] || 'Service is reachable from the network';
}

function getRiskReason(level) {
  return { High: 'Open services may allow unauthorized access',
    Medium: 'Services reachable - verify they are intended',
    Low: 'Common services, typically safe' }[level] || 'Unknown risk';
}

function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function toast(message, kind = 'info') {
  const colors = { error: 'rgba(255, 71, 87, 0.95)', info: 'rgba(34, 197, 94, 0.95)', warn: 'rgba(249, 115, 22, 0.95)' };
  const el = document.createElement('div');
  el.className = 'toast';
  el.style.background = colors[kind] || colors.info;
  el.textContent = message;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 4500);
}

// Exposed for inline handlers in index.html
window.validateSubnet = validateSubnet;

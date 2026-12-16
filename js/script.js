// HOME NETWORK SECURITY SCANNER - frontend (Demo Mode only)
// All scan results are simulated sample data, clearly labelled as Demo Data.
// No real network scanning occurs. No Python agent connection is made.

const DEMO_SUBNET_DEFAULT = '192.168.1.0/24';
const POLL_INTERVAL_MS = 1000;

// Simulated device pool - all clearly labelled Demo Data
// Each device has realistic-looking IP, MAC, hostname, vendor, risk, ports, and status.
const DEMO_DEVICE_POOL = [
  { ip: '192.168.1.1',   mac: 'B8:27:EB:1A:2B:3C', hostname: 'home-router',      vendor: 'TP-Link Technologies Co.',     riskLevel: 'Low',    openPorts: [80, 443],               status: 'Online' },
  { ip: '192.168.1.10',  mac: 'A4:BB:6D:4D:5E:6F', hostname: 'work-laptop',      vendor: 'Dell Inc.',                    riskLevel: 'Medium', openPorts: [22, 135, 445],          status: 'Online' },
  { ip: '192.168.1.15',  mac: 'F0:18:98:7A:8B:9C', hostname: 'sarah-iphone',     vendor: 'Apple',                        riskLevel: 'Low',    openPorts: [62078, 443],            status: 'Online' },
  { ip: '192.168.1.20',  mac: 'DC:A6:32:11:22:33', hostname: 'office-printer',   vendor: 'HP Inc.',                      riskLevel: 'Medium', openPorts: [9100, 515, 631],        status: 'Online' },
  { ip: '192.168.1.25',  mac: 'B4:D3:6E:AA:BB:CC', hostname: 'smart-tv',         vendor: 'Samsung',                      riskLevel: 'Medium', openPorts: [80, 443, 5555],         status: 'Online' },
  { ip: '192.168.1.30',  mac: '18:B4:30:DD:EE:FF', hostname: 'nest-thermostat',  vendor: 'Nest Labs',                    riskLevel: 'Low',    openPorts: [80, 443],               status: 'Online' },
  { ip: '192.168.1.35',  mac: 'FC:65:DE:12:34:56', hostname: 'echo-speaker',     vendor: 'Amazon.com',                   riskLevel: 'High',   openPorts: [5555, 1883, 80],          status: 'Online' },
  { ip: '192.168.1.40',  mac: '44:65:0D:78:9A:BC', hostname: 'ring-doorbell',    vendor: 'Amazon.com',                   riskLevel: 'High',   openPorts: [80, 443, 5555],         status: 'Offline' },
  { ip: '192.168.1.45',  mac: '64:CC:2E:34:56:78', hostname: 'xiaomi-camera',    vendor: 'Xiaomi',                       riskLevel: 'High',   openPorts: [5555, 8080, 80],        status: 'Offline' },
  { ip: '192.168.1.50',  mac: '00:1A:11:90:AB:CD', hostname: 'google-home',      vendor: 'Google',                       riskLevel: 'Medium', openPorts: [80, 443, 5000],         status: 'Online' },
  { ip: '192.168.1.55',  mac: '3C:5A:B4:CD:EF:01', hostname: 'chromecast',       vendor: 'Google',                       riskLevel: 'Low',    openPorts: [8008, 80, 443],         status: 'Online' },
  { ip: '192.168.1.60',  mac: '50:C7:BF:23:45:67', hostname: 'wifi-extender',    vendor: 'TP-Link Technologies Co.',     riskLevel: 'Low',    openPorts: [80, 443],               status: 'Offline' },
];

// ---------------------------------------------------------------
// State
// ---------------------------------------------------------------
let scanning = false;
let currentDevices = [];
let scanHistory = [];
let demoTimer = null;
let demoProgressTimers = [];
let progressHideTimer = null;

const dom = {};

// localStorage can throw (Safari private mode, disabled storage) - never let
// a storage error break the demo features.
const storage = {
  get(key) {
    try { return localStorage.getItem(key); } catch { return null; }
  },
  set(key, value) {
    try { localStorage.setItem(key, value); } catch { /* ignore */ }
  },
  remove(key) {
    try { localStorage.removeItem(key); } catch { /* ignore */ }
  },
  getJSON(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch { return fallback; }
  },
  setJSON(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* ignore */ }
  }
};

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
    sidebarToggle: document.getElementById('sidebarToggle'),
    sidebarOverlay: document.getElementById('sidebarOverlay'),
    dataSourceBadge: document.getElementById('data-source-badge'),
    deviceBody: document.getElementById('deviceBody'),
    noDevices: document.getElementById('noDevices'),
    devicesTable: document.getElementById('devicesTable'),
    dataBanner: document.getElementById('data-banner'),
    duplicateWarning: document.getElementById('duplicate-warning'),
    deviceCount: document.getElementById('deviceCount'),
    openPorts: document.getElementById('openPorts'),
    riskCount: document.getElementById('riskCount'),
    onlineCount: document.getElementById('onlineCount'),
    unknownCount: document.getElementById('unknownCount'),
    openPortsMeta: document.getElementById('openPortsMeta'),
    riskCard: document.getElementById('riskCard'),
    riskMeta: document.getElementById('riskMeta'),
    lastScan: document.getElementById('lastScan'),
    lastScanMeta: document.getElementById('lastScanMeta'),
    sourceMode: document.getElementById('sourceMode'),
    sourceDetail: document.getElementById('sourceDetail'),
    scanProgress: document.getElementById('scanProgress'),
    scanProgressLabel: document.getElementById('scanProgressLabel'),
    scanProgressPercent: document.getElementById('scanProgressPercent'),
    scanProgressBar: document.getElementById('scanProgressBar'),
    scanProgressFill: document.getElementById('scanProgressFill'),
    scanProgressMeta: document.getElementById('scanProgressMeta'),
    riskStats: document.getElementById('riskStats'),
    highCount: document.getElementById('highCount'),
    mediumCount: document.getElementById('mediumCount'),
    lowCount: document.getElementById('lowCount'),
    scanHistory: document.getElementById('scan-history'),
    topologySvg: document.getElementById('topologySvg'),
    topologyEmpty: document.getElementById('topologyEmpty'),
  });

  // Touch-friendly tap binding
  function bindTap(el, handler) {
    if (!el) return;
    let lastRun = 0;
    const run = (event) => {
      if (event && event.type === 'touchend') event.preventDefault();
      const now = Date.now();
      if (now - lastRun < 350) return;
      lastRun = now;
      handler(event);
    };
    el.addEventListener('touchend', run, { passive: false });
    el.addEventListener('click', run);
  }

  bindTap(dom.scanBtn, () => startScan());
  bindTap(dom.stopBtn, () => stopScan());
  bindTap(dom.refreshBtn, () => refreshResults());
  bindTap(dom.exportBtn, () => exportCSV());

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
  setupNavigation(bindTap);

  const savedSubnet = storage.get('hns_subnet');
  dom.subnetInput.value = savedSubnet || DEMO_SUBNET_DEFAULT;

  renderEmpty();
  setSourceUI('demo');
  startHealthChecks(); // keeps localStorage-backed history fresh
});

// ---------------------------------------------------------------
// Sidebar navigation / views
// ---------------------------------------------------------------
const VIEW_ALIASES = {
  overview: 'overview',
  devices: 'devices',
  'risk-assessment': 'security',
  security: 'security',
  'scan-history': 'history',
  history: 'history',
  export: 'reports',
  reports: 'reports',
  settings: 'settings'
};

function viewForHash(hash) {
  const raw = String(hash || '').replace(/^#/, '').trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(VIEW_ALIASES, raw) ? VIEW_ALIASES[raw] : null;
}

function showView(name, { scroll = false } = {}) {
  const view = document.querySelector('.view[data-view="' + name + '"]');
  if (!view) return false;

  document.querySelectorAll('.view').forEach((candidate) => {
    const active = candidate === view;
    candidate.hidden = !active;
    candidate.classList.toggle('is-active', active);
  });

  document.querySelectorAll('[data-view-link]').forEach((link) => {
    const active = viewForHash(link.getAttribute('href')) === name;
    link.classList.toggle('active', active);
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });

  if (scroll) {
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }
  return true;
}

function setSidebar(open, { restoreFocus = true } = {}) {
  const wasOpen = document.body.classList.contains('sidebar-open');
  document.body.classList.toggle('sidebar-open', open);
  if (dom.sidebarToggle) dom.sidebarToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
  if (dom.sidebarOverlay) dom.sidebarOverlay.hidden = !open;
  if (!open && wasOpen && restoreFocus && dom.sidebarToggle && window.innerWidth <= 980) {
    dom.sidebarToggle.focus({ preventScroll: true });
  }
}

function setupNavigation(bindTap) {
  if (!document.querySelector('.view')) return;

  const goToView = (hash) => {
    const view = viewForHash(hash);
    if (!view) return;
    if (location.hash !== hash) {
      try { history.pushState(null, '', hash); } catch { /* file:// or sandboxed */ }
    }
    setSidebar(false, { restoreFocus: false });
    showView(view, { scroll: true });
  };

  document.querySelectorAll('[data-view-link]').forEach((link) => {
    link.addEventListener('click', (event) => {
      if (event.defaultPrevented || event.button !== 0 ||
          event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const hash = link.getAttribute('href');
      if (!hash || hash.charAt(0) !== '#') return;
      event.preventDefault();
      goToView(hash);
    });
  });

  bindTap(dom.sidebarToggle, () => {
    setSidebar(!document.body.classList.contains('sidebar-open'));
  });
  if (dom.sidebarOverlay) {
    dom.sidebarOverlay.addEventListener('click', () => setSidebar(false));
  }

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && document.body.classList.contains('sidebar-open')) {
      setSidebar(false);
    }
  });

  window.addEventListener('popstate', () => {
    const view = viewForHash(location.hash);
    if (view) showView(view, { scroll: true });
  });
  window.addEventListener('hashchange', () => {
    const view = viewForHash(location.hash);
    if (view) showView(view, { scroll: true });
  });
  window.addEventListener('resize', () => {
    if (window.innerWidth > 980 && document.body.classList.contains('sidebar-open')) {
      setSidebar(false, { restoreFocus: false });
    }
  });

  showView(viewForHash(location.hash) || 'overview');
}

// ---------------------------------------------------------------
// Demo scan
// ---------------------------------------------------------------
const PROGRESS_PHASE_LABELS = {
  starting: 'Preparing demo scan',
  discovering: 'Generating simulated devices',
  sweeping: 'Assembling sample inventory',
  ports: 'Scoring simulated risk levels',
  finalizing: 'Finalising demo results',
  complete: 'Demo scan complete',
  stopped: 'Scan stopped',
  error: 'Scan failed'
};

function clearDemoProgressTimers() {
  demoProgressTimers.forEach((timer) => clearTimeout(timer));
  demoProgressTimers = [];
}

function setScanProgress(percent, label, meta) {
  if (!dom.scanProgress) return;
  const pct = Math.max(0, Math.min(100, Math.round(Number(percent) || 0)));
  if (dom.scanProgressFill) dom.scanProgressFill.style.width = pct + '%';
  if (dom.scanProgressPercent) dom.scanProgressPercent.textContent = pct + '%';
  if (label && dom.scanProgressLabel) dom.scanProgressLabel.textContent = label;
  if (meta !== undefined && dom.scanProgressMeta) dom.scanProgressMeta.textContent = meta;
  if (dom.scanProgressBar) {
    dom.scanProgressBar.setAttribute('aria-valuenow', String(pct));
    const currentLabel = dom.scanProgressLabel ? dom.scanProgressLabel.textContent : 'Scan progress';
    dom.scanProgressBar.setAttribute('aria-valuetext', currentLabel + ' ' + pct + '%');
  }
}

function beginScanProgress() {
  if (!dom.scanProgress) return;
  clearTimeout(progressHideTimer);
  progressHideTimer = null;
  clearDemoProgressTimers();
  dom.scanProgress.hidden = false;
  dom.scanProgress.classList.remove('is-complete', 'is-error', 'is-demo');
  dom.scanProgress.classList.add('is-demo');
  setScanProgress(2, 'Preparing demo scan', 'Generating sample devices - no real scanning occurs.');
}

function finishScanProgress(label, meta) {
  if (!dom.scanProgress || dom.scanProgress.hidden) return;
  dom.scanProgress.classList.remove('is-error');
  dom.scanProgress.classList.add('is-complete');
  setScanProgress(100, label || 'Demo scan complete', meta || '');
  clearTimeout(progressHideTimer);
  progressHideTimer = setTimeout(() => {
    if (!scanning) dom.scanProgress.hidden = true;
  }, 1600);
}

function failScanProgress(meta) {
  if (!dom.scanProgress || dom.scanProgress.hidden) return;
  dom.scanProgress.classList.remove('is-complete');
  dom.scanProgress.classList.add('is-error');
  const current = Number(dom.scanProgressBar && dom.scanProgressBar.getAttribute('aria-valuenow')) || 0;
  setScanProgress(current, 'Demo scan failed', meta || 'The demo scan could not be completed.');
  clearTimeout(progressHideTimer);
  progressHideTimer = setTimeout(() => {
    if (!scanning) dom.scanProgress.hidden = true;
  }, 2600);
}

function stopScanProgress() {
  if (!dom.scanProgress || dom.scanProgress.hidden) return;
  dom.scanProgress.classList.remove('is-complete', 'is-error');
  const current = Number(dom.scanProgressBar && dom.scanProgressBar.getAttribute('aria-valuenow')) || 0;
  setScanProgress(current, 'Scan stopped', 'Stopped by user.');
  clearTimeout(progressHideTimer);
  progressHideTimer = setTimeout(() => {
    if (!scanning) dom.scanProgress.hidden = true;
  }, 1400);
}

async function startScan() {
  if (scanning) return;

  let subnet = normalizeSubnet(dom.subnetInput.value);
  if (!subnet) subnet = DEMO_SUBNET_DEFAULT;

  dom.subnetInput.value = subnet;

  if (!validateSubnet(subnet)) {
    toast('Invalid subnet. Use CIDR, e.g. 192.168.1.0/24', 'error');
    return;
  }
  storage.set('hns_subnet', subnet);

  startDemoScan();
}

function startDemoScan() {
  scanning = true;
  beginScanProgress();
  renderEmpty();

  if (demoTimer) clearTimeout(demoTimer);
  demoProgressTimers.push(setTimeout(() => {
    if (scanning) {
      setScanProgress(30, 'Generating simulated devices', 'Creating sample device inventory...');
    }
  }, 250));
  demoProgressTimers.push(setTimeout(() => {
    if (scanning) {
      setScanProgress(55, 'Scoring simulated risk levels', 'Assessing open ports and exposure...');
    }
  }, 500));
  demoProgressTimers.push(setTimeout(() => {
    if (scanning) {
      setScanProgress(80, 'Finalising demo results', 'Preparing sample data for display.');
    }
  }, 800));

  // Simulated scan completes after ~1.2s
  demoTimer = setTimeout(() => {
    demoProgressTimers = [];
    if (!scanning) return;

    // Pick a varied subset (6-10 devices) from the pool
    const shuffled = [...DEMO_DEVICE_POOL].sort(() => 0.5 - Math.random());
    const count = Math.floor(Math.random() * 5) + 6; // 6-10 devices
    const picked = shuffled.slice(0, count);

    currentDevices = picked.map(d => ({ ...d, isDemo: true }));
    currentDuplicates = [];
    renderDevices();
    renderTopology();
    addHistoryEntry('demo', currentDevices.length, currentDevices, dom.subnetInput.value);

    scanning = false;
    finishScanProgress('Demo scan complete',
      currentDevices.length + ' simulated device(s) - Demo Data only.');
    toast('Demo scan complete - ' + currentDevices.length + ' simulated device(s). Sample data only.', 'info');
  }, 1200);
}

function stopScan() {
  if (!scanning) return;
  if (demoTimer) { clearTimeout(demoTimer); demoTimer = null; }
  clearDemoProgressTimers();
  stopScanProgress();
  scanning = false;
  toast('Scan stopped.', 'info');
}

async function refreshResults() {
  if (scanning) return;
  if (currentDevices.length) {
    renderDevices();
    renderTopology();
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
  currentDuplicates = [];
  dom.deviceBody.innerHTML = '';
  dom.noDevices.style.display = 'block';
  dom.devicesTable.style.display = 'none';
  dom.dataBanner.style.display = 'none';
  if (dom.duplicateWarning) dom.duplicateWarning.style.display = 'none';
  dom.deviceCount.textContent = '0';
  dom.openPorts.textContent = '0';
  dom.riskCount.textContent = '0';
  updateRiskStats(0, 0, 0);
  dom.exportBtn.disabled = true;
  updateSummaryCards();
  if (dom.topologySvg) dom.topologySvg.innerHTML = '';
  if (dom.topologyEmpty) dom.topologyEmpty.style.display = 'block';
}

function renderDevices() {
  dom.deviceBody.innerHTML = '';
  dom.noDevices.style.display = 'none';
  dom.devicesTable.style.display = 'block';

  dom.dataBanner.style.display = 'block';
  dom.dataBanner.className = 'data-banner demo';
  dom.dataBanner.textContent = 'DEMO DATA - simulated devices only. These are not real scan results.';

  if (dom.duplicateWarning) dom.duplicateWarning.style.display = 'none';

  let totalPorts = 0;
  let risky = 0;
  let onlineCount = 0;
  let offlineCount = 0;
  let unknownMac = 0;
  const counts = { High: 0, Medium: 0, Low: 0 };

  currentDevices.forEach(d => {
    totalPorts += d.openPorts.length;
    if (d.riskLevel === 'High' || d.riskLevel === 'Medium') risky += 1;
    counts[d.riskLevel] = (counts[d.riskLevel] || 0) + 1;
    if (d.status === 'Online') onlineCount += 1; else offlineCount += 1;
    if (!d.mac || d.mac === 'unavailable') unknownMac += 1;

    const riskClass = d.riskLevel === 'High' ? 'high' : d.riskLevel === 'Medium' ? 'medium' : 'low';
    const statusClass = d.status === 'Online' ? 'online' : 'offline';
    const portsHtml = d.openPorts.length
      ? d.openPorts.map(p => `<span class="port-chip" title="${getPortReason(p)}">${p}/${getServiceName(p)}</span>`).join(' ')
      : '<span class="port-chip none">none detected</span>';

    const row = document.createElement('tr');
    row.className = 'demo-row';
    row.innerHTML = `
      <td class="ip">${escapeHtml(d.ip)} <span class="demo-tag">DEMO</span></td>
      <td>${escapeHtml(d.mac || 'unavailable')}</td>
      <td>${escapeHtml(d.hostname || 'unknown')}</td>
      <td>${escapeHtml(d.vendor || 'Unknown')}</td>
      <td><span class="status ${statusClass}">${escapeHtml(d.status)}</span></td>
      <td><span class="risk ${riskClass}" title="${escapeHtml((d.riskLevel === 'High' ? 'Open services may allow unauthorized access' : d.riskLevel === 'Medium' ? 'Services reachable - verify they are intended' : 'Common services, typically safe'))}">${d.riskLevel}</span></td>
      <td>${portsHtml}</td>`;
    dom.deviceBody.appendChild(row);
  });

  dom.deviceCount.textContent = currentDevices.length;
  dom.openPorts.textContent = totalPorts;
  dom.riskCount.textContent = risky;
  if (dom.onlineCount) dom.onlineCount.textContent = onlineCount;
  if (dom.unknownCount) dom.unknownCount.textContent = unknownMac;
  if (dom.openPortsMeta) {
    dom.openPortsMeta.textContent = currentDevices.length
      ? totalPorts + ' open port' + (totalPorts === 1 ? '' : 's') + ' across ' + currentDevices.length + ' device(s)'
      : 'Observed TCP services';
  }
  updateRiskStats(counts.High, counts.Medium, counts.Low);
  dom.exportBtn.disabled = currentDevices.length === 0;
  updateSummaryCards();
}

function renderTopology() {
  if (!dom.topologySvg || !dom.topologyEmpty) return;

  dom.topologyEmpty.style.display = 'none';
  dom.topologySvg.innerHTML = '';

  const width = 1000;
  const height = 600;
  const cx = width / 2;
  const cy = height / 2;
  const radius = 220;

  // Router at center
  const routerX = cx;
  const routerY = cy;

  const devices = currentDevices;
  if (!devices.length) return;

  // Create a defs section for gradients
  const defs = document.createElementNS('http://www.w3.org/2000/svg', 'defs');
  const gradOnline = document.createElementNS('http://www.w3.org/2000/svg', 'radialGradient');
  gradOnline.setAttribute('id', 'gradOnline');
  gradOnline.innerHTML = '<stop offset="0%" stop-color="#22C55E" /><stop offset="100%" stop-color="#15803D" />';
  const gradOffline = document.createElementNS('http://www.w3.org/2000/svg', 'radialGradient');
  gradOffline.setAttribute('id', 'gradOffline');
  gradOffline.innerHTML = '<stop offset="0%" stop-color="#94A3B8" /><stop offset="100%" stop-color="#475569" />';
  defs.appendChild(gradOnline);
  defs.appendChild(gradOffline);
  dom.topologySvg.appendChild(defs);

  // Draw connection lines from router to each device
  devices.forEach((d, i) => {
    const angle = (i / devices.length) * 2 * Math.PI;
    const dx = routerX + radius * Math.cos(angle - Math.PI / 2);
    const dy = routerY + radius * Math.sin(angle - Math.PI / 2);

    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    line.setAttribute('x1', routerX);
    line.setAttribute('y1', routerY);
    line.setAttribute('x2', dx);
    line.setAttribute('y2', dy);
    line.setAttribute('stroke', d.status === 'Online' ? '#22C55E' : '#64748B');
    line.setAttribute('stroke-width', '2');
    line.setAttribute('opacity', d.status === 'Online' ? '0.6' : '0.3');
    line.setAttribute('class', 'topology-line');
    dom.topologySvg.appendChild(line);
  });

  // Draw router node at center
  const routerCircle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
  routerCircle.setAttribute('cx', routerX);
  routerCircle.setAttribute('cy', routerY);
  routerCircle.setAttribute('r', 22);
  routerCircle.setAttribute('fill', '#38BDF8');
  routerCircle.setAttribute('stroke', '#FFFFFF');
  routerCircle.setAttribute('stroke-width', '3');
  routerCircle.setAttribute('class', 'topology-node');
  dom.topologySvg.appendChild(routerCircle);

  const routerLabel = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  routerLabel.setAttribute('x', routerX);
  routerLabel.setAttribute('y', routerY + 5);
  routerLabel.setAttribute('text-anchor', 'middle');
  routerLabel.setAttribute('font-size', '11');
  routerLabel.setAttribute('font-weight', '800');
  routerLabel.setAttribute('fill', '#05230F');
  routerLabel.setAttribute('class', 'topology-label');
  routerLabel.textContent = 'Router';
  dom.topologySvg.appendChild(routerLabel);

  const routerIp = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  routerIp.setAttribute('x', routerX);
  routerIp.setAttribute('y', routerY + 20);
  routerIp.setAttribute('text-anchor', 'middle');
  routerIp.setAttribute('font-size', '9');
  routerIp.setAttribute('fill', '#38BDF8');
  routerIp.setAttribute('class', 'topology-label ip');
  routerIp.textContent = '192.168.1.1';
  dom.topologySvg.appendChild(routerIp);

  // Draw device nodes
  devices.forEach((d, i) => {
    const angle = (i / devices.length) * 2 * Math.PI;
    const dx = routerX + radius * Math.cos(angle - Math.PI / 2);
    const dy = routerY + radius * Math.sin(angle - Math.PI / 2);

    const riskColor = d.riskLevel === 'High' ? '#FF4757' : d.riskLevel === 'Medium' ? '#F97316' : '#22C55E';
    const statusColor = d.status === 'Online' ? '#22C55E' : '#64748B';

    // Device circle
    const nodeCircle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    nodeCircle.setAttribute('cx', dx);
    nodeCircle.setAttribute('cy', dy);
    nodeCircle.setAttribute('r', 14);
    nodeCircle.setAttribute('fill', statusColor);
    nodeCircle.setAttribute('stroke', riskColor);
    nodeCircle.setAttribute('stroke-width', '2');
    nodeCircle.setAttribute('class', 'topology-node');
    dom.topologySvg.appendChild(nodeCircle);

    // Status indicator dot (small pulse for online)
    if (d.status === 'Online') {
      const statusDot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      statusDot.setAttribute('cx', dx + 9);
      statusDot.setAttribute('cy', dy - 9);
      statusDot.setAttribute('r', 4);
      statusDot.setAttribute('fill', '#22C55E');
      statusDot.setAttribute('stroke', '#FFFFFF');
      statusDot.setAttribute('stroke-width', '1');
      dom.topologySvg.appendChild(statusDot);
    }

    // Device label (hostname)
    const label = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    label.setAttribute('x', dx);
    label.setAttribute('y', dy - 22);
    label.setAttribute('text-anchor', 'middle');
    label.setAttribute('font-size', '11');
    label.setAttribute('font-weight', '700');
    label.setAttribute('fill', '#FFFFFF');
    label.setAttribute('class', 'topology-label');
    label.textContent = d.hostname;
    dom.topologySvg.appendChild(label);

    // IP address label
    const ipLabel = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    ipLabel.setAttribute('x', dx);
    ipLabel.setAttribute('y', dy - 8);
    ipLabel.setAttribute('text-anchor', 'middle');
    ipLabel.setAttribute('font-size', '9');
    ipLabel.setAttribute('fill', '#38BDF8');
    ipLabel.setAttribute('class', 'topology-label ip');
    ipLabel.textContent = d.ip;
    dom.topologySvg.appendChild(ipLabel);

    // Risk level label
    const riskLabel = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    riskLabel.setAttribute('x', dx);
    riskLabel.setAttribute('y', dy + 22);
    riskLabel.setAttribute('text-anchor', 'middle');
    riskLabel.setAttribute('font-size', '9');
    riskLabel.setAttribute('fill', riskColor);
    riskLabel.setAttribute('font-weight', '700');
    riskLabel.setAttribute('class', 'topology-label');
    riskLabel.textContent = d.riskLevel;
    dom.topologySvg.appendChild(riskLabel);
  });
}

function updateRiskStats(high, medium, low) {
  dom.highCount.textContent = high;
  dom.mediumCount.textContent = medium;
  dom.lowCount.textContent = low;
  dom.riskStats.style.display = (high + medium + low) > 0 ? 'grid' : 'none';
}

function setSourceUI(mode) {
  if (dom.sourceMode) {
    dom.sourceMode.textContent = mode.toUpperCase();
    dom.sourceMode.className = 'source-pill ' + mode;
  }
  if (dom.sourceDetail) {
    dom.sourceDetail.textContent = 'Sample data only';
  }
  if (dom.dataSourceBadge) {
    dom.dataSourceBadge.textContent = 'DEMO DATA - Simulated';
    dom.dataSourceBadge.style.display = 'inline-flex';
  }
}

// Keep the overview cards derived from the same data as the table/history
function updateSummaryCards() {
  if (!dom.riskCard) return;
  let online = 0;
  let unknown = 0;
  let high = 0;
  let medium = 0;
  let risky = 0;
  let totalPorts = 0;

  currentDevices.forEach(d => {
    if (d.status === 'Online') online += 1;
    if (!d.mac || d.mac === 'unavailable') unknown += 1;
    totalPorts += d.openPorts.length;
    if (d.riskLevel === 'High') { high += 1; risky += 1; }
    else if (d.riskLevel === 'Medium') { medium += 1; risky += 1; }
  });

  if (dom.onlineCount) dom.onlineCount.textContent = online;
  if (dom.unknownCount) dom.unknownCount.textContent = unknown;
  if (dom.openPortsMeta) {
    dom.openPortsMeta.textContent = currentDevices.length
      ? totalPorts + ' open port' + (totalPorts === 1 ? '' : 's') + ' across ' + currentDevices.length + ' device(s)'
      : 'Observed TCP services';
  }
  dom.riskCard.classList.toggle('has-alerts', risky > 0);
  if (dom.riskMeta) {
    dom.riskMeta.textContent = risky > 0
      ? high + ' high \u00b7 ' + medium + ' medium'
      : 'No high or medium alerts';
  }

  const latest = scanHistory[0];
  if (dom.lastScan) {
    if (latest && latest.date) {
      const parts = String(latest.date).split(',');
      dom.lastScan.textContent = parts[0].trim();
      const time = parts.slice(1).join(',').trim();
      if (dom.lastScanMeta) {
        const count = Number(latest.devices) || 0;
        dom.lastScanMeta.textContent =
          (latest.mode === 'demo' ? 'DEMO' : 'DEMO') +
          (time ? ' \u00b7 ' + time : '') +
          ' \u00b7 ' + count + ' simulated device' + (count === 1 ? '' : 's');
      }
    } else {
      dom.lastScan.textContent = '\u2014';
      if (dom.lastScanMeta) dom.lastScanMeta.textContent = 'No completed scans yet';
    }
  }
}

// ---------------------------------------------------------------
// Health checks (keeps UI alive; no agent needed)
// ---------------------------------------------------------------
function startHealthChecks() {
  // No agent to poll; this is kept for future compatibility and UI liveness.
  // The demo page is fully static and does not require background polling.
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
  storage.setJSON('hns_scan_history', scanHistory);
  renderHistory();
}

function loadHistory() {
  scanHistory = storage.getJSON('hns_scan_history', []);
  if (!Array.isArray(scanHistory)) scanHistory = [];
  renderHistory();
}

function renderHistory() {
  if (!scanHistory.length) {
    dom.scanHistory.innerHTML = '<p class="history-empty">No previous scans.</p>';
    updateSummaryCards();
    return;
  }
  dom.scanHistory.innerHTML = scanHistory.map(e => `
    <p class="history-item">
      <span class="history-mode demo">DEMO</span>
      <strong>${escapeHtml(e.date)}</strong> - ${e.devices} simulated device(s), ${e.risky} risky - ${escapeHtml(e.subnet || '')}
    </p>`).join('');
  updateSummaryCards();
}

// ---------------------------------------------------------------
// CSV export
// ---------------------------------------------------------------
function exportCSV() {
  if (!currentDevices.length) {
    toast('No scan data to export. Run a scan first.', 'error');
    return;
  }
  const header = 'IP Address,MAC Address,Hostname,Vendor,Status,Risk Level,Open Ports,Scan Mode';
  const rows = currentDevices.map(d => [
    d.ip || '', d.mac || 'unavailable', d.hostname || 'unknown', d.vendor || 'Unknown',
    d.status || 'Online', d.riskLevel || 'Low', (d.openPorts || []).join('; '), 'DEMO'
  ].map(csvCell).join(','));
  const csv = [header, ...rows].join('\n');

  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `home-network-demo-scan-${new Date().toISOString().split('T')[0]}.csv`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  toast('CSV exported (DEMO data).', 'info');
}

function csvCell(value) {
  const s = String(value == null ? '' : value);
  return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

// ---------------------------------------------------------------
// Validation
// ---------------------------------------------------------------
function normalizeSubnet(raw) {
  let s = String(raw == null ? '' : raw).trim();
  if (!s) return '';
  s = s.replace(/%[0-9a-zA-Z]+$/, '');
  if (s.includes('/')) return s;
  return s + (s.includes(':') ? '/64' : '/24');
}

function validateSubnet(subnet) {
  const s = normalizeSubnet(subnet);
  if (!s) return false;

  const ipv4Pattern = /^(\d{1,3}\.){3}\d{1,3}\/(\d{1,2})$/;
  const ipv6Pattern = /^[0-9a-fA-F:]+\/(\d{1,3})$/;

  if (ipv4Pattern.test(s)) {
    const parts = s.split('/');
    const octets = parts[0].split('.').map(o => parseInt(o, 10));
    const prefixNum = parseInt(parts[1], 10);
    if (octets.some(o => o > 255) || prefixNum > 32) return false;
    const [a, b] = octets;
    return (a === 10) || (a === 172 && b >= 16 && b <= 31) ||
           (a === 192 && b === 168) || a === 127 ||
           (a === 169 && b === 254);
  }

  if (ipv6Pattern.test(s)) {
    const [addr, prefix] = s.split('/');
    if ((addr.match(/::/g) || []).length > 1) return false;
    if (!addr.includes(':')) return false;
    const groups = addr.split(':').filter(Boolean);
    if (groups.length > 8) return false;
    if (groups.some(g => !/^[0-9a-fA-F]{1,4}$/.test(g))) return false;
    const prefixNum = parseInt(prefix, 10);
    return prefixNum > 0 && prefixNum <= 128;
  }

  return false;
}

// ---------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------
function getServiceName(port) {
  const s = { 21:'ftp',22:'ssh',23:'telnet',25:'smtp',53:'dns',80:'http',110:'pop3',
    135:'msrpc',139:'netbios',143:'imap',443:'https',445:'smb',515:'lpd',548:'afp',
    631:'ipp',1883:'mqtt',3306:'mysql',3389:'rdp',5000:'http-alt',5060:'sip',
    5432:'postgres',5555:'adb',5900:'vnc',6379:'redis',8080:'http-alt',
    8443:'https-alt',9100:'jetdirect',27017:'mongodb', 62078:'ios-lockdown', 8008:'http-alt' };
  return s[port] || 'tcp';
}

function getPortReason(port) {
  const r = { 21:'FTP sends credentials in clear text', 22:'SSH reachable - use strong keys',
    23:'Telnet is an unencrypted remote shell', 80:'Unencrypted HTTP service',
    135:'Windows RPC endpoint exposed', 445:'SMB file sharing - ransomware target',
    3389:'Remote Desktop exposed to the network', 5900:'VNC remote control exposed',
    3306:'Database port exposed', 6379:'Redis often has no auth',
    5555:'Android Debug Bridge - often exposed', 1883:'MQTT broker - often unauthenticated',
    5000:'Development API port exposed', 8080:'HTTP alternate - often management',
    62078:'iOS lockdown service', 9100:'Printer port exposed' };
  return r[port] || 'Service is reachable from the network';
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

// ============================================================
// END OF SCRIPT.js
// ============================================================

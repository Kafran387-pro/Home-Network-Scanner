// Home Network Scanner - frontend (GitHub Pages, static)
// Live Mode  -> real results from the local Python agent (same-origin agent
//               dashboard, or a LAN address the agent prints on startup)
// Demo Mode  -> clearly labelled sample data, never mixed with live results

const DEFAULT_AGENT_PORT = 5000;
const AGENT_TIMEOUT_MS = 5000;
const POLL_INTERVAL_MS = 1000;
const MAX_POLLS = 180; // 3 min: a full /24 sweep on a slow/VPN link can exceed 60s

// Reconnection - automatically recover when the agent starts after the page
// has loaded, or when it comes back online after a temporary outage.
let reconnectTimer = null;
let reconnectAttempts = 0;
const RECONNECT_INTERVAL_MS = 5000;
const RECONNECT_MAX_ATTEMPTS = 12; // ~1 minute of retries then stop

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
let currentMode = 'demo';   // 'demo' or 'live'
let agentOnline = false;
let scanning = false;
let currentDevices = [];     // what is currently rendered
let currentDuplicates = [];  // duplicate-IP conflicts reported by the agent
let scanHistory = [];
let pollCount = 0;
let pollTimer = null;
let healthTimer = null;
let demoTimer = null;
let demoProgressTimers = [];
let progressHideTimer = null;
let agentUrl = '';
let agentToken = '';
let lastAgentError = '';

const dom = {};

// localStorage can throw (Safari private mode, disabled storage) - never let
// a storage error break the mode switcher.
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
document.addEventListener('DOMContentLoaded', async () => {
  Object.assign(dom, {
    scanBtn: document.getElementById('scanBtn'),
    stopBtn: document.getElementById('stopBtn'),
    refreshBtn: document.getElementById('refreshBtn'),
    exportBtn: document.getElementById('exportBtn'),
    subnetInput: document.getElementById('subnetInput'),
    modeBadge: document.getElementById('mode-badge'),
    modeLiveBtn: document.getElementById('modeLiveBtn'),
    modeDemoBtn: document.getElementById('modeDemoBtn'),
    modeSwitcher: document.getElementById('mode-switcher'),
    sidebarToggle: document.getElementById('sidebarToggle'),
    sidebarOverlay: document.getElementById('sidebarOverlay'),
    connectionStatus: document.getElementById('connection-status'),
    agentUrl: document.getElementById('agentUrl'),
    agentToken: document.getElementById('agentToken'),
    agentConnectBtn: document.getElementById('agentConnectBtn'),
    demoInfo: document.getElementById('demo-info'),
    liveInfo: document.getElementById('live-info'),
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
    scanHistory: document.getElementById('scan-history')
  });

  // Touch-friendly tap binding. Mobile browsers are inconsistent: iOS Safari
  // fires touchend followed by a click, some Android browsers fire only one.
  // Binding both and de-duplicating inside a short window means a single tap
  // always runs exactly one action.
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

  // Event listeners - every button is wired here
  bindTap(dom.scanBtn, () => startScan());
  bindTap(dom.stopBtn, () => stopScan());
  bindTap(dom.refreshBtn, () => refreshResults());
  bindTap(dom.exportBtn, () => exportCSV());

  // Mode switch: two explicit buttons so a single tap always resolves to one
  // mode on touch screens (no toggle ambiguity, no swallowed clicks).
  bindTap(dom.modeLiveBtn, () => selectMode('live'));
  bindTap(dom.modeDemoBtn, () => selectMode('demo'));

  bindTap(dom.agentConnectBtn, () => applyAgentUrl());
  if (dom.agentUrl) {
    dom.agentUrl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); applyAgentUrl(); }
    });
  }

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

  // The agent can serve this dashboard on http://<pc-ip>:5000/. When it does,
  // window.__HNS_AGENT_ORIGIN__ is injected when the agent serves this page:
  // use that origin for the API so a phone gets Live Mode with no mixed-content
  // block and no address typing.
  // The agent serves this dashboard on its own origin and injects the API
  // base (plus the LAN access code). Nothing is hardcoded: a phone opening
  // http://<pc-ip>:5000/ automatically talks to that same origin. On the
  // https GitHub Pages site the field starts empty and the user opens the
  // agent dashboard or enters the address it prints.
  const savedAgentUrl = storage.get('hns_agent_url');
  const savedAgentToken = storage.get('hns_agent_token');

  // Detect whether this page is served by the agent (same origin, injected
  // origin/token) or loaded from an external host (GitHub Pages, static
  // server, file://). On https pages without injection, LIVE mode cannot
  // work because browsers block https->http mixed-content requests. The
  // user must open the agent-served URL (http://<lan-ip>:5000/) instead.
  const isAgentServed = Boolean(window.__HNS_AGENT_ORIGIN__);
  const isHttpsExternal = location.protocol === 'https:' && !isAgentServed;

  if (isAgentServed) {
    agentUrl = normalizeAgentUrl(window.__HNS_AGENT_ORIGIN__);
    agentToken = String(window.__HNS_AGENT_TOKEN__ || '');
  } else if (isHttpsExternal) {
    // GitHub Pages / external https: a saved localhost agent URL from local
    // development is invalid here (127.0.0.1 means the user's browser, not
    // the agent host). Clear it and default to Demo mode.
    if (savedAgentUrl && /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])/i.test(savedAgentUrl)) {
      storage.remove('hns_agent_url');
      storage.remove('hns_agent_token');
      if (dom.agentUrl) dom.agentUrl.value = '';
      if (dom.agentToken) dom.agentToken.value = '';
    }
    agentUrl = '';
    agentToken = '';
  } else {
    agentUrl = normalizeAgentUrl(savedAgentUrl || defaultAgentUrl());
    agentToken = savedAgentToken || '';
  }
  if (dom.agentUrl) dom.agentUrl.value = agentUrl;
  if (dom.agentToken) dom.agentToken.value = agentToken;

  const savedSubnet = storage.get('hns_subnet');
  dom.subnetInput.value = savedSubnet || '192.168.1.0/24';

  // Restore the last explicit choice. If the user never chose, default to Demo
  // and upgrade to Live automatically when the agent answers. On external
  // https pages, always default to Demo because Live mode cannot connect.
  const savedMode = storage.get('hns_mode');
  const initialMode = isHttpsExternal ? 'demo' : (savedMode === 'live' ? 'live' : 'demo');
  renderEmpty();
  setMode(initialMode === 'live' ? 'live' : 'demo', { silent: true, persist: false });
  await connectToAgent({ autoSwitch: initialMode !== 'demo' });
  startHealthChecks();
  // If we know an agent address but it didn't answer at boot, start the
  // reconnection monitor so the agent is picked up as soon as it starts.
  if (agentUrl && !agentOnline) {
    startReconnectMonitor();
  }
});

// ---------------------------------------------------------------
// Sidebar navigation / views
// ---------------------------------------------------------------
// Each sidebar entry maps a hash to one view. The original section IDs
// (#devices, #risk-assessment, #export, #scan-history) are still the targets,
// and legacy links keep working, so nothing that linked to them breaks.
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
    // Manual hash edits and the original quick links still select a view.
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
// Agent communication
// ---------------------------------------------------------------
function normalizeAgentUrl(raw) {
  let s = String(raw == null ? '' : raw).trim();
  if (!s) return '';
  if (!/^https?:\/\//i.test(s)) s = 'http://' + s;
  return s.replace(/\/+$/, '');
}

// No hardcoded localhost or laptop IP:
//   - agent-served page  -> the injected origin (same origin as the page)
//   - http static page   -> the same hostname the page was loaded from
//   - file:// page       -> http://127.0.0.1:5000 (local agent on this machine)
//   - https GitHub Pages -> empty; LIVE mode cannot work from an https page
//                           calling an http agent (mixed content blocked).
//                           Open the agent-served URL (http://<lan-ip>:5000/)
//                           for Live Mode.
function defaultAgentUrl(loc = location, injectedOrigin = window.__HNS_AGENT_ORIGIN__) {
  if (injectedOrigin) return normalizeAgentUrl(injectedOrigin);
  if (!loc) return '';
  // file:// pages can't derive an origin from the URL, so default to the
  // local agent on this machine. This lets users open index.html directly
  // on their laptop and have Live Mode just work.
  // The OC browser reports file:// pages as protocol "oc-preview:".
  if (loc.protocol === 'file:' || loc.protocol === 'oc-preview:') {
    return 'http://127.0.0.1:' + DEFAULT_AGENT_PORT;
  }
  // https pages (e.g. GitHub Pages) cannot call an http agent due to
  // mixed-content blocking. Return empty so the user is guided to open
  // the agent-served URL instead.
  if (loc.protocol === 'https:') return '';
  if (loc.protocol !== 'http:' || !loc.hostname) return '';
  let host = String(loc.hostname);
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (host.includes(':')) host = '[' + host + ']';
  return loc.protocol + '//' + host + ':' + DEFAULT_AGENT_PORT;
}

async function agentFetch(path, options = {}) {
  if (!agentUrl) throw new Error('No agent address');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), AGENT_TIMEOUT_MS);
  const headers = Object.assign({}, options.headers || {});
  if (agentToken) headers['X-HNS-Token'] = agentToken;
  try {
    const res = await fetch(agentUrl + path, { ...options, headers, signal: controller.signal });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

// "Connect" button in the Live panel: the address comes from the agent's own
// banner (never baked into the page). The access code is only needed in LAN
// mode when this page is not the one served by the agent.
async function applyAgentUrl() {
  if (!dom.agentUrl) return;
  const next = normalizeAgentUrl(dom.agentUrl.value);
  const nextToken = dom.agentToken ? dom.agentToken.value.trim() : '';
  if (!next) {
    toast('Enter the agent address printed when the agent starts.', 'error');
    return;
  }
  dom.agentUrl.value = next;
  const previous = agentUrl;
  const previousToken = agentToken;
  agentUrl = next;
  agentToken = nextToken;
  const ok = await connectToAgent({ autoSwitch: false });
  if (ok) {
    stopReconnect();
    storage.set('hns_agent_url', next);
    storage.set('hns_agent_token', nextToken);
    if (!scanning) setMode('live');
    toast('Connected to agent at ' + next, 'info');
  } else {
    startReconnectMonitor();
    const reason = agentOfflineHint();
    agentUrl = previous;
    agentToken = previousToken;
    dom.agentUrl.value = previous;
    toast(reason, 'error');
  }
}

async function connectToAgent({ autoSwitch = false } = {}) {
  try {
    const status = await agentFetch('/status');
    agentOnline = true;
    lastAgentError = '';
    if (status.subnet && !storage.get('hns_subnet')) {
      dom.subnetInput.value = status.subnet;
    }
    if (autoSwitch && !scanning) setMode('live', { silent: true, persist: false });
    updateModeUI();
    return true;
  } catch (err) {
    agentOnline = false;
    lastAgentError = (err && err.message) ? err.message : 'network';
    updateModeUI();
    return false;
  }
}

// Stop any active reconnection retry loop.
function stopReconnect() {
  if (reconnectTimer) { clearInterval(reconnectTimer); reconnectTimer = null; }
  reconnectAttempts = 0;
}

// Background reconnection monitor. Tries /status every RECONNECT_INTERVAL_MS
// until the agent answers, then stops. Used when the agent starts after the
// page has loaded, or when it comes back after an outage.
function startReconnectMonitor() {
  stopReconnect();
  if (!agentUrl) return; // nothing to connect to yet

  const tryConnect = async () => {
    const ok = await connectToAgent({
      autoSwitch: currentMode === 'live' && !scanning
    });
    if (ok) {
      stopReconnect();
      toast('Connected to agent at ' + agentUrl, 'info');
    } else {
      reconnectAttempts += 1;
      if (reconnectAttempts >= RECONNECT_MAX_ATTEMPTS) {
        stopReconnect();
      }
    }
  };

  tryConnect();
  reconnectTimer = setInterval(tryConnect, RECONNECT_INTERVAL_MS);
}

// Lightweight health + recovery check.
// - While online: verify the agent still answers (detect dropouts).
// - While offline: keep trying /status so the agent is picked up as soon as it
//   starts, without requiring the user to click Connect.
function startHealthChecks() {
  if (healthTimer) clearInterval(healthTimer);
  healthTimer = setInterval(async () => {
    if (scanning) return;
    if (agentOnline) {
      try {
        await agentFetch('/status');
      } catch {
        agentOnline = false;
        updateModeUI();
        toast('Agent went offline - press Live to reconnect, or use Demo Mode.', 'error');
        startReconnectMonitor();
      }
    } else {
      await connectToAgent({
        autoSwitch: currentMode === 'live' && !scanning
      });
    }
  }, 5000);
}

function agentLost() {
  agentOnline = false;
  scanning = false;
  clearTimeout(demoTimer);
  clearDemoProgressTimers();
  if (dom.scanProgress && !dom.scanProgress.hidden) {
    failScanProgress('Agent connection lost before the scan finished.');
  }
  // Keep the mode the user picked: a failed agent call must not silently flip
  // the switch back to Demo, which looked like "the button does nothing".
  updateModeUI();
  toast('Agent connection lost - press Live to reconnect, or use Demo Mode.', 'error');
  // Start trying to reconnect immediately instead of waiting for the next
  // health-check interval.
  if (agentUrl) startReconnectMonitor();
}

// ---------------------------------------------------------------
// Mode handling (one-tap switch, works the same on desktop and mobile)
// ---------------------------------------------------------------
function selectMode(mode) {
  if (scanning) { toast('Cannot switch mode during an active scan.', 'error'); return; }

  if (mode === 'demo') {
    stopReconnect();
    setMode('demo');
    return;
  }

  // Live: switch immediately so the button state is never misleading, then
  // check the agent in the background. If the agent isn't reachable yet, start
  // the reconnection monitor so it picks up automatically when the agent
  // starts (or comes back online).
  const typed = dom.agentUrl ? normalizeAgentUrl(dom.agentUrl.value) : agentUrl;
  if (typed !== agentUrl) {
    agentUrl = typed;
    if (dom.agentUrl) dom.agentUrl.value = typed;
  }
  if (dom.agentToken) agentToken = dom.agentToken.value.trim();
  setMode('live');
  connectToAgent({ autoSwitch: false }).then((ok) => {
    if (ok) {
      stopReconnect();
      storage.set('hns_agent_url', agentUrl);
    } else {
      toast(agentOfflineHint(), 'error');
      startReconnectMonitor();
    }
  });
}

// Kept for keyboard shortcuts / backwards compatibility.
function toggleMode() {
  selectMode(currentMode === 'live' ? 'demo' : 'live');
}

// A phone cannot reach 127.0.0.1 on your PC, and desktop browsers block plain
// http requests made from an https page to a LAN address.
function isLoopbackAgent() {
  return /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:|\/|$)/i.test(agentUrl);
}
// True when the dashboard itself runs on this machine (not on a phone/LAN device).
function pageIsLocal() {
  return location.protocol === 'file:' ||
    /^(127\.0\.0\.1|localhost|\[::1\])$/i.test(location.hostname);
}
function mixedContentBlocked() {
  // Mixed content is only a problem when the page is HTTPS and the agent is HTTP.
  // HTTPS page + HTTPS agent is fine (CORS allows the Pages origin).
  return location.protocol === 'https:' && /^http:\/\//i.test(agentUrl) && !isLoopbackAgent();
}
function agentOfflineHint() {
  if (!agentUrl) {
    return 'No agent connected. Start the agent and open the dashboard URL it prints ' +
      '("py agent.py --lan" for phones), then press Live again.';
  }
  if (lastAgentError === 'HTTP 401') {
    return 'Access code required. Copy the code printed by the agent into the ' +
      'Access code field and press Connect.';
  }
  if (mixedContentBlocked()) {
    return 'This https page cannot call an http agent (' +
      agentUrl.replace(/^https?:\/\//i, '') + '). Open the agent dashboard URL ' +
      'printed by the agent on this device, or use Demo Mode.';
  }
  if (isLoopbackAgent() && !pageIsLocal()) {
    return 'A phone cannot reach this computer through a loopback address. ' +
      'Run "py agent.py --lan" and open the dashboard URL it prints on this device.';
  }
  if (!isLoopbackAgent()) {
    return 'No agent at ' + agentUrl + '. Start it with: py agent.py --lan';
  }
  return 'Agent offline. Start it with: py agent.py';
}

function setMode(mode, opts = {}) {
  currentMode = mode;
  if (opts.persist !== false) storage.set('hns_mode', mode);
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
  dom.modeBadge.setAttribute('role', 'status');
  dom.modeBadge.setAttribute('aria-live', 'polite');
  if (dom.modeLiveBtn) {
    dom.modeLiveBtn.setAttribute('aria-pressed', live ? 'true' : 'false');
    dom.modeLiveBtn.classList.toggle('active', live);
  }
  if (dom.modeDemoBtn) {
    dom.modeDemoBtn.setAttribute('aria-pressed', live ? 'false' : 'true');
    dom.modeDemoBtn.classList.toggle('active', !live);
  }
  dom.modeSwitcher.classList.toggle('live', live);

  // Info panels
  dom.demoInfo.style.display = live ? 'none' : 'block';
  dom.liveInfo.style.display = live ? 'block' : 'none';

  // Connection status line - always reports the real agent state
  let statusHtml;
  if (agentOnline) {
    statusHtml = '<span style="color: var(--success);">Agent online at ' + escapeHtml(agentUrl) +
      '</span> - ' + (live ? 'Live Mode active.' : 'Live Mode available, currently showing Demo data.');
  } else if (!agentUrl) {
    statusHtml = '<span style="color: var(--warning);">No agent connected - ' +
      (live ? 'Live Mode selected.' : 'Demo Mode only.') +
      '</span> Start the agent and open the dashboard URL it prints ' +
      '(<code>py agent.py --lan</code> for phones), or enter the agent address above.';
  } else {
    let hint;
    if (lastAgentError === 'HTTP 401') {
      hint = 'Access code required: copy the code printed in the agent window into ' +
        'the <strong>Access code</strong> field and press <strong>Connect</strong>.';
    } else if (isLoopbackAgent() && !pageIsLocal()) {
      hint = 'A phone cannot reach a loopback address on your PC. Run ' +
        '<code>py agent.py --lan</code> and open the dashboard URL it prints ' +
        'on this device - the agent serves this same page.';
    } else if (isLoopbackAgent()) {
      hint = 'Start it with <code>py agent.py</code> and press <strong>Live</strong> again.';
    } else if (mixedContentBlocked()) {
      hint = 'This https page cannot call an http agent. ' +
        '<a href="' + escapeHtml(agentUrl) + '/" target="_blank" rel="noopener">' +
        'Open the agent dashboard on this device</a>.';
    } else {
      hint = 'Start it with <code>py agent.py --lan</code> and press <strong>Live</strong> again.';
    }
    statusHtml = '<span style="color: var(--warning);">Agent offline - ' +
      (live ? 'Live Mode selected, waiting for the agent.' : 'Demo Mode only.') +
      '</span> ' + hint;
  }
  dom.connectionStatus.innerHTML = statusHtml;

  // Buttons
  dom.scanBtn.disabled = scanning;
  dom.stopBtn.style.display = scanning ? 'inline-block' : 'none';
  dom.exportBtn.disabled = currentDevices.length === 0;
  updateSummaryCards();
}

// ---------------------------------------------------------------
// Scan progress
// ---------------------------------------------------------------
// Live progress comes from the agent's /status payload (phase + percent +
// counters). Demo Mode walks through the same visual treatment with its own
// labelled milestones so the two modes never look like real scanning.
const PROGRESS_PHASE_LABELS = {
  starting: 'Preparing live scan',
  discovering: 'Discovering network neighbours',
  sweeping: 'Probing network hosts',
  ports: 'Checking common ports',
  finalizing: 'Finalising scan results',
  complete: 'Scan complete',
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

function beginScanProgress(mode) {
  if (!dom.scanProgress) return;
  clearTimeout(progressHideTimer);
  progressHideTimer = null;
  clearDemoProgressTimers();
  dom.scanProgress.hidden = false;
  dom.scanProgress.classList.remove('is-complete', 'is-error', 'is-demo', 'is-live');
  dom.scanProgress.classList.add(mode === 'demo' ? 'is-demo' : 'is-live');
  setScanProgress(2,
    mode === 'demo' ? 'Preparing demo scan' : 'Preparing live scan',
    mode === 'demo'
      ? 'Generating sample devices - no real scanning occurs.'
      : 'Contacting the local agent...');
}

function applyAgentProgress(progress) {
  if (!progress || !dom.scanProgress) return;
  const phase = String(progress.phase || '');
  const percent = Number(progress.percent) || 0;
  let meta = progress.detail || '';
  if (phase === 'sweeping' && progress.total) {
    meta = 'Probing ' + progress.current + ' of ' + progress.total + ' addresses' +
      (progress.devices ? ' - ' + progress.devices + ' responsive so far' : '') + '.';
  } else if (phase === 'ports' && progress.total) {
    meta = 'Checking ' + progress.current + ' of ' + progress.total +
      ' device(s) for open TCP ports.';
  }
  dom.scanProgress.classList.remove('is-complete', 'is-error');
  if (phase === 'complete') dom.scanProgress.classList.add('is-complete');
  if (phase === 'error') dom.scanProgress.classList.add('is-error');
  setScanProgress(percent, PROGRESS_PHASE_LABELS[phase] || 'Scanning network', meta);
}

function finishScanProgress(label, meta) {
  if (!dom.scanProgress || dom.scanProgress.hidden) return;
  dom.scanProgress.classList.remove('is-error');
  dom.scanProgress.classList.add('is-complete');
  setScanProgress(100, label || 'Scan complete', meta || '');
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
  setScanProgress(current, 'Scan failed', meta || 'The scan could not be completed.');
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

// ---------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------
async function startScan() {
  if (scanning) return;

  // Accept bare IPv4/IPv6 addresses too: add a sensible prefix if missing.
  let subnet = normalizeSubnet(dom.subnetInput.value);

  // Empty input: fall back to the agent's detected subnet, then a default.
  if (!subnet && currentMode === 'live') {
    try {
      const status = await agentFetch('/status');
      subnet = normalizeSubnet(status.subnet || '');
    } catch { /* agentLost() handles the UI below */ }
  }
  if (!subnet) subnet = '192.168.1.0/24';

  dom.subnetInput.value = subnet;

  if (!validateSubnet(subnet)) {
    toast('Invalid subnet. Use CIDR, e.g. 192.168.1.0/24 or 2a00:f28:481:1f49::/64', 'error');
    return;
  }
  storage.set('hns_subnet', subnet);

  if (currentMode === 'demo') { startDemoScan(); return; }

  // Live mode requires an agent connection. If we aren't connected yet, start
  // the reconnection monitor and tell the user what to do.
  if (!agentOnline) {
    startReconnectMonitor();
    toast('Agent not connected - starting Live Mode and reconnecting...', 'warn');
  }
  await startLiveScan(subnet);
}

async function startLiveScan(subnet) {
  scanning = true;
  pollCount = 0;
  beginScanProgress('live');
  updateModeUI();

  try {
    const sub = await agentFetch('/subnet', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cidr: subnet })
    });
    if (!sub.valid) {
      scanning = false;
      failScanProgress('Agent rejected the subnet: ' + (sub.reason || 'invalid') + '.');
      updateModeUI();
      toast('Agent rejected subnet: ' + (sub.reason || 'invalid'), 'error');
      return;
    }
    const res = await agentFetch('/scan');
    if (res.status === 'already_scanning') {
      // Attach to the running scan and pick up its progress from /status.
    } else {
      setScanProgress(4, 'Starting live scan', 'Waiting for the local agent to begin...');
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
    failScanProgress('Scan timed out. Try Refresh in a moment.');
    updateModeUI();
    toast('Scan timed out - try Refresh in a moment.', 'error');
    return;
  }
  if (pollTimer) clearTimeout(pollTimer);
  pollTimer = setTimeout(async () => {
    if (!scanning) return;
    try {
      const status = await agentFetch('/status');
      if (status.scanning) {
        if (status.progress) {
          applyAgentProgress(status.progress);
        } else {
          // Older agent: estimate from polling so the UI still gives feedback.
          const estimate = Math.min(92, 6 + pollCount * 2);
          setScanProgress(estimate, 'Scanning network',
            'Waiting for the local agent to finish...');
        }
        pollForResults();
        return;
      }
      const results = await agentFetch('/results');
      renderLiveResults(results, { addHistory: true });
      scanning = false;
      finishScanProgress('Live scan complete',
        ((results.devices || []).length) + ' device(s) found.');
      updateModeUI();
    } catch { agentLost(); }
  }, POLL_INTERVAL_MS);
}

function renderLiveResults(results, { addHistory = false } = {}) {
  const devices = (results.devices || []).map(d => ({
    ip: d.ip,
    mac: d.mac,
    hostname: d.hostname,
    vendor: d.vendor,
    riskLevel: d.risk_level,
    riskDetails: d.risk_details,
    openPorts: d.open_ports || [],
    status: 'Online',
    isDemo: false
  }));
  currentDevices = devices;
  currentDuplicates = Array.isArray(results.duplicates) ? results.duplicates : [];
  renderDevices();
  if (addHistory) {
    addHistoryEntry('live', devices.length, devices, results.subnet);
  }
  toast(devices.length
    ? `Live scan complete - ${devices.length} device(s) found.`
    : 'Live scan complete - no devices answered.', 'info');
}

function startDemoScan() {
  scanning = true;
  beginScanProgress('demo');
  updateModeUI();
  renderEmpty();

  if (demoTimer) clearTimeout(demoTimer);
  demoProgressTimers.push(setTimeout(() => {
    if (scanning && currentMode === 'demo') {
      setScanProgress(34, 'Building sample inventory',
        'Selecting clearly labelled demo devices...');
    }
  }, 280));
  demoProgressTimers.push(setTimeout(() => {
    if (scanning && currentMode === 'demo') {
      setScanProgress(68, 'Scoring sample devices',
        'Calculating example risk levels...');
    }
  }, 620));
  demoProgressTimers.push(setTimeout(() => {
    if (scanning && currentMode === 'demo') {
      setScanProgress(88, 'Preparing demo results',
        'Sample data only - no network traffic is generated.');
    }
  }, 980));

  demoTimer = setTimeout(() => {
    demoProgressTimers = [];
    // Sample subset, clearly labelled DEMO
    const shuffled = [...DEMO_DEVICES].sort(() => 0.5 - Math.random());
    const picked = shuffled.slice(0, Math.max(2, Math.floor(Math.random() * DEMO_DEVICES.length) + 1));
    currentDevices = picked.map(d => ({ ...d, isDemo: true, status: 'Online' }));
    currentDuplicates = [];
    renderDevices();
    addHistoryEntry('demo', currentDevices.length, currentDevices, dom.subnetInput.value);
    scanning = false;
    finishScanProgress('Demo scan complete',
      currentDevices.length + ' sample device(s) - not real scan results.');
    updateModeUI();
    toast('Demo scan complete - sample data only.', 'info');
  }, 1200);
}

function stopScan() {
  if (!scanning) return;
  if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
  if (demoTimer) { clearTimeout(demoTimer); demoTimer = null; }
  clearDemoProgressTimers();
  if (currentMode === 'live') {
    agentFetch('/stop').catch(() => {});
  }
  stopScanProgress();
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
}

function renderDevices() {
  dom.deviceBody.innerHTML = '';
  dom.noDevices.style.display = 'none';
  dom.devicesTable.style.display = 'block';

  const demo = currentDevices.some(d => d.isDemo);
  dom.dataBanner.style.display = 'block';
  dom.dataBanner.className = 'data-banner ' + (demo ? 'demo' : 'live');
  dom.dataBanner.textContent = demo
    ? 'DEMO DATA - sample devices only. These are not real scan results.'
    : 'LIVE DATA - real scan results from the local agent.';

  if (dom.duplicateWarning) {
    if (!demo && currentDuplicates.length) {
      dom.duplicateWarning.style.display = 'block';
      dom.duplicateWarning.textContent = 'Duplicate IP address detected: ' +
        currentDuplicates.map(d => `${d.ip} (${d.entries} ARP entries)`).join(', ') +
        ' - possible address conflict.';
    } else {
      dom.duplicateWarning.style.display = 'none';
    }
  }

  let totalPorts = 0;
  let risky = 0;
  const counts = { High: 0, Medium: 0, Low: 0 };

  currentDevices.forEach(d => {
    totalPorts += d.openPorts.length;
    if (d.riskLevel === 'High' || d.riskLevel === 'Medium') risky += 1;
    counts[d.riskLevel] = (counts[d.riskLevel] || 0) + 1;

    const riskClass = d.riskLevel === 'High' ? 'high' : d.riskLevel === 'Medium' ? 'medium' : 'low';
    const portsHtml = d.openPorts.length
      ? d.openPorts.map(p => `<span class="port-chip" title="${getPortReason(p)}">${p}/${getServiceName(p)}</span>`).join(' ')
      : '<span class="port-chip none">none detected</span>';

    const row = document.createElement('tr');
    if (d.isDemo) row.className = 'demo-row';
    row.innerHTML = `
      <td class="ip">${escapeHtml(d.ip)}${d.isDemo ? ' <span class="demo-tag">DEMO</span>' : ''}</td>
      <td>${escapeHtml(d.mac || 'unavailable')}</td>
      <td>${escapeHtml(d.hostname || 'unknown')}</td>
      <td>${escapeHtml(d.vendor || 'Unknown')}</td>
      <td><span class="status online">${escapeHtml(d.status || 'Online')}</span></td>
      <td><span class="risk ${riskClass}" title="${escapeHtml((d.riskDetails && d.riskDetails[0]) || getRiskReason(d.riskLevel))}">${d.riskLevel}</span></td>
      <td>${portsHtml}</td>`;
    dom.deviceBody.appendChild(row);
  });

  dom.deviceCount.textContent = currentDevices.length;
  dom.openPorts.textContent = totalPorts;
  dom.riskCount.textContent = risky;
  updateRiskStats(counts.High, counts.Medium, counts.Low);
  dom.exportBtn.disabled = currentDevices.length === 0;
  updateSummaryCards();
}

function updateRiskStats(high, medium, low) {
  dom.highCount.textContent = high;
  dom.mediumCount.textContent = medium;
  dom.lowCount.textContent = low;
  dom.riskStats.style.display = (high + medium + low) > 0 ? 'grid' : 'none';
}

// Keep the overview cards derived from the same data as the table/history so
// the summary never disagrees with the detailed views.
function updateSummaryCards() {
  if (!dom.riskCard) return;
  let online = 0;
  let unknown = 0;
  let high = 0;
  let medium = 0;
  let risky = 0;
  let withPorts = 0;
  currentDevices.forEach(d => {
    if ((d.status || 'Online') === 'Online') online += 1;
    if (!d.mac || d.mac === 'unavailable') unknown += 1;
    if ((d.openPorts || []).length > 0) withPorts += 1;
    if (d.riskLevel === 'High') { high += 1; risky += 1; }
    else if (d.riskLevel === 'Medium') { medium += 1; risky += 1; }
  });

  if (dom.onlineCount) dom.onlineCount.textContent = online;
  if (dom.unknownCount) dom.unknownCount.textContent = unknown;
  if (dom.openPortsMeta) {
    dom.openPortsMeta.textContent = currentDevices.length
      ? withPorts + ' device' + (withPorts === 1 ? '' : 's') + ' exposing services'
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
          (latest.mode === 'live' ? 'LIVE' : 'DEMO') +
          (time ? ' \u00b7 ' + time : '') +
          ' \u00b7 ' + count + ' device' + (count === 1 ? '' : 's');
      }
    } else {
      dom.lastScan.textContent = '\u2014';
      if (dom.lastScanMeta) dom.lastScanMeta.textContent = 'No completed scans yet';
    }
  }

  if (dom.sourceMode) {
    const live = currentMode === 'live';
    dom.sourceMode.textContent = live ? 'LIVE' : 'DEMO';
    dom.sourceMode.className = 'source-pill ' + (live ? 'live' : 'demo');
  }
  if (dom.sourceDetail) {
    dom.sourceDetail.textContent = currentMode === 'live'
      ? (agentOnline ? 'Connected to local agent' : 'Agent not connected')
      : 'Sample data only';
  }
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
      <span class="history-mode ${e.mode}">${e.mode === 'live' ? 'LIVE' : 'DEMO'}</span>
      <strong>${escapeHtml(e.date)}</strong> - ${e.devices} device(s), ${e.risky} risky - ${escapeHtml(e.subnet || '')}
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
  const mode = currentDevices.some(d => d.isDemo) ? 'DEMO' : 'LIVE';
  const header = 'IP Address,MAC Address,Hostname,Vendor,Status,Risk Level,Open Ports,Scan Mode';
  const rows = currentDevices.map(d => [
    d.ip || '', d.mac || 'unavailable', d.hostname || 'unknown', d.vendor || 'Unknown',
    d.status || 'Online', d.riskLevel || 'Low', (d.openPorts || []).join('; '), mode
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
/**
 * Normalise user input into CIDR notation.
 * - trims whitespace
 * - strips an IPv6 zone id (fe80::1%12 -> fe80::1)
 * - adds /24 for bare IPv4 and /64 for bare IPv6
 * @param {string} raw
 * @returns {string}
 */
function normalizeSubnet(raw) {
  let s = String(raw == null ? '' : raw).trim();
  if (!s) return '';
  s = s.replace(/%[0-9a-zA-Z]+$/, '');   // drop IPv6 zone id
  if (s.includes('/')) return s;
  return s + (s.includes(':') ? '/64' : '/24');
}

/**
 * Validate subnet CIDR notation (IPv4 or IPv6)
 * @param {string} subnet - Subnet to validate
 * @returns {boolean} - Whether valid
 */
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
    // Basic IPv6 shape check: 2-8 groups, at most one '::'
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

// ============================================================
// END OF SCRIPT.js
// ============================================================
"use strict";

const PREF_KEY = "hns-dashboard-prefs";
const STATE_LABELS = { idle: "Idle", running: "Scanning", done: "Complete", cancelled: "Stopped", error: "Error" };
const RISK_LABELS = { high: "High", medium: "Medium", low: "Low", none: "No known exposure" };

// --- Agent detection & communication ---
const AGENT_URL = "http://127.0.0.1:5000";
let agentConnected = false;
let agentDemoMode = true; // true = using demo data, false = live data from agent
let lastScanMeta = { subnet: "", scannedAt: "", portsScanned: 0 };

// Try to connect to the local agent on page load
document.addEventListener("DOMContentLoaded", () => {
  checkAgentStatus();
  restorePreferences();
  init();
});

// Check if the local agent is reachable
async function checkAgentStatus() {
  try {
    const resp = await fetch(`${AGENT_URL}/api/info`, { cache: "no-store", headers: { Accept: "application/json" } });
    if (resp.ok) {
      agentConnected = true;
      agentDemoMode = false;
      document.getElementById("agent-status").textContent = "Agent connected";
      document.getElementById("agent-status").className = "pill connected";
      document.getElementById("agent-disclaimer").textContent =
        "Live data from local network scanner agent. All scan data is real and from your authorized network.";
      // Populate initial data from agent
      await refreshView();
    } else {
      fallbackToDemo();
    }
  } catch (e) {
    // Agent not reachable - use demo mode
    fallbackToDemo();
  }
}

// Show demo mode with clear labeling
function fallbackToDemo() {
  agentConnected = true; // we have a "connection" to demo data
  agentDemoMode = true;
  document.getElementById("agent-status").textContent = "Demo mode";
  document.getElementById("agent-status").className = "pill";
  document.getElementById("agent-disclaimer").textContent =
    "No local scanner agent detected. Showing curated demonstration data. " +
    "Run a local agent on 127.0.0.1:5000 for real network scans. " +
    "Only scan networks you own or have explicit permission to test.";
  // Initialize with demo data
  initDemoData();
}

// ---------------------------------------------------------------------------
// Demo data: curated educational examples, NOT real network scan results.
// These addresses (127.0.0.1, 10.0.0.1 etc.) are examples only.
// ---------------------------------------------------------------------------
const DEMO_DEVICES = [
  {
    ip: "127.0.0.1",
    mac: "00:11:22:33:44:55",
    hostname: "localhost",
    vendor: "Apple, Inc.",
    os_guess: "Windows / Samba",
    risk: "high",
    ports: [
      { port: 135, service: "msrpc", risk: "medium", reason: "Windows RPC endpoint is exposed.", recommendation: "Block RPC at the router/firewall and keep Windows patched." },
      { port: 445, service: "smb", risk: "high", reason: "SMB file sharing is exposed; a common ransomware target.", recommendation: "Keep SMB inside the trusted LAN, disable SMBv1 and require strong accounts." },
    ],
    risk_reason: "2 service(s) with elevated exposure: 445/smb (high), 135/msrpc (medium). Exposure is potential, not proof of compromise.",
    risk_counts: { high: 1, medium: 1, low: 0, none: 0 },
    compromise: { assessed: false, label: "No compromise inferred", note: "Open ports are not evidence of compromise." },
    service_note: "Service names are inferred from default TCP port assignments and may be inaccurate.",
  },
  {
    ip: "10.0.0.1",
    mac: "AA:BB:CC:DD:EE:FF",
    hostname: "router",
    vendor: "TP-Link Technologies Co.",
    os_guess: "Linux / Unix / embedded",
    risk: "low",
    ports: [
      { port: 80, service: "http", risk: "low", reason: "Unencrypted HTTP service.", recommendation: "Prefer HTTPS and protect the admin page with a strong password." },
      { port: 443, service: "https", risk: "low", reason: "HTTPS is encrypted and usually expected on routers.", recommendation: "Keep firmware updated and use a unique admin password." },
    ],
    risk_reason: "No open TCP ports were detected among the scanned ports, so no exposure was inferred. This is not a full security audit.",
    risk_counts: { high: 0, medium: 0, low: 0, none: 1 },
    compromise: { assessed: false, label: "No compromise inferred", note: "Open ports are not evidence of compromise." },
    service_note: "Service names are inferred from default TCP port assignments and may be inaccurate.",
  },
  {
    ip: "192.168.1.42",
    mac: "3C:22:FB:11:22:33",
    hostname: "printer",
    vendor: "Brother Industries, Ltd.",
    os_guess: "Linux / Unix / embedded",
    risk: "medium",
    ports: [
      { port: 9100, service: "jetdirect", risk: "medium", reason: "Raw JetDirect printing usually accepts jobs without authentication and can be abused to print unwanted pages or read printer status.", recommendation: "Disable raw printing if it is unused and restrict printer access." },
    ],
    risk_reason: "1 service(s) with elevated exposure: 9100/jetdirect (medium). Exposure is potential, not proof of compromise.",
    risk_counts: { high: 0, medium: 1, low: 0, none: 0 },
    compromise: { assessed: false, label: "No compromise inferred", note: "Open ports are not evidence of compromise." },
    service_note: "Service names are inferred from default TCP port assignments and may be inaccurate.",
  },
];

// ---------------------------------------------------------------------------
// Initialize the dashboard (called on first load and after agent status changes)
// ---------------------------------------------------------------------------
function init() {
  // (demo mode already set up by checkAgentStatus / fallbackToDemo)
  loadDevices(); // renders demo data or fetches from agent
  startPolling();
}

// ---------------------------------------------------------------------------
// Load devices: demo data if no agent, otherwise fetch from agent API
// ---------------------------------------------------------------------------
async function loadDevices() {
  let payload;
  if (agentDemoMode) {
    // Use demo data, but mark the scanned subnet as "demo"
    payload = {
      devices: DEMO_DEVICES,
      subnet: "10.0.0.0/8 (demo range)",
      scanned_at: new Date().toISOString().slice(0, 16).replace("T", " "),
      ports_scanned: 25,
    };
  } else {
    try {
      const r = await fetch(`${AGENT_URL}/api/devices`, { cache: "no-store" });
      if (!r.ok) throw new Error("Agent API error");
      payload = await r.json();
      // Ensure we have the extra fields we need
      payload.devices.forEach(d => {
        if (!d.risk_reason) d.risk_reason = "Exposure summary not provided by agent.";
        if (!d.compromise) d.compromise = { assessed: false, label: "No compromise inferred", note: "Open ports are not evidence of compromise." };
        if (!d.service_note) d.service_note = "Service names are inferred from default TCP port assignments.";
      });
    } catch (err) {
      showError(`Could not load devices from agent: ${err.message}`);
      fallbackToDemo();
      payload = { devices: DEMO_DEVICES, subnet: "demo range", scanned_at: new Date().toISOString().slice(0, 16).replace("T", " "), ports_scanned: 25 };
    }
  }
  renderDevices(payload);
}

// ---------------------------------------------------------------------------
// Render devices (called with demo or live data)
// ---------------------------------------------------------------------------
function renderDevices(payload) {
  const devices = Array.isArray(payload && payload.devices) ? payload.devices : [];
  const totalHigh = devices.reduce((sum, d) => sum + (d.risk_counts?.high || 0), 0);
  const totalMedium = devices.reduce((sum, d) => sum + (d.risk_counts?.medium || 0), 0);
  const totalPorts = devices.reduce((sum, d) => sum + (Array.isArray(d.ports) ? d.ports.length : 0), 0);

  lastScanMeta = { subnet: payload.subnet || "", scannedAt: payload.scanned_at || "", portsScanned: payload.ports_scanned || 0 };

  const tbody = document.getElementById("devices-body");
  tbody.replaceChildren();

  for (const device of devices) {
    const ports = Array.isArray(device.ports) ? device.ports : [];
    const row = document.createElement("tr");
    if (device.risk === "high") row.classList.add("row-high");

    // Device cell
    const ipCell = document.createElement("td");
    const ipSpan = document.createElement("span"); ipSpan.className = "ip"; ipSpan.textContent = device.ip || "unknown";
    ipCell.appendChild(ipSpan);
    if (device.hostname) {
      const hostSpan = document.createElement("span"); hostSpan.className = "hostname"; hostSpan.textContent = device.hostname;
      ipCell.appendChild(hostSpan);
    }
    row.appendChild(ipCell);

    // Simple cells
    row.appendChild(document.createTextNode(device.mac || "—"));
    row.appendChild(document.createTextNode(device.vendor || "Unknown"));
    row.appendChild(document.createTextNode(device.os_guess || "—"));

    // Exposure risk badge
    const riskCell = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `risk risk-${device.risk}`;
    badge.textContent = RISK_LABELS[device.risk] || "none";
    riskCell.appendChild(badge);
    row.appendChild(riskCell);

    // Open ports cell
    const portCell = document.createElement("td");
    if (ports.length) {
      const list = document.createElement("div"); list.className = "port-list";
      for (const entry of ports) {
        const chip = document.createElement("span");
        const r = RISK_LABELS[entry.risk] || "none";
        chip.className = `port-chip port-${r}`;
        chip.textContent = `${entry.port}/${entry.service || "tcp"}`;
        const titleParts = [`${r} exposure`];
        if (entry.reason) titleParts.push(entry.reason);
        if (entry.recommendation) titleParts.push(`Suggested: ${entry.recommendation}`);
        chip.title = titleParts.join(" — ");
        list.appendChild(chip);
      }
      portCell.appendChild(list);
    } else {
      const empty = document.createElement("span"); empty.className = "muted"; empty.textContent = "None detected";
      portCell.appendChild(empty);
    }
    row.appendChild(portCell);

    // Details button
    const detailCell = document.createElement("td");
    const detailsBtn = document.createElement("button");
    detailsBtn.type = "button"; detailsBtn.className = "btn btn-detail";
    detailsBtn.textContent = "View";
    detailsBtn.setAttribute("aria-haspopup", "dialog");
    detailsBtn.setAttribute("aria-label", `View details for ${device.ip || "device"}`);
    detailsBtn.addEventListener("click", () => openDeviceDialog(device));
    detailCell.appendChild(detailsBtn);
    row.appendChild(detailCell);

    tbody.appendChild(row);
  }

  const hasDevices = devices.length > 0;
  const table = document.getElementById("devices-table");
  const emptyState = document.getElementById("empty-state");
  const downloadBtn = document.getElementById("download-btn");

  table.hidden = !hasDevices;
  emptyState.hidden = hasDevices;
  downloadBtn.classList.toggle("is-disabled", !hasDevices);
  downloadBtn.setAttribute("aria-disabled", String(!hasDevices));

  document.getElementById("stat-devices").textContent = String(devices.length);
  document.getElementById("stat-risky").textContent = String(totalHigh + totalMedium);
  document.getElementById("stat-ports").textContent = String(totalPorts);
  document.getElementById("stat-high").textContent = String(totalHigh);

  const bits = [
    payload && payload.scanned_at ? `Last scan: ${payload.scanned_at}` : "No completed scan yet",
    payload && payload.subnet ? payload.subnet : "",
    `${devices.length} device${devices.length === 1 ? "" : "s"}`,
  ];
  document.getElementById("last-scan").textContent = bits.join(" · ");
}

// ---------------------------------------------------------------------------
// Open device details dialog
// ---------------------------------------------------------------------------
function openDeviceDialog(device) {
  const ports = Array.isArray(device.ports) ? device.ports : [];
  const risk = RISK_LABELS[device.risk] || "none";
  const counts = device.risk_counts || {};

  const dialog = document.getElementById("device-dialog");
  const q = (id) => document.getElementById(id);

  q("dialog-title").textContent = device.ip || "Device";
  q("dialog-subtitle").textContent = [
    device.hostname || "",
    `${ports.length} open port${ports.length !== 1 ? "s" : ""} detected`,
  ].filter(s => s).join(" · ");

  // Risk badge
  q("dialog-risk").className = `risk risk-${risk}`;
  q("dialog-risk").textContent = RISK_LABELS[risk];
  q("dialog-risk-reason").textContent =
    device.risk_reason || "No exposure summary was recorded for this device.";

  // Compromise notice
  const comp = device.compromise || {};
  q("dialog-compromise").textContent = [
    comp.label || "No compromise inferred",
    comp.note || "Open ports are not evidence of compromise.",
  ].join(". ");

  // Facts
  const factsContainer = q("dialog-facts");
  factsContainer.replaceChildren(
    factItem("IP address", device.ip),
    factItem("Hostname", device.hostname),
    factItem("MAC address", device.mac),
    factItem("Vendor", device.vendor),
    factItem("OS guess", device.os_guess),
    factItem("Open ports", String(ports.length)),
    factItem(
      "High / medium",
      `${counts.high || 0} / ${counts.medium || 0}`
    ),
    factItem(
      "Low / none",
      `${counts.low || 0} / ${counts.none || 0}`
    ),
    factItem("Subnet", lastScanMeta.subnet),
    factItem("Ports scanned", lastScanMeta.portsScanned ? String(lastScanMeta.portsScanned) : ""),
    factItem("Last scan", lastScanMeta.scannedAt)
  );

  // Service note
  q("dialog-service-note").textContent =
    device.service_note || "Service names are inferred from default TCP port assignments and may be inaccurate.";

  // Port detail table
  const portBody = q("dialog-ports-body");
  portBody.replaceChildren();
  for (const entry of ports) {
    const r = RISK_LABELS[entry.risk] || "none";
    const row = document.createElement("tr");
    row.classList.add(`detail-row-${r}`);
    row.innerHTML = `
      <td class="mono">${entry.port}</td>
      <td class="mono">${entry.service || "tcp"}</td>
      <td></td> <!-- will use risk badge -->
      <td class="reason-cell">${entry.reason || entry.note || "No reason recorded."}</td>
      <td class="reason-cell">${entry.recommendation || "Keep the service updated and restricted."}</td>
    `;
    // Fix risk badge cell
    const riskCell = row.cells[2];
    riskCell.innerHTML = `<span class="risk risk-${r}">${RISK_LABELS[r]}</span>`;
    portBody.appendChild(row);
  }
  const hasPorts = ports.length > 0;
  q("dialog-ports-wrap").hidden = !hasPorts;
  q("dialog-no-ports").hidden = hasPorts;

  // Show dialog
  if (typeof dialog.showModal === "function") dialog.showModal();
  else dialog.setAttribute("open", "");
  q("dialog-close").focus();
}

function factItem(label, value) {
  const div = document.createElement("div");
  const dt = document.createElement("dt"); dt.textContent = label;
  const dd = document.createElement("dd"); dd.textContent = value || "—";
  div.append(dt, dd);
  return div;
}

// ---------------------------------------------------------------------------
// Actions: scan form, stop, refresh, download CSV
// ---------------------------------------------------------------------------
document.getElementById("scan-form").addEventListener("submit", async (event) => {
  event.preventDefault(); hideError();
  const subnet = document.getElementById("subnet-input").value.trim() || null;
  const ports = document.getElementById("ports-input").value.trim() || null;

  // In demo mode, just switch to a different demo device set
  if (agentDemoMode) {
    // No real scan possible in browser; just show a different demo set
    // In a full app, would call local agent API
    showError("Network scanning from the browser is restricted for security reasons. " +
      "Run the local agent on your machine for real scans, or use the CLI tool.");
    return;
  }

  setRunning(true);
  document.getElementById("status-message").textContent = "Starting scan via local agent ...";
  document.getElementById("progress-fill").style.width = "0%";
  document.getElementById("progress-text").textContent = "0%";
  document.getElementById("progress-bar").setAttribute("aria-valuenow", "0");

  try {
    const r = await fetch(`${AGENT_URL}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ subnet, ports, timeout: 5.0 }),
    });
    const status = await r.json();
    renderStatus(status);
    if (status.state !== "running") {
      await loadDevices();
      startPolling();
    }
  } catch (err) {
    setRunning(false);
    showError(`Scan failed: ${err.message}`);
  }
});

document.getElementById("stop-btn").addEventListener("click", async () => {
  try {
    await fetch(`${AGENT_URL}/api/scan/stop`, { method: "POST" });
  } catch (e) { /* ignore */ }
  await refreshView();
});

document.getElementById("refresh-btn").addEventListener("click", refreshView);

document.getElementById("download-btn").addEventListener("click", (e) => {
  if (document.getElementById("download-btn").getAttribute("aria-disabled") === "true") {
    showError("Run a scan before downloading a report.");
  }
});

// --- CSV export ---
async function exportCsv() {
  let payload;
  if (agentDemoMode) {
    // Export demo data with clear marking
    const body = [];
    body.push(["IP Address", "MAC Address", "Hostname", "Vendor", "OS Guess", "Risk", "Open Ports", "Risk Reasons", "Compromise Assessment", "Subnet", "Scan Type"]);
    for (const d of DEMO_DEVICES) {
      const ports = d.ports.map(p => `${p.port}/${p.service} (${p.risk})`).join("; ");
      const reasons = d.ports.map(p => p.reason).join("; ");
      body.push([
        d.ip,
        d.mac,
        d.hostname,
        d.vendor,
        d.os_guess,
        d.risk,
        ports,
        reasons,
        compLabel(d),
        lastScanMeta.subnet || "Demo data",
        "Demo scan (no local agent)",
      ]);
    }
    const csv = body.map(row => row.map(cell => `"${cell}"`).join(",")).join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a"); a.href = url; a.download = "home-network-scan-demo.csv"; a.click();
    URL.revokeObjectURL(url);
    showError("Exported demo data CSV. This is not a real network scan report.");
    return;
  }
  // Live mode: fetch from agent
  try {
    const r = await fetch(`${AGENT_URL}/api/report.csv`, { cache: "no-store" });
    if (!r.ok) throw new Error("Agent API error");
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a"); a.href = url; a.download = "home-network-scan.csv"; a.click();
    URL.revokeObjectURL(url);
  } catch (err) {
    showError(`Could not export report: ${err.message}`);
  }
}

function compLabel(d) {
  const c = d.compromise || {};
  return c.label || "No compromise inferred";
}

// ---------------------------------------------------------------------------
// Helper: show error, set running, render status
// ---------------------------------------------------------------------------
function showError(message) {
  const el = document.getElementById("error-banner");
  el.textContent = message; el.hidden = false;
}
function hideError() { const el = document.getElementById("error-banner"); el.hidden = true; el.textContent = ""; }
function setRunning(running) {
  const btn = document.getElementById("scan-btn");
  btn.disabled = running; btn.textContent = running ? "Scanning..." : "Start scan";
  document.getElementById("stop-btn").disabled = !running;
  document.getElementById("subnet-input").disabled = running;
  document.getElementById("ports-input").disabled = running;
  document.getElementById("refresh-btn").disabled = running;
}
function renderStatus(status) {
  const state = status.state || "idle";
  const badge = document.getElementById("state-badge");
  badge.textContent = STATE_LABELS[state] || state;
  badge.className = `badge state-${state}`;
  const progress = Math.min(100, Math.max(0, Number(status.progress || 0)));
  document.getElementById("progress-fill").style.width = `${progress}%`;
  document.getElementById("progress-text").textContent = `${progress}%`;
  document.getElementById("progress-bar").setAttribute("aria-valuenow", String(progress));
  document.getElementById("status-message").textContent = status.message || "Ready.";
  const meta = [];
  if (status.subnet) meta.push(`Subnet ${status.subnet}`);
  if (status.ports_scanned) meta.push(`${status.ports_scanned} ports`);
  if (status.started_at) meta.push(`Started ${status.started_at}`);
  if (status.finished_at) meta.push(`Finished ${status.finished_at}`);
  document.getElementById("scan-meta").textContent = meta.join(" · ");
  if (status.error) showError(status.error);
  else if (state !== "error") hideError();
  setRunning(state === "running");
}

// ---------------------------------------------------------------------------
// Polling loop for status updates (when agent connected)
// ---------------------------------------------------------------------------
let pollTimer = null;
let polling = false;
let pollFailures = 0;
function stopPolling() { if (pollTimer !== null) { window.clearInterval(pollTimer); pollTimer = null; } }
function startPolling() { stopPolling(); pollFailures = 0; pollOnce(); pollTimer = window.setInterval(pollOnce, 900); }
async function pollOnce() {
  if (polling) return; polling = true;
  try {
    const r = await fetch(`${AGENT_URL}/api/status`, { cache: "no-store" });
    if (!r.ok) throw new Error("Agent API error");
    const st = await r.json();
    renderStatus(st);
    if (st.state !== "running") { stopPolling(); await loadDevices(); }
  } catch (err) {
    pollFailures += 1;
    if (pollFailures >= 3) { stopPolling(); setRunning(false); showError(`Lost connection to agent: ${err.message}`); }
  } finally { polling = false; }
}

// ---------------------------------------------------------------------------
// Initial agent check helper (already in checkAgentStatus)
// ---------------------------------------------------------------------------

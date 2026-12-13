"use strict";

const PREF_KEY = "hns-dashboard-prefs";

const STATE_LABELS = {
  idle: "Idle",
  running: "Scanning",
  done: "Complete",
  cancelled: "Stopped",
  error: "Error",
};

const RISK_LABELS = {
  high: "High",
  medium: "Medium",
  low: "Low",
  none: "No known exposure",
};

const dom = {
  form: document.getElementById("scan-form"),
  subnet: document.getElementById("subnet-input"),
  ports: document.getElementById("ports-input"),
  scanBtn: document.getElementById("scan-btn"),
  stopBtn: document.getElementById("stop-btn"),
  refreshBtn: document.getElementById("refresh-btn"),
  download: document.getElementById("download-btn"),
  stateBadge: document.getElementById("state-badge"),
  progressBar: document.getElementById("progress-bar"),
  progressFill: document.getElementById("progress-fill"),
  progressText: document.getElementById("progress-text"),
  message: document.getElementById("status-message"),
  meta: document.getElementById("scan-meta"),
  hint: document.getElementById("scan-hint"),
  error: document.getElementById("error-banner"),
  lastScan: document.getElementById("last-scan"),
  table: document.getElementById("devices-table"),
  devicesBody: document.getElementById("devices-body"),
  emptyState: document.getElementById("empty-state"),
  statDevices: document.getElementById("stat-devices"),
  statRisky: document.getElementById("stat-risky"),
  statPorts: document.getElementById("stat-ports"),
  statHigh: document.getElementById("stat-high"),
  dialog: document.getElementById("device-dialog"),
  dialogClose: document.getElementById("dialog-close"),
  dialogTitle: document.getElementById("dialog-title"),
  dialogSubtitle: document.getElementById("dialog-subtitle"),
  dialogRisk: document.getElementById("dialog-risk"),
  dialogRiskReason: document.getElementById("dialog-risk-reason"),
  dialogCompromise: document.getElementById("dialog-compromise"),
  dialogFacts: document.getElementById("dialog-facts"),
  dialogServiceNote: document.getElementById("dialog-service-note"),
  dialogPortsBody: document.getElementById("dialog-ports-body"),
  dialogPortsWrap: document.getElementById("dialog-ports-wrap"),
  dialogNoPorts: document.getElementById("dialog-no-ports"),
};

let pollTimer = null;
let polling = false;
let pollFailures = 0;
let lastScanMeta = { subnet: "", scannedAt: "", portsScanned: 0 };

/* ---------- helpers ---------- */

function clamp(value, low, high) {
  if (!Number.isFinite(value)) return low;
  return Math.min(high, Math.max(low, value));
}

function showError(message) {
  dom.error.textContent = message;
  dom.error.hidden = false;
}

function hideError() {
  dom.error.hidden = true;
  dom.error.textContent = "";
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    cache: "no-store",
    ...options,
    headers: { Accept: "application/json", ...(options.headers || {}) },
  });
  let data = null;
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    try {
      data = await response.json();
    } catch (_error) {
      data = null;
    }
  }
  if (!response.ok) {
    const message = data && data.error ? data.error : `Request failed with status ${response.status}`;
    throw new Error(message);
  }
  return data;
}

function setRunning(running) {
  dom.scanBtn.disabled = running;
  dom.scanBtn.textContent = running ? "Scanning..." : "Start scan";
  dom.stopBtn.disabled = !running;
  dom.subnet.disabled = running;
  dom.ports.disabled = running;
  dom.refreshBtn.disabled = running;
}

/* ---------- preferences ---------- */

function savePreferences() {
  try {
    localStorage.setItem(
      PREF_KEY,
      JSON.stringify({ subnet: dom.subnet.value, ports: dom.ports.value })
    );
  } catch (_error) {
    /* storage can be unavailable in private mode */
  }
}

function restorePreferences() {
  try {
    const saved = JSON.parse(localStorage.getItem(PREF_KEY) || "null");
    if (!saved || typeof saved !== "object") return;
    if (saved.subnet && !dom.subnet.value) dom.subnet.value = saved.subnet;
    if (saved.ports && !dom.ports.value) dom.ports.value = saved.ports;
  } catch (_error) {
    /* ignore corrupt preferences */
  }
}

/* ---------- status ---------- */

function renderStatus(status) {
  const state = STATE_LABELS[status.state] ? status.state : "idle";
  dom.stateBadge.textContent = STATE_LABELS[state];
  dom.stateBadge.className = `badge state-${state}`;

  const progress = clamp(Number(status.progress), 0, 100);
  dom.progressFill.style.width = `${progress}%`;
  dom.progressFill.classList.toggle("active", state === "running");
  dom.progressText.textContent = `${progress}%`;
  dom.progressBar.setAttribute("aria-valuenow", String(progress));
  dom.message.textContent = status.message || "Ready.";

  const meta = [];
  if (status.subnet) meta.push(`Subnet ${status.subnet}`);
  if (status.ports_scanned) meta.push(`${status.ports_scanned} ports`);
  if (status.started_at) meta.push(`Started ${status.started_at}`);
  if (status.finished_at) meta.push(`Finished ${status.finished_at}`);
  dom.meta.textContent = meta.join(" · ");

  if (status.error) {
    showError(status.error);
  } else if (state !== "error") {
    hideError();
  }

  setRunning(state === "running");
}

/* ---------- devices ---------- */

function textCell(text, className) {
  const cell = document.createElement("td");
  if (className) cell.className = className;
  cell.textContent = text;
  return cell;
}

function riskFor(entry) {
  return RISK_LABELS[entry.risk] ? entry.risk : "none";
}

function riskBadge(risk) {
  const value = RISK_LABELS[risk] ? risk : "none";
  const badge = document.createElement("span");
  badge.className = `risk risk-${value}`;
  badge.textContent = RISK_LABELS[value];
  return badge;
}

function buildPortChips(ports) {
  const list = document.createElement("div");
  list.className = "port-list";
  for (const entry of ports) {
    const entryRisk = riskFor(entry);
    const chip = document.createElement("span");
    chip.className = `port-chip port-${entryRisk}`;
    chip.textContent = `${entry.port}/${entry.service || "tcp"}`;
    const reason = entry.reason || entry.note;
    const titleBits = [`${RISK_LABELS[entryRisk]} exposure`];
    if (reason) titleBits.push(reason);
    if (entry.recommendation) titleBits.push(`Suggested: ${entry.recommendation}`);
    chip.title = titleBits.join(" — ");
    list.appendChild(chip);
  }
  return list;
}

function buildRow(device, ports) {
  const row = document.createElement("tr");
  if (device.risk === "high") row.classList.add("row-high");

  const deviceCell = document.createElement("td");
  const ip = document.createElement("span");
  ip.className = "ip";
  ip.textContent = device.ip || "unknown";
  deviceCell.appendChild(ip);
  if (device.hostname) {
    const host = document.createElement("span");
    host.className = "hostname";
    host.textContent = device.hostname;
    deviceCell.appendChild(host);
  }
  row.appendChild(deviceCell);

  row.appendChild(textCell(device.mac || "\u2014", "mono"));
  row.appendChild(textCell(device.vendor || "Unknown", "mono"));
  row.appendChild(textCell(device.os_guess || "\u2014", "mono"));

  const riskCell = document.createElement("td");
  riskCell.appendChild(riskBadge(device.risk));
  row.appendChild(riskCell);

  const portCell = document.createElement("td");
  if (ports.length) {
    portCell.appendChild(buildPortChips(ports));
  } else {
    const empty = document.createElement("span");
    empty.className = "muted";
    empty.textContent = "None detected";
    portCell.appendChild(empty);
  }
  row.appendChild(portCell);

  const detailCell = document.createElement("td");
  const details = document.createElement("button");
  details.type = "button";
  details.className = "btn btn-detail";
  details.textContent = "View";
  details.setAttribute("aria-haspopup", "dialog");
  details.setAttribute("aria-label", `View details for ${device.ip || "device"}`);
  details.addEventListener("click", () => openDeviceDialog(device));
  detailCell.appendChild(details);
  row.appendChild(detailCell);

  return row;
}

function renderDevices(payload) {
  const devices = Array.isArray(payload && payload.devices) ? payload.devices : [];
  const totalPorts = { count: 0, high: 0, riskyDevices: 0 };

  lastScanMeta = {
    subnet: (payload && payload.subnet) || "",
    scannedAt: (payload && payload.scanned_at) || "",
    portsScanned: (payload && payload.ports_scanned) || 0,
  };

  dom.devicesBody.replaceChildren();
  for (const device of devices) {
    const ports = Array.isArray(device.ports) ? device.ports : [];
    totalPorts.count += ports.length;
    totalPorts.high += ports.filter((entry) => entry.risk === "high").length;
    if (device.risk === "high" || device.risk === "medium") totalPorts.riskyDevices += 1;
    dom.devicesBody.appendChild(buildRow(device, ports));
  }

  dom.statDevices.textContent = String(devices.length);
  dom.statRisky.textContent = String(totalPorts.riskyDevices);
  dom.statPorts.textContent = String(totalPorts.count);
  dom.statHigh.textContent = String(totalPorts.high);

  const hasDevices = devices.length > 0;
  dom.table.hidden = !hasDevices;
  dom.emptyState.hidden = hasDevices;
  dom.download.classList.toggle("is-disabled", !hasDevices);
  dom.download.setAttribute("aria-disabled", String(!hasDevices));

  const bits = [];
  bits.push(payload && payload.scanned_at ? `Last scan: ${payload.scanned_at}` : "No completed scan yet");
  if (payload && payload.subnet) bits.push(payload.subnet);
  if (payload && payload.ports_scanned) bits.push(`${payload.ports_scanned} ports scanned`);
  bits.push(`${devices.length} device${devices.length === 1 ? "" : "s"}`);
  dom.lastScan.textContent = bits.join(" · ");
}

/* ---------- device details panel ---------- */

function factItem(label, value) {
  const item = document.createElement("div");
  const term = document.createElement("dt");
  term.textContent = label;
  const detail = document.createElement("dd");
  detail.textContent = value || "\u2014";
  item.append(term, detail);
  return item;
}

function plural(count, word) {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

function openDeviceDialog(device) {
  const ports = Array.isArray(device.ports) ? device.ports : [];
  const risk = RISK_LABELS[device.risk] ? device.risk : "none";
  const counts = device.risk_counts || {};

  dom.dialogTitle.textContent = device.ip || "Device";
  const subtitle = [];
  if (device.hostname) subtitle.push(device.hostname);
  subtitle.push(`${plural(ports.length, "open port")} detected`);
  dom.dialogSubtitle.textContent = subtitle.join(" · ");

  dom.dialogRisk.className = `risk risk-${risk}`;
  dom.dialogRisk.textContent = RISK_LABELS[risk];
  dom.dialogRiskReason.textContent =
    device.risk_reason || "No exposure summary was recorded for this device.";

  const compromise = device.compromise || {};
  dom.dialogCompromise.textContent = [
    compromise.label || "No compromise inferred",
    compromise.note || "Open ports are not evidence of compromise.",
  ].join(". ");

  dom.dialogFacts.replaceChildren(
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

  dom.dialogServiceNote.textContent =
    device.service_note ||
    "Service names are inferred from default TCP port assignments and may be inaccurate.";

  dom.dialogPortsBody.replaceChildren();
  for (const entry of ports) {
    const row = document.createElement("tr");
    const entryRisk = riskFor(entry);
    row.classList.add(`detail-row-${entryRisk}`);

    row.appendChild(textCell(String(entry.port), "mono"));
    row.appendChild(textCell(entry.service || "tcp", "mono"));

    const riskCell = document.createElement("td");
    riskCell.appendChild(riskBadge(entryRisk));
    row.appendChild(riskCell);

    row.appendChild(textCell(entry.reason || entry.note || "No reason recorded.", "reason-cell"));
    row.appendChild(
      textCell(entry.recommendation || "Keep the service updated and restricted.", "reason-cell")
    );
    dom.dialogPortsBody.appendChild(row);
  }

  const hasPorts = ports.length > 0;
  dom.dialogPortsWrap.hidden = !hasPorts;
  dom.dialogNoPorts.hidden = hasPorts;

  if (typeof dom.dialog.showModal === "function") {
    dom.dialog.showModal();
  } else {
    dom.dialog.setAttribute("open", "");
  }
  dom.dialogClose.focus();
}

async function loadDevices() {
  try {
    const payload = await api("/api/devices");
    renderDevices(payload);
  } catch (error) {
    showError(`Could not load devices: ${error.message}`);
  }
}

/* ---------- polling ---------- */

function stopPolling() {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
}

async function pollOnce() {
  if (polling) return;
  polling = true;
  try {
    const status = await api("/api/status");
    pollFailures = 0;
    renderStatus(status);
    if (status.state !== "running") {
      stopPolling();
      await loadDevices();
    }
  } catch (error) {
    pollFailures += 1;
    if (pollFailures >= 3) {
      stopPolling();
      setRunning(false);
      showError(`Lost connection to the server: ${error.message}`);
    }
  } finally {
    polling = false;
  }
}

function startPolling() {
  stopPolling();
  pollFailures = 0;
  pollOnce();
  pollTimer = window.setInterval(pollOnce, 900);
}

/* ---------- actions ---------- */

async function refreshView() {
  hideError();
  try {
    const status = await api("/api/status");
    renderStatus(status);
    if (status.state === "running") {
      startPolling();
    } else {
      await loadDevices();
    }
  } catch (error) {
    setRunning(false);
    showError(`Could not refresh the dashboard: ${error.message}`);
  }
}

dom.form.addEventListener("submit", async (event) => {
  event.preventDefault();
  hideError();
  const payload = {
    subnet: dom.subnet.value.trim() || null,
    ports: dom.ports.value.trim() || null,
  };

  setRunning(true);
  dom.message.textContent = "Starting scan ...";
  dom.progressFill.style.width = "0%";
  dom.progressText.textContent = "0%";
  dom.progressBar.setAttribute("aria-valuenow", "0");

  try {
    const status = await api("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    savePreferences();
    renderStatus(status);
    startPolling();
  } catch (error) {
    setRunning(false);
    dom.message.textContent = "Scan could not be started.";
    showError(error.message);
  }
});

dom.stopBtn.addEventListener("click", async () => {
  dom.stopBtn.disabled = true;
  try {
    const status = await api("/api/scan/stop", { method: "POST" });
    renderStatus(status);
  } catch (error) {
    dom.stopBtn.disabled = false;
    showError(`Could not stop the scan: ${error.message}`);
  }
});

dom.refreshBtn.addEventListener("click", refreshView);

function closeDialog() {
  if (typeof dom.dialog.close === "function" && dom.dialog.open) {
    dom.dialog.close();
  } else {
    dom.dialog.removeAttribute("open");
  }
}

dom.dialogClose.addEventListener("click", closeDialog);
dom.dialog.addEventListener("click", (event) => {
  if (event.target !== dom.dialog) return;
  const rect = dom.dialog.getBoundingClientRect();
  const inside =
    event.clientX >= rect.left &&
    event.clientX <= rect.right &&
    event.clientY >= rect.top &&
    event.clientY <= rect.bottom;
  if (!inside) closeDialog();
});

dom.download.addEventListener("click", (event) => {
  if (dom.download.getAttribute("aria-disabled") === "true") {
    event.preventDefault();
    showError("Run a scan before downloading a report.");
  }
});

/* ---------- startup ---------- */

function buildHint(info) {
  const parts = [];
  if (info.default_subnet) parts.push(`Detected subnet ${info.default_subnet}`);
  parts.push(
    info.scapy_available
      ? "ARP discovery available"
      : "ARP discovery unavailable (ICMP fallback)"
  );
  parts.push(`limits: ${info.max_hosts} hosts / ${info.max_ports} ports`);
  return parts.join(" · ");
}

async function init() {
  restorePreferences();

  try {
    const info = await api("/api/info");
    dom.subnet.placeholder = info.default_subnet
      ? `Auto-detect (${info.default_subnet})`
      : "Auto-detect";
    dom.ports.placeholder = `${info.default_ports.length} safe ports by default`;
    dom.hint.textContent = buildHint(info);
  } catch (error) {
    dom.hint.textContent = "Configuration unavailable.";
    showError(`Could not load configuration: ${error.message}`);
  }

  await refreshView();
}

init();

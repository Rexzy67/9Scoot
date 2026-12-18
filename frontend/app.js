// 9Scoot Phase 1 test interface — vanilla JS, no build tools.
// Talks exclusively to the local FastAPI backend (REST + WebSocket).

// Works when served by the backend (same origin) and when opened from disk.
const API_BASE =
  location.protocol === "file:" ? "http://127.0.0.1:8000" : location.origin;

const $ = (id) => document.getElementById(id);

const el = {
  scanDuration: $("scan-duration"),
  deviceList: $("device-list"),
  deviceProfile: $("device-profile"),
  protocol: $("protocol"),
  btnScan: $("btn-scan"),
  btnConnect: $("btn-connect"),
  btnDisconnect: $("btn-disconnect"),
  btnAuth: $("btn-auth"),
  btnInfo: $("btn-info"),
  connStatus: $("connection-status"),
  authStatus: $("auth-status"),
  errorArea: $("error-area"),
  infoArea: $("info-area"),
  logArea: $("log-area"),
};

let selectedAddress = null;
let state = null;

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

function log(line) {
  const time = new Date().toLocaleTimeString();
  el.logArea.textContent += `[${time}] ${line}\n`;
  el.logArea.scrollTop = el.logArea.scrollHeight;
}

function showError(message) {
  if (!message) {
    el.errorArea.hidden = true;
    el.errorArea.textContent = "";
    return;
  }
  el.errorArea.hidden = false;
  el.errorArea.textContent = message;
}

async function api(path, options) {
  const res = await fetch(API_BASE + path, options);
  let body = null;
  try {
    body = await res.json();
  } catch (_) {
    /* no JSON body */
  }
  if (!res.ok) {
    const detail = body && body.detail ? body.detail : `HTTP ${res.status}`;
    throw new Error(detail);
  }
  return body;
}

const post = (path, payload) =>
  api(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: payload ? JSON.stringify(payload) : undefined,
  });

// ---------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------

function renderDevices(devices) {
  el.deviceList.textContent = "";
  if (!devices || devices.length === 0) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = "No compatible devices found.";
    el.deviceList.appendChild(li);
    return;
  }
  for (const dev of devices) {
    const li = document.createElement("li");
    const radio = document.createElement("input");
    radio.type = "radio";
    radio.name = "device";
    radio.value = dev.address;
    radio.checked = dev.address === selectedAddress;
    radio.addEventListener("change", () => {
      selectedAddress = dev.address;
      refreshButtons();
    });
    const text = document.createElement("span");
    const rssi = dev.rssi != null ? `${dev.rssi} dBm` : "? dBm";
    text.textContent = ` ${dev.name || "(unknown name)"} — ${dev.address} — ${rssi} — ${dev.auth_label || "auth=?"}${dev.matched_by && dev.matched_by.length ? ` (matched by ${dev.matched_by.join("+")})` : ""}`;
    li.appendChild(radio);
    li.appendChild(text);
    el.deviceList.appendChild(li);
  }
}

function renderStatus(status) {
  if (!status) return;
  state = status;
  el.connStatus.textContent = status.connected
    ? `Connection: connected to ${status.address} (${status.gen})${status.bt_name ? ` as "${status.bt_name}"` : ""}`
    : "Connection: disconnected";
  el.authStatus.textContent = status.authenticated
    ? `Authentication: authenticated${status.serial_from_handshake ? ` — serial ${status.serial_from_handshake}` : ""}`
    : "Authentication: not authenticated";
  if (status.last_error) showError(status.last_error);
  refreshButtons();
}

function refreshButtons() {
  const s = state || {};
  const busy = !!s.busy;
  el.btnScan.disabled = busy || !!s.connected;
  el.btnConnect.disabled = busy || !!s.connected || !selectedAddress;
  el.btnDisconnect.disabled = busy || !s.connected;
  el.btnAuth.disabled = busy || !s.connected || !!s.authenticated;
  el.btnInfo.disabled = busy || !s.authenticated;
}

function esc(value) {
  const div = document.createElement("div");
  div.textContent = value == null ? "Not available" : String(value);
  return div.innerHTML;
}

function renderInfo(info) {
  const rows = [];
  for (const [section, fields] of Object.entries(info)) {
    if (section === "board_profile" || section === "not_available") continue;
    if (fields && typeof fields === "object") {
      for (const [key, value] of Object.entries(fields)) {
        rows.push([key, value]);
      }
    }
  }
  let html = "<table><tr><th>Field</th><th>Value</th></tr>";
  for (const [key, value] of rows) {
    html += `<tr><td>${esc(key)}</td><td>${
      value == null || value === "" ? "Not available" : esc(value)
    }</td></tr>`;
  }
  html += "</table>";
  if (info.board_profile) {
    const p = info.board_profile;
    html += `<p><b>Board profile:</b> ${esc(p.name)} (hw ${esc(p.hardware_id)}) — roles: ${esc(
      Object.entries(p.roles || {})
        .map(([k, v]) => `${k}=${v}`)
        .join(", ")
    )}</p>`;
  }
  if (info.not_available && info.not_available.length) {
    html += `<p class="muted">Not retrievable through the library:<br>${info.not_available
      .map((x) => "• " + esc(x))
      .join("<br>")}</p>`;
  }
  el.infoArea.innerHTML = html;
}

// ---------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------

async function runAction(fn, okMessage) {
  showError(null);
  try {
    await fn();
    if (okMessage) log(okMessage);
  } catch (e) {
    log(`ERROR: ${e.message}`);
    showError(e.message);
  }
}

el.btnScan.addEventListener("click", () =>
  runAction(async () => {
    log("Scanning...");
    const duration = Number(el.scanDuration.value) || 8;
    const res = await post("/api/scan", { duration });
    renderDevices(res.devices);
    log(`Scan finished: ${res.count} device(s).`);
    if (res.count === 0) showError(null);
  })
);

el.btnConnect.addEventListener("click", () =>
  runAction(async () => {
    log(`Connecting to ${selectedAddress}...`);
    const status = await post("/api/connect", {
      address: selectedAddress,
      gen: el.protocol.value,
      device: el.deviceProfile.value.trim() || null,
    });
    renderStatus(status);
    showError(null);
    log("BLE connected. Authenticate next.");
  })
);

el.btnDisconnect.addEventListener("click", () =>
  runAction(async () => {
    const status = await post("/api/disconnect");
    renderStatus(status);
    log("Disconnected.");
  })
);

el.btnAuth.addEventListener("click", () =>
  runAction(async () => {
    log("Authenticating (Encryption2 handshake)... press the scooter's power button if asked.");
    const res = await post("/api/authenticate");
    renderStatus(res.status);
    showError(null);
    log(`Authenticated. Serial: ${res.serial || "?"}`);
  })
);

el.btnInfo.addEventListener("click", () =>
  runAction(async () => {
    log("Retrieving scooter information...");
    const info = await api("/api/info");
    renderInfo(info);
    log("Information retrieved.");
  })
);

// ---------------------------------------------------------------------
// WebSocket — live progress
// ---------------------------------------------------------------------

function connectWs() {
  const wsBase = API_BASE.replace(/^http/, "ws");
  const ws = new WebSocket(wsBase + "/ws");
  ws.onmessage = (event) => {
    const msg = JSON.parse(event.data);
    switch (msg.type) {
      case "hello":
      case "status":
        renderStatus(msg.status);
        break;
      case "device_found":
        // Live scan results arrive through the scan response as well; ignore duplicates here.
        break;
      case "scan_started":
        log(`Scan started (${msg.duration}s)...`);
        break;
      case "scan_finished":
        break;
      case "connect_started":
        log(`Connecting to ${msg.address}...`);
        break;
      case "auth_started":
        log("Handshake started.");
        break;
      case "auth_success":
        log(`Handshake complete. Serial: ${msg.serial || "?"}`);
        break;
      case "auth_failed":
        showError(msg.error);
        break;
      case "progress":
        log(`Reading: ${msg.field}...`);
        break;
      case "info_ready":
        break;
      case "disconnected":
        log("Disconnected.");
        break;
      case "disconnected_unexpected":
        showError("Scooter disconnected unexpectedly.");
        break;
      case "error":
        showError(msg.message);
        break;
      case "log":
        log(`(${msg.level}${msg.source ? ` ${msg.source}` : ""}) ${msg.message}`);
        break;
    }
  };
  ws.onclose = () => {
    log("WebSocket closed — reconnecting in 3s...");
    setTimeout(connectWs, 3000);
  };
}

// Initial state
api("/api/status")
  .then(renderStatus)
  .catch((e) => log(`Backend unreachable: ${e.message}`));
connectWs();
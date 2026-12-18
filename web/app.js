// app.js — UI wiring for the NBDT Web Bluetooth build. No build step.

import { ScooterClient, webBluetoothSupported } from "./ble.js";

const client = new ScooterClient();

const $ = (id) => document.getElementById(id);
const el = {
  protocol: $("protocol"),
  fragmentSize: $("fragment-size"),
  btnConnect: $("btn-connect"),
  btnConnectAny: $("btn-connect-any"),
  btnDisconnect: $("btn-disconnect"),
  btnAuth: $("btn-auth"),
  btnInfo: $("btn-info"),
  connStatus: $("connection-status"),
  authStatus: $("auth-status"),
  errorArea: $("error-area"),
  infoArea: $("info-area"),
  logArea: $("log-area"),
  compatBanner: $("compat-banner"),
  promptBanner: $("prompt-banner"),
};

// ---------------------------------------------------------------------------
// Logging / status / banners
// ---------------------------------------------------------------------------

function now() {
  return new Date().toLocaleTimeString();
}

function log(line, level = "info") {
  const span = document.createElement("span");
  span.className = "log-" + level;
  span.textContent = `[${now()}] ${line}\n`;
  el.logArea.appendChild(span);
  el.logArea.scrollTop = el.logArea.scrollHeight;
}

function showError(msg) {
  el.errorArea.textContent = msg;
  el.errorArea.hidden = false;
}
function clearError() {
  el.errorArea.hidden = true;
  el.errorArea.textContent = "";
}
function showPrompt(msg) {
  el.promptBanner.textContent = "⚠ " + msg;
  el.promptBanner.hidden = false;
}
function hidePrompt() {
  el.promptBanner.hidden = true;
}

function handleError(e, ctx) {
  const msg = e && e.message ? e.message : String(e);
  if (e && (e.name === "NotFoundError" || e.name === "AbortError")) {
    log(`${ctx} canceled — no device selected.`, "warn");
    return;
  }
  log(`${ctx} failed: ${msg}`, "error");
  showError(msg);
}

function setBusy(busy) {
  client.busy = busy;
  updateStatus();
}

function updateStatus() {
  const c = client;
  el.connStatus.textContent = c.connected
    ? `Connection: connected to ${c.btName || "device"} (${c.gen})`
    : "Connection: disconnected";
  el.authStatus.textContent = c.authenticated ? "Authentication: authenticated" : "Authentication: not authenticated";
  el.authStatus.style.color = c.authenticated ? "var(--ok)" : "";

  const supported = webBluetoothSupported() && window.isSecureContext;
  el.btnConnect.disabled = !supported || c.connected || c.busy;
  el.btnConnectAny.disabled = !supported || c.connected || c.busy;
  el.btnDisconnect.disabled = !c.connected || c.busy;
  el.btnAuth.disabled = !c.connected || c.authenticated || c.busy;
  el.btnInfo.disabled = !c.connected || !c.authenticated || c.busy;
}

function checkCompat() {
  const issues = [];
  if (!window.isSecureContext) {
    issues.push("This page is not a secure context. Web Bluetooth requires HTTPS — open the GitHub Pages URL (not a local file or http:// LAN address).");
  }
  if (!webBluetoothSupported()) {
    issues.push("Web Bluetooth is not supported in this browser. Use Chrome on Android, or desktop Chrome/Edge.");
  }
  if (issues.length) {
    el.compatBanner.hidden = false;
    el.compatBanner.className = "banner error";
    el.compatBanner.textContent = issues.join(" ");
  }
}

// ---------------------------------------------------------------------------
// Event handler fed to the BLE client
// ---------------------------------------------------------------------------

function onEvent(ev) {
  switch (ev.type) {
    case "info": log(ev.msg); break;
    case "warn": log(ev.msg, "warn"); break;
    case "error": log(ev.msg, "error"); showError(ev.msg); break;
    case "prompt": showPrompt(ev.msg); log(ev.msg, "prompt"); break;
    case "progress": log(`Reading ${ev.field}…`); break;
    case "connected": log(`Connected to ${ev.btName} (${ev.gen}).`, "ok"); break;
    case "authenticated": log(`Authenticated. Serial: ${ev.serial}`, "ok"); break;
    default: break;
  }
}

// ---------------------------------------------------------------------------
// Info rendering
// ---------------------------------------------------------------------------

function esc(s) {
  return String(s == null ? "?" : s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
}

function renderInfo(info) {
  const id = info.identification || {};
  const rows = [
    ["Serial number", id.serial_number],
    ["ECU part number", id.ecu_part_number],
    ["Display version", id.display_version],
    ["MCU version", id.mcu_version],
    ["BLE version", id.ble_version],
    ["ECU version", id.ecu_version],
    ["BMS version", id.bms1_version],
  ];
  const table =
    "<table><tbody>" +
    rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join("") +
    "</tbody></table>";
  el.infoArea.classList.remove("muted");
  el.infoArea.innerHTML = table;
  log("Information retrieved.", "ok");
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

function clampFragment() {
  let v = parseInt(el.fragmentSize.value, 10);
  if (!Number.isFinite(v)) v = 20;
  v = Math.max(20, Math.min(512, v));
  el.fragmentSize.value = String(v);
  return v;
}

async function doConnect(acceptAll) {
  clearError();
  hidePrompt();
  setBusy(true);
  try {
    const gen = el.protocol.value;
    client.fragmentSize = clampFragment();
    log(acceptAll ? "Requesting any device…" : "Requesting scooter…");
    await client.request({ acceptAll });
    const dev = client.device;
    dev.addEventListener("gattserverdisconnected", () => {
      log("Scooter disconnected.", "warn");
      hidePrompt();
      updateStatus();
    });
    await client.connect({ gen, onEvent });
    updateStatus();
  } catch (e) {
    handleError(e, "Connect");
  } finally {
    setBusy(false);
  }
}

async function doAuthenticate() {
  clearError();
  hidePrompt();
  setBusy(true);
  try {
    await client.authenticate({ onEvent });
    updateStatus();
  } catch (e) {
    handleError(e, "Authenticate");
  } finally {
    hidePrompt();
    setBusy(false);
  }
}

async function doInfo() {
  clearError();
  setBusy(true);
  try {
    const info = await client.readIdentification({ onEvent });
    renderInfo(info);
  } catch (e) {
    handleError(e, "Information");
  } finally {
    setBusy(false);
  }
}

async function doDisconnect() {
  try {
    await client.disconnect();
  } catch (_) {}
  log("Disconnected.", "ok");
  hidePrompt();
  updateStatus();
}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------

el.btnConnect.addEventListener("click", () => doConnect(false));
el.btnConnectAny.addEventListener("click", () => doConnect(true));
el.btnDisconnect.addEventListener("click", doDisconnect);
el.btnAuth.addEventListener("click", doAuthenticate);
el.btnInfo.addEventListener("click", doInfo);

checkCompat();
updateStatus();
log("Ready. Tap “Connect scooter” and pick your Ninebot/Segway scooter.");
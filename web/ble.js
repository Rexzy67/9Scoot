// ble.js — Web Bluetooth transport + Ninebot Encryption2 handshake.
//
// Replaces the Python `bleak` transport in backend/vendor/segway_ble_client.py
// with the browser's Web Bluetooth GATT API. The handshake and frame logic are
// ported verbatim from segway_ble_client.handshake(); only the BLE I/O differs.

import { NbCrypto, FW_DATA, generatePassword, bytesToHex } from "./nb-crypto.js";
import {
  normGen, parseFrame, buildPreComm, buildSetPwd, buildAuth,
  CMD_PRE_COMM, CMD_SET_PWD, CMD_AUTH, CMD_READ_RESP,
  buildReadSn, buildReadEcuPn, buildReadDisVersion, buildReadMcuVersion,
  buildReadBleVersion, buildReadEcuVersion, buildReadBms1Version, fmtVersion,
} from "./nb-protocol.js";

// ---------------------------------------------------------------------------
// GATT UUIDs
// ---------------------------------------------------------------------------

export const NB_SERVICE = "6e400001-0000-0000-006e-696e65626f74";
export const NB_WRITE = "6e400002-0000-0000-006e-696e65626f74";
export const NB_NOTIFY = "6e400004-0000-0000-006e-696e65626f74";

export const NORDIC_SERVICE = "6e400001-b5a3-f393-e0a9-e50e24dcca9e";
export const NORDIC_WRITE = "6e400002-b5a3-f393-e0a9-e50e24dcca9e";
export const NORDIC_NOTIFY = "6e400003-b5a3-f393-e0a9-e50e24dcca9e";

export const GENERIC_ACCESS = "00001800-0000-1000-8000-00805f9b34fb";
export const GATT_DEVICE_NAME = "00002a00-0000-1000-8000-00805f9b34fb";

const OPTIONAL_SERVICES = [NB_SERVICE, NORDIC_SERVICE, GENERIC_ACCESS];

// Device picker filters — match by advertised name prefix or the Ninebot
// service. Web Bluetooth cannot passively list devices, so the user picks.
const DEVICE_FILTERS = [
  { namePrefix: "S1D" },
  { namePrefix: "NB-" },
  { namePrefix: "NINEBOT" },
  { namePrefix: "SEGWAY" },
  { services: [NB_SERVICE] },
];

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function asciiBytes(s) {
  return Uint8Array.from([...String(s)].map((c) => c.charCodeAt(0)));
}

export function decodeAscii(bytes) {
  let s = "";
  for (const b of bytes) if (b !== 0) s += String.fromCharCode(b);
  return s.trim();
}

function eq(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Web Bluetooth device selection
// ---------------------------------------------------------------------------

export function webBluetoothSupported() {
  return "bluetooth" in navigator;
}

export async function requestScooter({ acceptAll = false } = {}) {
  if (!webBluetoothSupported()) {
    throw new Error(
      "Web Bluetooth is not available. Use Chrome on Android (or desktop Chrome/Edge) over HTTPS."
    );
  }
  const options = acceptAll
    ? { acceptAllDevices: true, optionalServices: OPTIONAL_SERVICES }
    : { filters: DEVICE_FILTERS, optionalServices: OPTIONAL_SERVICES };
  return navigator.bluetooth.requestDevice(options);
}

// ---------------------------------------------------------------------------
// Characteristic discovery (port of find_characteristics)
// ---------------------------------------------------------------------------

export async function findCharacteristics(server, gen) {
  const gen2 = normGen(gen) === "gen2";
  const order = gen2
    ? [
        { svc: NORDIC_SERVICE, write: NORDIC_WRITE, notify: NORDIC_NOTIFY, label: "Nordic UART" },
        { svc: NB_SERVICE, write: NB_WRITE, notify: NB_NOTIFY, label: "Ninebot Custom" },
      ]
    : [
        { svc: NB_SERVICE, write: NB_WRITE, notify: NB_NOTIFY, label: "Ninebot Custom" },
        { svc: NORDIC_SERVICE, write: NORDIC_WRITE, notify: NORDIC_NOTIFY, label: "Nordic UART" },
      ];

  for (const cand of order) {
    try {
      const svc = await server.getPrimaryService(cand.svc);
      const writeChar = await svc.getCharacteristic(cand.write);
      const notifyChar = await svc.getCharacteristic(cand.notify);
      return { writeChar, notifyChar, label: cand.label };
    } catch (_) {
      /* service or characteristic not exposed; try the next candidate */
    }
  }
  throw new Error("No compatible BLE service found on this device.");
}

export async function readDeviceName(server) {
  try {
    const svc = await server.getPrimaryService(GENERIC_ACCESS);
    const chr = await svc.getCharacteristic(GATT_DEVICE_NAME);
    const dv = await chr.readValue();
    const bytes = new Uint8Array(dv.buffer, dv.byteOffset, dv.byteLength);
    return decodeAscii(bytes) || null;
  } catch (_) {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Transport — frame reassembly + fragmented writes (port of BleTransport)
// ---------------------------------------------------------------------------

export class WebBleTransport {
  constructor(notifyChar, writeChar, { fragmentSize = 20 } = {}) {
    this.notifyChar = notifyChar;
    this.writeChar = writeChar;
    this.fragmentSize = fragmentSize;
    this._rxBuffer = new Uint8Array(0);
    this._queue = [];
    this._waiters = [];
    this._handler = (e) => this._onNotify(e);
    this._useWriteNoResponse = !!(writeChar.properties &&
      writeChar.properties.includes("write-without-response"));
  }

  async start() {
    await this.notifyChar.startNotifications();
    this.notifyChar.addEventListener("characteristicvaluechanged", this._handler);
  }

  async stop() {
    try { this.notifyChar.removeEventListener("characteristicvaluechanged", this._handler); } catch (_) {}
    try { await this.notifyChar.stopNotifications(); } catch (_) {}
  }

  _onNotify(e) {
    const dv = e.target.value;
    const data = new Uint8Array(dv.buffer, dv.byteOffset, dv.byteLength);
    const merged = new Uint8Array(this._rxBuffer.length + data.length);
    merged.set(this._rxBuffer, 0);
    merged.set(data, this._rxBuffer.length);
    this._rxBuffer = merged;
    this._tryExtractFrame();
  }

  _tryExtractFrame() {
    let buf = this._rxBuffer;
    while (buf.length >= 3) {
      let idx = -1;
      for (let i = 0; i < buf.length - 1; i++) {
        if (buf[i] === 0x5a && (buf[i + 1] === 0xa5 || buf[i + 1] === 0xb5)) { idx = i; break; }
      }
      if (idx < 0) {
        this._rxBuffer =
          buf.length && buf[buf.length - 1] === 0x5a ? buf.slice(-1) : new Uint8Array(0);
        return;
      }
      if (idx > 0) { buf = buf.slice(idx); this._rxBuffer = buf; }
      if (buf.length < 3) return;
      const total = buf[2] + 13;
      if (buf.length < total) return;
      const frame = buf.slice(0, total);
      this._rxBuffer = buf.slice(total);
      buf = this._rxBuffer;
      this._deliver(frame);
    }
  }

  _deliver(frame) {
    if (this._waiters.length) this._waiters.shift().resolve(frame);
    else this._queue.push(frame);
  }

  async send(data) {
    const d = data;
    const fs = this.fragmentSize;
    for (let off = 0; off < d.length; off += fs) {
      const chunk = d.subarray(off, off + fs);
      if (this._useWriteNoResponse) await this.writeChar.writeValueWithoutResponse(chunk);
      else await this.writeChar.writeValue(chunk);
      if (off + fs < d.length) await sleep(10);
    }
  }

  async recv(timeoutMs = 5000) {
    if (this._queue.length) return this._queue.shift();
    return new Promise((resolve, reject) => {
      const waiter = { resolve: (f) => { clearTimeout(timer); resolve(f); } };
      const timer = setTimeout(() => {
        const i = this._waiters.indexOf(waiter);
        if (i >= 0) this._waiters.splice(i, 1);
        reject(new Error(`No response within ${timeoutMs}ms`));
      }, timeoutMs);
      this._waiters.push(waiter);
    });
  }
}

// ---------------------------------------------------------------------------
// Encrypt → send → receive → decrypt one frame (port of send_and_recv)
// ---------------------------------------------------------------------------

export async function sendAndRecvFrame(transport, crypto, frame, timeoutMs = 1500) {
  const encrypted = crypto.encrypt(frame);
  await transport.send(encrypted);
  const respEnc = await transport.recv(timeoutMs);
  const [plain] = crypto.decrypt(respEnc);
  return parseFrame(plain);
}

// ---------------------------------------------------------------------------
// Handshake — 3-phase Encryption2 (port of segway_ble_client.handshake)
// ---------------------------------------------------------------------------

export async function handshake(transport, crypto, btNameStr, gen = "gen2",
                                { storedPassword = null, onEvent = () => {} } = {}) {
  const btName = asciiBytes(btNameStr);
  const g = normGen(gen);
  const initialKey2 = g === "gen2" ? FW_DATA : null;

  // ── Phase 1: PRE_COMM ──
  onEvent({ type: "info", msg: `Phase 1: PRE_COMM (${g})` });
  crypto.resetSn();
  crypto.setKey(btName, initialKey2);

  const frame = buildPreComm(g);
  await transport.send(crypto.encrypt(frame));

  const respEnc = await transport.recv(5000);
  const [respPlain] = crypto.decrypt(respEnc);

  if (eq(respPlain, frame)) {
    throw new Error(
      "Device echoed the PRE_COMM frame unchanged — it rejected the handshake. " +
      "Check the name/serial (it must be this scooter's exact advertised name), " +
      "or the scooter uses V3Auth (newest models), which is not supported."
    );
  }
  const resp = parseFrame(respPlain);
  if (!resp || resp.cmd !== CMD_PRE_COMM) throw new Error("Invalid PRE_COMM response");
  if (resp.data.length < 30) throw new Error("PRE_COMM data too short");

  const auth = resp.data.slice(0, 16);
  const sn = resp.data.slice(16, 30);
  onEvent({ type: "info", msg: `  auth: ${bytesToHex(auth)}` });
  onEvent({ type: "info", msg: `  sn:   ${decodeAscii(sn) || bytesToHex(sn)}` });

  crypto.setAuthParam(auth);
  crypto.startSn();

  // ── Phase 2: SET_PWD ──
  onEvent({ type: "info", msg: "Phase 2: SET_PWD" });
  let password = storedPassword;
  if (!password) {
    crypto.setKey(btName, auth);
    password = generatePassword(auth); // 16 bytes; session password, not device-stored
  }
  const pwdFrame = buildSetPwd(password, g);
  const deadline = Date.now() + 60000;
  let prompted = false;
  for (;;) {
    await transport.send(crypto.encrypt(pwdFrame));
    let resp2 = null;
    try {
      const e2 = await transport.recv(1500);
      const [p2] = crypto.decrypt(e2);
      resp2 = parseFrame(p2);
    } catch (_) { /* timeout — keep retrying */ }
    if (resp2 && resp2.cmd !== CMD_SET_PWD) throw new Error("Invalid SET_PWD response");
    if (resp2 && resp2.index === 1) break;
    if (!prompted) {
      onEvent({ type: "prompt", msg: "Press the power button on the scooter" });
      prompted = true;
    }
    if (Date.now() > deadline) throw new Error("SET_PWD: power button not pressed within 60s");
    await sleep(500);
  }
  onEvent({ type: "info", msg: "Password accepted!" });

  // ── Phase 3: AUTH ──
  onEvent({ type: "info", msg: "Phase 3: AUTH" });
  const authFrame = buildAuth(sn, g);
  let resp3 = null;
  for (const [label, k1, k2] of [["password+auth", password, auth], ["name+auth", btName, auth]]) {
    crypto.setKey(k1, k2);
    await transport.send(crypto.encrypt(authFrame));
    let e3;
    try {
      e3 = await transport.recv(3000);
    } catch (_) {
      onEvent({ type: "warn", msg: `AUTH: no reply with key ${label}` });
      continue;
    }
    const [p3] = crypto.decrypt(e3);
    resp3 = parseFrame(p3);
    break;
  }
  if (!resp3 || resp3.cmd !== CMD_AUTH) throw new Error("AUTH: no valid response with either key");
  if (resp3.index !== 1) throw new Error("AUTH rejected (index != 1)");

  crypto.setKey(password, auth);
  onEvent({ type: "info", msg: "Authenticated!" });
  return { password, auth, sn };
}

// ---------------------------------------------------------------------------
// ScooterClient — orchestration used by the UI
// ---------------------------------------------------------------------------

export class ScooterClient {
  constructor() {
    this.device = null;
    this.server = null;
    this.transport = null;
    this.crypto = null;
    this.gen = "gen2";
    this.btName = null;
    this.connected = false;
    this.authenticated = false;
    this.busy = false;
    this.fragmentSize = 20;
    this._onDisconnected = null;
  }

  async request({ acceptAll = false } = {}) {
    this.device = await requestScooter({ acceptAll });
    this.device.addEventListener("gattserverdisconnected", () => this._handleDisconnect());
    return this.device;
  }

  async connect({ gen = "gen2", onEvent = () => {} } = {}) {
    this._guardBusy();
    this.busy = true;
    try {
      if (!this.device) throw new Error("Select a scooter first");
      this.gen = normGen(gen);
      const label = this.device.name || this.device.id || "device";
      onEvent({ type: "info", msg: `Connecting to ${label} (${this.gen})...` });
      this.server = await this.device.gatt.connect();
      onEvent({ type: "info", msg: "GATT connected, discovering services..." });

      const { writeChar, notifyChar, label: svcLabel } = await findCharacteristics(this.server, this.gen);
      onEvent({ type: "info", msg: `Using ${svcLabel} service` });

      this.transport = new WebBleTransport(notifyChar, writeChar, { fragmentSize: this.fragmentSize });
      await this.transport.start();

      let name = this.device.name || null;
      const gattName = await readDeviceName(this.server);
      if (gattName) name = gattName; // authoritative serial = encryption key
      if (!name) throw new Error("Could not read the device name (serial). Pick a device from the scan list.");
      this.btName = name;
      onEvent({ type: "info", msg: `Device name (encryption key): ${name}` });

      const ecbInput = this.gen === "gen2" ? FW_DATA.subarray(0, 16) : new Uint8Array(16);
      this.crypto = new NbCrypto(ecbInput);

      this.connected = true;
      this.authenticated = false;
      onEvent({ type: "connected", btName: this.btName, gen: this.gen });
      return { btName: this.btName, gen: this.gen };
    } finally {
      this.busy = false;
    }
  }

  async authenticate({ onEvent = () => {} } = {}) {
    this._guardBusy();
    if (!this.connected) throw new Error("Not connected — connect to a scooter first");
    this.busy = true;
    try {
      onEvent({ type: "info", msg: "Starting Encryption2 handshake..." });
      const { sn } = await handshake(this.transport, this.crypto, this.btName, this.gen, { onEvent });
      this.authenticated = true;
      const serial = decodeAscii(sn);
      onEvent({ type: "authenticated", serial });
      return { serial };
    } catch (e) {
      this.authenticated = false;
      throw e;
    } finally {
      this.busy = false;
    }
  }

  async _read(frame, timeoutMs = 3000) {
    try {
      return await sendAndRecvFrame(this.transport, this.crypto, frame, timeoutMs);
    } catch (_) {
      return null;
    }
  }

  async readIdentification({ onEvent = () => {} } = {}) {
    this._guardBusy();
    if (!this.connected) throw new Error("Not connected — connect to a scooter first");
    if (!this.authenticated) throw new Error("Authenticate before retrieving scooter information");
    this.busy = true;
    try {
      const readBytes = async (frame, lenMin, field) => {
        onEvent({ type: "progress", field });
        const r = await this._read(frame);
        return r && r.cmd === CMD_READ_RESP && r.data.length >= lenMin ? r.data : null;
      };
      const readU16 = async (frame, field) => {
        const d = await readBytes(frame, 2, field);
        return d ? d[0] | (d[1] << 8) : null;
      };

      const snData = await readBytes(buildReadSn(this.gen), 4, "Serial number");
      const ecuPn = await readBytes(buildReadEcuPn(this.gen), 4, "ECU part number");
      const disVer = await readU16(buildReadDisVersion(this.gen), "Display version");
      const mcuVer = await readU16(buildReadMcuVersion(this.gen), "MCU version");
      const bleVer = await readU16(buildReadBleVersion(this.gen), "BLE version");
      const ecuVer = await readU16(buildReadEcuVersion(this.gen), "ECU version");
      const bmsVer = await readU16(buildReadBms1Version(this.gen), "BMS version");

      return {
        connection: { btName: this.btName, gen: this.gen },
        identification: {
          serial_number: snData ? decodeAscii(snData) : null,
          ecu_part_number: ecuPn ? decodeAscii(ecuPn) : null,
          display_version: fmtVersion(disVer),
          mcu_version: fmtVersion(mcuVer),
          ble_version: fmtVersion(bleVer),
          ecu_version: fmtVersion(ecuVer),
          bms1_version: fmtVersion(bmsVer),
        },
      };
    } finally {
      this.busy = false;
    }
  }

  async disconnect() {
    try { if (this.transport) await this.transport.stop(); } catch (_) {}
    try { if (this.server && this.server.connected) this.server.disconnect(); } catch (_) {}
    this._reset();
  }

  _handleDisconnect() {
    this._reset();
  }

  _reset() {
    this.connected = false;
    this.authenticated = false;
    this.transport = null;
    this.server = null;
    this.crypto = null;
  }

  _guardBusy() {
    if (this.busy) throw new Error("Another operation is in progress");
  }
}
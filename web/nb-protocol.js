// nb-protocol.js — Ninebot BLE Encryption2 frame builder/parser, JS port.
//
// Ports the pieces needed for Phase 1 (handshake + identification info) from
// backend/vendor/nb_protocol.py, plus the generic read/write helpers so extra
// commands port over 1:1 later. Frame layout is identical to the Python:
//
//   plaintext (App→Device): [0x5A, sync2, LEN, 0x3E, target, cmd, index, data...]
//   plaintext (Device→App): [0x5A, sync2, LEN, source_board, 0x3E, cmd, index, data...]
//   on the wire (encrypted): [0x5A, sync2, LEN, ...cipher..., tag(4), counter(2)]

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

export const SYNC1 = 0x5a;
export const SYNC2_GEN2 = 0xa5;
export const SYNC2_GEN3 = 0xb5;
export const VALID_SYNC2 = [SYNC2_GEN2, SYNC2_GEN3];
export const BT_ID = 0x3e;

export const PROTO_CONFIG = {
  gen2: { sync2: SYNC2_GEN2, vehicle_target: 0x09, vehicle_cmd: 0x64 },
  gen3: { sync2: SYNC2_GEN3, vehicle_target: 0x04, vehicle_cmd: 0x03 },
};

// Command types
export const CMD_READ = 0x01;
export const CMD_WRITE = 0x02;
export const CMD_WRITE_NR = 0x03;
export const CMD_READ_RESP = 0x04;
export const CMD_WRITE_RESP = 0x05;

// Handshake commands
export const CMD_PRE_COMM = 0x5b;
export const CMD_SET_PWD = 0x5c;
export const CMD_AUTH = 0x5d;

// Board IDs (mutable so setBoards can retarget per model; default = E125S)
export let BOARD_DIS = 0x01;
export let BOARD_BLE = 0x04;
export let BOARD_VCU = 0x09;
export let BOARD_MCU = 0x20;
export let BOARD_BMS1 = 0x22;
export let BOARD_BMS2 = 0x23;
export let BOARD_HEP = 0x28;

// DIS dashboard registers (target 0x01)
export const REG_SN = 0x10;
export const REG_LEFT_MILEAGE = 0x25;
export const REG_SPEED = 0x26;
export const REG_LIMIT_SPEED = 0x93;
export const REG_WARN = 0x75;
export const REG_BOOL2 = 0xaa;
export const REG_BATTERY = 0xb5;

// DIS version registers
export const REG_DIS_VERSION = 0x1a;
export const REG_MCU_VERSION = 0x28;
export const REG_BMS1_VERSION = 0x30;
export const REG_ECU_VERSION = 0x4c;

// VCU registers (target 0x09)
export const REG_MAIN_POWER = 0x03;
export const REG_ECU_PN = 0x28;

// BLE registers (target 0x04)
export const REG_BLE_VERSION = 0x68;

export function normGen(gen) {
  return gen === "gen3" ? "gen3" : "gen2";
}

// Override board targets for a specific model (roles: dis, ble, vcu, mcu,
// bms1, bms2, hep). Mirrors nb_protocol.set_boards. Not used in Phase 1.
export function setBoards(roles = {}) {
  if (roles.dis != null) BOARD_DIS = roles.dis;
  if (roles.ble != null) BOARD_BLE = roles.ble;
  if (roles.vcu != null) BOARD_VCU = roles.vcu;
  if (roles.mcu != null) BOARD_MCU = roles.mcu;
  if (roles.bms1 != null) BOARD_BMS1 = roles.bms1;
  if (roles.bms2 != null) BOARD_BMS2 = roles.bms2;
  if (roles.hep != null) BOARD_HEP = roles.hep;
}

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

function u16le(v) {
  return Uint8Array.from([v & 0xff, (v >> 8) & 0xff]);
}

export function bytesToHexSpace(bytes) {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0").toUpperCase()).join(" ");
}

// ---------------------------------------------------------------------------
// Frame build / parse
// ---------------------------------------------------------------------------

export function buildFrame(target, cmd, index, data = new Uint8Array(0), gen = "gen2") {
  const d = data || new Uint8Array(0);
  const length = d.length;
  if (length > 255) throw new Error(`Data too long: ${length} > 255`);
  const sync2 = PROTO_CONFIG[normGen(gen)].sync2;
  const header = Uint8Array.from([SYNC1, sync2, length, BT_ID, target, cmd, index]);
  const out = new Uint8Array(header.length + length);
  out.set(header, 0);
  out.set(d, header.length);
  return out;
}

export function parseFrame(decrypted) {
  const b = decrypted;
  if (b.length < 7) return null;
  if (b[0] !== SYNC1 || !VALID_SYNC2.includes(b[1])) return null;
  if (b[4] !== BT_ID) return null;
  const length = b[2];
  return {
    length,
    board_id: b[3],
    cmd: b[5],
    index: b[6],
    data: b.subarray(7, 7 + length),
  };
}

// ---------------------------------------------------------------------------
// Generic builders
// ---------------------------------------------------------------------------

export function buildRead(target, register, readLen = 2, gen = "gen2") {
  return buildFrame(target, CMD_READ, register, Uint8Array.from([readLen]), gen);
}

export function buildWriteNr(target, register, data, gen = "gen2") {
  return buildFrame(target, CMD_WRITE_NR, register, data, gen);
}

// ---------------------------------------------------------------------------
// Handshake builders
// ---------------------------------------------------------------------------

export function buildPreComm(gen = "gen2") {
  return buildFrame(BOARD_BLE, CMD_PRE_COMM, 0x00, new Uint8Array(0), gen);
}

export function buildSetPwd(password, gen = "gen2") {
  return buildFrame(BOARD_BLE, CMD_SET_PWD, 0x00, password.subarray(0, 16), gen);
}

export function buildAuth(sn, gen = "gen2") {
  return buildFrame(BOARD_BLE, CMD_AUTH, 0x00, sn.subarray(0, 14), gen);
}

// ---------------------------------------------------------------------------
// Identification readers (Phase 1 info)
// ---------------------------------------------------------------------------

export const buildReadSn = (gen = "gen2") => buildRead(BOARD_DIS, REG_SN, 14, gen);
export const buildReadEcuPn = (gen = "gen2") => buildRead(BOARD_VCU, REG_ECU_PN, 14, gen);
export const buildReadDisVersion = (gen = "gen2") => buildRead(BOARD_DIS, REG_DIS_VERSION, 2, gen);
export const buildReadMcuVersion = (gen = "gen2") => buildRead(BOARD_MCU, REG_MCU_VERSION, 2, gen);
export const buildReadBleVersion = (gen = "gen2") => buildRead(BOARD_BLE, REG_BLE_VERSION, 2, gen);
export const buildReadEcuVersion = (gen = "gen2") => buildRead(BOARD_DIS, REG_ECU_VERSION, 2, gen);
export const buildReadBms1Version = (gen = "gen2") => buildRead(BOARD_BMS1, REG_BMS1_VERSION, 2, gen);

// A few live dashboard reads, handy for quick on-device checks.
export const buildReadBattery = (gen = "gen2") => buildRead(BOARD_DIS, REG_BATTERY, 2, gen);
export const buildReadSpeedLive = (gen = "gen2") => buildRead(BOARD_DIS, REG_SPEED, 2, gen);

// ---------------------------------------------------------------------------
// Version formatting (matches segway_ble_client.fmt_version)
// ---------------------------------------------------------------------------

export function fmtVersion(v) {
  if (v == null) return "?";
  return `${(v >> 8) & 0xff}.${(v >> 4) & 0xf}.${v & 0xf}`;
}
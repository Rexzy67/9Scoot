// nb-crypto.js — Ninebot BLE Encryption2 crypto primitives, pure JavaScript.
//
// Direct port of backend/vendor/nb_crypto.py. No dependencies, fully
// synchronous, so the handshake logic ports 1:1 from Python and can be
// cross-checked against the Python self-tests (see web/test/).
//
// Implements: SHA-1, SHA-256, AES-128 (encrypt a single raw block), the
// 48-bit java.util.Random LCG, and the stateful NbCrypto context.

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  return Uint8Array.from(input); // arrays, ArrayLikes, iterators
}

function pad16(x) {
  const out = new Uint8Array(16);
  const src = toBytes(x);
  out.set(src.subarray(0, 16));
  return out;
}

function xorBytes(a, b) {
  const n = Math.min(a.length, b.length);
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = a[i] ^ b[i];
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(toBytes(bytes))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// ---------------------------------------------------------------------------
// SHA-1  (FIPS 180-4)
// ---------------------------------------------------------------------------

export function sha1(input) {
  const msg = toBytes(input);
  const ml = msg.length;
  const bitLenHi = Math.floor((ml * 8) / 0x100000000);
  const bitLenLo = (ml * 8) >>> 0;

  // Padding: 0x80, zeros, then 64-bit big-endian length.
  const padLen = ((56 - (ml + 1) + 64) % 64) + 1; // 1..64
  const total = ml + 1 + padLen + 8 - 1 + 1; // see construction below
  // Build explicitly to avoid off-by-one confusion:
  const total2 = ml + 1 + ((56 - ((ml + 1) % 64) + 64) % 64) + 8;
  const buf = new Uint8Array(total2);
  buf.set(msg, 0);
  buf[ml] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(total2 - 8, bitLenHi, false);
  dv.setUint32(total2 - 4, bitLenLo, false);

  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);

  for (let i = 0; i < total2; i += 64) {
    for (let j = 0; j < 16; j++) w[j] = dv.getUint32(i + j * 4, false);
    for (let j = 16; j < 80; j++) {
      const v = w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16];
      w[j] = ((v << 1) | (v >>> 31)) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let j = 0; j < 80; j++) {
      let f, kp;
      if (j < 20) { f = (b & c) | (~b & d); kp = 0x5a827999; }
      else if (j < 40) { f = b ^ c ^ d; kp = 0x6ed9eba1; }
      else if (j < 60) { f = (b & c) | (b & d) | (c & d); kp = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; kp = 0xca62c1d6; }
      const tmp = ((((a << 5) | (a >>> 27)) + f + e + kp + w[j]) | 0);
      e = d; d = c; c = ((b << 30) | (b >>> 2)) | 0; b = a; a = tmp;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
  }

  const out = new Uint8Array(20);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0 >>> 0, false);
  odv.setUint32(4, h1 >>> 0, false);
  odv.setUint32(8, h2 >>> 0, false);
  odv.setUint32(12, h3 >>> 0, false);
  odv.setUint32(16, h4 >>> 0, false);
  return out;
}

// ---------------------------------------------------------------------------
// SHA-256  (FIPS 180-4)
// ---------------------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256(input) {
  const msg = toBytes(input);
  const ml = msg.length;
  const bitLenHi = Math.floor((ml * 8) / 0x100000000);
  const bitLenLo = (ml * 8) >>> 0;

  const total = ml + 1 + ((56 - ((ml + 1) % 64) + 64) % 64) + 8;
  const buf = new Uint8Array(total);
  buf.set(msg, 0);
  buf[ml] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(total - 8, bitLenHi, false);
  dv.setUint32(total - 4, bitLenLo, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a,
      h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let i = 0; i < total; i += 64) {
    for (let j = 0; j < 16; j++) w[j] = dv.getUint32(i + j * 4, false);
    for (let j = 16; j < 64; j++) {
      const s0 = ((w[j - 15] >>> 7) | (w[j - 15] << 25)) ^ ((w[j - 15] >>> 18) | (w[j - 15] << 14)) ^ (w[j - 15] >>> 3);
      const s1 = ((w[j - 2] >>> 17) | (w[j - 2] << 15)) ^ ((w[j - 2] >>> 19) | (w[j - 2] << 13)) ^ (w[j - 2] >>> 10);
      w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let j = 0; j < 64; j++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[j] + w[j]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + temp1) | 0; d = c; c = b; b = a; a = (temp1 + temp2) | 0;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, idx) => odv.setUint32(idx * 4, v >>> 0, false));
  return out;
}

// ---------------------------------------------------------------------------
// AES-128 — encrypt a single raw 16-byte block (raw ECB primitive).
// The S-box is computed at load time from GF(2^8) to avoid transcription bugs.
// ---------------------------------------------------------------------------

// Multiplication in GF(2^8) mod 0x11B (Russian-peasant; no generator assumed).
function gmul8(a, b) {
  let p = 0;
  a &= 0xff;
  b &= 0xff;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>>= 1;
  }
  return p & 0xff;
}

const SBOX = (() => {
  const box = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    // Multiplicative inverse by direct search (unambiguous, no log/exp tables).
    let inv = 0;
    if (i !== 0) {
      for (let j = 1; j < 256; j++) {
        if (gmul8(i, j) === 1) { inv = j; break; }
      }
    }
    // Affine transform: b ^ rotl(b,1..4) ^ 0x63
    let s = inv;
    let r = inv;
    for (let k = 0; k < 4; k++) {
      s = ((s << 1) | (s >>> 7)) & 0xff;
      r ^= s;
    }
    box[i] = (r ^ 0x63) & 0xff;
  }
  return box;
})();

const RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

function xtime(b) {
  b &= 0xff;
  return ((b << 1) ^ ((b & 0x80) ? 0x1b : 0x00)) & 0xff;
}

// Expand a 16-byte key into 11 round keys (44 words), as a Uint8Array(176).
function aesExpandKey(key) {
  const k = toBytes(key);
  if (k.length !== 16) throw new Error("AES-128 requires a 16-byte key");
  const w = new Uint8Array(176);
  w.set(k.subarray(0, 16), 0);
  for (let i = 16; i < 176; i += 4) {
    let t0 = w[i - 4], t1 = w[i - 3], t2 = w[i - 2], t3 = w[i - 1];
    if (i % 16 === 0) {
      // RotWord then SubWord then XOR Rcon:
      //   (t0,t1,t2,t3) -> SubWord(RotWord) ^ rcon = (S[t1]^r, S[t2], S[t3], S[t0])
      const a = t0, b = t1, c = t2, d = t3;
      const r = RCON[i / 16 - 1];
      t0 = SBOX[b] ^ r;
      t1 = SBOX[c];
      t2 = SBOX[d];
      t3 = SBOX[a];
    }
    w[i] = w[i - 16] ^ t0;
    w[i + 1] = w[i - 15] ^ t1;
    w[i + 2] = w[i - 14] ^ t2;
    w[i + 3] = w[i - 13] ^ t3;
  }
  return w;
}

// Encrypt one 16-byte block with an already-expanded key schedule.
function aesEncryptBlockWithSchedule(sch, block) {
  const s = new Uint8Array(16);
  s.set(block.subarray(0, 16));
  // AddRoundKey(0)
  for (let i = 0; i < 16; i++) s[i] ^= sch[i];
  for (let round = 1; round <= 10; round++) {
    // SubBytes
    for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];
    // ShiftRows (state is column-major: index = row + 4*col)
    const t = new Uint8Array(16);
    for (let c = 0; c < 4; c++) {
      for (let r = 0; r < 4; r++) {
        t[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
      }
    }
    s.set(t);
    // MixColumns (skip in the final round)
    if (round < 10) {
      for (let c = 0; c < 4; c++) {
        const a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
        s[4 * c] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
        s[4 * c + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
        s[4 * c + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
        s[4 * c + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
      }
    }
    // AddRoundKey
    for (let i = 0; i < 16; i++) s[i] ^= sch[round * 16 + i];
  }
  return s;
}

export function aes128EncryptBlock(key, block) {
  const sch = aesExpandKey(key);
  const b = toBytes(block);
  if (b.length !== 16) throw new Error("AES block must be 16 bytes");
  return aesEncryptBlockWithSchedule(sch, b);
}

// ---------------------------------------------------------------------------
// FW_DATA constant (Gen2 non-SN ECB input / initial key2)
// ---------------------------------------------------------------------------

export const FW_DATA = Uint8Array.from([
  0x97, 0xcf, 0xb8, 0x02, 0x84, 0x41, 0x43, 0xde,
  0x56, 0x00, 0x2b, 0x3b, 0x34, 0x78, 0x0a, 0x5d,
]);

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

export function deriveKey(key1, key2) {
  const k1 = pad16(key1 || new Uint8Array(0));
  const k2 = key2 ? pad16(key2) : new Uint8Array(16);
  const concat = new Uint8Array(32);
  concat.set(k1, 0);
  concat.set(k2, 16);
  return sha1(concat).subarray(0, 16);
}

// ---------------------------------------------------------------------------
// Nonce / CTR block construction
// ---------------------------------------------------------------------------

function buildNonce(counter, auth) {
  const out = new Uint8Array(13);
  out[0] = (counter >>> 24) & 0xff;
  out[1] = (counter >>> 16) & 0xff;
  out[2] = (counter >>> 8) & 0xff;
  out[3] = counter & 0xff;
  out.set(toBytes(auth).subarray(0, 8), 4);
  out[12] = 0x00;
  return out;
}

function buildABlock(nonce13, blockI) {
  const out = new Uint8Array(16);
  out[0] = 0x01;
  out.set(nonce13, 1);
  out[14] = 0x00;
  out[15] = blockI & 0xff;
  return out;
}

function buildB0(nonce13, payloadLen) {
  const out = new Uint8Array(16);
  out[0] = 0x59;
  out.set(nonce13, 1);
  out[14] = 0x00;
  out[15] = payloadLen & 0xff;
  return out;
}

// ---------------------------------------------------------------------------
// CBC-MAC
// ---------------------------------------------------------------------------

function cbcMac(aesKey, plaintext, nonce13) {
  const pt = toBytes(plaintext);
  const payloadLen = pt.length - 3;

  let x = aes128EncryptBlock(aesKey, buildB0(nonce13, payloadLen));

  // "Associated data": first 3 bytes of frame, zero-padded to 16
  const aad = new Uint8Array(16);
  aad.set(pt.subarray(0, 3));
  x = aes128EncryptBlock(aesKey, xorBytes(x, aad));

  // Payload blocks (plaintext[3:]), zero-padded
  const payload = pt.subarray(3);
  for (let off = 0; off < payload.length; off += 16) {
    const block = new Uint8Array(16);
    block.set(payload.subarray(off, off + 16));
    x = aes128EncryptBlock(aesKey, xorBytes(x, block));
  }
  return x.subarray(0, 4);
}

// ---------------------------------------------------------------------------
// CTR-mode keystream XOR (same for encrypt and decrypt)
// ---------------------------------------------------------------------------

function ctrXor(aesKey, data, nonce13, startCtr = 1) {
  const d = toBytes(data);
  const out = new Uint8Array(d.length);
  let blockI = startCtr;
  for (let off = 0; off < d.length; off += 16) {
    const ks = aes128EncryptBlock(aesKey, buildABlock(nonce13, blockI));
    const chunk = Math.min(16, d.length - off);
    for (let j = 0; j < chunk; j++) out[off + j] = d[off + j] ^ ks[j];
    blockI++;
  }
  return out;
}

// ---------------------------------------------------------------------------
// NbCrypto — stateful context mirroring nb_crypto.NbCrypto
// ---------------------------------------------------------------------------

export class NbCrypto {
  constructor(ecbInput = new Uint8Array(16)) {
    this.key1 = null;
    this.key2 = null;
    this.auth = new Uint8Array(16);
    this.counter = 0;
    this.ecbInput = toBytes(ecbInput).subarray(0, 16);
  }

  setKey(key1, key2) {
    this.key1 = key1 == null ? null : toBytes(key1);
    this.key2 = key2 == null ? null : toBytes(key2);
  }

  setAuthParam(auth) {
    this.auth = toBytes(auth).subarray(0, 16);
  }

  startSn() { this.counter = 1; }
  resetSn() { this.counter = 0; }

  _aesKey() {
    return deriveKey(this.key1 || new Uint8Array(0), this.key2);
  }

  encrypt(plaintext) {
    const pt = toBytes(plaintext);
    const aesKey = this._aesKey();
    const header = pt.subarray(0, 3);
    if (this.counter > 0) return this._encryptSn(aesKey, pt, header);
    return this._encryptNonSn(aesKey, pt, header);
  }

  _encryptSn(aesKey, pt, header) {
    this.counter += 1;
    const counter = this.counter;
    const nonce13 = buildNonce(counter, this.auth);
    const rawTag = cbcMac(aesKey, pt, nonce13);
    const ciphertext = ctrXor(aesKey, pt.subarray(3), nonce13, 1);
    const a0ks = aes128EncryptBlock(aesKey, buildABlock(nonce13, 0));
    const encTag = xorBytes(rawTag, a0ks.subarray(0, 4));
    const ctrTail = new Uint8Array([(counter >> 8) & 0xff, counter & 0xff]);
    return concat(header, ciphertext, encTag, ctrTail);
  }

  _encryptNonSn(aesKey, pt, header) {
    const payload = pt.subarray(3);
    let sum = 0;
    for (let i = 0; i < payload.length; i++) sum += payload[i];
    const checksum = (~sum) & 0xffff;

    const keystream = aes128EncryptBlock(aesKey, this.ecbInput);
    const out = new Uint8Array(payload.length);
    for (let i = 0; i < payload.length; i++) out[i] = payload[i] ^ keystream[i % 16];

    const tail = new Uint8Array([
      0x00, 0x00, checksum & 0xff, (checksum >> 8) & 0xff, 0x00, 0x00,
    ]);
    return concat(header, out, tail);
  }

  decrypt(cipherframe) {
    const cf = toBytes(cipherframe);
    const aesKey = this._aesKey();
    const header = cf.subarray(0, 3);
    const tail = cf.subarray(cf.length - 6);
    const encBody = cf.subarray(3, cf.length - 6);
    const recvCounter = (tail[4] << 8) | tail[5];
    if (recvCounter > 0) return this._decryptSn(aesKey, header, encBody, tail, recvCounter);
    return this._decryptNonSn(aesKey, header, encBody, tail);
  }

  _decryptSn(aesKey, header, encBody, tail, recvCounter) {
    const nonce13 = buildNonce(recvCounter, this.auth);
    const plaintextPayload = ctrXor(aesKey, encBody, nonce13, 1);
    const encTag = tail.subarray(0, 4);
    const a0ks = aes128EncryptBlock(aesKey, buildABlock(nonce13, 0));
    const recvTag = xorBytes(encTag, a0ks.subarray(0, 4));
    const plaintext = concat(header, plaintextPayload);
    const expectedTag = cbcMac(aesKey, plaintext, nonce13);
    if (!eq(recvTag, expectedTag)) return [plaintext, 1];
    return [plaintext, 0];
  }

  _decryptNonSn(aesKey, header, encBody, tail) {
    const keystream = aes128EncryptBlock(aesKey, this.ecbInput);
    const out = new Uint8Array(encBody.length);
    for (let i = 0; i < encBody.length; i++) out[i] = encBody[i] ^ keystream[i % 16];
    const plaintext = concat(header, out);
    const payload = plaintext.subarray(3);
    let sum = 0;
    for (let i = 0; i < payload.length; i++) sum += payload[i];
    const expectedCsum = (~sum) & 0xffff;
    const recvCsum = tail[2] | (tail[3] << 8);
    if (expectedCsum !== recvCsum) return [plaintext, 1];
    return [plaintext, 0];
  }
}

function eq(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function concat(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

// ---------------------------------------------------------------------------
// java.util.Random (48-bit LCG) — for password generation
// ---------------------------------------------------------------------------

const JAVA_MASK = 0xffffffffffffn; // 2^48 - 1
const JAVA_MULT = 0x5deece66dn;
const JAVA_ADD = 0xbn;
const P48 = 1n << 48n;

export class JavaRandom {
  constructor(seed) {
    this._seed = BigInt.asUintN(48, BigInt(seed) ^ JAVA_MULT);
  }
  _next(bits) {
    this._seed = BigInt.asUintN(48, this._seed * JAVA_MULT + JAVA_ADD);
    return Number(this._seed >> BigInt(48 - bits));
  }
  nextInt() { return this._next(32); }
  nextBytes(n) {
    const out = new Uint8Array(n);
    let i = 0;
    while (i < n) {
      const rnd = this.nextInt();
      const lim = Math.min(4, n - i); // fixed bound, like Python's range(...)
      for (let j = 0; j < lim; j++) {
        out[i] = (rnd >>> (8 * j)) & 0xff;
        i++;
      }
    }
    return out;
  }
}

function javaLong(x) { return BigInt.asIntN(64, x); }

export function generatePassword(auth, timeMs) {
  if (timeMs === undefined || timeMs === null) timeMs = Date.now();
  const authB = toBytes(auth);
  let j = 0n;
  for (let i = 0; i < authB.length; i++) {
    const b = authB[i];
    const sb = b < 128 ? b : b - 256;
    const shift = (i % 8) * 8;
    const val = BigInt(sb << (shift & 31)); // JS << is already 32-bit signed
    j = javaLong(j + val);
  }
  const seed = javaLong(BigInt(timeMs) + j);
  const rng = new JavaRandom(seed);
  const randomBytes = rng.nextBytes(16);
  return sha256(randomBytes).subarray(0, 16);
}
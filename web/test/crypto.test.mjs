// crypto.test.mjs — verify web/nb-crypto.js against the Python reference vectors.
//
//   node web/test/crypto.test.mjs
//
// Exits non-zero on any mismatch. This is the guard that lets us trust the
// crypto port before wiring up live BLE (which can't be tested headlessly).

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  sha1, sha256, aes128EncryptBlock, deriveKey,
  JavaRandom, generatePassword, NbCrypto, FW_DATA, bytesToHex,
} from "../nb-crypto.js";

const __dir = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(readFileSync(join(__dir, "vectors.json"), "utf8"));

const fromHex = (h) =>
  !h ? new Uint8Array(0) : Uint8Array.from(h.match(/.{2}/g).map((b) => parseInt(b, 16)));
const fromStr = (s) => Uint8Array.from([...s].map((c) => c.charCodeAt(0)));

let pass = 0;
let fail = 0;
function check(name, gotHex, wantHex) {
  if (gotHex === wantHex) {
    pass++;
  } else {
    fail++;
    console.error(`FAIL ${name}\n  want: ${wantHex}\n  got:  ${gotHex}`);
  }
}
function checkNum(name, got, want) {
  if (got === want) pass++;
  else { fail++; console.error(`FAIL ${name} want=${want} got=${got}`); }
}

// --- SHA known-answer (also matches Python hashlib vectors) ---
check("sha1(abc)", bytesToHex(sha1(fromStr("abc"))), vectors.sha1_abc);
check("sha256(abc)", bytesToHex(sha256(fromStr("abc"))), vectors.sha256_abc);

// --- AES-128 raw block ---
check("aes/fips197",
  bytesToHex(aes128EncryptBlock(fromHex(vectors.aes_fips197.key), fromHex(vectors.aes_fips197.block))),
  vectors.aes_fips197.ct);
for (const [i, c] of vectors.aes_random.entries()) {
  check(`aes/random[${i}]`,
    bytesToHex(aes128EncryptBlock(fromHex(c.key), fromHex(c.block))), c.ct);
}

// --- Key derivation ---
for (const [i, c] of vectors.derive_key.entries()) {
  check(`derive_key[${i}]`,
    bytesToHex(deriveKey(fromHex(c.key1), c.key2 == null ? null : fromHex(c.key2))), c.out);
}

// --- java.util.Random ---
check("javarandom/12345/4", bytesToHex(new JavaRandom(12345).nextBytes(4)), vectors.javarandom_12345_4);
check("javarandom/0/16", bytesToHex(new JavaRandom(0).nextBytes(16)), vectors.javarandom_0_16);
check("javarandom/neg/16", bytesToHex(new JavaRandom(-987654321).nextBytes(16)), vectors.javarandom_neg_16);

// --- Non-SN encrypt ---
{
  const g3 = new NbCrypto();
  g3.setKey(fromStr("TESTDEVICE0001"), null);
  check("non_sn/gen3", bytesToHex(g3.encrypt(fromHex(vectors.non_sn_gen3.pt))), vectors.non_sn_gen3.ct);
}
{
  const g2 = new NbCrypto(FW_DATA);
  g2.setKey(fromStr("TESTDEVICE0001"), null);
  check("non_sn/gen2", bytesToHex(g2.encrypt(fromHex(vectors.non_sn_gen2.pt))), vectors.non_sn_gen2.ct);
}
{
  const g2 = new NbCrypto(FW_DATA);
  g2.setKey(fromStr("ABCDEFGHIJ123456"), null);
  check("non_sn/gen2_long", bytesToHex(g2.encrypt(fromHex(vectors.non_sn_gen2_long.pt))), vectors.non_sn_gen2_long.ct);
}

// --- SN-mode encrypt + round trip ---
{
  const auth = fromHex(vectors.sn_mode.auth);
  const c = new NbCrypto();
  c.setKey(fromStr("TESTDEVICE0001"), auth);
  c.setAuthParam(auth);
  c.startSn();
  check("sn_mode/encrypt", bytesToHex(c.encrypt(fromHex(vectors.sn_mode.pt))), vectors.sn_mode.ct);
}
{
  const auth = fromHex(vectors.sn_mode.auth);
  const c = new NbCrypto();
  c.setKey(fromStr("TESTDEVICE0001"), auth);
  c.setAuthParam(auth);
  const [pt, rc] = c.decrypt(fromHex(vectors.sn_mode.ct));
  check("sn_mode/roundtrip_pt", bytesToHex(pt), vectors.sn_mode_roundtrip.pt);
  checkNum("sn_mode/roundtrip_rc", rc, vectors.sn_mode_roundtrip.rc);
}

// --- generate_password (deterministic, fixed time) ---
for (const t of [1700000000000, 0, 1]) {
  const v = vectors[`genpw_${t}`];
  check(`genpw/${t}`, bytesToHex(generatePassword(fromHex(v.auth), v.time_ms)), v.pw);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
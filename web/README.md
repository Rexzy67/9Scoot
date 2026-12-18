# NBDT — Web Bluetooth Edition

A browser-based diagnostic tool for Ninebot/Segway scooters. The entire BLE stack (scan, connect, encrypt, authenticate, read info) runs **in the browser** via the [Web Bluetooth API](https://developer.chrome.com/docs/web-platform/web-bluetooth). No backend, no native code — deployable to GitHub Pages and testable on any Android phone running Chrome.

> **This replaces the old Python backend architecture entirely.** The Python code in `backend/` is kept as the authoritative crypto reference and for CI vector generation; it is **not** used at runtime by the web app.

---

## Why this architecture

| Requirement | How it's met |
|---|---|
| Edit code → commit to GitHub → test on Android | Push to `main` → GitHub Actions deploys `web/` to GitHub Pages → open the HTTPS Pages URL in Chrome on Android. |
| Real BLE to a scooter | Web Bluetooth API runs on Chrome Android (and ChromeOS, macOS, Windows desktop Chrome). iOS Safari does **not** support Web Bluetooth. |
| Cryptographic correctness | `nb-crypto.js` is a pure-JS port of `backend/vendor/nb_crypto.py`, verified byte-for-byte by `node web/test/crypto.test.mjs` on every CI run. |
| No backend hosting | GitHub Pages serves static files over HTTPS, which Web Bluetooth requires. |

---

## Structure

```
web/
  index.html          — mobile-first UI
  style.css           — dark/light responsive theme
  app.js              — UI wiring and event handling
  ble.js              — Web Bluetooth transport, reassembly, handshake
  nb-crypto.js        — SHA-1, SHA-256, AES-128, key derivation, JavaRandom, NbCrypto
  nb-protocol.js      — frame builders/parsers, register constants, board definitions
  package.json        — type:module (shared between browser and Node tests)
  test/
    generate_vectors.py  — emits reference vectors from the Python crypto
    vectors.json         — generated vectors (committed so `node crypto.test.mjs` works standalone)
    crypto.test.mjs      — byte-equivalence assertions
```

---

## One-time GitHub Pages setup

1. Push the repo (or merge to `main`) so `.github/workflows/pages.yml` exists.
2. Go to **Repo → Settings → Pages**.
3. Under **Build and deployment → Source**, select **GitHub Actions** (not "Deploy from a branch").
4. That's it. The next push to `main` will run the crypto test, then publish `web/`.

The site will be at:
```
https://<your-username>.github.io/<repo-name>/
```
For example: `https://rexzy67.github.io/NBDT-Ninebot-Diagnostic-Tool-/`

---

## Testing on Android

### Option A — Deploy to GitHub Pages (recommended)

1. Commit and push your changes to the branch the workflow watches (`main` by default, or change `branches:` in `pages.yml`).
2. Wait for the GitHub Actions run to go green (badge in the repo, or **Actions** tab).
3. On the Android phone, open Chrome and navigate to the Pages URL above.
4. Enable Bluetooth if prompted, then use **Connect** to pick the scooter from the picker.

### Option B — Local HTTPS tunnel (fast iteration)

For quick testing without waiting for a CI deploy:

1. Serve `web/` locally:
   ```bash
   # From the repo root:
   python -m http.server -d web 8080
   # or: npx serve web
   ```
2. Expose it over HTTPS with a tunnel:
   ```bash
   # Install cloudflared: https://developers.cloudflare.com/cloudflare-one/connections/connect-apps/install-and-setup/installation/
   cloudflared tunnel --url http://localhost:8080
   # Or ngrok:
   ngrok http 8080
   ```
3. Open the `https://...trycloudflare.com` (or ngrok) URL on the Android phone.

### Option C — Chrome "insecure origins" flag (no tunnel, LAN only)

For fast LAN testing from the phone to your PC:

1. Find your PC's LAN IP (e.g., `192.168.1.42`).
2. Serve `web/` locally: `python -m http.server -d web 8080`.
3. On the Android phone, open Chrome and go to `chrome://flags`.
4. Search for **Insecure origins treated as secure**, enable it, and add `http://192.168.1.42:8080` (your PC's actual IP).
5. Relaunch Chrome, then navigate to `http://192.168.1.42:8080`.

> This is a **dev-only** workaround. Always use HTTPS (Pages or tunnel) for real use.

---

## The scan UX change

Web Bluetooth does **not** passively scan and list devices like the Python `BleakScanner`. Instead, it shows the user a **device picker** — a native OS dialog listing nearby BLE devices that match the filter. This is a deliberate design choice by the Web Bluetooth spec to prevent tracking.

Practical effect:
- The **Connect** button opens the picker. The user taps their scooter in the list.
- The app filters by name prefix (`S1D`, `NINEBOT`, `SEGWAY`, `NB-`) or the Ninebot service UUID, so most non-scooter devices won't appear.
- If the scooter doesn't show up, tap **Advanced** in the UI and enable **Accept all devices** to broaden the filter (useful for unusual firmware or board revisions).

---

## Fragment size tuning

BLE packets have a negotiated MTU (Maximum Transmission Unit), typically 23–517 bytes. The default fragment size of **20 bytes** is safe but slow for large reads (like board info).

If authentication or info reads time out or return garbled data:
1. Tap **Advanced** in the UI.
2. Increase the **Fragment size** (try 64, 100, or 247).
3. Reconnect and retry.

The fragment size controls how the app splits outgoing frames and reassembles incoming notifications. Android Chrome usually negotiates a higher MTU than the 23-byte minimum, so larger fragments often work.

---

## Known limitations (Phase 1)

- **Live BLE handshaking has not been tested on real hardware from this build environment.** The crypto is verified byte-identical to Python, and the protocol builders match the reference exactly, but the on-device handshake (PRE_COMM → SET_PWD → AUTH) must be validated by you on the scooter. If authentication fails, the most likely culprits are fragmentation (try tuning fragment size) or board-definition mismatches (see below).
- **Board retargeting not yet ported.** The JS app defaults to the E125S board layout. Per-model board retargeting (reading `boards.json` and adjusting command indexes) is not yet implemented. If your scooter uses an unusual board layout, some commands may target the wrong register.
- **Password not persisted.** The derived password is held in memory for the session but not saved to `localStorage`. You'll re-authenticate on every page load. (This is a security trade-off; saving the password in localStorage is trivial to add but requires a threat-model decision.)
- **iOS Safari not supported.** Web Bluetooth is Chrome/Chromium-only. iPhone/iPad users cannot run this app.

---

## Running the crypto test locally

If you change `nb-crypto.js` or `nb-protocol.js`, verify it still matches the Python reference:

```bash
# From the repo root:
backend/.venv/Scripts/python.exe web/test/generate_vectors.py  # regenerate vectors.json
node web/test/crypto.test.mjs                                  # assert byte-equivalence
```

Expected output:
```
✓ 26 passed, 0 failed
```

If any test fails, your crypto port has drifted from the Python reference. The test catches:
- SHA-1, SHA-256 (FIPS-197 + random vectors)
- AES-128 encryption (FIPS-197 + 8 random cases)
- Key derivation (`derive_key`)
- JavaRandom LCG (seed 0, seed 1)
- Non-SN mode (Gen2/Gen3 short + long payloads)
- SN mode (encrypt + round-trip)
- Password generation at fixed timestamps

CI runs this automatically on every push.

---

## Why not keep the Python backend?

The original architecture ran a FastAPI backend on Windows/Linux that spoke BLE via `bleak`, and the browser connected to it via REST + WebSocket. That works for a desktop tool but fails the "commit → test on Android" workflow because:

1. The Python backend needs to run somewhere (your PC, a server) and be reachable from the phone.
2. You'd need the backend online and the phone on the same network, or a tunnel, every time you test.
3. The phone can't directly talk to the scooter — it goes through the backend as a proxy, adding latency and complexity.

The Web Bluetooth rewrite eliminates the backend entirely. The browser talks directly to the scooter. GitHub Pages hosts the app over HTTPS (required by Web Bluetooth). Commit → push → Pages auto-deploys → open on the phone. No backend babysitting.

---

## Contributing / debugging

If the app crashes or the handshake fails:
1. Open Chrome DevTools on desktop (or remote-debug the Android phone via `chrome://inspect`).
2. Check the **Event log** section in the UI — it logs every step including raw frames (hex).
3. Compare the frames you see against what `backend/vendor/segway_ble_client.py` expects.
4. If crypto looks wrong, run the test suite locally (above) to see if a regression was introduced.

The UI is deliberately verbose — every protocol step is logged so you can trace what went wrong.

---

## Next steps (Phase 2+)

- Port per-model board retargeting (read `boards.json`, adjust command indexes).
- Add command sending (speed, lights, lock, etc.) with the same protocol layer.
- Persist password to `localStorage` (with a confirm dialog warning the user).
- Add a "reconnect" button that re-authenticates without reconnecting BLE.
- Test and tune for other Gen2/Gen3 boards (F-series, G-series, etc.).
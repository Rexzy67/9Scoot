"""
ScooterManager — bridge between the FastAPI backend and the vendored
segway-ninebot-ble-cli library (https://github.com/Smosia/segway-ninebot-ble-cli).

All BLE work is delegated to the original library:
  - BleTransport      → BLE transport with frame reassembly / fragmentation
  - handshake()       → the 3-phase Encryption2 handshake (PRE_COMM/SET_PWD/AUTH)
  - NbCrypto          → Encryption2 crypto
  - nb_protocol       → frame builders/parsers, per-model board retargeting
  - boards            → device profile (board map) resolution from boards.json

This module adds only state management, concurrency guards and event emission
for the frontend. Nothing from the library is reimplemented here.
"""

import asyncio
import logging
import os
import sys

# Vendored library modules import each other top-level (e.g. `import boards`),
# so the vendor directory must be on sys.path.
_VENDOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor")
if _VENDOR not in sys.path:
    sys.path.insert(0, _VENDOR)

import boards as boards_mod  # noqa: E402
import segway_ble_client as sbl  # noqa: E402
from nb_crypto import FW_DATA, NbCrypto  # noqa: E402
from nb_protocol import (  # noqa: E402
    CMD_READ_RESP,
    ProtocolGen,
    build_read_ble_version,
    build_read_bms1_version,
    build_read_dis_version,
    build_read_ecu_pn,
    build_read_ecu_version,
    build_read_mcu_version,
    build_read_sn,
    set_boards,
)

log = logging.getLogger("9scoot")

# Name substrings used by the library's own scan (segway_ble_client.do_scan).
_NAME_PATTERNS = ("S1D", "NINEBOT", "SEGWAY", "NB-")

# Scan timeouts / durations
SCAN_MIN = 3.0
SCAN_MAX = 30.0


class ScooterError(RuntimeError):
    """Operation failed for a domain reason → HTTP 400."""


class ScooterBusyError(RuntimeError):
    """Another operation is in progress → HTTP 409."""


class ScooterManager:
    """
    Single-scooter session state.

    Lifecycle:  idle → scanning → connected → authenticated.
    """

    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._listeners: set[asyncio.Queue] = set()

        # Scan state
        self.devices: list[dict] = []
        self.scanning = False

        # Session state
        self.connected = False
        self.authenticated = False
        self.busy = False  # any long operation (scan/connect/auth/info) in progress

        self._client = None            # bleak.BleakClient
        self._transport: sbl.BleTransport | None = None
        self._crypto: NbCrypto | None = None
        self._intentional_disconnect = False

        self.address: str | None = None
        self.bt_name: str | None = None
        self.gen: ProtocolGen = ProtocolGen.GEN2
        self.profile: dict | None = None       # boards.py entry for --device
        self.profile_roles: dict | None = None
        self.handshake_sn: bytes | None = None  # SN returned by the handshake
        self.last_info: dict | None = None
        self.last_error: str | None = None

    # ------------------------------------------------------------------
    # Lifecycle / events
    # ------------------------------------------------------------------

    def attach_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def add_listener(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue()
        self._listeners.add(q)
        return q

    def remove_listener(self, q: asyncio.Queue) -> None:
        self._listeners.discard(q)

    def emit(self, event: dict) -> None:
        """Thread-safe event broadcast to all connected WebSocket clients."""
        if self._loop is None:
            return

        def _dispatch():
            for q in list(self._listeners):
                try:
                    q.put_nowait(event)
                except asyncio.QueueFull:
                    pass

        try:
            self._loop.call_soon_threadsafe(_dispatch)
        except RuntimeError:
            pass  # loop closed during shutdown

    def status(self) -> dict:
        return {
            "connected": self.connected,
            "authenticated": self.authenticated,
            "busy": self.busy,
            "scanning": self.scanning,
            "address": self.address,
            "bt_name": self.bt_name,
            "gen": self.gen.value,
            "device_profile": (
                {
                    "hardware_id": self.profile.get("hardware_id"),
                    "name": (self.profile.get("entry") or {}).get("name"),
                    "roles": {k: f"0x{v:02X}" for k, v in (self.profile_roles or {}).items()},
                }
                if self.profile
                else None
            ),
            "serial_from_handshake": (
                self.handshake_sn.decode("ascii", errors="replace").rstrip("\x00")
                if self.handshake_sn
                else None
            ),
            "last_error": self.last_error,
            "has_info": self.last_info is not None,
        }

    def _set_error(self, message: str | None) -> None:
        self.last_error = message
        if message:
            self.emit({"type": "error", "message": message})

    # ------------------------------------------------------------------
    # Scan
    # ------------------------------------------------------------------

    async def scan(self, duration: float = 8.0) -> list[dict]:
        duration = max(SCAN_MIN, min(SCAN_MAX, float(duration)))
        if self.scanning:
            raise ScooterBusyError("A scan is already in progress")
        if self.busy:
            raise ScooterBusyError(
                "Another BLE operation is in progress (connect/authenticate/info)"
            )

        self.scanning = True
        self.devices = []
        found: dict[str, dict] = {}
        self.emit({"type": "scan_started", "duration": duration})

        try:
            # Detection callback runs on the BLE backend thread.
            def _on_device(device, adv) -> None:
                name = (
                    getattr(device, "name", None)
                    or getattr(adv, "local_name", None)
                    or ""
                )
                try:
                    mfr = getattr(adv, "manufacturer_data", None) or {}
                except Exception:
                    mfr = {}
                matched_by = []
                if any(p in name.upper() for p in _NAME_PATTERNS):
                    matched_by.append("name")
                if any(cid in sbl.NINEBOT_MFR_IDS for cid in mfr):
                    matched_by.append("manufacturer-id")
                if not matched_by:
                    return
                auth_ver = sbl.detect_auth_version(mfr)
                entry = {
                    "address": device.address,
                    "name": name or None,
                    "rssi": getattr(adv, "rssi", None),
                    "auth_version": auth_ver,
                    "auth_label": sbl._auth_tag(auth_ver),
                    "matched_by": matched_by,
                }
                if device.address not in found:
                    found[device.address] = entry
                    self.devices = list(found.values())
                    self.emit({"type": "device_found", "device": entry})

            from bleak import BleakScanner

            async with BleakScanner(detection_callback=_on_device):
                await asyncio.sleep(duration)
        except Exception as e:  # missing adapter, permission denied, etc.
            msg = _ble_error_message(e)
            self._set_error(msg)
            raise ScooterError(f"Scan failed: {msg}") from e
        finally:
            self.scanning = False

        log.info("Scan finished: %d Ninebot/Segway device(s)", len(self.devices))
        self.emit(
            {"type": "scan_finished", "count": len(self.devices)}
        )
        return self.devices

    # ------------------------------------------------------------------
    # Connect / disconnect
    # ------------------------------------------------------------------

    async def connect(
        self,
        address: str,
        name: str | None = None,
        gen: str = "gen2",
        device: str | None = None,
    ) -> dict:
        if not address:
            raise ScooterError("A Bluetooth address is required")
        if self.busy:
            raise ScooterBusyError(
                "Another BLE operation is in progress (scan/connect/authenticate/info)"
            )
        if self.connected:
            raise ScooterError(
                f"Already connected to {self.address}. Disconnect first."
            )

        self.busy = True
        self.last_error = None
        try:
            return await self._connect(address, name, gen, device)
        except ScooterError:
            raise
        except Exception as e:
            await self._cleanup()
            msg = _ble_error_message(e)
            self._set_error(msg)
            raise ScooterError(f"Connection failed: {msg}") from e
        finally:
            self.busy = False

    async def _connect(self, address, name, gen, device) -> dict:
        from bleak import BleakClient

        try:
            self.gen = ProtocolGen(gen)
        except ValueError:
            raise ScooterError("Protocol generation must be 'gen2' or 'gen3'")

        # Optional per-model board retargeting (library boards.py).
        if device:
            hw, entry = boards_mod.find_device(device)
            if not entry:
                raise ScooterError(
                    f"Unknown device profile '{device}'. The library knows "
                    f"{len(boards_mod.load_boards())} profiles in boards.json; "
                    "see README for supported models."
                )
            roles = boards_mod.resolve_roles(entry["modules"])
            set_boards(roles)
            self.profile = {"hardware_id": hw, "entry": entry}
            self.profile_roles = roles
            log.info("Board profile: %s", boards_mod.describe(entry, roles))
        else:
            self.profile = None
            self.profile_roles = None
            log.info(
                "No device profile selected — using the library's default E125S board layout."
            )

        # Prefer the name picked during scan (it is the serial = V2 key).
        if not name:
            for d in self.devices:
                if d["address"].lower() == address.lower():
                    name = d.get("name")
                    break

        self.emit({"type": "connect_started", "address": address})
        self.address = address
        mac = address.upper()

        self._intentional_disconnect = False
        self._client = BleakClient(
            address,
            timeout=15.0,
            disconnected_callback=self._on_disconnected,
        )
        log.info("Connecting to %s (%s)...", address, self.gen.value)
        await self._client.connect()

        if not self._client.is_connected:
            await self._cleanup()
            raise ScooterError("BLE connection reported success but is not connected")

        # The serial (GATT Device Name 0x2A00) is the encryption key — read it
        # from the device itself, exactly as the library's CLI does.
        if not name:
            name = await sbl.read_device_name(self._client)
        if not name:
            await self._cleanup()
            raise ScooterError(
                "Could not read the device name (serial). Select a device from "
                "the scan list, or provide the name explicitly."
            )
        self.bt_name = name
        log.info("Device name (encryption key): %s", name)

        write_uuid, notify_uuid = await sbl.find_characteristics(self._client, gen=self.gen)
        self._transport = sbl.BleTransport(self._client, write_uuid, notify_uuid)
        await self._transport.start()

        # Gen2 keys with FW_DATA as non-SN ECB input; Gen3 uses zeros.
        ecb_input = FW_DATA[:16] if self.gen == ProtocolGen.GEN2 else b"\x00" * 16
        self._crypto = NbCrypto(ecb_input=ecb_input)

        self.connected = True
        self.authenticated = False
        status = self.status()
        status["mtu"] = self._client.mtu_size
        log.info("Connected (MTU: %d). Not authenticated yet.", self._client.mtu_size)
        self._set_error(None)
        self.emit({"type": "status", "status": status, "mtu": self._client.mtu_size})
        return status

    def _on_disconnected(self, _client) -> None:
        """bleak callback — runs on the BLE backend thread."""
        if self._intentional_disconnect:
            return
        if self._loop is not None:
            try:
                self._loop.call_soon_threadsafe(
                    lambda: asyncio.ensure_future(self._handle_unexpected_disconnect())
                )
            except RuntimeError:
                pass

    async def _handle_unexpected_disconnect(self) -> None:
        was = self.connected
        await self._cleanup()
        if was:
            log.warning("Scooter disconnected unexpectedly")
            self._set_error("Scooter disconnected unexpectedly")
            self.emit({"type": "disconnected_unexpected"})
        self.emit({"type": "status", "status": self.status()})

    async def disconnect(self) -> dict:
        if not self.connected and self._client is None:
            raise ScooterError("Not connected")
        if self.busy:
            raise ScooterBusyError(
                "Another BLE operation is in progress (scan/connect/authenticate/info)"
            )
        self.busy = True
        try:
            self._intentional_disconnect = True
            await self._cleanup()
            log.info("Disconnected")
            self.emit({"type": "disconnected"})
            status = self.status()
            self.emit({"type": "status", "status": status})
            return status
        finally:
            self.busy = False

    async def _cleanup(self) -> None:
        """Stop notifications, disconnect BLE, reset session flags."""
        self.connected = False
        self.authenticated = False
        self.handshake_sn = None
        if self._transport is not None:
            try:
                await self._transport.stop()
            except Exception:
                pass
            self._transport = None
        client = self._client
        self._client = None
        self._crypto = None
        if client is not None:
            try:
                await client.disconnect()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    async def authenticate(self) -> dict:
        if not self.connected or self._client is None or self._transport is None:
            raise ScooterError("Not connected — connect to a scooter first")
        if self.busy:
            raise ScooterBusyError(
                "Another BLE operation is in progress (scan/connect/authenticate/info)"
            )
        if self.authenticated:
            return {"status": self.status(), "already": True}

        self.busy = True
        self.emit({"type": "auth_started"})
        log.info(
            "Starting Encryption2 handshake with %s (%s)... "
            "NOTE: if the scooter asks, press its power button.",
            self.address,
            self.gen.value,
        )
        try:
            password, auth, sn = await sbl.handshake(
                self._transport,
                self._crypto,
                self.bt_name,
                self.address.upper(),
                gen=self.gen,
                stored_password=None,
            )
        except Exception as e:
            self.authenticated = False
            # A failed handshake can leave the crypto context in a bad state;
            # a reconnect is required before retrying.
            self._set_error(f"Authentication failed: {e}")
            self.emit({"type": "auth_failed", "error": str(e)})
            self.emit({"type": "status", "status": self.status()})
            raise ScooterError(f"Authentication failed: {e}") from e
        finally:
            self.busy = False

        self.authenticated = True
        self.handshake_sn = sn
        sn_str = sn.decode("ascii", errors="replace").rstrip("\x00")
        log.info("Authenticated. Serial: %s", sn_str)
        self._set_error(None)
        result = {"status": self.status(), "serial": sn_str, "already": False}
        self.emit({"type": "auth_success", "serial": sn_str})
        self.emit({"type": "status", "status": self.status()})
        return result

    # ------------------------------------------------------------------
    # Information retrieval
    # ------------------------------------------------------------------

    async def info(self) -> dict:
        if not self.connected or self._client is None:
            raise ScooterError("Not connected — connect to a scooter first")
        if not self.authenticated:
            raise ScooterError("Authenticate before retrieving scooter information")
        if self.busy:
            raise ScooterBusyError(
                "Another BLE operation is in progress (scan/connect/authenticate/info)"
            )

        self.busy = True
        self.emit({"type": "info_started"})
        try:
            result = await self._read_identification()
        except Exception as e:
            if _is_disconnect_error(e):
                await self._handle_unexpected_disconnect()
            self._set_error(f"Information retrieval failed: {e}")
            raise ScooterError(f"Information retrieval failed: {e}") from e
        finally:
            self.busy = False

        self.last_info = result
        self.emit({"type": "info_ready"})
        return result

    async def _read(self, frame: bytes, timeout: float = 3.0):
        """Send via the library helper; return parsed NbFrame or None on timeout."""
        try:
            return await sbl.send_and_recv(
                self._transport, self._crypto, frame, timeout=timeout
            )
        except (TimeoutError, OSError) as e:
            if _is_disconnect_error(e):
                raise
            log.debug("read failed: %s", e)
            return None
        except RuntimeError as e:
            log.debug("read failed: %s", e)
            return None

    async def _read_identification(self) -> dict:
        """
        Retrieve identification information using the library's own frame
        builders and read helpers (build_read_* / send_and_recv / fmt_version).
        Each field is independent: a failed read yields "Not available" instead
        of aborting the rest.
        """

        async def read_bytes(frame, length_min):
            resp = await self._read(frame)
            if resp is not None and resp.cmd == CMD_READ_RESP and len(resp.data) >= length_min:
                return resp.data
            return None

        async def read_u16(frame):
            data = await read_bytes(frame, 2)
            if data is None:
                return None
            import struct

            return struct.unpack("<H", data[:2])[0]

        async def ascii_field(data):
            if data is None:
                return None
            text = data.decode("ascii", errors="replace").rstrip("\x00").strip()
            return text or None

        self.emit({"type": "progress", "field": "Serial number"})
        sn_data = await read_bytes(build_read_sn(gen=self.gen), 4)

        self.emit({"type": "progress", "field": "ECU part number"})
        ecu_pn = await read_bytes(build_read_ecu_pn(gen=self.gen), 4)

        self.emit({"type": "progress", "field": "Display version"})
        dis_ver = await read_u16(build_read_dis_version(gen=self.gen))
        self.emit({"type": "progress", "field": "MCU version"})
        mcu_ver = await read_u16(build_read_mcu_version(gen=self.gen))
        self.emit({"type": "progress", "field": "BLE version"})
        ble_ver = await read_u16(build_read_ble_version(gen=self.gen))
        self.emit({"type": "progress", "field": "ECU version"})
        ecu_ver = await read_u16(build_read_ecu_version(gen=self.gen))
        self.emit({"type": "progress", "field": "BMS version"})
        bms_ver = await read_u16(build_read_bms1_version(gen=self.gen))

        def version(v):
            return sbl.fmt_version(v) if v is not None else None

        profile_info = None
        if self.profile:
            entry = self.profile["entry"]
            profile_info = {
                "hardware_id": self.profile["hardware_id"],
                "name": entry.get("name"),
                "slug": entry.get("slug"),
                "modules": {
                    k: f"0x{v:02X}" for k, v in sorted(entry.get("modules", {}).items())
                },
                "roles": {
                    k: f"0x{v:02X}" for k, v in (self.profile_roles or {}).items()
                },
            }

        return {
            "connection": {
                "address": self.address,
                "bt_name": self.bt_name,
                "protocol": self.gen.value,
                "mtu": getattr(self._client, "mtu_size", None),
                "authenticated": self.authenticated,
            },
            "identification": {
                "serial_number": await ascii_field(sn_data),
                "serial_from_handshake": (
                    self.handshake_sn.decode("ascii", errors="replace").rstrip("\x00")
                    if self.handshake_sn
                    else None
                ),
                "ecu_part_number": await ascii_field(ecu_pn),
                "display_version": version(dis_ver),
                "mcu_version": version(mcu_ver),
                "ble_version": version(ble_ver),
                "ecu_version": version(ecu_ver),
                "bms1_version": version(bms_ver),
                # The library has no register that auto-reports the model name;
                # it comes from the board profile selected at connect time.
                "scooter_model": (
                    profile_info["name"] if profile_info else None
                ),
                "hardware_version": None,  # no such read in the library
            },
            "board_profile": profile_info,
            "not_available": [
                "hardware_version (no register exists in the library)",
                "scooter_model auto-detection (model comes from the board "
                "profile selected when connecting; see README)",
            ],
        }


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


def _is_disconnect_error(e: Exception) -> bool:
    text = str(e).lower()
    return any(
        k in text
        for k in ("disconnect", "device lost", "unreachable", "not found", "19 ")
    )


def _ble_error_message(e: Exception) -> str:
    """Map common BLE failures to useful user-facing messages."""
    text = str(e) or e.__class__.__name__
    low = text.lower()
    if "device not found" in low or "not found" in low or "could not connect" in low:
        return (
            f"{text} — is the scooter powered on and in range? BLE devices "
            "usually must be awake (press the power button)."
        )
    if "permission" in low or "access" in low:
        return f"{text} — Bluetooth permission denied for this app."
    if "timeout" in low:
        return f"{text} — operation timed out."
    if "adapter" in low or "bluetooth" in low and "radio" in low:
        return f"{text} — no usable Bluetooth adapter found."
    return text
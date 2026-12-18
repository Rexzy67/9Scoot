"""
9Scoot backend — FastAPI bridge to the vendored segway-ninebot-ble-cli library.

Phase 1 scope only: discover → connect → authenticate → identification info.
Run from the backend/ directory:

    python -m uvicorn main:app --host 127.0.0.1 --port 8000

The temporary test frontend is served at http://127.0.0.1:8000/
"""

import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ble_manager import ScooterBusyError, ScooterError, ScooterManager

_BASE = os.path.dirname(os.path.abspath(__file__))
_FRONTEND = os.path.join(os.path.dirname(_BASE), "frontend")
_REPO_ROOT = os.path.dirname(_BASE)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
    datefmt="%H:%M:%S",
)
logging.getLogger("bleak").setLevel(logging.WARNING)
# The library logs handshake progress on the "segway" logger — forward it to
# WebSocket clients so the frontend can show live authentication progress.
logging.getLogger("bleak.backends.winrt").setLevel(logging.WARNING)

manager = ScooterManager()


class WsLogHandler(logging.Handler):
    """Forward log records to the manager's WebSocket event stream."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            manager.emit(
                {
                    "type": "log",
                    "level": record.levelname.lower(),
                    "source": record.name,
                    "message": record.getMessage(),
                }
            )
        except Exception:
            pass


# ----------------------------------------------------------------------
# Request models
# ----------------------------------------------------------------------


class ScanRequest(BaseModel):
    duration: float = Field(default=8.0, ge=3, le=30)


class ConnectRequest(BaseModel):
    address: str
    name: str | None = None
    gen: str = Field(default="gen2", pattern="^(gen2|gen3)$")
    device: str | None = None  # board profile, e.g. "gt3", "e125s" (optional)


# ----------------------------------------------------------------------
# REST API
# ----------------------------------------------------------------------

app = FastAPI(title="9Scoot", version="0.1.0")

# Local dev tool — allow the frontend to be opened directly from disk too.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _http_error(e: Exception) -> HTTPException:
    status = 409 if isinstance(e, ScooterBusyError) else 400
    return HTTPException(status_code=status, detail=str(e))


@app.get("/api/status")
async def get_status():
    return manager.status()


@app.get("/api/devices")
async def get_devices():
    return {"devices": manager.devices, "scanning": manager.scanning}


@app.post("/api/scan")
async def start_scan(req: ScanRequest):
    try:
        devices = await manager.scan(req.duration)
        return {"devices": devices, "count": len(devices)}
    except (ScooterError, ScooterBusyError) as e:
        raise _http_error(e) from e


@app.post("/api/connect")
async def connect(req: ConnectRequest):
    try:
        return await manager.connect(
            address=req.address, name=req.name, gen=req.gen, device=req.device
        )
    except (ScooterError, ScooterBusyError) as e:
        raise _http_error(e) from e


@app.post("/api/disconnect")
async def disconnect():
    try:
        return await manager.disconnect()
    except (ScooterError, ScooterBusyError) as e:
        raise _http_error(e) from e


@app.post("/api/authenticate")
async def authenticate():
    try:
        return await manager.authenticate()
    except (ScooterError, ScooterBusyError) as e:
        raise _http_error(e) from e


@app.get("/api/info")
async def info():
    try:
        return await manager.info()
    except (ScooterError, ScooterBusyError) as e:
        raise _http_error(e) from e


# ----------------------------------------------------------------------
# WebSocket — live status, scan progress and authentication progress
# ----------------------------------------------------------------------


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    queue = manager.add_listener()
    try:
        await ws.send_json({"type": "hello", "status": manager.status()})
        while True:
            event = await queue.get()
            await ws.send_json(event)
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        manager.remove_listener(queue)


# ----------------------------------------------------------------------
# Startup / static files
# ----------------------------------------------------------------------


@asynccontextmanager
async def lifespan(_app: FastAPI):
    manager.attach_loop(asyncio.get_running_loop())
    handler = WsLogHandler()
    logging.getLogger("segway").addHandler(handler)  # library handshake logs
    logging.getLogger("9scoot").addHandler(handler)
    yield
    logging.getLogger("segway").removeHandler(handler)
    logging.getLogger("9scoot").removeHandler(handler)


app.router.lifespan_context = lifespan


@app.get("/landing", include_in_schema=False)
async def landing():
    """The repo's original GitHub-pages landing page."""
    return FileResponse(os.path.join(_REPO_ROOT, "index.html"))


# Serve the temporary test frontend at / (index.html, app.js, style.css).
app.mount("/", StaticFiles(directory=_FRONTEND, html=True), name="frontend")
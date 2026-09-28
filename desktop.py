from __future__ import annotations
import json
import os
import socket
import threading
import time
import urllib.request
from pathlib import Path

import uvicorn
import webview

BASE = Path(__file__).resolve().parent
HOST = os.getenv("DPN_OC_HOST", "127.0.0.1")
PORT = int(os.getenv("DPN_OC_PORT", "8844"))


def bind_address():
    data_dir = Path(os.getenv("DPN_OC_DATA_DIR", Path(os.getenv("PROGRAMDATA", str(BASE))) / "DPN Technology" / "Operational Control" if os.name == "nt" else BASE / "runtime_data"))
    try:
        config = json.loads((data_dir / "control_config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        config = {}
    return (os.getenv("DPN_OC_HOST", config.get("bind_host", "127.0.0.1")),
            int(os.getenv("DPN_OC_PORT", config.get("bind_port", 8844))))


def _client_url():
    host = "127.0.0.1" if HOST in {"0.0.0.0", "::", "[::]"} else HOST
    return f"http://{host}:{PORT}"


class DesktopBridge:
    def runtime_info(self):
        return {"platform": "Windows", "role": "DPN Control Server", "version": "0.13.0"}


def _health_url() -> str:
    return f"{_client_url()}/api/v1/health"


def _backend_is_ready() -> bool:
    try:
        with urllib.request.urlopen(_health_url(), timeout=.75) as r:
            data = json.loads(r.read().decode())
            return data.get("service") == "DPN Operational Control"
    except Exception:
        return False


def _serve():
    os.chdir(BASE)
    config = uvicorn.Config("app.main:app", host=HOST, port=PORT, log_level="warning")
    uvicorn.Server(config).run()


def _wait_for_backend(timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        if _backend_is_ready():
            return True
        time.sleep(.2)
    return False


def main():
    global HOST, PORT
    HOST, PORT = bind_address()
    # If the optional Windows Service is already hosting Operational Control,
    # reuse it instead of attempting to bind the port a second time.
    if not _backend_is_ready():
        threading.Thread(target=_serve, name="DPN-OC-API", daemon=True).start()
        if not _wait_for_backend():
            raise RuntimeError("DPN Operational Control backend failed to start")

    webview.create_window(
        "DPN Operational Control v0.13.0 - Control Server",
        _client_url(),
        width=1720,
        height=1040,
        min_size=(1280, 780),
        resizable=True,
        fullscreen=False,
        confirm_close=True,
        js_api=DesktopBridge(),
    )
    webview.start(debug=os.getenv("DPN_OC_DEBUG", "0") == "1")


if __name__ == "__main__":
    main()

from __future__ import annotations
import os
import sys
import json
from pathlib import Path
import uvicorn

BASE = Path(__file__).resolve().parent
os.chdir(BASE)
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil
except ImportError as exc:
    raise SystemExit("Install Windows service dependencies first: pip install pywin32") from exc


class DPNOperationalControlService(win32serviceutil.ServiceFramework):
    _svc_name_ = "DPNOperationalControl"
    _svc_display_name_ = "DPN Operational Control"
    _svc_description_ = "DPN Operational Control v0.13.0 API, telemetry, alert and command control plane."

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self.server = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        if self.server:
            self.server.should_exit = True
        win32event.SetEvent(self.stop_event)

    def SvcDoRun(self):
        servicemanager.LogInfoMsg("DPN Operational Control v0.13.0 service starting")
        data_dir = Path(os.getenv("DPN_OC_DATA_DIR", Path(os.getenv("PROGRAMDATA", str(BASE))) / "DPN Technology" / "Operational Control"))
        try:
            config = json.loads((data_dir / "control_config.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            config = {}
        host = os.getenv("DPN_OC_HOST", config.get("bind_host", "127.0.0.1"))
        port = int(os.getenv("DPN_OC_PORT", config.get("bind_port", 8844)))
        self.server = uvicorn.Server(uvicorn.Config("app.main:app", host=host, port=port, log_level="info"))
        self.server.run()
        servicemanager.LogInfoMsg("DPN Operational Control service stopped")


if __name__ == '__main__':
    win32serviceutil.HandleCommandLine(DPNOperationalControlService)

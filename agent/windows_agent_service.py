from __future__ import annotations
import os
import sys
import threading
from pathlib import Path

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

import dpn_agent


class DPNOperationalAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = "DPNOperationalAgent"
    _svc_display_name_ = "DPN Operational Agent"
    _svc_description_ = "DPN Operational Agent v0.13.0 - host telemetry, Windows service discovery, event ingestion and approved command execution."

    def __init__(self, args):
        super().__init__(args)
        self.stop_event_handle = win32event.CreateEvent(None, 0, 0, None)
        self.stop_event = threading.Event()

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.stop_event.set()
        win32event.SetEvent(self.stop_event_handle)

    def SvcDoRun(self):
        servicemanager.LogInfoMsg("DPN Operational Agent v0.13.0 service starting")
        try:
            dpn_agent.run(self.stop_event)
        except Exception as exc:
            servicemanager.LogErrorMsg(f"DPN Operational Agent stopped unexpectedly: {exc}")
            raise
        finally:
            servicemanager.LogInfoMsg("DPN Operational Agent service stopped")


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(DPNOperationalAgentService)

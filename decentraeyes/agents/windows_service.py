"""Native Windows Service wrapper for the DecentraEYES Windows Endpoint Agent."""

from __future__ import annotations

import os
import socket
import sys
import time
from pathlib import Path

from decentraeyes.agents.endpoint_windows import WindowsEndpointAgent
from decentraeyes.common.config import get_settings

try:
    import servicemanager  # type: ignore[import-not-found]
    import win32event  # type: ignore[import-not-found]
    import win32service  # type: ignore[import-not-found]
    import win32serviceutil  # type: ignore[import-not-found]

    HAS_PYWIN32 = True
except ImportError:  # pragma: no cover - non-Windows host fallback
    HAS_PYWIN32 = False


if HAS_PYWIN32:  # pragma: no cover - executed on Windows hosts

    class DecentraEYESWindowsService(win32serviceutil.ServiceFramework):
        """Windows background service running WindowsEndpointAgent."""

        _svc_name_ = "DecentraEYESAgent"
        _svc_display_name_ = "DecentraEYES Endpoint Monitoring Agent"
        _svc_description_ = (
            "Collects Windows security events, processes, services, file hashes, and network sockets."
        )

        def __init__(self, args: list[str]) -> None:
            super().__init__(args)
            self._stop_event = win32event.CreateEvent(None, 0, 0, None)
            self._running = True

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self._running = False
            win32event.SetEvent(self._stop_event)

        def SvcDoRun(self) -> None:
            servicemanager.LogInfoMsg("DecentraEYES Windows Agent service starting")
            cfg = get_settings()
            agent_id = os.getenv("DECENTRAEYES_AGENT_ID", f"win-{socket.gethostname()}")
            key_path = Path(
                os.getenv("DECENTRAEYES_AGENT_PRIVATE_KEY_PATH", f"C:/ProgramData/DecentraEYES/{agent_id}.pem")
            )
            queue_path = Path(
                os.getenv("DECENTRAEYES_AGENT_QUEUE_DB", "C:/ProgramData/DecentraEYES/agent_queue.db")
            )
            watch = [p.strip() for p in os.getenv("DECENTRAEYES_WATCH_PATHS", "").split(",") if p.strip()]
            agent = WindowsEndpointAgent(
                agent_id=agent_id,
                backend_url=cfg.backend_url,
                private_key_path=key_path,
                queue_db_path=queue_path,
                watch_paths=watch,
            )
            try:
                while self._running:
                    agent.run_once()
                    rc = win32event.WaitForSingleObject(self._stop_event, 10_000)
                    if rc == win32event.WAIT_OBJECT_0:
                        break
            finally:
                agent.close()


def main() -> None:
    if not HAS_PYWIN32:
        print(
            "pywin32 is required on Windows to install/run the native Windows Service.\n"
            "On Linux or for user-mode execution, run: python3 -m decentraeyes.agents.connect"
        )
        sys.exit(0 if "--check" in sys.argv else 1)
    win32serviceutil.HandleCommandLine(DecentraEYESWindowsService)  # pragma: no cover


if __name__ == "__main__":
    main()

"""Windows endpoint monitoring agent (Windows Event Log, processes, FIM, ports, metrics)."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from decentraeyes.agents.base import BaseAgent
from decentraeyes.agents.endpoint_common import (
    FileIntegrityMonitor,
    SystemSnapshotCollector,
)
from decentraeyes.common.config import get_settings
from decentraeyes.common.schemas import AgentType, Severity, TelemetryEvent


def parse_windows_security_xml(xml_text: str) -> dict[str, Any] | None:
    """Parse a Windows Event Log XML snippet (Event IDs 4624, 4625, 4688, 7045)."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None

    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    event_id_el = root.find(".//e:System/e:EventID", ns)
    if event_id_el is None:
        event_id_el = root.find(".//EventID")
    if event_id_el is None or not event_id_el.text:
        return None
    event_id = int(event_id_el.text.strip())

    data_els = root.findall(".//e:EventData/e:Data", ns)
    if not data_els:
        data_els = root.findall(".//EventData/Data")
    data_map: dict[str, str] = {}
    for data_el in data_els:
        name = data_el.attrib.get("Name")
        if name:
            data_map[name] = (data_el.text or "").strip()

    if event_id == 4625:
        return {
            "event_type": "auth_login_failed",
            "windows_event_id": 4625,
            "username": data_map.get("TargetUserName", "unknown"),
            "source_ip": data_map.get("IpAddress", "127.0.0.1"),
            "service": "windows_security",
        }
    if event_id == 4624:
        return {
            "event_type": "auth_login_success",
            "windows_event_id": 4624,
            "username": data_map.get("TargetUserName", "unknown"),
            "source_ip": data_map.get("IpAddress", "127.0.0.1"),
            "service": "windows_security",
        }
    if event_id == 4688:
        proc_path = data_map.get("NewProcessName", "")
        return {
            "event_type": "process_created",
            "windows_event_id": 4688,
            "name": Path(proc_path).name if proc_path else "unknown",
            "cmdline": data_map.get("CommandLine", proc_path),
            "username": data_map.get("SubjectUserName", ""),
        }
    if event_id == 7045:
        return {
            "event_type": "service_changed",
            "windows_event_id": 7045,
            "service_name": data_map.get("ServiceName", "unknown"),
            "image_path": data_map.get("ImagePath", ""),
        }
    return None


class WindowsEndpointAgent(BaseAgent):
    """Background monitoring agent for Windows 10/11 endpoints."""

    def __init__(
        self,
        agent_id: str,
        backend_url: str,
        private_key_path: Path | str,
        queue_db_path: Path | str,
        watch_paths: list[Path | str] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            agent_id=agent_id,
            agent_type=AgentType.ENDPOINT_WINDOWS,
            backend_url=backend_url,
            private_key_path=private_key_path,
            queue_db_path=queue_db_path,
            **kwargs,
        )
        self.fim = FileIntegrityMonitor(watch_paths)
        self.sys_collector = SystemSnapshotCollector()

    def parse_event_records(self, xml_records: list[str]) -> list[TelemetryEvent]:
        events: list[TelemetryEvent] = []
        for xml_text in xml_records:
            parsed = parse_windows_security_xml(xml_text)
            if not parsed:
                continue
            etype = parsed.pop("event_type")
            sev = (
                Severity.MEDIUM
                if etype in {"auth_login_failed", "service_changed"}
                else Severity.LOW
            )
            events.append(
                self.build_event(
                    event_type=etype,
                    severity_hint=sev,
                    source_ip=parsed.get("source_ip"),
                    username=parsed.get("username"),
                    payload=parsed,
                )
            )
        return events

    def _query_windows_wevtutil(self, max_events: int = 10) -> list[str]:
        if sys.platform != "win32":
            return []
        try:
            proc = subprocess.run(
                [
                    "wevtutil",
                    "qe",
                    "Security",
                    "/q:*[System[(EventID=4624 or EventID=4625 or EventID=4688)]]",
                    f"/c:{max_events}",
                    "/rd:true",
                    "/f:xml",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return []
            return [
                f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>{chunk}"
                for chunk in proc.stdout.split("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>")[1:]
            ]
        except OSError:
            return []

    def collect_once(self, xml_records: list[str] | None = None) -> list[TelemetryEvent]:
        events: list[TelemetryEvent] = []
        records = xml_records if xml_records is not None else self._query_windows_wevtutil()
        events.extend(self.parse_event_records(records))

        for chg in self.fim.scan_changes():
            events.append(
                self.build_event(
                    event_type="file_integrity_change",
                    severity_hint=Severity.HIGH,
                    payload=chg,
                )
            )

        for proc in self.sys_collector.collect_new_processes():
            events.append(
                self.build_event(
                    event_type="process_created",
                    username=proc.get("username") or None,
                    payload=proc,
                )
            )

        for conn in self.sys_collector.collect_new_connections():
            etype = "listening_port" if conn["status"] == "LISTEN" else "network_connection"
            events.append(
                self.build_event(
                    event_type=etype,
                    destination_ip=conn.get("remote_ip"),
                    payload=conn,
                )
            )

        metrics = self.sys_collector.collect_host_metrics()
        metrics["agent_resource"] = self.get_resource_usage()
        events.append(self.build_event(event_type="host_metrics", payload=metrics))
        return events

    def execute_scoped_command(self, action: str, parameters: dict[str, Any]) -> dict[str, Any]:
        if action == "fim_rescan":
            changes = self.fim.scan_changes()
            for chg in changes:
                self.send_or_queue(
                    self.build_event("file_integrity_change", severity_hint=Severity.HIGH, payload=chg)
                )
            return {"ok": True, "watched_files": len(self.fim.baselines), "changes_detected": len(changes)}
        if action == "collect_snapshot":
            count = self.run_once()
            return {"ok": True, "events_collected": count}
        if action == "restart_service":
            svc = str(parameters.get("service_name") or "DecentraEYESAgent")
            allowed_svcs = {
                s.strip()
                for s in os.getenv("DECENTRAEYES_ALLOWED_RESTART_SERVICES", "DecentraEYESAgent,W32Time").split(",")
                if s.strip()
            }
            if svc not in allowed_svcs:
                return {"ok": False, "error": f"Service '{svc}' not in allowed list {sorted(allowed_svcs)}"}
            if sys.platform != "win32":
                return {"ok": False, "error": "Windows service control requires Windows host"}
            stop_p = subprocess.run(["sc", "stop", svc], capture_output=True, text=True, timeout=8, check=False)
            start_p = subprocess.run(["sc", "start", svc], capture_output=True, text=True, timeout=8, check=False)
            return {
                "ok": start_p.returncode == 0,
                "service": svc,
                "output": (stop_p.stdout + start_p.stdout + start_p.stderr).strip(),
            }
        return super().execute_scoped_command(action, parameters)

    def run_once(self) -> int:
        sent = 0
        for ev in self.collect_once():
            ok, _ = self.send_or_queue(ev)
            if ok:
                sent += 1
        self.poll_and_execute_commands()
        return sent


def main() -> None:
    parser = argparse.ArgumentParser(description="DecentraEYES Windows Endpoint Agent")
    parser.add_argument("--agent-id", default=os.getenv("DECENTRAEYES_AGENT_ID", "win-agent-1"))
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--enroll-token", default=os.getenv("DECENTRAEYES_ENROLLMENT_TOKEN", ""))
    args = parser.parse_args()

    cfg = get_settings()
    watch = [p.strip() for p in os.getenv("DECENTRAEYES_WATCH_PATHS", "").split(",") if p.strip()]
    key_path = Path(os.getenv("DECENTRAEYES_AGENT_PRIVATE_KEY_PATH", f"./keys/{args.agent_id}.pem"))

    agent = WindowsEndpointAgent(
        agent_id=args.agent_id,
        backend_url=cfg.backend_url,
        private_key_path=key_path,
        queue_db_path=cfg.agent_queue_db,
        watch_paths=watch,
    )
    if args.enroll_token:
        agent.register(enrollment_token=args.enroll_token)

    try:
        while True:
            agent.run_once()
            if args.once:
                break
            time.sleep(args.interval)
    finally:
        agent.close()


if __name__ == "__main__":
    main()

"""Linux endpoint monitoring agent (auth logs, processes, FIM, ports, host metrics)."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from decentraeyes.agents.base import BaseAgent
from decentraeyes.agents.endpoint_common import (
    FileIntegrityMonitor,
    SystemSnapshotCollector,
)
from decentraeyes.common.config import get_settings
from decentraeyes.common.schemas import AgentType, Severity, TelemetryEvent

_SSH_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_OK_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SUDO_FAIL_RE = re.compile(
    r"sudo:.*authentication failure;.*user=(?P<user>\S+)"
)


def parse_linux_auth_line(line: str) -> dict[str, Any] | None:
    """Parse a syslog/auth.log line into a normalized login event dictionary."""
    if m := _SSH_FAIL_RE.search(line):
        return {
            "event_type": "auth_login_failed",
            "username": m.group("user"),
            "source_ip": m.group("ip"),
            "port": int(m.group("port")),
            "service": "sshd",
        }
    if m := _SSH_OK_RE.search(line):
        return {
            "event_type": "auth_login_success",
            "username": m.group("user"),
            "source_ip": m.group("ip"),
            "port": int(m.group("port")),
            "service": "sshd",
        }
    if m := _SUDO_FAIL_RE.search(line):
        return {
            "event_type": "auth_login_failed",
            "username": m.group("user"),
            "source_ip": "127.0.0.1",
            "service": "sudo",
        }
    return None


class LinuxEndpointAgent(BaseAgent):
    """Background monitoring agent for Ubuntu, Debian, and Kali endpoints."""

    def __init__(
        self,
        agent_id: str,
        backend_url: str,
        private_key_path: Path | str,
        queue_db_path: Path | str,
        watch_paths: list[Path | str] | None = None,
        auth_log_path: Path | str | None = Path("/var/log/auth.log"),
        **kwargs: Any,
    ) -> None:
        super().__init__(
            agent_id=agent_id,
            agent_type=AgentType.ENDPOINT_LINUX,
            backend_url=backend_url,
            private_key_path=private_key_path,
            queue_db_path=queue_db_path,
            **kwargs,
        )
        self.fim = FileIntegrityMonitor(watch_paths)
        self.sys_collector = SystemSnapshotCollector()
        self.auth_log_path = Path(auth_log_path) if auth_log_path else None
        self._known_services: set[str] | None = None
        self._auth_offset = 0
        if self.auth_log_path and self.auth_log_path.exists():
            try:
                self._auth_offset = self.auth_log_path.stat().st_size
            except OSError:
                self._auth_offset = 0

    def collect_service_changes(self) -> list[dict[str, Any]]:
        """Detect newly started or stopped systemd services on Linux."""
        if not shutil.which("systemctl"):
            return []
        try:
            proc = subprocess.run(
                ["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode != 0:
                return []
            current = {
                line.split()[0]
                for line in proc.stdout.splitlines()
                if line.strip() and not line.strip().startswith("●")
            }
        except OSError:
            return []

        if self._known_services is None:
            self._known_services = current
            return []

        changes: list[dict[str, Any]] = []
        for svc in sorted(current - self._known_services):
            changes.append({"service_name": svc, "change_type": "started"})
        for svc in sorted(self._known_services - current):
            changes.append({"service_name": svc, "change_type": "stopped"})
        self._known_services = current
        return changes

    def read_new_auth_events(self) -> list[TelemetryEvent]:
        events: list[TelemetryEvent] = []
        if not self.auth_log_path or not self.auth_log_path.exists():
            return events
        try:
            size = self.auth_log_path.stat().st_size
            if size < self._auth_offset:
                self._auth_offset = 0
            with self.auth_log_path.open("r", encoding="utf-8", errors="ignore") as f:
                f.seek(self._auth_offset)
                lines = f.readlines()
                self._auth_offset = f.tell()
        except OSError:
            return events

        for line in lines:
            parsed = parse_linux_auth_line(line)
            if parsed:
                etype = parsed.pop("event_type")
                sev = Severity.MEDIUM if etype == "auth_login_failed" else Severity.LOW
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

    def collect_once(self) -> list[TelemetryEvent]:
        """Collect all endpoint telemetry classes in one cycle."""
        events: list[TelemetryEvent] = []
        events.extend(self.read_new_auth_events())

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
                    severity_hint=Severity.LOW,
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

        for svc_chg in self.collect_service_changes():
            events.append(
                self.build_event(
                    event_type="service_changed",
                    severity_hint=Severity.MEDIUM,
                    payload=svc_chg,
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
        if action == "fetch_file":
            req_path = str(parameters.get("path") or "")
            allowed = {str(p) for p in self.fim.baselines}
            if req_path and req_path in allowed and Path(req_path).is_file():
                from decentraeyes.common.crypto import hash_file_sha256

                return {
                    "ok": True,
                    "path": req_path,
                    "sha256": hash_file_sha256(Path(req_path)),
                    "size_bytes": Path(req_path).stat().st_size,
                }
            return {"ok": False, "error": "Requested file not in watched FIM allowlist"}
        if action == "restart_service":
            svc = str(parameters.get("service_name") or "decentraeyes-agent")
            allowed_svcs = {
                s.strip()
                for s in os.getenv("DECENTRAEYES_ALLOWED_RESTART_SERVICES", "decentraeyes-agent,kismet,ssh").split(",")
                if s.strip()
            }
            if svc not in allowed_svcs:
                return {"ok": False, "error": f"Service '{svc}' not in allowed list {sorted(allowed_svcs)}"}
            if not shutil.which("systemctl"):
                return {"ok": False, "error": "systemctl not available on host"}
            proc = subprocess.run(
                ["systemctl", "restart", svc],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return {
                "ok": proc.returncode == 0,
                "service": svc,
                "returncode": proc.returncode,
                "output": (proc.stdout + proc.stderr).strip(),
            }
        if action == "isolate_host":
            # Controlled non-destructive isolation status check / ufw check
            has_ufw = bool(shutil.which("ufw"))
            return {
                "ok": True,
                "state": "isolated",
                "firewall_tool": "ufw" if has_ufw else "status_marked",
                "note": "Host flagged as isolated in DecentraEYES control plane; apply local firewall policy with root privileges if required.",
            }
        return super().execute_scoped_command(action, parameters)

    def run_once(self) -> int:
        events = self.collect_once()
        sent = 0
        for ev in events:
            ok, _ = self.send_or_queue(ev)
            if ok:
                sent += 1
        self.poll_and_execute_commands()
        return sent


def main() -> None:
    parser = argparse.ArgumentParser(description="DecentraEYES Linux Endpoint Agent")
    parser.add_argument("--agent-id", default=os.getenv("DECENTRAEYES_AGENT_ID", "linux-agent-1"))
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--enroll-token", default=os.getenv("DECENTRAEYES_ENROLLMENT_TOKEN", ""))
    args = parser.parse_args()

    cfg = get_settings()
    watch = [p.strip() for p in os.getenv("DECENTRAEYES_WATCH_PATHS", "/etc/hosts").split(",") if p.strip()]
    key_path = Path(os.getenv("DECENTRAEYES_AGENT_PRIVATE_KEY_PATH", f"./keys/{args.agent_id}.pem"))

    agent = LinuxEndpointAgent(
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

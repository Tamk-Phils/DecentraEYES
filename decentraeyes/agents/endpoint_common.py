"""Shared endpoint monitoring primitives: File Integrity Monitoring, processes, ports, metrics."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import psutil

from decentraeyes.common.crypto import hash_file_sha256


class FileIntegrityMonitor:
    """Tracks SHA-256 digests of monitored files and reports created/modified/deleted events."""

    def __init__(self, watch_paths: list[Path | str] | None = None) -> None:
        self.watch_paths = [Path(p) for p in (watch_paths or [])]
        self.baselines: dict[str, str] = {}
        self.initialize()

    def _expand_files(self) -> list[Path]:
        files: list[Path] = []
        for p in self.watch_paths:
            if p.is_file():
                files.append(p)
            elif p.is_dir():
                for child in sorted(p.rglob("*")):
                    if child.is_file():
                        files.append(child)
        return files

    def initialize(self) -> None:
        self.baselines.clear()
        for f in self._expand_files():
            try:
                self.baselines[str(f)] = hash_file_sha256(f)
            except OSError:
                continue

    def scan_changes(self) -> list[dict[str, Any]]:
        """Compare current SHA-256 hashes against stored baselines and update baselines."""
        current: dict[str, str] = {}
        for f in self._expand_files():
            try:
                current[str(f)] = hash_file_sha256(f)
            except OSError:
                continue

        changes: list[dict[str, Any]] = []
        for path_str, new_hash in current.items():
            old_hash = self.baselines.get(path_str)
            if old_hash is None:
                changes.append(
                    {
                        "path": path_str,
                        "change_type": "created",
                        "old_hash": None,
                        "new_hash": new_hash,
                        "authorized": False,
                    }
                )
            elif old_hash != new_hash:
                changes.append(
                    {
                        "path": path_str,
                        "change_type": "modified",
                        "old_hash": old_hash,
                        "new_hash": new_hash,
                        "authorized": False,
                    }
                )

        for path_str, old_hash in self.baselines.items():
            if path_str not in current:
                changes.append(
                    {
                        "path": path_str,
                        "change_type": "deleted",
                        "old_hash": old_hash,
                        "new_hash": None,
                        "authorized": False,
                    }
                )

        self.baselines = current
        return changes


class SystemSnapshotCollector:
    """Collects host resource metrics, new processes, and open/listening sockets via psutil."""

    def __init__(self) -> None:
        self._known_pids: set[int] = set()
        self._known_sockets: set[tuple[str, int, str]] = set()
        self.prime()

    def prime(self) -> None:
        self._known_pids = {p.pid for p in psutil.process_iter(["pid"])}
        try:
            self._known_sockets = {
                (c.laddr.ip, c.laddr.port, c.status)
                for c in psutil.net_connections(kind="inet")
                if c.laddr
            }
        except (psutil.AccessDenied, OSError):
            self._known_sockets = set()

    def collect_host_metrics(self) -> dict[str, float]:
        cpu = float(psutil.cpu_percent(interval=None))
        mem = float(psutil.virtual_memory().percent)
        try:
            disk = float(psutil.disk_usage("/").percent)
        except OSError:
            disk = 0.0
        return {
            "cpu_percent": round(cpu, 2),
            "memory_percent": round(mem, 2),
            "disk_percent": round(disk, 2),
        }

    def collect_new_processes(self) -> list[dict[str, Any]]:
        new_procs: list[dict[str, Any]] = []
        current_pids: set[int] = set()
        for proc in psutil.process_iter(["pid", "name", "cmdline", "username"]):
            pid = proc.info["pid"]
            current_pids.add(pid)
            if pid not in self._known_pids:
                cmdline_list = proc.info.get("cmdline") or []
                new_procs.append(
                    {
                        "pid": pid,
                        "name": proc.info.get("name") or "",
                        "cmdline": " ".join(cmdline_list),
                        "username": proc.info.get("username") or "",
                    }
                )
        self._known_pids = current_pids
        return new_procs

    def collect_new_connections(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            return events

        current: set[tuple[str, int, str]] = set()
        for c in conns:
            if not c.laddr:
                continue
            key = (c.laddr.ip, c.laddr.port, c.status)
            current.add(key)
            if key not in self._known_sockets:
                events.append(
                    {
                        "local_ip": c.laddr.ip,
                        "local_port": c.laddr.port,
                        "remote_ip": c.raddr.ip if c.raddr else None,
                        "remote_port": c.raddr.port if c.raddr else None,
                        "status": c.status,
                        "pid": c.pid,
                    }
                )
        self._known_sockets = current
        return events

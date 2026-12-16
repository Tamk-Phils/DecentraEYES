"""Base monitoring agent with Ed25519 signing, TLS/mTLS client, and offline SQLite queue."""

from __future__ import annotations

import os
import platform
import socket
import time
from pathlib import Path
from typing import Any

import httpx
import psutil

from decentraeyes.common.crypto import (
    KeyPair,
    canonical_json,
    load_or_create_keypair,
    sign_bytes,
    sign_event,
)
from decentraeyes.common.queue import PersistentEventQueue
from decentraeyes.common.schemas import (
    AgentRegistrationRequest,
    AgentType,
    Severity,
    SignedEventEnvelope,
    TelemetryEvent,
)


class BaseAgent:
    """Common runtime for DecentraEYES endpoint agents and network/wireless sensors."""

    def __init__(
        self,
        agent_id: str,
        agent_type: AgentType,
        backend_url: str,
        private_key_path: Path | str,
        queue_db_path: Path | str,
        device_id: str | None = None,
        tls_ca_cert: str | None = None,
        tls_client_cert: str | None = None,
        tls_client_key: str | None = None,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.agent_id = agent_id
        self.device_id = device_id or agent_id
        self.agent_type = agent_type
        self.backend_url = backend_url.rstrip("/")
        self.keypair: KeyPair = load_or_create_keypair(Path(private_key_path))
        self.queue = PersistentEventQueue(queue_db_path)
        self.sequence = 0
        self._consecutive_failures = 0
        self._next_retry_at = 0.0
        self._process = psutil.Process(os.getpid())

        if http_client is not None:
            self.client = http_client
            self._owns_client = False
        else:
            verify: bool | str = tls_ca_cert if tls_ca_cert else True
            cert: tuple[str, str] | None = (
                (tls_client_cert, tls_client_key)
                if tls_client_cert and tls_client_key
                else None
            )
            client_kwargs: dict[str, Any] = {
                "base_url": self.backend_url,
                "timeout": 10.0,
                "verify": verify,
                "trust_env": not any(
                    h in self.backend_url for h in ("//127.0.0.1", "//localhost", "//[::1]")
                ),
            }
            if cert is not None:
                client_kwargs["cert"] = cert
            if transport is not None:
                client_kwargs["transport"] = transport
            self.client = httpx.Client(**client_kwargs)
            self._owns_client = True

    def build_event(
        self,
        event_type: str,
        payload: dict[str, Any] | None = None,
        severity_hint: Severity = Severity.LOW,
        source_ip: str | None = None,
        destination_ip: str | None = None,
        username: str | None = None,
        bssid: str | None = None,
        ssid: str | None = None,
    ) -> TelemetryEvent:
        self.sequence += 1
        return TelemetryEvent(
            agent_id=self.agent_id,
            device_id=self.device_id,
            source_type=self.agent_type,
            event_type=event_type,
            sequence=self.sequence,
            severity_hint=severity_hint,
            source_ip=source_ip,
            destination_ip=destination_ip,
            username=username,
            bssid=bssid,
            ssid=ssid,
            payload=payload or {},
        )

    def sign(self, event: TelemetryEvent) -> SignedEventEnvelope:
        return sign_event(event, self.keypair.private_key_pem)

    def register(
        self,
        admin_token: str | None = None,
        enrollment_token: str | None = None,
        ip_address: str | None = None,
    ) -> dict[str, Any]:
        req = AgentRegistrationRequest(
            agent_id=self.agent_id,
            hostname=socket.gethostname(),
            os_name=f"{platform.system()} {platform.release()}",
            agent_type=self.agent_type,
            public_key_pem=self.keypair.public_key_pem,
            ip_address=ip_address,
        )
        headers: dict[str, str] = {}
        if admin_token:
            headers["Authorization"] = f"Bearer {admin_token}"
        if enrollment_token:
            headers["X-Enrollment-Token"] = enrollment_token
        resp = self.client.post(
            "/api/v1/agents/register",
            json=req.model_dump(mode="json"),
            headers=headers,
        )
        resp.raise_for_status()
        return dict(resp.json())

    def request_seat(self, ip_address: str | None = None) -> dict[str, Any]:
        """Request seat permission from the central Hub without needing a pre-shared token."""
        req = AgentRegistrationRequest(
            agent_id=self.agent_id,
            hostname=socket.gethostname(),
            os_name=f"{platform.system()} {platform.release()}",
            agent_type=self.agent_type,
            public_key_pem=self.keypair.public_key_pem,
            ip_address=ip_address,
        )
        resp = self.client.post(
            "/api/v1/agents/request-access",
            json=req.model_dump(mode="json"),
        )
        resp.raise_for_status()
        return dict(resp.json())

    def check_seat_status(self) -> dict[str, Any]:
        """Check whether the Hub administrator has granted seat permission to this machine."""
        ts = str(int(time.time()))
        sig = sign_bytes(f"{self.agent_id}:{ts}".encode("utf-8"), self.keypair.private_key_pem)
        resp = self.client.get(
            f"/api/v1/agents/{self.agent_id}/seat-status",
            headers={"X-Agent-Timestamp": ts, "X-Agent-Signature": sig},
        )
        resp.raise_for_status()
        return dict(resp.json())

    def wait_for_seat_approval(self, poll_interval: float = 2.0, timeout_sec: float = 300.0) -> bool:
        """Poll until the administrator grants seat permission or timeout expires."""
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            try:
                st = self.check_seat_status()
                if st.get("approved"):
                    return True
                if st.get("status") in {"denied", "revoked"}:
                    return False
            except httpx.HTTPError:
                pass
            time.sleep(poll_interval)
        return False

    def send_or_queue(self, event: TelemetryEvent) -> tuple[bool, dict[str, Any] | None]:
        """Sign and send an event; persist to SQLite FIFO queue if backend is unreachable."""
        envelope = self.sign(event)
        try:
            # Flush backlog first so ordered delivery is preserved
            if self.queue.count() > 0:
                self.flush_queue()
            resp = self.client.post(
                "/api/v1/events/ingest",
                json=envelope.model_dump(mode="json"),
            )
            if resp.status_code >= 500:
                self.queue.enqueue(envelope)
                return False, None
            return resp.status_code == 200, dict(resp.json())
        except httpx.HTTPError:
            self.queue.enqueue(envelope)
            return False, None

    def flush_queue(self, batch_size: int = 50, force: bool = True) -> int:
        """Send queued events in FIFO order with exponential backoff on transient failures."""
        if not force and time.monotonic() < self._next_retry_at:
            return 0
        delivered_total = 0
        while True:
            batch = self.queue.peek_batch(limit=batch_size)
            if not batch:
                break
            ids = [row_id for row_id, _ in batch]
            envelopes = [env.model_dump(mode="json") for _, env in batch]
            try:
                resp = self.client.post(
                    "/api/v1/events/batch",
                    json={"envelopes": envelopes},
                )
                if resp.status_code != 200:
                    self.queue.increment_attempts(ids)
                    self._consecutive_failures += 1
                    self._next_retry_at = time.monotonic() + min(60.0, 2.0 ** self._consecutive_failures)
                    break
                results = resp.json()
                done_ids = [
                    ids[i]
                    for i, item in enumerate(results)
                    if item.get("accepted") or item.get("duplicate")
                ]
                if done_ids:
                    delivered_total += self.queue.mark_delivered(done_ids)
                    self._consecutive_failures = 0
                    self._next_retry_at = 0.0
                if len(done_ids) < len(ids):
                    break
            except httpx.HTTPError:
                self.queue.increment_attempts(ids)
                self._consecutive_failures += 1
                self._next_retry_at = time.monotonic() + min(60.0, 2.0 ** self._consecutive_failures)
                break
        return delivered_total

    def get_resource_usage(self) -> dict[str, float]:
        """Measure this agent process's own CPU and RSS memory footprint."""
        mem_mb = self._process.memory_info().rss / (1024 * 1024)
        cpu_pct = self._process.cpu_percent(interval=None)
        return {"cpu_percent": round(cpu_pct, 2), "memory_mb": round(mem_mb, 2)}

    def execute_scoped_command(self, action: str, parameters: dict[str, Any]) -> dict[str, Any]:
        """Execute an authorized monitoring command; subclasses extend with FIM/system actions."""
        if action == "heartbeat_check":
            res = self.get_resource_usage()
            self.send_or_queue(
                self.build_event(
                    "host_metrics",
                    payload={
                        "cpu_percent": psutil.cpu_percent(interval=None),
                        "memory_percent": psutil.virtual_memory().percent,
                        "agent_resource": res,
                    },
                )
            )
            return {"ok": True, "agent_resource": res}
        if action in {"flag_device", "isolate_host"}:
            return {"ok": True, "state": "isolated" if action == "isolate_host" else "flagged"}
        return {"ok": True, "action": action, "note": "Executed on base agent"}

    def poll_and_execute_commands(self) -> int:
        """Poll backend for queued admin commands, execute them safely, and report signed results."""
        ts = str(int(time.time()))
        sig = sign_bytes(f"{self.agent_id}:{ts}".encode("utf-8"), self.keypair.private_key_pem)
        try:
            resp = self.client.get(
                f"/api/v1/agents/{self.agent_id}/commands/pending",
                headers={"X-Agent-Timestamp": ts, "X-Agent-Signature": sig},
            )
            if resp.status_code != 200:
                return 0
            cmds = resp.json()
        except httpx.HTTPError:
            return 0

        executed = 0
        for cmd in cmds:
            cmd_id = cmd["command_id"]
            action = cmd["action"]
            params = cmd.get("parameters") or {}
            try:
                result = self.execute_scoped_command(action, params)
                status_val = "completed"
            except Exception as exc:
                result = {"ok": False, "error": str(exc)}
                status_val = "failed"

            res_sig = sign_bytes(
                canonical_json(
                    {
                        "command_id": cmd_id,
                        "agent_id": self.agent_id,
                        "status": status_val,
                        "result": result,
                    }
                ),
                self.keypair.private_key_pem,
            )
            try:
                self.client.post(
                    f"/api/v1/commands/{cmd_id}/result",
                    json={"status": status_val, "result": result, "signature": res_sig},
                )
                executed += 1
            except httpx.HTTPError:
                pass
        return executed

    def close(self) -> None:
        if getattr(self, "_owns_client", True):
            self.client.close()

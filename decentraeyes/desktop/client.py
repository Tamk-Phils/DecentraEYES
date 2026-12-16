"""Desktop API client with automatic offline SQLite cache fallback and action sync."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from decentraeyes.desktop.cache import DesktopLocalCache


class DesktopApiClient:
    """Connects the PySide6 Desktop UI to the FastAPI backend with offline resilience."""

    def __init__(
        self,
        backend_url: str,
        cache_db_path: Path | str,
        tls_ca_cert: str | None = None,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.backend_url = backend_url.rstrip("/")
        self.cache = DesktopLocalCache(cache_db_path)
        self.token: str | None = None
        self.username: str | None = None
        self.role: str | None = None
        self.online: bool = False
        self.last_error: str | None = None

        if http_client is not None:
            self.client = http_client
            self._owns_client = False
        else:
            verify: bool | str = tls_ca_cert if tls_ca_cert else True
            kwargs: dict[str, Any] = {
                "base_url": self.backend_url,
                "timeout": 8.0,
                "verify": verify,
                "trust_env": not any(
                    h in self.backend_url for h in ("//127.0.0.1", "//localhost", "//[::1]")
                ),
            }
            if transport is not None:
                kwargs["transport"] = transport
            self.client = httpx.Client(**kwargs)
            self._owns_client = True

    def set_backend_url(self, url: str) -> None:
        self.backend_url = url.rstrip("/")
        self.client.base_url = httpx.URL(self.backend_url)

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def login(self, username: str, password: str) -> dict[str, Any]:
        resp = self.client.post(
            "/api/v1/auth/login",
            json={"username": username, "password": password},
        )
        resp.raise_for_status()
        data = dict(resp.json())
        self.token = data["access_token"]
        self.username = data["username"]
        self.role = data["role"]
        self.online = True
        self.last_error = None
        return data

    def _get_cached(self, cache_key: str, endpoint: str, default: Any) -> Any:
        try:
            resp = self.client.get(endpoint, headers=self._headers())
            if resp.status_code == 200:
                data = resp.json()
                self.cache.put(cache_key, data)
                self.online = True
                self.last_error = None
                return data
            self.last_error = f"HTTP {resp.status_code}: {resp.text}"
        except httpx.HTTPError as exc:
            self.online = False
            self.last_error = str(exc)
        return self.cache.get(cache_key, default)

    def sync_pending_actions(self) -> int:
        """Replay queued offline analyst actions when backend connectivity is restored."""
        pending = self.cache.list_pending_actions()
        if not pending:
            return 0
        done_ids: list[int] = []
        for item in pending:
            try:
                resp = self.client.request(
                    item["method"],
                    item["endpoint"],
                    json=item["body"],
                    headers=self._headers(),
                )
                if resp.status_code < 500:
                    done_ids.append(item["id"])
                    self.online = True
                else:
                    break
            except httpx.HTTPError:
                self.online = False
                break
        return self.cache.delete_pending_actions(done_ids)

    def mutate_or_queue(
        self, method: str, endpoint: str, body: dict[str, Any]
    ) -> tuple[bool, dict[str, Any]]:
        """Execute a state-changing request or queue it locally if backend is unreachable."""
        try:
            resp = self.client.request(
                method, endpoint, json=body, headers=self._headers()
            )
            if resp.status_code < 400:
                self.online = True
                self.last_error = None
                return True, dict(resp.json())
            if resp.status_code >= 500:
                self.online = False
                self.last_error = f"HTTP {resp.status_code}: {resp.text}"
                qid = self.cache.enqueue_action(method, endpoint, body)
                return False, {"queued_offline": True, "queue_id": qid}
            self.last_error = f"HTTP {resp.status_code}: {resp.text}"
            return False, {"error": self.last_error}
        except httpx.HTTPError as exc:
            self.online = False
            self.last_error = str(exc)
            qid = self.cache.enqueue_action(method, endpoint, body)
            return False, {"queued_offline": True, "queue_id": qid}

    def get_overview(self) -> dict[str, Any]:
        return self._get_cached("overview", "/api/v1/overview", {})

    def get_devices(self) -> list[dict[str, Any]]:
        return self._get_cached("devices", "/api/v1/devices", [])

    def get_agents(self) -> list[dict[str, Any]]:
        return self._get_cached("agents", "/api/v1/agents", [])

    def get_events(self, limit: int = 200) -> list[dict[str, Any]]:
        return self._get_cached("events", f"/api/v1/events?limit={limit}", [])

    def get_alerts(self, limit: int = 200) -> list[dict[str, Any]]:
        return self._get_cached("alerts", f"/api/v1/alerts?limit={limit}", [])

    def get_incidents(self) -> list[dict[str, Any]]:
        return self._get_cached("incidents", "/api/v1/incidents", [])

    def get_approved_aps(self) -> list[dict[str, Any]]:
        return self._get_cached("approved_aps", "/api/v1/wireless/approved-aps", [])

    def get_rules(self) -> list[dict[str, Any]]:
        return self._get_cached("rules", "/api/v1/detection/rules", [])

    def get_ml_status(self) -> dict[str, Any]:
        return self._get_cached("ml_status", "/api/v1/detection/ml-status", {})

    def get_integrity_summary(self) -> dict[str, Any]:
        return self._get_cached("integrity", "/api/v1/integrity/summary", {})

    def get_commands(self) -> list[dict[str, Any]]:
        return self._get_cached("commands", "/api/v1/commands", [])

    def get_audit_logs(self) -> list[dict[str, Any]]:
        return self._get_cached("audit_logs", "/api/v1/audit-logs", [])

    def get_settings(self) -> dict[str, Any]:
        return self._get_cached("settings", "/api/v1/settings", {})

    def get_device_detail(self, device_id: str) -> dict[str, Any]:
        return self._get_cached(f"device_detail:{device_id}", f"/api/v1/devices/{device_id}", {})

    def get_network_summary(self) -> dict[str, Any]:
        return self._get_cached("network_summary", "/api/v1/network/summary", {})

    def get_discovered_hosts(self) -> dict[str, Any]:
        return self._get_cached("discovered_hosts", "/api/v1/network/discovered-hosts", {})

    def scan_local_network(self) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue("POST", "/api/v1/network/scan-local?active_probe=true", {})

    def get_nearby_wifi(self) -> list[dict[str, Any]]:
        return self._get_cached("nearby_wifi", "/api/v1/wireless/nearby", [])

    def scan_local_wifi(self) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue("POST", "/api/v1/wireless/scan-local", {})

    def get_ml_predictions(self) -> list[dict[str, Any]]:
        return self._get_cached("ml_predictions", "/api/v1/ml/predictions", [])

    def get_ml_evaluations(self) -> list[dict[str, Any]]:
        return self._get_cached("ml_evaluations", "/api/v1/ml/evaluations", [])

    def get_incident_notes(self, incident_id: str) -> list[dict[str, Any]]:
        return self._get_cached(
            f"incident_notes:{incident_id}", f"/api/v1/incidents/{incident_id}/notes", []
        )

    def get_reports_history(self) -> list[dict[str, Any]]:
        return self._get_cached("reports_history", "/api/v1/reports/history", [])

    def get_users(self) -> list[dict[str, Any]]:
        return self._get_cached("users", "/api/v1/auth/users", [])

    def escalate_alert(self, alert_id: str) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue("POST", f"/api/v1/alerts/{alert_id}/escalate", {})

    def add_incident_note(self, incident_id: str, note: str) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "POST", f"/api/v1/incidents/{incident_id}/notes", {"note": note}
        )

    def configure_rule(
        self, rule_id: str, enabled: bool | None = None, threshold: int | None = None
    ) -> tuple[bool, dict[str, Any]]:
        body: dict[str, Any] = {}
        if enabled is not None:
            body["enabled"] = enabled
        if threshold is not None:
            body["threshold"] = threshold
        return self.mutate_or_queue("PATCH", f"/api/v1/detection/rules/{rule_id}", body)

    def retrain_ml(
        self, dataset_name: str = "synthetic_hybrid_lab", rf_estimators: int = 25, if_estimators: int = 40
    ) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "POST",
            "/api/v1/ml/retrain",
            {
                "dataset_name": dataset_name,
                "rf_estimators": rf_estimators,
                "if_estimators": if_estimators,
            },
        )

    def export_structured_report(self, domain: str, fmt: str) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "POST", "/api/v1/reports/export", {"domain": domain, "fmt": fmt}
        )

    def create_user(
        self, username: str, password: str, role: str = "viewer", email: str | None = None
    ) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "POST",
            "/api/v1/auth/users",
            {"username": username, "password": password, "role": role, "email": email},
        )

    def update_alert_status(self, alert_id: str, status_val: str) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "PATCH", f"/api/v1/alerts/{alert_id}", {"status": status_val}
        )

    def update_incident_status(self, incident_id: str, status_val: str) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "PATCH", f"/api/v1/incidents/{incident_id}", {"status": status_val}
        )

    def add_approved_ap(
        self, ssid: str, bssid: str, encryption: str = "WPA2-PSK", channel: int | None = None
    ) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "POST",
            "/api/v1/wireless/approved-aps",
            {"ssid": ssid, "bssid": bssid, "encryption": encryption, "channel": channel},
        )

    def delete_approved_ap(self, ap_id: str) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "DELETE", f"/api/v1/wireless/approved-aps/{ap_id}", {}
        )

    def revoke_agent(self, agent_id: str) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "POST", f"/api/v1/agents/{agent_id}/revoke", {}
        )

    def get_pending_agents(self) -> list[dict[str, Any]]:
        return self._get_cached("pending_agents", "/api/v1/agents/pending", [])

    def approve_agent(self, agent_id: str) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "POST", f"/api/v1/agents/{agent_id}/approve", {}
        )

    def deny_agent(self, agent_id: str) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "POST", f"/api/v1/agents/{agent_id}/deny", {}
        )

    def update_user(
        self, user_id: str, role: str | None = None, is_active: bool | None = None
    ) -> tuple[bool, dict[str, Any]]:
        body: dict[str, Any] = {}
        if role is not None:
            body["role"] = role
        if is_active is not None:
            body["is_active"] = is_active
        return self.mutate_or_queue("PATCH", f"/api/v1/auth/users/{user_id}", body)

    def download_agent_bundle(self, out_path: Path) -> tuple[bool, str]:
        try:
            resp = self.client.get("/api/v1/installer/agent-bundle.zip")
            resp.raise_for_status()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(resp.content)
            return True, f"Saved remote connector bundle to {out_path}"
        except Exception as exc:
            return False, f"Failed to download connector bundle: {exc}"

    def toggle_rule(self, rule_id: str, enabled: bool) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "POST", f"/api/v1/detection/rules/{rule_id}/toggle?enabled={str(enabled).lower()}", {}
        )

    def update_detection_mode(self, mode: str) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "PUT", "/api/v1/settings", {"detection_mode": mode}
        )

    @staticmethod
    def verify_forensics_bundle(bundle_path: Path) -> tuple[bool, str]:
        """Verify SHA-256 manifest integrity of an exported forensic EvidenceBundle JSON file."""
        import hashlib
        from decentraeyes.common.crypto import canonical_json

        data = json.loads(bundle_path.read_text(encoding="utf-8"))
        expected = hashlib.sha256(
            canonical_json(
                {
                    "events": data.get("events", []),
                    "alerts": data.get("alerts", []),
                    "audit_logs": data.get("audit_logs", []),
                }
            )
        ).hexdigest()
        if expected == data.get("manifest_sha256"):
            return True, f"Manifest SHA-256 verified ({expected[:16]}...)"
        return False, "WARNING: Manifest SHA-256 mismatch — exported bundle was modified!"

    def issue_command(
        self, agent_id: str, action: str, confirm: bool = True
    ) -> tuple[bool, dict[str, Any]]:
        return self.mutate_or_queue(
            "POST",
            "/api/v1/commands",
            {
                "agent_id": agent_id,
                "action": action,
                "parameters": {},
                "confirm_scoped_action": confirm,
            },
        )

    def export_forensics(self, out_path: Path, incident_id: str | None = None) -> dict[str, Any]:
        endpoint = "/api/v1/reports/forensics"
        if incident_id:
            endpoint += f"?incident_id={incident_id}"
        resp = self.client.get(endpoint, headers=self._headers())
        resp.raise_for_status()
        bundle = dict(resp.json())
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        return bundle

    def close(self) -> None:
        if getattr(self, "_owns_client", True):
            self.client.close()

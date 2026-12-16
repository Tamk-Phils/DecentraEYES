"""Tests for FastAPI backend, RBAC roles, signature verification, forensics, and commands."""

from __future__ import annotations

import hashlib
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

from decentraeyes.backend.app import create_app
from decentraeyes.backend.auth import hash_password
from decentraeyes.backend.database import DatabaseManager, UserRow
from decentraeyes.common.config import Settings
from decentraeyes.common.crypto import canonical_json, generate_ed25519_keypair, sign_event, verify_bytes
from decentraeyes.common.schemas import AgentRegistrationRequest, AgentType, TelemetryEvent, UserRole


@pytest.fixture()
def backend_client(tmp_path: Path):
    cfg = Settings(
        database_url=f"sqlite:///{tmp_path / 'backend.db'}",
        jwt_secret="test-jwt-secret",
    )
    dbm = DatabaseManager(cfg.database_url)
    app = create_app(settings=cfg, db_manager=dbm)
    with dbm.SessionLocal() as s:
        for uname, pwd, role in [
            ("viewer1", "ViewerPass1!", UserRole.VIEWER),
            ("analyst1", "AnalystPass1!", UserRole.ANALYST),
            ("admin1", "AdminPass1!", UserRole.ADMIN),
        ]:
            s.add(
                UserRow(
                    user_id=str(uuid4()),
                    username=uname,
                    password_hash=hash_password(pwd),
                    role=role.value,
                )
            )
        s.commit()

    with TestClient(app) as client:
        yield client, app


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_rbac_agent_verification_and_forensics(backend_client) -> None:
    client, app = backend_client
    viewer_h = _login(client, "viewer1", "ViewerPass1!")
    analyst_h = _login(client, "analyst1", "AnalystPass1!")
    admin_h = _login(client, "admin1", "AdminPass1!")

    keys = generate_ed25519_keypair()
    reg_payload = AgentRegistrationRequest(
        agent_id="linux-lab-1",
        hostname="ubuntu-srv-1",
        os_name="Ubuntu 24.04",
        agent_type=AgentType.ENDPOINT_LINUX,
        public_key_pem=keys.public_key_pem,
    ).model_dump(mode="json")

    # Viewer and analyst cannot register agents; admin can
    assert client.post("/api/v1/agents/register", json=reg_payload, headers=viewer_h).status_code == 403
    assert client.post("/api/v1/agents/register", json=reg_payload, headers=analyst_h).status_code == 403
    assert client.post("/api/v1/agents/register", json=reg_payload, headers=admin_h).status_code == 200

    # Signed suspicious process triggers alert & incident
    ev = TelemetryEvent(
        agent_id="linux-lab-1",
        device_id="linux-lab-1",
        source_type=AgentType.ENDPOINT_LINUX,
        event_type="process_created",
        source_ip="10.10.0.55",
        payload={"name": "nmap", "cmdline": "nmap -sS 10.10.0.0/24"},
    )
    env = sign_event(ev, keys.private_key_pem)
    ingest_res = client.post("/api/v1/events/ingest", json=env.model_dump(mode="json"))
    assert ingest_res.status_code == 200
    body = ingest_res.json()
    assert body["accepted"] is True
    assert len(body["alerts_triggered"]) >= 1
    assert body["incident_id"] is not None

    # Idempotent duplicate event
    dup_res = client.post("/api/v1/events/ingest", json=env.model_dump(mode="json"))
    assert dup_res.status_code == 200
    assert dup_res.json()["duplicate"] is True

    # Tampered event is rejected (403) and logged in integrity summary
    tampered = env.model_copy(deep=True)
    tampered.event.event_id = str(uuid4())
    tampered.event.payload["cmdline"] = "ls -la"
    rej = client.post("/api/v1/events/ingest", json=tampered.model_dump(mode="json"))
    assert rej.status_code == 403
    assert rej.json()["verification_status"] == "rejected_tampered_hash"

    integrity = client.get("/api/v1/integrity/summary", headers=viewer_h).json()
    assert integrity["verified_events"] >= 1
    assert integrity["rejected_events_count"] == 1

    # Viewer cannot acknowledge alert; analyst can
    alert_id = body["alerts_triggered"][0]
    assert (
        client.patch(
            f"/api/v1/alerts/{alert_id}", json={"status": "acknowledged"}, headers=viewer_h
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/alerts/{alert_id}", json={"status": "acknowledged"}, headers=analyst_h
        ).status_code
        == 200
    )

    # Forensic export has valid manifest hash and backend signature
    forensics = client.get("/api/v1/reports/forensics", headers=analyst_h).json()
    expected_manifest = hashlib.sha256(
        canonical_json(
            {
                "events": forensics["events"],
                "alerts": forensics["alerts"],
                "audit_logs": forensics["audit_logs"],
            }
        )
    ).hexdigest()
    assert forensics["manifest_sha256"] == expected_manifest
    assert verify_bytes(
        expected_manifest.encode("utf-8"),
        forensics["backend_signature"],
        app.state.backend_keys.public_key_pem,
    )

    # Command center guardrails + revocation
    assert (
        client.post(
            "/api/v1/commands",
            json={"agent_id": "linux-lab-1", "action": "fim_rescan", "confirm_scoped_action": False},
            headers=admin_h,
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/commands",
            json={"agent_id": "linux-lab-1", "action": "fim_rescan", "confirm_scoped_action": True},
            headers=admin_h,
        ).status_code
        == 201
    )

    # Revoke agent -> subsequent signed events rejected
    assert client.post("/api/v1/agents/linux-lab-1/revoke", headers=admin_h).status_code == 200
    ev2 = TelemetryEvent(
        agent_id="linux-lab-1",
        device_id="linux-lab-1",
        source_type=AgentType.ENDPOINT_LINUX,
        event_type="host_metrics",
        payload={"cpu_percent": 12.0},
    )
    rej_rev = client.post(
        "/api/v1/events/ingest", json=sign_event(ev2, keys.private_key_pem).model_dump(mode="json")
    )
    assert rej_rev.status_code == 403
    assert rej_rev.json()["verification_status"] == "rejected_revoked_agent"

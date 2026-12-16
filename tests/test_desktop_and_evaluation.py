"""Tests for Desktop SQLite offline cache, PySide6/PyQt6 GUI views, and controlled evaluation."""

from __future__ import annotations

import os
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from decentraeyes.backend.app import create_app
from decentraeyes.backend.auth import hash_password
from decentraeyes.backend.database import DatabaseManager, UserRow
from decentraeyes.common.config import Settings
from decentraeyes.common.crypto import generate_ed25519_keypair, sign_event
from decentraeyes.common.schemas import AgentRegistrationRequest, AgentType, TelemetryEvent, UserRole
from decentraeyes.desktop.client import DesktopApiClient
from decentraeyes.desktop.main_window import DecentraEYESMainWindow
from decentraeyes.desktop.qt_compat import QtWidgets
from decentraeyes.evaluation.simulator import run_controlled_evaluation


def test_desktop_offline_cache_sync_and_gui(tmp_path: Path) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    cfg = Settings(database_url=f"sqlite:///{tmp_path / 'desk.db'}", jwt_secret="desk-secret")
    dbm = DatabaseManager(cfg.database_url)
    app = create_app(settings=cfg, db_manager=dbm)
    with dbm.SessionLocal() as s:
        s.add(
            UserRow(
                user_id=str(uuid4()),
                username="admin",
                password_hash=hash_password("AdminPass1!"),
                role=UserRole.ADMIN.value,
            )
        )
        s.commit()

    test_client = TestClient(app)
    client = DesktopApiClient(
        backend_url="http://testserver",
        cache_db_path=tmp_path / "desktop_cache.db",
        http_client=test_client,
    )
    client.login("admin", "AdminPass1!")

    # Register an agent and trigger an alert so GUI tables are populated
    keys = generate_ed25519_keypair()
    client.client.post(
        "/api/v1/agents/register",
        json=AgentRegistrationRequest(
            agent_id="desk-linux-1",
            hostname="workstation-1",
            os_name="Ubuntu 24.04",
            agent_type=AgentType.ENDPOINT_LINUX,
            public_key_pem=keys.public_key_pem,
        ).model_dump(mode="json"),
        headers=client._headers(),
    )
    ev = TelemetryEvent(
        agent_id="desk-linux-1",
        device_id="desk-linux-1",
        source_type=AgentType.ENDPOINT_LINUX,
        event_type="process_created",
        payload={"name": "hydra", "cmdline": "hydra -l admin -P rockyou.txt ssh://10.0.0.2"},
    )
    ingest = client.client.post(
        "/api/v1/events/ingest",
        json=sign_event(ev, keys.private_key_pem).model_dump(mode="json"),
    ).json()
    alert_id = ingest["alerts_triggered"][0]

    qt_app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    win = DecentraEYESMainWindow(client)
    win.refresh_all()
    assert win.stack.count() == 12
    assert win.is_dark is True
    assert win.kpi_labels["open_alerts"].text() != "0"
    assert win.overview_alerts_table.rowCount() >= 1

    # Verify Dark <-> Light mode toggle and rendering across all views
    win.toggle_theme()
    assert win.is_dark is False
    win.toggle_theme()
    assert win.is_dark is True
    for idx in range(win.stack.count()):
        win.stack.setCurrentIndex(idx)
        qt_app.processEvents()

    import httpx

    def _raise_offline(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Simulated backend outage")

    # Simulate backend going offline: reads fall back to SQLite cache, mutations queue locally
    broken_client = DesktopApiClient(
        backend_url="http://127.0.0.1:1",
        cache_db_path=tmp_path / "desktop_cache.db",
        transport=httpx.MockTransport(_raise_offline),
    )
    broken_client.token = client.token
    cached_alerts = broken_client.get_alerts()
    assert len(cached_alerts) >= 1
    ok, res = broken_client.update_alert_status(alert_id, "resolved")
    assert ok is False
    assert res["queued_offline"] is True
    assert broken_client.cache.pending_count() == 1
    broken_client.close()

    # Reconnect and sync pending action
    synced = client.sync_pending_actions()
    assert synced == 1
    updated_alerts = client.get_alerts()
    assert any(a["alert_id"] == alert_id and a["status"] == "resolved" for a in updated_alerts)

    win.close()
    qt_app.processEvents()
    client.close()


def test_controlled_evaluation_benchmark() -> None:
    report = run_controlled_evaluation()
    assert report["integrity_rejection_rate"] == 1.0
    assert report["offline_events_recovered"] == 3
    hybrid = report["modes"]["hybrid"]
    assert hybrid["recall"] >= 0.85
    assert hybrid["precision"] >= 0.80
    assert hybrid["f1_score"] >= 0.80

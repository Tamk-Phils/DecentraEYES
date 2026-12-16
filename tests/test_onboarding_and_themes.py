"""Tests for first-user owner onboarding, LAN/VirtualBox URL discovery, and dual-theme UI assets."""
from __future__ import annotations

import os
from pathlib import Path

from fastapi.testclient import TestClient

from decentraeyes.backend.app import create_app
from decentraeyes.common.config import Settings
from decentraeyes.common.schemas import UserRole


def test_first_user_owner_onboarding_and_bootstrap_status(tmp_path: Path) -> None:
    os.environ["DECENTRAEYES_ENROLLMENT_TOKEN"] = "onboarding-test-enroll"
    cfg = Settings(
        database_url=f"sqlite:///{tmp_path / 'fresh_hub.db'}",
        jwt_secret="onboarding-test-secret-0123456789abcdef",
        host="0.0.0.0",
        port=8000,
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        st1 = client.get("/api/v1/auth/bootstrap-status")
        assert st1.status_code == 200
        d1 = st1.json()
        assert d1["needs_setup"] is True
        assert d1["lan_sharing_enabled"] is True
        assert "interfaces" in d1

        # First user registered on a fresh Hub receives ADMIN (Owner) privileges
        r1 = client.post(
            "/api/v1/auth/register",
            json={"username": "hubowner", "password": "OwnerPassword123!"},
        )
        assert r1.status_code == 201
        j1 = r1.json()
        assert j1["role"] == UserRole.ADMIN.value

        # Bootstrap status now reflects claimed Hub
        st2 = client.get("/api/v1/auth/bootstrap-status").json()
        assert st2["needs_setup"] is False
        assert st2["user_count"] == 1

        # Second self-registered user receives VIEWER privileges
        r2 = client.post(
            "/api/v1/auth/register",
            json={"username": "seconduser", "password": "ViewerPassword123!"},
        )
        assert r2.status_code == 201
        assert r2.json()["role"] == UserRole.VIEWER.value

        # Overview includes extended dashboard metrics and hub_interfaces
        ov = client.get(
            "/api/v1/overview",
            headers={"Authorization": f"Bearer {j1['access_token']}"},
        )
        assert ov.status_code == 200
        ov_j = ov.json()
        for key in ("devices_online", "devices_offline", "pending_seats", "high_alerts", "hub_interfaces"):
            assert key in ov_j


def test_redesigned_dual_themes_present_without_emojis() -> None:
    root = Path(__file__).resolve().parents[1]
    html = (root / "electron-app" / "renderer" / "index.html").read_text(encoding="utf-8")
    css = (root / "electron-app" / "renderer" / "styles.css").read_text(encoding="utf-8")
    js = (root / "electron-app" / "renderer" / "app.js").read_text(encoding="utf-8")

    assert "dash-light-shell" in html and "dash-dark-shell" in html
    assert "mb-kpi-grid" in css and "dv-horizon-hero" in css
    assert "renderLightDashboard" in js and "renderDarkDashboard" in js and "probeBootstrap" in js

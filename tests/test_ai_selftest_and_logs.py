"""Tests for SME Smart AI Self-Test scenarios (normal traffic, attack/block/unlock, FP learning, and persistent logs)."""
from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from decentraeyes.backend.app import create_app
from decentraeyes.backend.auth import hash_password
from decentraeyes.backend.database import DatabaseManager, UserRow
from decentraeyes.common.config import Settings
from decentraeyes.common.schemas import UserRole


def test_ai_self_test_suite_and_persistent_logs(tmp_path: Path) -> None:
    cache_db = tmp_path / "runtime" / "desktop_cache.db"
    cache_db.parent.mkdir(parents=True, exist_ok=True)
    cfg = Settings(
        database_url=f"sqlite:///{tmp_path / 'ai_test.db'}",
        jwt_secret="ai-self-test-secret-0123456789abcdef",
        desktop_cache_db=cache_db,
    )
    dbm = DatabaseManager(cfg.database_url)
    app = create_app(settings=cfg, db_manager=dbm)
    with dbm.SessionLocal() as s:
        s.add(
            UserRow(
                user_id=str(uuid4()),
                username="owner",
                password_hash=hash_password("OwnerPass123!"),
                role=UserRole.ADMIN.value,
            )
        )
        s.commit()

    with TestClient(app) as client:
        tok = client.post(
            "/api/v1/auth/login",
            json={"username": "owner", "password": "OwnerPass123!"},
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {tok}"}

        res = client.post(
            "/api/v1/ml/self-test",
            json={"scenario": "full_suite", "auto_unlock": True},
            headers=headers,
        )
        assert res.status_code == 200
        body = res.json()
        assert body["count"] == 3
        by_name = {r["scenario"]: r for r in body["results"]}
        assert "0 False Alarms" in by_name["Normal Office Traffic"]["status"]
        assert "Unlocked" in by_name["Attack Catch, Block & Unlock"]["status"]
        assert "Silenced" in by_name["False-Alarm Learning"]["status"]

        # Verify IPS history kept the block + rollback audit, and zero IPs were left stuck blocked
        ips_stat = client.get("/api/v1/ips/status", headers=headers).json()
        assert len(ips_stat["active_blocks"]) == 0
        assert any(a["target_value"] == "198.51.100.77" and a["status"] == "rolled_back" for a in ips_stat["history"])

        # Verify persistent on-disk log and API log history exist for later review
        log_path = Path(body["log_file"])
        assert log_path.is_file()
        txt = log_path.read_text(encoding="utf-8")
        assert "Normal Office Traffic" in txt
        assert "198.51.100.77" in txt

        logs_api = client.get("/api/v1/ml/test-logs", headers=headers).json()
        assert len(logs_api) >= 3

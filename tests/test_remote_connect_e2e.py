"""End-to-end test proving an extracted remote agent bundle connects, gets Seat Permission, and streams telemetry."""
from __future__ import annotations

import io
import os
import socket
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path
from uuid import uuid4

import httpx
import uvicorn

from decentraeyes.backend.app import create_app
from decentraeyes.backend.auth import hash_password
from decentraeyes.backend.database import DatabaseManager, UserRow
from decentraeyes.common.config import Settings
from decentraeyes.common.schemas import UserRole


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_remote_agent_bundle_extract_request_seat_approve_and_monitor(tmp_path: Path) -> None:
    port = _free_port()
    hub_url = f"http://127.0.0.1:{port}"
    cfg = Settings(
        database_url=f"sqlite:///{tmp_path / 'hub.db'}",
        jwt_secret="remote-connect-e2e-secret-0123456789abcdef",
        host="0.0.0.0",
        port=port,
        backend_url=hub_url,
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

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    remote_id = "remote-ubuntu-laptop"
    extract_dir = tmp_path / "extracted_remote_machine"
    remote_data = tmp_path / "remote_agent_state"
    proc = None
    try:
        with httpx.Client(trust_env=False, timeout=10.0) as client:
            for _ in range(30):
                try:
                    if client.get(f"{hub_url}/api/v1/health").status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.1)

            tok = client.post(
                f"{hub_url}/api/v1/auth/login",
                json={"username": "owner", "password": "OwnerPass123!"},
            ).json()["access_token"]
            headers = {"Authorization": f"Bearer {tok}"}

            # Verify installer scripts download the standalone bundle rather than assuming local git checkout
            sh_res = client.get(f"{hub_url}/api/v1/installer/linux.sh")
            ps_res = client.get(f"{hub_url}/api/v1/installer/windows.ps1")
            assert sh_res.status_code == 200 and "agent-bundle.zip" in sh_res.text
            assert ps_res.status_code == 200 and "agent-bundle.zip" in ps_res.text

            bundle_res = client.get(f"{hub_url}/api/v1/installer/agent-bundle.zip")
            assert bundle_res.status_code == 200
            with zipfile.ZipFile(io.BytesIO(bundle_res.content)) as zf:
                names = set(zf.namelist())
                assert "requirements-agent.txt" in names
                assert "connect_linux.sh" in names
                assert "connect_windows.bat" in names
                zf.extractall(extract_dir)

            # Launch extracted agent process from clean temp directory (simulating another machine)
            clean_env = {k: v for k, v in os.environ.items() if k != "DECENTRAEYES_ENROLLMENT_TOKEN"}
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "decentraeyes.agents.connect",
                    "--hub",
                    hub_url,
                    "--agent-id",
                    remote_id,
                    "--data-dir",
                    str(remote_data),
                    "--once",
                ],
                cwd=str(extract_dir),
                env=clean_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            # Poll Hub pending seats until the remote machine knocks
            found_pending = False
            for _ in range(40):
                pending = client.get(f"{hub_url}/api/v1/agents/pending", headers=headers).json()
                if any(p["agent_id"] == remote_id and p["status"] == "pending" for p in pending):
                    found_pending = True
                    break
                time.sleep(0.15)
            assert found_pending, "Remote machine did not appear in pending seat requests"

            # Owner clicks Grant Permission in UI
            appr = client.post(f"{hub_url}/api/v1/agents/{remote_id}/approve", headers=headers)
            assert appr.status_code == 200
            assert appr.json()["status"] in ("approved", "active")

            # Wait for remote agent --once cycle to finish streaming initial telemetry
            out, err = proc.communicate(timeout=15)
            assert proc.returncode == 0, f"Remote connect failed: {out}\n{err}"
            assert "Seat permission GRANTED" in out

            # Verify remote device is now online in Verified Hosts inventory
            devices = client.get(f"{hub_url}/api/v1/devices", headers=headers).json()
            remote_dev = next((d for d in devices if d["device_id"] == remote_id), None)
            assert remote_dev is not None
            assert remote_dev["status"] == "online"
            assert remote_dev["cpu_percent"] >= 0.0
    finally:
        if proc and proc.poll() is None:
            proc.kill()
        server.should_exit = True
        thread.join(timeout=2.0)

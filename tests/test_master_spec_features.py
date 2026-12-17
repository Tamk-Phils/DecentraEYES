"""Tests covering Master Specification features: Section 8 JSON, 14 API routers, ML retrain, PDF/CSV reports, and 12-view UI."""

from __future__ import annotations

import os
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from decentraeyes.backend.app import create_app
from decentraeyes.backend.auth import hash_password
from decentraeyes.backend.database import DatabaseManager, UserRow
from decentraeyes.common.config import Settings
from decentraeyes.common.crypto import generate_ed25519_keypair, sign_canonical_spec_event
from decentraeyes.common.schemas import AgentRegistrationRequest, AgentType, UserRole
from decentraeyes.desktop.client import DesktopApiClient
from decentraeyes.desktop.main_window import DecentraEYESMainWindow
from decentraeyes.desktop.qt_compat import QtWidgets


def test_master_spec_api_ml_reports_and_ui(tmp_path: Path) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    cfg = Settings(database_url=f"sqlite:///{tmp_path / 'spec.db'}", jwt_secret="spec-secret")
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

    with TestClient(app) as client:
        tok = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "AdminPass1!"}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {tok}"}

        # Register agent and test Section 8 canonical JSON event ingestion
        keys = generate_ed25519_keypair()
        client.post(
            "/api/v1/agents/register",
            json=AgentRegistrationRequest(
                agent_id="ubuntu-spec-1",
                hostname="ubuntu-spec-1",
                os_name="Ubuntu 24.04",
                agent_type=AgentType.ENDPOINT_LINUX,
                public_key_pem=keys.public_key_pem,
                ip_address="10.0.1.50",
            ).model_dump(mode="json"),
            headers=headers,
        )

        spec_ev = sign_canonical_spec_event(
            {
                "event_id": str(uuid4()),
                "agent_id": "ubuntu-spec-1",
                "device_id": "ubuntu-spec-1",
                "event_type": "process_created",
                "source": "linux_agent",
                "severity": "high",
                "details": {"name": "hydra", "cmdline": "hydra -l root ssh://10.0.1.2", "source_ip": "10.0.1.50"},
            },
            keys.private_key_pem,
        )
        ing = client.post("/api/v1/events/ingest", json=spec_ev.model_dump(mode="json"))
        assert ing.status_code == 200
        ing_body = ing.json()
        assert ing_body["accepted"] is True
        alert_id = ing_body["alerts_triggered"][0]

        # Tampered canonical spec event -> 403
        tampered = spec_ev.model_copy(deep=True)
        tampered.event_id = str(uuid4())
        tampered.details["cmdline"] = "ls"
        assert client.post("/api/v1/events/ingest", json=tampered.model_dump(mode="json")).status_code == 403

        # Device detail, network summary, wireless events, rule config
        dev_detail = client.get("/api/v1/devices/ubuntu-spec-1", headers=headers)
        assert dev_detail.status_code == 200
        assert len(dev_detail.json()["recent_events"]) >= 1
        assert client.get("/api/v1/network/summary", headers=headers).status_code == 200
        assert client.get("/api/v1/wireless/events", headers=headers).status_code == 200
        assert (
            client.patch(
                "/api/v1/detection/rules/R001_BRUTE_FORCE_LOGIN",
                json={"threshold": 8},
                headers=headers,
            ).status_code
            == 200
        )

        # ML predictions, evaluations, and controlled retrain
        assert len(client.get("/api/v1/ml/predictions", headers=headers).json()) >= 1
        retrain = client.post(
            "/api/v1/ml/retrain",
            json={"dataset_name": "UNSW-NB15_calibrated", "rf_estimators": 15, "if_estimators": 20},
            headers=headers,
        )
        assert retrain.status_code == 200
        assert retrain.json()["model_version"] == "v1.1.0"
        assert len(retrain.json()["evaluation"]["confusion_matrix"]) == 2
        assert len(client.get("/api/v1/ml/evaluations", headers=headers).json()) >= 2

        # 1-click alert escalation + persisted incident notes
        esc = client.post(f"/api/v1/alerts/{alert_id}/escalate", headers=headers)
        assert esc.status_code == 201
        inc_id = esc.json()["incident_id"]
        note_res = client.post(
            f"/api/v1/incidents/{inc_id}/notes",
            json={"note": "Verified process hash and isolated test VM."},
            headers=headers,
        )
        assert note_res.status_code == 201
        notes = client.get(f"/api/v1/incidents/{inc_id}/notes", headers=headers).json()
        assert any("Verified process hash" in n["note"] for n in notes)

        # PDF and CSV report generation & download
        pdf_res = client.post(
            "/api/v1/reports/export",
            json={"domain": "threat_detection", "fmt": "pdf"},
            headers=headers,
        )
        assert pdf_res.status_code == 201
        pdf_path = Path(pdf_res.json()["file_path"])
        assert pdf_path.exists() and pdf_path.read_bytes().startswith(b"%PDF-")

        csv_res = client.post(
            "/api/v1/reports/export",
            json={"domain": "ml_evaluation", "fmt": "csv"},
            headers=headers,
        )
        assert csv_res.status_code == 201
        csv_path = Path(csv_res.json()["file_path"])
        assert csv_path.exists()
        assert client.get(f"/api/v1/reports/download/{pdf_res.json()['report_id']}", headers=headers).status_code == 200
        pdf_path.unlink(missing_ok=True)
        csv_path.unlink(missing_ok=True)

        # Desktop 12-view shell + collapsible sidebar + offline command guard
        qt_app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
        desk_client = DesktopApiClient(
            backend_url="http://testserver",
            cache_db_path=tmp_path / "desk_cache.db",
            http_client=client,
        )
        desk_client.login("admin", "AdminPass1!")
        win = DecentraEYESMainWindow(desk_client)
        win.refresh_all()
        assert win.stack.count() == 12
        assert win.command_view.send_btn.isEnabled() is True

        win.toggle_sidebar()
        assert win.sidebar_frame.width() == 68
        win.toggle_sidebar()
        assert win.sidebar_frame.width() == 242

        win.command_view.set_online_state(False)
        assert win.command_view.send_btn.isEnabled() is False

        # End-to-end real agent command polling & execution
        from decentraeyes.agents.endpoint_linux import LinuxEndpointAgent

        watched = tmp_path / "policy.conf"
        watched.write_text("strict=1\n", encoding="utf-8")
        real_agent = LinuxEndpointAgent(
            agent_id="real-cmd-agent",
            backend_url="http://testserver",
            private_key_path=tmp_path / "real_cmd.pem",
            queue_db_path=tmp_path / "real_cmd_q.db",
            watch_paths=[watched],
            auth_log_path=None,
            http_client=client,
        )
        real_agent.register(admin_token=tok)
        cmd_res = client.post(
            "/api/v1/commands",
            json={"agent_id": "real-cmd-agent", "action": "fim_rescan", "confirm_scoped_action": True},
            headers=headers,
        )
        assert cmd_res.status_code == 201
        executed = real_agent.poll_and_execute_commands()
        assert executed == 1
        cmds_list = client.get("/api/v1/commands", headers=headers).json()
        fim_cmd = next(c for c in cmds_list if c["command_id"] == cmd_res.json()["command_id"])
        assert fim_cmd["status"] == "completed"
        assert fim_cmd["result"]["ok"] is True
        assert fim_cmd["result"]["watched_files"] == 1
        real_agent.close()

        # Real local network & Wi-Fi discovery endpoints (non-probing fast check)
        net_scan = client.post("/api/v1/network/scan-local?active_probe=false", headers=headers)
        assert net_scan.status_code == 200
        assert "hosts" in net_scan.json()
        assert "virtualization" in net_scan.json()
        disc = client.get("/api/v1/network/discovered-hosts", headers=headers)
        assert disc.status_code == 200
        wifi_scan = client.post("/api/v1/wireless/scan-local", headers=headers)
        assert wifi_scan.status_code == 200
        assert "aps" in wifi_scan.json()

        win.close()
        qt_app.processEvents()
        desk_client.close()


def test_seat_permission_installer_tls_csv_and_rbac_buttons(tmp_path: Path) -> None:
    import io
    import ssl
    import zipfile
    from decentraeyes.agents.endpoint_linux import LinuxEndpointAgent
    from decentraeyes.backend.database import (
        AgentCredentialRow,
        DetectionRuleRow,
        PermissionRow,
        ProfileRow,
        RoleRow,
        SecurityEventRow,
    )
    from decentraeyes.backend.detection.ml import MLDetectionEngine
    from decentraeyes.common.certs import generate_tls_bundle
    from decentraeyes.evaluation.datasets import load_flow_dataset_csv, split_train_val_test

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    cfg = Settings(database_url=f"sqlite:///{tmp_path / 'seat.db'}", jwt_secret="seat-secret")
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

        # Verify RBAC & rule tables seeded on startup
        assert s.query(RoleRow).count() >= 3
        assert s.query(PermissionRow).count() >= 4
        assert s.query(DetectionRuleRow).count() >= 4

    with TestClient(app) as client:
        tok = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "AdminPass1!"}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {tok}"}

        # 1. Remote laptop requests seat access without enrollment token
        remote_agent = LinuxEndpointAgent(
            agent_id="remote-laptop-99",
            backend_url="http://testserver",
            private_key_path=tmp_path / "remote99.pem",
            queue_db_path=tmp_path / "remote99_q.db",
            watch_paths=[],
            auth_log_path=None,
            http_client=client,
        )
        req_res = remote_agent.request_seat(ip_address="192.168.1.88")
        assert req_res["status"] == "pending"
        assert req_res["approved"] is False

        # Pending laptop cannot ingest events until admin grants permission
        blocked_ev = remote_agent.build_event("host_metrics", {"cpu_percent": 12.0})
        blocked_resp = client.post(
            "/api/v1/events/ingest",
            json=remote_agent.sign(blocked_ev).model_dump(mode="json"),
        )
        assert blocked_resp.status_code == 403

        # 2. Desktop UI loads pending seat and clicks "Grant Permission"
        qt_app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
        desk_client = DesktopApiClient(
            backend_url="http://testserver",
            cache_db_path=tmp_path / "desk_seat.db",
            http_client=client,
        )
        desk_client.login("admin", "AdminPass1!")
        win = DecentraEYESMainWindow(desk_client)
        win.refresh_all()

        assert win.endpoints_view.pending_table.rowCount() == 1
        win.endpoints_view.pending_table.selectRow(0)
        win.endpoints_view.approve_btn.click()

        # Now seat status returns approved=True and telemetry ingests cleanly
        status_after = remote_agent.check_seat_status()
        assert status_after["approved"] is True
        assert status_after["status"] == "active"

        ok_ev = remote_agent.build_event("host_metrics", {"cpu_percent": 22.5, "memory_percent": 40.0})
        sent_ok, _ = remote_agent.send_or_queue(ok_ev)
        assert sent_ok is True
        remote_agent.close()

        with dbm.SessionLocal() as s:
            assert s.query(AgentCredentialRow).filter(AgentCredentialRow.agent_id == "remote-laptop-99").count() >= 1
            assert s.query(SecurityEventRow).filter(SecurityEventRow.agent_id == "remote-laptop-99").count() >= 1

        # 3. Seat Deny flow
        denied_agent = LinuxEndpointAgent(
            agent_id="rogue-laptop-02",
            backend_url="http://testserver",
            private_key_path=tmp_path / "rogue02.pem",
            queue_db_path=tmp_path / "rogue02_q.db",
            watch_paths=[],
            auth_log_path=None,
            http_client=client,
        )
        denied_agent.request_seat(ip_address="192.168.1.99")
        deny_resp = client.post("/api/v1/agents/rogue-laptop-02/deny", headers=headers)
        assert deny_resp.status_code == 200
        assert denied_agent.check_seat_status()["status"] == "denied"
        denied_ev = denied_agent.build_event("host_metrics", {"cpu_percent": 5.0})
        denied_ok, _ = denied_agent.send_or_queue(denied_ev)
        assert denied_ok is False
        denied_agent.close()

        # 4. Installer endpoints (linux.sh, windows.ps1, agent-bundle.zip)
        sh_resp = client.get("/api/v1/installer/linux.sh")
        assert sh_resp.status_code == 200
        assert "decentraeyes.agents.connect" in sh_resp.text
        ps_resp = client.get("/api/v1/installer/windows.ps1")
        assert ps_resp.status_code == 200
        assert "decentraeyes.agents.connect" in ps_resp.text
        zip_resp = client.get("/api/v1/installer/agent-bundle.zip")
        assert zip_resp.status_code == 200
        with zipfile.ZipFile(io.BytesIO(zip_resp.content)) as zf:
            names = set(zf.namelist())
            assert "connect_linux.sh" in names
            assert "connect_windows.bat" in names
            assert "pyproject.toml" in names

        # 5. User RBAC creation, role update via UI callback, and self-deactivation protection
        win.settings_view.new_user_input.setText("bob_sec")
        win.settings_view.new_pass_input.setText("BobSecret1!")
        win.settings_view.new_role_combo.setCurrentText("viewer")
        win.settings_view._create_user()
        users = client.get("/api/v1/auth/users", headers=headers).json()
        bob = next(u for u in users if u["username"] == "bob_sec")
        admin_row = next(u for u in users if u["username"] == "admin")
        upd = client.patch(
            f"/api/v1/auth/users/{bob['user_id']}",
            json={"role": "analyst", "is_active": False},
            headers=headers,
        )
        assert upd.status_code == 200
        assert upd.json()["role"] == "analyst"
        assert upd.json()["is_active"] is False
        # Self-deactivation guard -> 400
        assert (
            client.patch(
                f"/api/v1/auth/users/{admin_row['user_id']}",
                json={"is_active": False},
                headers=headers,
            ).status_code
            == 400
        )
        with dbm.SessionLocal() as s:
            prof = s.query(ProfileRow).filter(ProfileRow.username == "bob_sec").first()
            assert prof is not None and prof.role == "analyst"

        # 6. Light/Dark toggle & tab navigation exercise
        win.toggle_theme()
        assert win.is_dark is False
        win.toggle_theme()
        assert win.is_dark is True

        win.close()
        qt_app.processEvents()
        desk_client.close()

    # 7. TLS/mTLS certificate bundle validation with stdlib ssl
    tls_paths = generate_tls_bundle(tmp_path / "tls")
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(tls_paths["ca_cert"]))
    ctx.load_cert_chain(certfile=str(tls_paths["client_cert"]), keyfile=str(tls_paths["client_key"]))
    assert tls_paths["server_cert"].exists() and tls_paths["server_key"].exists()

    # 8. Real CSV dataset sample loader -> split -> fit -> evaluate
    sample_csv = Path(__file__).resolve().parents[1] / "decentraeyes" / "evaluation" / "sample_lab_flows.csv"
    X, y = load_flow_dataset_csv(sample_csv)
    assert X.shape == (60, 10)
    (X_tr, y_tr), _, (X_te, y_te) = split_train_val_test(X, y)
    ml = MLDetectionEngine()
    ml.fit(X_tr, y_tr, provenance="sample_lab_flows.csv")
    eval_res = ml.evaluate_on_arrays(X_te, y_te)
    assert eval_res["f1_score"] >= 0.85


def test_idps_progressive_learning_auth_website_and_updates(tmp_path: Path) -> None:
    from decentraeyes.agents.endpoint_linux import LinuxEndpointAgent
    from decentraeyes.backend.database import PreventionActionRow, TrustedBaselineRow

    cfg = Settings(database_url=f"sqlite:///{tmp_path / 'idps.db'}", jwt_secret="idps-sec")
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

    with TestClient(app) as client:
        # 1. Website, /console Control Centre & Auto-Update Feed
        assert client.get("/").status_code == 200
        assert "DecentraEYES" in client.get("/download").text
        assert client.get("/styles.css").status_code == 200
        assert client.get("/app.js").status_code == 200
        assert client.get("/console/").status_code == 200
        assert client.get("/console/styles.css").status_code == 200
        assert client.get("/console/app.js").status_code == 200
        assert client.get("/console/assets/icon.png").status_code == 200
        upd_old = client.get("/api/v1/updates/check?current_version=0.1.0&platform=linux").json()
        assert upd_old["update_available"] is True
        assert upd_old["latest_version"] == "0.2.0"
        upd_cur = client.get("/api/v1/updates/check?current_version=0.2.0&platform=linux").json()
        assert upd_cur["update_available"] is False
        assert client.get("/releases/nonexistent-artifact.bin").status_code == 404

        # 2. User Auth: self-signup (viewer), login, change-password, logout
        reg = client.post(
            "/api/v1/auth/register",
            json={"username": "alice_view", "password": "StrongPassword1!", "email": "alice@example.com"},
        )
        assert reg.status_code == 201
        assert reg.json()["role"] == "viewer"
        alice_hdr = {"Authorization": f"Bearer {reg.json()['access_token']}"}
        assert client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "StrongPassword1!", "new_password": "BetterPassword2!"},
            headers=alice_hdr,
        ).status_code == 200
        assert client.post(
            "/api/v1/auth/login",
            json={"username": "alice_view", "password": "BetterPassword2!"},
        ).status_code == 200
        assert client.post("/api/v1/auth/logout", headers=alice_hdr).status_code == 200

        # Admin sign-in
        tok = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "AdminPass1!"}
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # Live host socket & interface check
        live_net = client.get("/api/v1/network/live", headers=hdr)
        assert live_net.status_code == 200
        assert "interfaces" in live_net.json()

        # 3. Direct Intrusion Detection + Balanced Auto-IPS Blocking + Loopback Guard
        sensor = LinuxEndpointAgent(
            agent_id="idps-host-1",
            backend_url="http://testserver",
            private_key_path=tmp_path / "idps1.pem",
            queue_db_path=tmp_path / "idps1_q.db",
            watch_paths=[],
            auth_log_path=None,
            http_client=client,
        )
        sensor.register(admin_token=tok, ip_address="10.10.0.15")

        # Direct C2 outbound backdoor port (4444) triggers critical alert & auto-IPS block
        c2_ev = sensor.build_event(
            "network_connection",
            destination_ip="203.0.113.77",
            source_ip="10.10.0.15",
            payload={"remote_port": 4444, "remote_ip": "203.0.113.77", "status": "ESTABLISHED"},
        )
        ok_c2, c2_res = sensor.send_or_queue(c2_ev)
        assert ok_c2 is True
        assert c2_res and len(c2_res["alerts_triggered"]) >= 1
        c2_alert_id = c2_res["alerts_triggered"][0]

        # Verify Auto-IPS recorded block on 203.0.113.77
        ips_stat = client.get("/api/v1/ips/status", headers=hdr).json()
        assert any(b["target_value"] == "203.0.113.77" for b in ips_stat["active_blocks"])

        # Protect loopback 127.0.0.1 from manual block
        assert client.post(
            "/api/v1/ips/block-ip",
            json={"ip_address": "127.0.0.1", "reason": "test guard"},
            headers=hdr,
        ).status_code == 400

        # 4. Progressive Learning False-Positive Feedback -> Suppress + Rollback + ML Adapt
        fb_res = client.post(
            f"/api/v1/alerts/{c2_alert_id}/feedback",
            json={"label": "false_positive", "notes": "Internal lab netcat listener"},
            headers=hdr,
        )
        assert fb_res.status_code == 200
        assert fb_res.json()["status"] == "false_positive"
        assert fb_res.json()["suppressed"] is True

        # Verify block was automatically rolled back and identical repeat event is suppressed!
        ips_after = client.get("/api/v1/ips/status", headers=hdr).json()
        assert not any(b["target_value"] == "203.0.113.77" for b in ips_after["active_blocks"])
        assert ips_after["progressive"]["feedback_false_positives"] >= 1

        repeat_ev = sensor.build_event(
            "network_connection",
            destination_ip="203.0.113.77",
            source_ip="10.10.0.15",
            payload={"remote_port": 4444, "remote_ip": "203.0.113.77", "status": "ESTABLISHED"},
        )
        ok_rep, rep_res = sensor.send_or_queue(repeat_ev)
        assert ok_rep is True
        assert rep_res["alerts_triggered"] == []

        # DNS Tunneling direct rule check
        dns_ev = sensor.build_event(
            "net_flow_summary",
            source_ip="10.10.0.15",
            payload={"dns_query": ("a9f0c2e1" * 10) + ".exfil.example.com", "bytes_total": 400},
        )
        ok_dns, dns_res = sensor.send_or_queue(dns_ev)
        assert ok_dns is True
        assert len(dns_res["alerts_triggered"]) >= 1
        sensor.close()

    with dbm.SessionLocal() as s:
        assert s.query(PreventionActionRow).count() >= 1
        assert s.query(TrustedBaselineRow).count() >= 1



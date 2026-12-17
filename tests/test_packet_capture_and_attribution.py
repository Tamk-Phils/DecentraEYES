"""Tests covering automatic LAN host discovery, IEEE OUI vendor naming, live packet capture, malicious device attribution, and 3D map UI."""
from __future__ import annotations

import os
from pathlib import Path

from fastapi.testclient import TestClient

from decentraeyes.agents.base import BaseAgent
from decentraeyes.agents.oui_vendors import lookup_mac_vendor, resolve_external_ip_name
from decentraeyes.backend.app import create_app
from decentraeyes.common.config import Settings
from decentraeyes.common.crypto import generate_ed25519_keypair
from decentraeyes.common.schemas import AgentRegistrationRequest, AgentType


def test_ieee_oui_vendor_and_external_ip_resolution() -> None:
    assert "Apple" in lookup_mac_vendor("3c:22:fb:11:22:33")
    assert "TP-Link" in lookup_mac_vendor("00:0a:eb:aa:bb:cc")
    assert "VirtualBox" in lookup_mac_vendor("08:00:27:11:22:33")
    assert "Private MAC" in lookup_mac_vendor("d2:11:22:33:44:55")
    assert "GitHub" in resolve_external_ip_name("140.82.114.26")
    assert "Cloudflare" in resolve_external_ip_name("1.1.1.1")


def test_packet_capture_and_malicious_device_attribution(tmp_path: Path) -> None:
    os.environ["DECENTRAEYES_ENROLLMENT_TOKEN"] = "pkt-test-enroll"
    cfg = Settings(
        database_url=f"sqlite:///{tmp_path / 'pkt.db'}",
        jwt_secret="pkt-test-secret-0123456789abcdef01",
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={"username": "pktadmin", "password": "PktPassword123!"},
        )
        assert reg.status_code == 201
        tok = reg.json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # 1. Connected network hosts are automatically discovered without manual scan
        hosts_r = client.get("/api/v1/network/discovered-hosts", headers=hdr)
        assert hosts_r.status_code == 200
        assert len(hosts_r.json()["hosts"]) >= 1

        # 2. Register an endpoint host with a known hostname & IP, then simulate malicious port scan from that IP
        sensor = BaseAgent(
            agent_id="rogue-lab-laptop",
            agent_type=AgentType.ENDPOINT_LINUX,
            backend_url="http://testserver",
            private_key_path=tmp_path / "rogue.pem",
            queue_db_path=tmp_path / "rogue_q.db",
            http_client=client,
        )
        reg_req = AgentRegistrationRequest(
            agent_id="rogue-lab-laptop",
            hostname="rogue-lab-laptop",
            os_name="Ubuntu 24.04",
            ip_address="192.168.56.77",
            agent_type=AgentType.ENDPOINT_LINUX,
            public_key_pem=sensor.keypair.public_key_pem,
        )
        assert client.post("/api/v1/agents/register", json=reg_req.model_dump(mode="json"), headers=hdr).status_code == 200

        ev = sensor.build_event(
            "net_port_scan",
            source_ip="192.168.56.77",
            destination_ip="192.168.56.1",
            payload={
                "source_ip": "192.168.56.77",
                "destination_ip": "192.168.56.1",
                "unique_dst_ports": 35,
                "protocol": "TCP",
                "bytes_total": 4200,
                "packet_count": 35,
            },
        )
        env = sensor.sign(ev)
        ing = client.post("/api/v1/events/ingest", json=env.model_dump(mode="json"))
        assert ing.status_code == 200
        sensor.close()

        # 3. Captured packets & alerts resolve source_ip -> exact device name ('rogue-lab-laptop')
        cap = client.post("/api/v1/network/capture-packets", headers=hdr)
        assert cap.status_code == 200
        pkts = cap.json()["packets"]
        assert len(pkts) >= 1
        mal_pkts = [p for p in pkts if p["malicious"] and p["source_ip"] == "192.168.56.77"]
        assert len(mal_pkts) >= 1
        assert "rogue-lab-laptop" in mal_pkts[0]["source_device_name"]
        assert mal_pkts[0]["destination_ip"] == "192.168.56.1"

        alerts = client.get("/api/v1/alerts", headers=hdr).json()
        assert any("rogue-lab-laptop" in (a.get("source_device_name") or "") for a in alerts)


def test_3d_cyber_map_and_packet_table_in_ui() -> None:
    root = Path(__file__).resolve().parents[1]
    html = (root / "electron-app" / "renderer" / "index.html").read_text(encoding="utf-8")
    js = (root / "electron-app" / "renderer" / "app.js").read_text(encoding="utf-8")
    assert 'id="cyber-map-3d"' in html
    assert 'id="captured-packets-tbody"' in html
    assert "CyberMap3D" in js and "renderPacketsTable" in js

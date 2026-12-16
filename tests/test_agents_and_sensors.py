"""Tests for Linux/Windows endpoint agents, NetworkCollector (Scapy/TShark), and WirelessSensor."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
from scapy.all import ARP, IP, TCP  # type: ignore[attr-defined]

from decentraeyes.agents.endpoint_linux import LinuxEndpointAgent, parse_linux_auth_line
from decentraeyes.agents.endpoint_windows import WindowsEndpointAgent, parse_windows_security_xml
from decentraeyes.agents.network_collector import NetworkCollector, parse_device_log_line
from decentraeyes.agents.wireless_sensor import WirelessSensor
from decentraeyes.backend.app import create_app
from decentraeyes.backend.auth import hash_password
from decentraeyes.backend.database import DatabaseManager, UserRow
from decentraeyes.common.config import Settings
from decentraeyes.common.schemas import UserRole


def test_linux_agent_fim_auth_and_offline_queue(tmp_path: Path) -> None:
    cfg = Settings(database_url=f"sqlite:///{tmp_path / 'be.db'}", jwt_secret="secret")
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
    watched = tmp_path / "critical.conf"
    watched.write_text("allow=false\n", encoding="utf-8")
    auth_log = tmp_path / "auth.log"
    auth_log.write_text("", encoding="utf-8")

    # 1) Offline queue persistence when backend is unreachable
    offline_agent = LinuxEndpointAgent(
        agent_id="linux-off-1",
        backend_url="http://127.0.0.1:1",  # unreachable
        private_key_path=tmp_path / "linux_agent.pem",
        queue_db_path=tmp_path / "queue.db",
        watch_paths=[watched],
        auth_log_path=auth_log,
    )
    # Trigger FIM change + auth log failure
    watched.write_text("allow=true\n", encoding="utf-8")
    auth_log.write_text(
        "Dec  6 05:00:00 host sshd[123]: Failed password for invalid user bob from 192.168.1.99 port 51234 ssh2\n",
        encoding="utf-8",
    )
    events = offline_agent.collect_once()
    assert any(e.event_type == "file_integrity_change" for e in events)
    assert any(e.event_type == "auth_login_failed" for e in events)
    for ev in events:
        offline_agent.queue.enqueue(offline_agent.sign(ev))
    queued_count = offline_agent.queue.count()
    assert queued_count >= 3
    offline_agent.close()

    # 2) Reconnect with live ASGI transport -> register and flush queue in FIFO order
    online_agent = LinuxEndpointAgent(
        agent_id="linux-off-1",
        backend_url="http://testserver",
        private_key_path=tmp_path / "linux_agent.pem",
        queue_db_path=tmp_path / "queue.db",
        watch_paths=[watched],
        auth_log_path=auth_log,
        http_client=test_client,
    )
    tok = online_agent.client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": "AdminPass1!"}
    ).json()["access_token"]
    online_agent.register(admin_token=tok)
    flushed = online_agent.flush_queue()
    assert flushed == queued_count
    assert online_agent.queue.count() == 0
    online_agent.close()


def test_windows_event_xml_and_agent(tmp_path: Path) -> None:
    xml_4625 = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>4625</EventID></System>
      <EventData>
        <Data Name="TargetUserName">administrator</Data>
        <Data Name="IpAddress">10.20.30.40</Data>
      </EventData>
    </Event>
    """
    parsed = parse_windows_security_xml(xml_4625)
    assert parsed is not None
    assert parsed["event_type"] == "auth_login_failed"
    assert parsed["username"] == "administrator"
    assert parsed["source_ip"] == "10.20.30.40"

    win_agent = WindowsEndpointAgent(
        agent_id="win-1",
        backend_url="http://testserver",
        private_key_path=tmp_path / "win.pem",
        queue_db_path=tmp_path / "win_q.db",
    )
    events = win_agent.collect_once(xml_records=[xml_4625])
    assert any(e.event_type == "auth_login_failed" for e in events)
    assert any(e.event_type == "host_metrics" for e in events)
    win_agent.close()


def test_network_collector_scapy_tshark_and_syslog(tmp_path: Path) -> None:
    nc = NetworkCollector(
        agent_id="net-1",
        backend_url="http://testserver",
        private_key_path=tmp_path / "net.pem",
        queue_db_path=tmp_path / "net_q.db",
        port_scan_threshold=5,
    )
    pkts = [
        ARP(op=2, psrc="10.0.0.1", hwsrc="aa:bb:cc:00:00:01"),
        ARP(op=2, psrc="10.0.0.1", hwsrc="de:ad:be:ef:00:02"),
    ]
    for port in range(20, 27):
        pkts.append(IP(src="10.0.0.99", dst="10.0.0.10") / TCP(dport=port))

    events = nc.analyze_packets(pkts)
    types = {e.event_type for e in events}
    assert "net_arp_spoof" in types
    assert "net_port_scan" in types
    assert "net_flow_summary" in types

    tsv_events = nc.parse_tshark_tsv("10.0.0.5\t10.0.0.10\t443\t\t512\t\t\n")
    assert len(tsv_events) == 1
    assert tsv_events[0].payload["bytes_total"] == 512

    log_ev = nc.ingest_device_logs(["2026-12-06 fw01 DENY TCP 192.168.1.44:54321 -> 10.0.0.10:22"])
    assert len(log_ev) == 1
    assert log_ev[0].event_type == "net_device_log"
    assert parse_linux_auth_line("Accepted publickey for alice from 10.0.0.2 port 55555 ssh2") is not None
    assert parse_device_log_line("invalid line") is None
    nc.close()


def test_wireless_sensor_kismet_parsing_and_detection(tmp_path: Path) -> None:
    ws = WirelessSensor(
        agent_id="wifi-1",
        backend_url="http://testserver",
        private_key_path=tmp_path / "wifi.pem",
        queue_db_path=tmp_path / "wifi_q.db",
        approved_aps=[{"ssid": "CampusWiFi", "bssid": "AA:BB:CC:11:22:33", "encryption": "WPA2-PSK"}],
        deauth_threshold=20,
    )
    raw_kismet = [
        {
            "kismet.device.base.macaddr": "AA:BB:CC:11:22:33",
            "kismet.device.base.channel": 6,
            "dot11.device": {
                "dot11.device.last_beaconed_ssid_record": {
                    "dot11.advertisedssid.ssid": "CampusWiFi",
                    "dot11.advertisedssid.crypt_set": "WPA2-PSK",
                },
                "dot11.device.num_deauths": 0,
            },
        },
        {
            "kismet.device.base.macaddr": "DE:AD:BE:EF:11:22",
            "kismet.device.base.channel": 6,
            "dot11.device": {
                "dot11.device.last_beaconed_ssid_record": {
                    "dot11.advertisedssid.ssid": "CampusWiFi",
                    "dot11.advertisedssid.crypt_set": "OPEN",
                },
                "dot11.device.num_deauths": 45,
            },
        },
        {
            "kismet.device.base.macaddr": "12:34:56:78:9A:BC",
            "kismet.device.base.channel": 11,
            "dot11.device": {
                "dot11.device.last_beaconed_ssid_record": {
                    "dot11.advertisedssid.ssid": "FreeGuest",
                    "dot11.advertisedssid.crypt_set": "WPA2-PSK",
                },
                "dot11.device.num_deauths": 0,
            },
        },
    ]
    obs = ws.parse_kismet_devices(raw_kismet)
    events = ws.evaluate_observations(obs)
    etypes = [e.event_type for e in events]
    assert "wifi_ap_observed" in etypes
    assert "wifi_evil_twin" in etypes
    assert "wifi_deauth_flood" in etypes
    assert "wifi_rogue_ap" in etypes
    ws.close()

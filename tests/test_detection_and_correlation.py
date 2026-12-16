"""Tests for 3-layer hybrid detection (rules, statistics, ML) and cross-source correlation."""

from __future__ import annotations

from datetime import datetime, timezone

from decentraeyes.backend.database import AlertRow, DatabaseManager, EventRow, IncidentRow
from decentraeyes.backend.detection.engine import HybridDetectionEngine
from decentraeyes.common.schemas import AgentType, TelemetryEvent


def test_rules_statistics_ml_detection() -> None:
    engine = HybridDetectionEngine(mode="hybrid")
    approved = [{"ssid": "CorpNet", "bssid": "AA:BB:CC:11:22:33", "encryption": "WPA2-PSK"}]

    # 1) Warm up statistical baseline with normal flows (no false positives)
    for _ in range(8):
        normal_flow = TelemetryEvent(
            agent_id="net-1",
            device_id="net-1",
            source_type=AgentType.NETWORK_COLLECTOR,
            event_type="net_flow_summary",
            source_ip="10.0.0.15",
            destination_ip="10.0.0.2",
            payload={
                "bytes_total": 2000,
                "packet_count": 15,
                "unique_dst_ports": 2,
                "duration_sec": 1.5,
            },
        )
        assert engine.evaluate(normal_flow, approved_aps=approved) == []

    # 2) Massive volumetric spike triggers statistical + ML layers
    spike = TelemetryEvent(
        agent_id="net-1",
        device_id="net-1",
        source_type=AgentType.NETWORK_COLLECTOR,
        event_type="net_flow_summary",
        source_ip="10.0.0.15",
        destination_ip="198.51.100.99",
        payload={
            "bytes_total": 350000,
            "packet_count": 1500,
            "unique_dst_ports": 2,
            "duration_sec": 10.0,
        },
    )
    spike_findings = engine.evaluate(spike, approved_aps=approved)
    layers = {f.detection_layer for f in spike_findings}
    assert "statistical" in layers
    assert "ml_random_forest" in layers or "ml_isolation_forest" in layers

    # 3) Wireless Evil Twin + Deauth Flood rules
    evil = TelemetryEvent(
        agent_id="wifi-1",
        device_id="wifi-1",
        source_type=AgentType.WIRELESS_SENSOR,
        event_type="wifi_ap_observed",
        ssid="CorpNet",
        bssid="11:22:33:44:55:66",
        payload={"ssid": "CorpNet", "bssid": "11:22:33:44:55:66", "encryption": "OPEN", "deauth_count": 30},
    )
    wifi_findings = engine.evaluate(evil, approved_aps=approved)
    rule_ids = {f.rule_or_model for f in wifi_findings}
    assert "R007_EVIL_TWIN_AP" in rule_ids
    assert "R008_DEAUTH_FLOOD" in rule_ids
    assert "R009_WEAK_WIFI_ENCRYPTION" in rule_ids


def test_cross_source_incident_correlation() -> None:
    dbm = DatabaseManager("sqlite:///:memory:")
    dbm.create_tables()
    engine = HybridDetectionEngine(mode="rules_only")

    with dbm.SessionLocal() as db:
        # Event 1: brute force on Linux host from 192.168.50.77
        for i in range(5):
            ev = TelemetryEvent(
                agent_id="linux-1",
                device_id="linux-1",
                source_type=AgentType.ENDPOINT_LINUX,
                event_type="auth_login_failed",
                source_ip="192.168.50.77",
                username="root",
            )
            db.add(
                EventRow(
                    event_id=ev.event_id,
                    agent_id=ev.agent_id,
                    device_id=ev.device_id,
                    source_type=ev.source_type.value,
                    event_type=ev.event_type,
                    event_timestamp=datetime.now(timezone.utc),
                    payload_json="{}",
                    payload_hash="h",
                    signature="s",
                    verification_status="verified",
                )
            )
            for f in engine.evaluate(ev):
                al = AlertRow(
                    alert_id=f"al-bf-{i}",
                    event_id=ev.event_id,
                    device_id=ev.device_id,
                    agent_id=ev.agent_id,
                    title=f.title,
                    description=f.description,
                    explanation=f.explanation,
                    severity=f.severity.value,
                    detection_layer=f.detection_layer,
                    rule_or_model=f.rule_or_model,
                    source_ip=f.source_ip,
                )
                db.add(al)
                engine.correlator.correlate_alert(db, al)

        # Event 2: port scan from SAME 192.168.50.77 reported by network collector
        scan_ev = TelemetryEvent(
            agent_id="net-1",
            device_id="net-1",
            source_type=AgentType.NETWORK_COLLECTOR,
            event_type="net_port_scan",
            source_ip="192.168.50.77",
            payload={"source_ip": "192.168.50.77", "unique_dst_ports": 40},
        )
        db.add(
            EventRow(
                event_id=scan_ev.event_id,
                agent_id=scan_ev.agent_id,
                device_id=scan_ev.device_id,
                source_type=scan_ev.source_type.value,
                event_type=scan_ev.event_type,
                event_timestamp=datetime.now(timezone.utc),
                payload_json="{}",
                payload_hash="h2",
                signature="s2",
                verification_status="verified",
            )
        )
        for f in engine.evaluate(scan_ev):
            al = AlertRow(
                alert_id="al-scan",
                event_id=scan_ev.event_id,
                device_id=scan_ev.device_id,
                agent_id=scan_ev.agent_id,
                title=f.title,
                description=f.description,
                explanation=f.explanation,
                severity=f.severity.value,
                detection_layer=f.detection_layer,
                rule_or_model=f.rule_or_model,
                source_ip=f.source_ip,
            )
            db.add(al)
            engine.correlator.correlate_alert(db, al)
        db.commit()

        incidents = db.query(IncidentRow).all()
        assert len(incidents) == 1
        assert "linux-1" in incidents[0].affected_devices_json
        assert "net-1" in incidents[0].affected_devices_json

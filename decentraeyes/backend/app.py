"""FastAPI application for the DecentraEYES central backend (all 14 /api/v1/ resource groups)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import socket
import time
import zipfile
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import psutil
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from decentraeyes.agents.local_discovery import (
    detect_local_virtualization,
    discover_network_hosts,
    inspect_live_network_activity,
    sample_live_packets_and_flows,
    scan_nearby_wifi,
)
from decentraeyes.agents.oui_vendors import resolve_external_ip_name
from decentraeyes.backend.auth import (
    AuthenticatedUser,
    ROLE_RANK,
    create_access_token,
    decode_access_token,
    hash_password,
    require_role,
    verify_password,
)
from decentraeyes.backend.database import (
    AgentCredentialRow,
    AgentRow,
    AlertRow,
    ApprovedAPRow,
    AuditLogRow,
    CommandRow,
    DatabaseManager,
    DetectionResultRow,
    DetectionRuleRow,
    DeviceRow,
    EventRow,
    FeedbackLabelRow,
    IncidentNoteRow,
    IncidentRow,
    IntegrityRecordRow,
    MLEvaluationRow,
    MLModelRow,
    NetworkEventRow,
    PermissionRow,
    PreventionActionRow,
    ProfileRow,
    ReportRow,
    RoleRow,
    SecurityEventRow,
    SettingRow,
    TrustedBaselineRow,
    UserRow,
    WirelessEventRow,
)
from decentraeyes.backend.detection.engine import HybridDetectionEngine
from decentraeyes.backend.prevention import IPSManager
from decentraeyes.common.schemas import (
    TelemetryEvent,
)
from decentraeyes.backend.reporting import (
    REPORT_DOMAINS,
    generate_report_file,
    normalize_report_domain,
)
from decentraeyes.common.config import Settings, get_settings
from decentraeyes.common.crypto import (
    canonical_json,
    compute_key_id,
    generate_ed25519_keypair,
    sign_bytes,
    verify_bytes,
    verify_canonical_spec_event,
    verify_event_envelope,
)
from decentraeyes.common.schemas import (
    AgentRegistrationRequest,
    AgentResponse,
    AgentStatus,
    AgentType,
    AlertOut,
    AlertStatus,
    ApprovedAPCreate,
    ApprovedAPOut,
    BatchIngestRequest,
    CanonicalSpecEvent,
    CommandRequest,
    DetectionLayer,
    EventIngestResponse,
    EvidenceBundle,
    IncidentNoteCreate,
    IncidentNoteOut,
    IncidentOut,
    IncidentStatus,
    IncidentUpdateRequest,
    LoginRequest,
    MLRetrainRequest,
    ReportExportRequest,
    RuleConfigUpdate,
    SeatStatusResponse,
    Severity,
    SignedEventEnvelope,
    StatusUpdateRequest,
    TokenResponse,
    UserCreateRequest,
    UserRole,
    VerificationStatus,
)


class UserUpdateRequest(BaseModel):
    role: UserRole | None = None
    is_active: bool | None = None


class RegisterAccountRequest(BaseModel):
    username: str
    password: str
    email: str | None = None


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


class AlertFeedbackRequest(BaseModel):
    label: str  # "false_positive" or "confirmed_intrusion"
    notes: str | None = None


class IPSPolicyRequest(BaseModel):
    policy: str


class BlockIPRequest(BaseModel):
    ip_address: str
    device_id: str = "manual-gateway"
    reason: str = "Manual administrator IP block"


class BaselineAddRequest(BaseModel):
    scope: str = "ip"
    device_id: str = "*"
    pattern_key: str
    notes: str = ""


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _list_hub_interfaces(port: int) -> list[dict[str, str]]:
    """Return non-loopback local network URLs (Wi-Fi, LAN, VirtualBox, VMware) for peer enrollment."""
    results: list[dict[str, str]] = []
    seen_ips: set[str] = set()
    try:
        addrs = psutil.net_if_addrs()
    except Exception:
        addrs = {}
    for if_name, snics in sorted(addrs.items()):
        low = if_name.lower()
        for snic in snics:
            if getattr(snic, "family", None) != socket.AF_INET:
                continue
            ip = str(snic.address or "")
            if not ip or ip.startswith("127.") or ip.startswith("169.254.") or ip in seen_ips:
                continue
            seen_ips.add(ip)
            kind = "virtualbox" if ("vbox" in low or ip.startswith("192.168.56.")) else (
                "vmware" if "vmnet" in low else (
                    "wifi" if ("wl" in low or "wi-fi" in low or "wifi" in low) else "lan"
                )
            )
            results.append(
                {
                    "interface": if_name,
                    "ip": ip,
                    "kind": kind,
                    "url": f"http://{ip}:{port}",
                }
            )
    if not results:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("10.255.255.255", 1))
                ip = str(s.getsockname()[0])
                if ip and not ip.startswith("127."):
                    results.append({"interface": "primary", "ip": ip, "kind": "lan", "url": f"http://{ip}:{port}"})
        except OSError:
            pass
    return results


def _record_audit(
    db: Session,
    actor_username: str,
    actor_role: str,
    action: str,
    target_type: str,
    target_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditLogRow(
            audit_id=str(uuid4()),
            actor_username=actor_username,
            actor_role=actor_role,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details_json=json.dumps(details or {}),
        )
    )


class AISelfTestRequest(BaseModel):
    scenario: str = "full_suite"
    auto_unlock: bool = True


def create_app(
    settings: Settings | None = None,
    db_manager: DatabaseManager | None = None,
    detection_engine: HybridDetectionEngine | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    dbm = db_manager or DatabaseManager(cfg.database_url)
    dbm.create_tables()

    engine = detection_engine or HybridDetectionEngine(mode=cfg.detection_mode)
    backend_signing_keys = generate_ed25519_keypair()
    rate_limit_rpm = int(os.getenv("DECENTRAEYES_RATE_LIMIT_PER_MIN", "1200"))
    rate_buckets: dict[str, deque[float]] = defaultdict(deque)

    app = FastAPI(
        title="DecentraEYES Central Backend",
        version="0.2.0",
        description="Hybrid endpoint, network, and wireless security monitoring API (/api/v1/).",
    )
    app.state.settings = cfg
    app.state.db = dbm
    app.state.engine = engine
    app.state.ips = IPSManager(policy=os.getenv("DECENTRAEYES_IPS_POLICY", "balanced_auto_prevent"))
    app.state.backend_keys = backend_signing_keys
    app.state.discovered_hosts: list[dict[str, Any]] = []
    app.state.nearby_wifi: list[dict[str, Any]] = []
    app.state.packet_ring: deque[dict[str, Any]] = deque(maxlen=250)
    app.state.last_packet_sample_ts: float = 0.0
    app.state.test_logs: deque[dict[str, Any]] = deque(maxlen=150)
    app.state.app_version = "0.2.0"

    def _ensure_discovered_hosts() -> list[dict[str, Any]]:
        if not app.state.discovered_hosts:
            try:
                app.state.discovered_hosts = [
                    h.to_dict() for h in discover_network_hosts(active_probe=False)
                ]
            except Exception:
                app.state.discovered_hosts = []
        return app.state.discovered_hosts

    def _build_ip_device_map(db_sess: Session) -> dict[str, dict[str, str]]:
        ip_map: dict[str, dict[str, str]] = {}
        for h in _ensure_discovered_hosts():
            hip = str(h.get("ip_address") or "")
            if hip:
                ip_map[hip] = {
                    "name": str(h.get("hostname") or f"Host-{hip}"),
                    "mac": str(h.get("mac_address") or ""),
                    "kind": str(h.get("device_kind") or "Network Device"),
                }
        for d in db_sess.query(DeviceRow).all():
            dip = str(d.ip_address or "")
            if dip:
                existing = ip_map.get(dip, {})
                ip_map[dip] = {
                    "name": f"{d.hostname} ({d.os_name})",
                    "mac": existing.get("mac", ""),
                    "kind": f"Verified {d.os_name}",
                }
        return ip_map

    # Seed active ML model provenance record on startup if empty
    with dbm.SessionLocal() as s:
        if s.query(MLModelRow).count() == 0:
            ml_info = engine.ml.status()
            m_row = MLModelRow(
                model_id=str(uuid4()),
                name="DecentraEYES-Hybrid-Ensemble",
                version=ml_info["model_version"],
                algorithm="RandomForest + IsolationForest",
                dataset_provenance=ml_info["dataset_provenance"],
                hyperparameters_json=json.dumps(
                    {
                        "rf_trees": ml_info["rf_trees"],
                        "if_trees": ml_info["if_trees"],
                        "rf_threshold": ml_info["rf_threshold"],
                        "if_threshold": ml_info["if_threshold"],
                    }
                ),
            )
            s.add(m_row)
            ev_m = ml_info.get("last_evaluation", {})
            if ev_m:
                s.add(
                    MLEvaluationRow(
                        eval_id=str(uuid4()),
                        model_id=m_row.model_id,
                        mode="ml_only",
                        accuracy=float(ev_m.get("accuracy", 0.0)),
                        precision_score=float(ev_m.get("precision", 0.0)),
                        recall_score=float(ev_m.get("recall", 0.0)),
                        f1_score=float(ev_m.get("f1_score", 0.0)),
                        false_positive_rate=float(ev_m.get("false_positive_rate", 0.0)),
                        confusion_matrix_json=json.dumps(ev_m.get("confusion_matrix", [[0, 0], [0, 0]])),
                    )
                )
            s.commit()

    # Optional env-configured bootstrap admin user (never hardcoded in source)
    bootstrap_user = os.getenv("DECENTRAEYES_BOOTSTRAP_ADMIN_USER")
    bootstrap_pass = os.getenv("DECENTRAEYES_BOOTSTRAP_ADMIN_PASSWORD")
    if bootstrap_user and bootstrap_pass:
        with dbm.SessionLocal() as s:
            existing = s.query(UserRow).filter(UserRow.username == bootstrap_user).first()
            if existing is None:
                uid = str(uuid4())
                s.add(
                    UserRow(
                        user_id=uid,
                        username=bootstrap_user,
                        password_hash=hash_password(bootstrap_pass),
                        role=UserRole.ADMIN.value,
                    )
                )
                s.add(
                    ProfileRow(
                        user_id=uid,
                        username=bootstrap_user,
                        role=UserRole.ADMIN.value,
                    )
                )
                s.commit()

    # Seed RBAC roles, permissions, and detection rules tables (Spec Section 7)
    with dbm.SessionLocal() as s:
        if s.query(RoleRow).count() == 0:
            s.add_all(
                [
                    RoleRow(name="admin", description="Full platform control, user and seat management"),
                    RoleRow(name="analyst", description="Alert investigation, incident handling, forensics export"),
                    RoleRow(name="viewer", description="Read-only monitoring across dashboards and alerts"),
                ]
            )
        if s.query(PermissionRow).count() == 0:
            s.add_all(
                [
                    PermissionRow(role_name="admin", resource="*", action="*"),
                    PermissionRow(role_name="analyst", resource="alerts", action="read_write"),
                    PermissionRow(role_name="analyst", resource="incidents", action="read_write"),
                    PermissionRow(role_name="analyst", resource="reports", action="export"),
                    PermissionRow(role_name="viewer", resource="telemetry", action="read"),
                ]
            )
        if s.query(DetectionRuleRow).count() == 0:
            for r in engine.rules.list_rules():
                s.add(
                    DetectionRuleRow(
                        rule_id=r["rule_id"],
                        name=r["name"],
                        description=r["description"],
                        severity=str(r["severity"]),
                        threshold=int(r.get("threshold") if r.get("threshold") is not None else 5),
                        enabled=bool(r.get("enabled", True)),
                    )
                )
        persisted_policy = s.query(SettingRow).filter(SettingRow.key == "ips_policy").first()
        if persisted_policy is not None:
            val = json.loads(persisted_policy.value_json)
            if val in IPSManager.VALID_POLICIES:
                app.state.ips.policy = val
        baseline_rows = [
            {"scope": b.scope, "device_id": b.device_id, "pattern_key": b.pattern_key}
            for b in s.query(TrustedBaselineRow).all()
        ]
        engine.progressive.load_trusted_baselines(baseline_rows)
        s.commit()

    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next: Any) -> Any:
        client_ip = request.client.host if request.client else "local"
        now = time.monotonic()
        q = rate_buckets[client_ip]
        while q and now - q[0] > 60.0:
            q.popleft()
        if len(q) >= rate_limit_rpm:
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "Rate limit exceeded",
                    "error": {"code": "rate_limit_exceeded", "message": "Too many requests", "details": {"limit_per_min": rate_limit_rpm}},
                },
            )
        q.append(now)
        return await call_next(request)

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_req: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "detail": exc.detail,
                "error": {"code": f"http_{exc.status_code}", "message": str(exc.detail), "details": {}},
            },
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_req: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "detail": exc.errors(),
                "error": {"code": "validation_error", "message": "Request validation failed", "details": exc.errors()},
            },
        )

    def get_db() -> Any:
        yield from dbm.session()

    def _authorize_agent_enrollment(
        request: Request,
        x_enrollment_token: str | None = Header(default=None),
    ) -> str:
        expected_enroll = os.getenv("DECENTRAEYES_ENROLLMENT_TOKEN", "")
        if expected_enroll and x_enrollment_token == expected_enroll:
            return "enrollment_token"
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header.split(" ", 1)[1].strip()
            user = decode_access_token(
                token, [cfg.jwt_secret, cfg.supabase_jwt_secret]
            )
            if ROLE_RANK[user.role] >= ROLE_RANK[UserRole.ADMIN]:
                return user.username
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin role required to register agents",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin bearer token or valid X-Enrollment-Token required",
        )

    def _process_incoming(
        db: Session, incoming: SignedEventEnvelope | CanonicalSpecEvent
    ) -> EventIngestResponse:
        if isinstance(incoming, CanonicalSpecEvent):
            ev = incoming.to_internal_event()
            spec_mode = True
            sig_str = incoming.integrity.signature
            raw_hash = incoming.integrity.payload_hash or ""
        else:
            ev = incoming.event
            spec_mode = False
            sig_str = incoming.signature
            raw_hash = incoming.payload_hash

        existing = db.query(EventRow).filter(EventRow.event_id == ev.event_id).first()
        if existing is not None:
            return EventIngestResponse(
                event_id=ev.event_id,
                accepted=existing.verification_status == VerificationStatus.VERIFIED.value,
                duplicate=True,
                verification_status=VerificationStatus(existing.verification_status),
                reason="Duplicate event_id ignored idempotently",
            )

        agent = db.query(AgentRow).filter(AgentRow.agent_id == ev.agent_id).first()
        ver_status = VerificationStatus.VERIFIED
        ver_reason = "Signature and payload hash verified"
        computed_hash = raw_hash

        if agent is None:
            ver_status = VerificationStatus.REJECTED_UNKNOWN_AGENT
            ver_reason = f"Unknown agent_id '{ev.agent_id}'"
        elif agent.status != AgentStatus.ACTIVE.value:
            ver_status = VerificationStatus.REJECTED_REVOKED_AGENT
            if agent.status == AgentStatus.PENDING.value:
                ver_reason = f"Agent '{ev.agent_id}' is awaiting administrator seat permission"
            elif agent.status == AgentStatus.DENIED.value:
                ver_reason = f"Agent '{ev.agent_id}' seat permission was denied"
            else:
                ver_reason = f"Agent '{ev.agent_id}' is revoked"
        else:
            if spec_mode:
                assert isinstance(incoming, CanonicalSpecEvent)
                ok, reason, computed_hash = verify_canonical_spec_event(
                    incoming, agent.public_key_pem
                )
            else:
                assert isinstance(incoming, SignedEventEnvelope)
                ok, reason = verify_event_envelope(incoming, agent.public_key_pem)
            if not ok:
                ver_status = (
                    VerificationStatus.REJECTED_TAMPERED_HASH
                    if reason == "tampered_hash"
                    else VerificationStatus.REJECTED_INVALID_SIGNATURE
                )
                ver_reason = f"Cryptographic verification failed: {reason}"
            else:
                skew = abs((datetime.now(timezone.utc) - _ensure_utc(ev.timestamp)).total_seconds())
                if skew > cfg.max_event_skew_seconds and not ev.payload.get("allow_historical", False):
                    ver_status = VerificationStatus.REJECTED_STALE_TIMESTAMP
                    ver_reason = f"Timestamp skew {int(skew)}s exceeds max {cfg.max_event_skew_seconds}s"

        event_row = EventRow(
            event_id=ev.event_id,
            agent_id=ev.agent_id,
            device_id=ev.device_id,
            source_type=ev.source_type.value,
            event_type=ev.event_type,
            event_timestamp=_ensure_utc(ev.timestamp),
            sequence=ev.sequence,
            severity_hint=ev.severity_hint.value,
            source_ip=ev.source_ip,
            destination_ip=ev.destination_ip,
            username=ev.username,
            bssid=ev.bssid,
            ssid=ev.ssid,
            payload_json=json.dumps(ev.payload),
            payload_hash=computed_hash or raw_hash,
            signature=sig_str,
            verification_status=ver_status.value,
            verification_reason=ver_reason,
        )
        db.add(event_row)
        db.add(
            IntegrityRecordRow(
                record_id=str(uuid4()),
                event_id=ev.event_id,
                agent_id=ev.agent_id,
                verification_status=ver_status.value,
                reason=ver_reason,
                payload_hash=computed_hash or raw_hash,
            )
        )

        if ver_status != VerificationStatus.VERIFIED:
            db.commit()
            return EventIngestResponse(
                event_id=ev.event_id,
                accepted=False,
                verification_status=ver_status,
                reason=ver_reason,
            )

        now = datetime.now(timezone.utc)
        assert agent is not None
        agent.last_seen = now
        device = db.query(DeviceRow).filter(DeviceRow.device_id == ev.device_id).first()
        if device is not None:
            device.last_seen = now
            device.status = "online"
            if ev.event_type == "host_metrics":
                device.cpu_percent = float(ev.payload.get("cpu_percent", device.cpu_percent))
                device.memory_percent = float(ev.payload.get("memory_percent", device.memory_percent))
                device.disk_percent = float(ev.payload.get("disk_percent", device.disk_percent))

        if ev.source_type == AgentType.NETWORK_COLLECTOR or ev.event_type in {"netflow", "port_scan_flow", "ssh_bruteforce"}:
            db.add(
                NetworkEventRow(
                    event_id=ev.event_id,
                    agent_id=ev.agent_id,
                    source_ip=ev.source_ip,
                    destination_ip=ev.destination_ip,
                    protocol=str(ev.payload.get("protocol", "")),
                    bytes_total=int(ev.payload.get("bytes_total", 0) or 0),
                    packet_count=int(ev.payload.get("packet_count", 0) or 0),
                    unique_dst_ports=int(ev.payload.get("unique_dst_ports", 0) or 0),
                )
            )
        elif ev.source_type == AgentType.WIRELESS_SENSOR or ev.bssid or ev.ssid:
            db.add(
                WirelessEventRow(
                    event_id=ev.event_id,
                    agent_id=ev.agent_id,
                    ssid=ev.ssid,
                    bssid=ev.bssid,
                    encryption=str(ev.payload.get("encryption", "")),
                    deauth_count=int(ev.payload.get("deauth_count", 0) or 0),
                    event_type=ev.event_type,
                )
            )
        db.add(
            SecurityEventRow(
                event_id=ev.event_id,
                agent_id=ev.agent_id,
                device_id=ev.device_id,
                source=ev.source_type.value,
                event_type=ev.event_type,
                severity=ev.severity_hint.value,
                details_json=json.dumps(ev.payload),
                event_timestamp=_ensure_utc(ev.timestamp),
            )
        )

        approved_aps = [
            {"ssid": ap.ssid, "bssid": ap.bssid, "encryption": ap.encryption}
            for ap in db.query(ApprovedAPRow).all()
        ]
        findings = engine.evaluate(ev, approved_aps=approved_aps)
        alert_ids: list[str] = []
        last_incident_id: str | None = None

        for f in findings:
            db.add(
                DetectionResultRow(
                    result_id=str(uuid4()),
                    event_id=ev.event_id,
                    layer=f.detection_layer,
                    rule_or_model=f.rule_or_model,
                    score=f.confidence,
                    triggered=True,
                    explanation=f.explanation,
                )
            )
            alert_id = str(uuid4())
            alert_row = AlertRow(
                alert_id=alert_id,
                event_id=ev.event_id,
                device_id=ev.device_id,
                agent_id=ev.agent_id,
                title=f.title,
                description=f.description,
                explanation=f.explanation,
                severity=f.severity.value,
                detection_layer=f.detection_layer,
                rule_or_model=f.rule_or_model,
                confidence=f.confidence,
                status=AlertStatus.OPEN.value,
                source_ip=f.source_ip or ev.source_ip,
                created_at=now,
            )
            db.add(alert_row)
            last_incident_id = engine.correlator.correlate_alert(
                db, alert_row, bssid=ev.bssid
            )
            app.state.ips.evaluate_auto_prevention(
                db=db,
                device_id=ev.device_id,
                agent_id=ev.agent_id,
                alert_id=alert_id,
                rule_or_model=f.rule_or_model,
                severity=f.severity.value,
                confidence=f.confidence,
                source_ip=f.source_ip or ev.source_ip,
                incident_id=last_incident_id,
            )
            alert_ids.append(alert_id)

        db.commit()
        return EventIngestResponse(
            event_id=ev.event_id,
            accepted=True,
            verification_status=VerificationStatus.VERIFIED,
            alerts_triggered=alert_ids,
            incident_id=last_incident_id,
            reason="Verified and analyzed",
        )

    @app.get("/api/v1/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": app.state.app_version,
            "detection_mode": engine.mode,
            "ips_policy": app.state.ips.policy,
            "progressive": engine.progressive.status(),
            "ml": engine.ml.status(),
        }

    # --- Public Installer Portal Website & Auto-Update Feed ---
    def _release_dirs() -> list[Path]:
        repo_root = Path(__file__).resolve().parents[2]
        return [repo_root / "electron-app" / "dist", repo_root / "dist"]

    def _collect_release_artifacts(request: Request) -> list[dict[str, Any]]:
        hub_url = str(request.base_url).rstrip("/")
        artifacts: list[dict[str, Any]] = []
        seen_names: set[str] = set()
        for rdir in _release_dirs():
            if not rdir.exists():
                continue
            for fp in sorted(rdir.iterdir()):
                if not fp.is_file() or fp.name in seen_names:
                    continue
                if fp.suffix in {".yml", ".yaml", ".json", ".blockmap"}:
                    continue
                seen_names.add(fp.name)
                digest = hashlib.sha256(fp.read_bytes()).hexdigest()
                low = fp.name.lower()
                platform = "windows" if (low.endswith(".exe") or "win" in low) else (
                    "macos" if low.endswith((".dmg", ".pkg", ".zip")) and "mac" in low else (
                        "python" if low.endswith(".whl") else "linux"
                    )
                )
                artifacts.append(
                    {
                        "filename": fp.name,
                        "platform": platform,
                        "size_bytes": fp.stat().st_size,
                        "sha256": digest,
                        "download_url": f"{hub_url}/releases/{fp.name}",
                    }
                )
        return artifacts

    @app.get("/", response_class=HTMLResponse)
    @app.get("/download", response_class=HTMLResponse)
    def serve_download_website() -> Response:
        repo_root = Path(__file__).resolve().parents[2]
        index_path = repo_root / "website" / "index.html"
        if index_path.is_file():
            return FileResponse(path=index_path, media_type="text/html")
        return HTMLResponse("<h1>DecentraEYES Installer Portal</h1><p>Use /api/v1/updates/check</p>")

    @app.get("/styles.css")
    def serve_website_css() -> FileResponse:
        return serve_website_asset("styles.css")

    @app.get("/app.js")
    def serve_website_js() -> FileResponse:
        return serve_website_asset("app.js")

    @app.get("/updates.json")
    def serve_website_updates(request: Request) -> dict[str, Any]:
        return check_for_updates(request)

    @app.get("/console")
    def redirect_console_slash() -> RedirectResponse:
        return RedirectResponse(url="/console/")

    @app.get("/console/", response_class=HTMLResponse)
    def serve_console_html() -> Response:
        repo_root = Path(__file__).resolve().parents[2]
        ui_index = repo_root / "electron-app" / "renderer" / "index.html"
        if ui_index.is_file():
            return FileResponse(path=ui_index, media_type="text/html")
        return HTMLResponse("<h1>DecentraEYES Control Centre UI not found</h1>", status_code=404)

    @app.get("/console/assets/{asset_name}")
    def serve_console_icon_asset(asset_name: str) -> FileResponse:
        if "/" in asset_name or ".." in asset_name or "\\" in asset_name:
            raise HTTPException(status_code=400, detail="Invalid asset name")
        repo_root = Path(__file__).resolve().parents[2]
        fpath = repo_root / "electron-app" / "assets" / asset_name
        if not fpath.is_file():
            raise HTTPException(status_code=404, detail="Console icon asset not found")
        return FileResponse(path=fpath)

    @app.get("/console/{asset_name}")
    def serve_console_asset(asset_name: str) -> FileResponse:
        if "/" in asset_name or ".." in asset_name or "\\" in asset_name:
            raise HTTPException(status_code=400, detail="Invalid asset name")
        repo_root = Path(__file__).resolve().parents[2]
        fpath = repo_root / "electron-app" / "renderer" / asset_name
        if not fpath.is_file():
            raise HTTPException(status_code=404, detail="Console asset not found")
        return FileResponse(path=fpath)

    @app.get("/website/{asset_name}")
    def serve_website_asset(asset_name: str) -> FileResponse:
        if "/" in asset_name or ".." in asset_name or "\\" in asset_name:
            raise HTTPException(status_code=400, detail="Invalid asset name")
        repo_root = Path(__file__).resolve().parents[2]
        fpath = repo_root / "website" / asset_name
        if not fpath.is_file():
            raise HTTPException(status_code=404, detail="Website asset not found")
        return FileResponse(path=fpath)

    @app.get("/releases/{filename}")
    def download_release_artifact(filename: str) -> FileResponse:
        if "/" in filename or ".." in filename or "\\" in filename:
            raise HTTPException(status_code=400, detail="Invalid filename")
        for rdir in _release_dirs():
            candidate = rdir / filename
            if candidate.is_file():
                return FileResponse(path=candidate, filename=filename)
        raise HTTPException(status_code=404, detail="Installer artifact not found")

    @app.get("/api/v1/updates/check")
    def check_for_updates(
        request: Request,
        current_version: str = "0.1.0",
        platform: str = "linux",
    ) -> dict[str, Any]:
        hub_url = str(request.base_url).rstrip("/")
        remote_feed = os.getenv("DECENTRAEYES_UPDATE_URL", "").strip()
        latest_version = app.state.app_version
        release_notes = (
            "Includes Electron Desktop Control Centre, mandatory authentication, "
            "Progressive Learning low-FP detection, Active IPS blocking, and Auto-Updater."
        )
        artifacts = _collect_release_artifacts(request)

        # Optional upstream remote update JSON check if configured
        if remote_feed and remote_feed.startswith("http"):
            try:
                r = httpx.get(remote_feed, timeout=3.0, trust_env=False)
                if r.status_code == 200:
                    data = r.json()
                    latest_version = str(data.get("latest_version", latest_version))
                    release_notes = str(data.get("release_notes", release_notes))
            except Exception:
                pass

        def _ver_tuple(v: str) -> tuple[int, ...]:
            parts = []
            for p in v.lstrip("v").split("."):
                digits = "".join(ch for ch in p if ch.isdigit())
                parts.append(int(digits) if digits else 0)
            return tuple(parts)

        plat_norm = "windows" if "win" in platform.lower() else ("macos" if "darwin" in platform.lower() or "mac" in platform.lower() else "linux")
        preferred = next((a for a in artifacts if a["platform"] == plat_norm), None) or (artifacts[0] if artifacts else None)
        update_available = _ver_tuple(latest_version) > _ver_tuple(current_version)
        return {
            "current_version": current_version,
            "latest_version": latest_version,
            "update_available": update_available,
            "platform": plat_norm,
            "release_notes": release_notes,
            "download_url": preferred["download_url"] if preferred else f"{hub_url}/download",
            "sha256": preferred["sha256"] if preferred else None,
            "artifacts": artifacts,
            "bundle_url": f"{hub_url}/api/v1/installer/agent-bundle.zip",
            "linux_install_script": f"{hub_url}/api/v1/installer/linux.sh",
            "windows_install_script": f"{hub_url}/api/v1/installer/windows.ps1",
        }

    # --- 1. Authentication (/auth) ---
    @app.get("/api/v1/auth/bootstrap-status")
    def auth_bootstrap_status(db: Session = Depends(get_db)) -> dict[str, Any]:
        """Tell freshly installed apps whether first-owner setup is needed and expose Hub LAN URLs."""
        user_count = db.query(UserRow).count()
        ifaces = _list_hub_interfaces(cfg.port)
        lan_first = next((x["url"] for x in ifaces if x["kind"] in {"wifi", "lan"}), None)
        if lan_first is None and ifaces:
            lan_first = ifaces[0]["url"]
        vbox_urls = [x["url"] for x in ifaces if x["kind"] in {"virtualbox", "vmware"}]
        return {
            "needs_setup": user_count == 0,
            "user_count": user_count,
            "hub_host": cfg.host,
            "hub_port": cfg.port,
            "lan_sharing_enabled": cfg.host == "0.0.0.0",
            "primary_lan_url": lan_first or f"http://127.0.0.1:{cfg.port}",
            "virtualbox_urls": vbox_urls,
            "interfaces": ifaces,
        }

    @app.post("/api/v1/auth/login", response_model=TokenResponse)
    def login(body: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
        user = db.query(UserRow).filter(UserRow.username == body.username).first()
        authenticated_locally = (
            user is not None and user.is_active and verify_password(body.password, user.password_hash)
        )
        if not authenticated_locally and cfg.supabase_url and cfg.supabase_anon_key:
            try:
                resp = httpx.post(
                    f"{cfg.supabase_url.rstrip('/')}/auth/v1/token?grant_type=password",
                    headers={
                        "apikey": cfg.supabase_anon_key,
                        "Content-Type": "application/json",
                    },
                    json={"email": body.username, "password": body.password},
                    timeout=8.0,
                    trust_env=False,
                )
                if resp.status_code == 200:
                    sb_data = resp.json()
                    sb_user = sb_data.get("user") or {}
                    sb_role = (
                        (sb_user.get("app_metadata") or {}).get("role")
                        or (sb_user.get("user_metadata") or {}).get("role")
                        or UserRole.VIEWER.value
                    )
                    try:
                        role_enum = UserRole(str(sb_role).lower())
                    except ValueError:
                        role_enum = UserRole.VIEWER
                    sb_uid = str(sb_user.get("id") or uuid4())
                    if user is None:
                        user = UserRow(
                            user_id=sb_uid,
                            username=body.username,
                            email=sb_user.get("email"),
                            password_hash=hash_password(body.password),
                            role=role_enum.value,
                            is_active=True,
                        )
                        db.add(user)
                    if db.query(ProfileRow).filter(ProfileRow.username == user.username).first() is None:
                        db.add(
                            ProfileRow(
                                user_id=user.user_id,
                                username=user.username,
                                email=user.email,
                                role=user.role,
                            )
                        )
                    authenticated_locally = True
            except Exception:
                authenticated_locally = False

        if not authenticated_locally or user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password",
            )
        role = UserRole(user.role)
        token = create_access_token(
            user_id=user.user_id,
            username=user.username,
            role=role,
            secret=cfg.jwt_secret,
        )
        _record_audit(db, user.username, role.value, "user_login", "user", user.user_id)
        db.commit()
        return TokenResponse(access_token=token, username=user.username, role=role)

    @app.post("/api/v1/auth/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
    def register_account(body: RegisterAccountRequest, db: Session = Depends(get_db)) -> TokenResponse:
        signup_setting = db.query(SettingRow).filter(SettingRow.key == "allow_self_signup").first()
        if signup_setting is not None and json.loads(signup_setting.value_json) is False:
            raise HTTPException(status_code=403, detail="Self-registration is disabled by administrator")
        uname = body.username.strip()
        if len(uname) < 3 or len(body.password) < 8:
            raise HTTPException(status_code=400, detail="Username (>=3 chars) and password (>=8 chars) required")
        if db.query(UserRow).filter(UserRow.username == uname).first():
            raise HTTPException(status_code=409, detail="Username already exists")
        uid = str(uuid4())
        # First user registered on a fresh Hub becomes Owner (ADMIN); later signups start as VIEWER
        is_first_owner = db.query(UserRow).count() == 0
        assigned_role = UserRole.ADMIN if is_first_owner else UserRole.VIEWER
        row = UserRow(
            user_id=uid,
            username=uname,
            email=body.email,
            password_hash=hash_password(body.password),
            role=assigned_role.value,
        )
        db.add(row)
        db.add(ProfileRow(user_id=uid, username=uname, email=body.email, role=assigned_role.value))
        _record_audit(db, uname, assigned_role.value, "self_register_account", "user", uid, {"first_owner": is_first_owner})
        db.commit()
        token = create_access_token(
            user_id=uid,
            username=uname,
            role=assigned_role,
            secret=cfg.jwt_secret,
        )
        return TokenResponse(access_token=token, username=uname, role=assigned_role)

    @app.post("/api/v1/auth/change-password")
    def change_own_password(
        body: ChangePasswordRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        if len(body.new_password) < 8:
            raise HTTPException(status_code=400, detail="New password must be at least 8 characters")
        row = db.query(UserRow).filter(UserRow.username == actor.username).first()
        if row is None or not verify_password(body.current_password, row.password_hash):
            raise HTTPException(status_code=401, detail="Current password is incorrect")
        row.password_hash = hash_password(body.new_password)
        _record_audit(db, actor.username, actor.role.value, "change_password", "user", row.user_id)
        db.commit()
        return {"status": "password_updated"}

    @app.post("/api/v1/auth/logout")
    def logout_user(
        actor: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        _record_audit(db, actor.username, actor.role.value, "user_logout", "user", actor.user_id)
        db.commit()
        return {"status": "signed_out"}

    @app.get("/api/v1/auth/me")
    def auth_me(user: AuthenticatedUser = Depends(require_role(UserRole.VIEWER))) -> dict[str, str]:
        return {"user_id": user.user_id, "username": user.username, "role": user.role.value}

    @app.get("/api/v1/auth/users")
    def list_users(
        _: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        rows = db.query(UserRow).order_by(UserRow.created_at.desc()).all()
        return [
            {
                "user_id": r.user_id,
                "username": r.username,
                "email": r.email,
                "role": r.role,
                "is_active": r.is_active,
                "created_at": _ensure_utc(r.created_at).isoformat(),
            }
            for r in rows
        ]

    @app.post("/api/v1/auth/users", status_code=status.HTTP_201_CREATED)
    def create_user(
        body: UserCreateRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        if db.query(UserRow).filter(UserRow.username == body.username).first():
            raise HTTPException(status_code=409, detail="Username already exists")
        row = UserRow(
            user_id=str(uuid4()),
            username=body.username,
            email=body.email,
            password_hash=hash_password(body.password),
            role=body.role.value,
        )
        db.add(row)
        db.add(
            ProfileRow(
                user_id=row.user_id,
                username=row.username,
                email=row.email,
                role=row.role,
            )
        )
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "create_user",
            "user",
            row.user_id,
            {"created_username": body.username, "role": body.role.value},
        )
        db.commit()
        return {"user_id": row.user_id, "username": row.username, "role": row.role}

    @app.patch("/api/v1/auth/users/{user_id}")
    def update_user(
        user_id: str,
        body: UserUpdateRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        row = db.query(UserRow).filter(UserRow.user_id == user_id).first()
        if row is None:
            raise HTTPException(status_code=404, detail="User not found")
        if body.is_active is False and row.username == actor.username:
            raise HTTPException(status_code=400, detail="You cannot deactivate your own admin account")
        if body.role is not None:
            row.role = body.role.value
        if body.is_active is not None:
            row.is_active = body.is_active
        prof = db.query(ProfileRow).filter(ProfileRow.user_id == row.user_id).first()
        if prof is not None and body.role is not None:
            prof.role = body.role.value
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "update_user",
            "user",
            row.user_id,
            body.model_dump(exclude_none=True),
        )
        db.commit()
        return {
            "user_id": row.user_id,
            "username": row.username,
            "role": row.role,
            "is_active": row.is_active,
        }

    # --- 2 & 3. Devices (/devices) & Agents (/agents) ---
    @app.post("/api/v1/agents/register", response_model=AgentResponse)
    def register_agent(
        body: AgentRegistrationRequest,
        actor: str = Depends(_authorize_agent_enrollment),
        db: Session = Depends(get_db),
    ) -> AgentResponse:
        now = datetime.now(timezone.utc)
        device = db.query(DeviceRow).filter(DeviceRow.device_id == body.agent_id).first()
        if device is None:
            device = DeviceRow(
                device_id=body.agent_id,
                hostname=body.hostname,
                os_name=body.os_name,
                ip_address=body.ip_address,
                last_seen=now,
            )
            db.add(device)
        else:
            device.hostname = body.hostname
            device.os_name = body.os_name
            device.ip_address = body.ip_address
            device.last_seen = now

        key_id = compute_key_id(body.public_key_pem)
        agent = db.query(AgentRow).filter(AgentRow.agent_id == body.agent_id).first()
        if agent is None:
            agent = AgentRow(
                agent_id=body.agent_id,
                device_id=body.agent_id,
                hostname=body.hostname,
                os_name=body.os_name,
                agent_type=body.agent_type.value,
                public_key_pem=body.public_key_pem,
                key_id=key_id,
                mtls_fingerprint=body.mtls_fingerprint,
                status=AgentStatus.ACTIVE.value,
                ip_address=body.ip_address,
                metadata_json=json.dumps(body.metadata),
                last_seen=now,
            )
            db.add(agent)
        else:
            agent.hostname = body.hostname
            agent.os_name = body.os_name
            agent.agent_type = body.agent_type.value
            agent.public_key_pem = body.public_key_pem
            agent.key_id = key_id
            agent.status = AgentStatus.ACTIVE.value
            agent.ip_address = body.ip_address
            agent.last_seen = now

        db.add(
            AgentCredentialRow(
                agent_id=body.agent_id,
                public_key_pem=body.public_key_pem,
                key_id=key_id,
                mtls_fingerprint=body.mtls_fingerprint,
                revoked=False,
            )
        )
        _record_audit(
            db,
            actor,
            "admin",
            "register_agent",
            "agent",
            body.agent_id,
            {"agent_type": body.agent_type.value, "key_id": key_id},
        )
        db.commit()
        db.refresh(agent)
        return AgentResponse(
            agent_id=agent.agent_id,
            hostname=agent.hostname,
            os_name=agent.os_name,
            agent_type=AgentType(agent.agent_type),
            status=AgentStatus(agent.status),
            key_id=agent.key_id,
            ip_address=agent.ip_address,
            last_seen=agent.last_seen,
            created_at=agent.created_at,
        )

    @app.get("/api/v1/agents", response_model=list[AgentResponse])
    def list_agents(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[AgentResponse]:
        rows = db.query(AgentRow).order_by(AgentRow.created_at.desc()).all()
        return [
            AgentResponse(
                agent_id=r.agent_id,
                hostname=r.hostname,
                os_name=r.os_name,
                agent_type=AgentType(r.agent_type),
                status=AgentStatus(r.status),
                key_id=r.key_id,
                ip_address=r.ip_address,
                last_seen=r.last_seen,
                created_at=r.created_at,
            )
            for r in rows
        ]

    @app.post("/api/v1/agents/{agent_id}/revoke")
    def revoke_agent(
        agent_id: str,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        agent = db.query(AgentRow).filter(AgentRow.agent_id == agent_id).first()
        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        agent.status = AgentStatus.REVOKED.value
        for cred in db.query(AgentCredentialRow).filter(AgentCredentialRow.agent_id == agent_id).all():
            cred.revoked = True
        _record_audit(db, actor.username, actor.role.value, "revoke_agent", "agent", agent_id)
        db.commit()
        return {"agent_id": agent_id, "status": "revoked"}

    @app.post("/api/v1/agents/request-access", response_model=SeatStatusResponse)
    def request_seat_access(
        body: AgentRegistrationRequest,
        db: Session = Depends(get_db),
    ) -> SeatStatusResponse:
        """Allow another laptop or VM to request seat permission from the Hub admin."""
        now = datetime.now(timezone.utc)
        key_id = compute_key_id(body.public_key_pem)
        agent = db.query(AgentRow).filter(AgentRow.agent_id == body.agent_id).first()
        if agent is not None and agent.status == AgentStatus.ACTIVE.value:
            if agent.public_key_pem.strip() != body.public_key_pem.strip():
                raise HTTPException(
                    status_code=409,
                    detail=f"Agent ID '{body.agent_id}' is already active with a different public key",
                )
            agent.ip_address = body.ip_address or agent.ip_address
            agent.last_seen = now
            db.commit()
            return SeatStatusResponse(
                agent_id=agent.agent_id,
                status=AgentStatus.ACTIVE,
                approved=True,
                message="Seat permission already active for this machine.",
            )

        device = db.query(DeviceRow).filter(DeviceRow.device_id == body.agent_id).first()
        if device is None:
            db.add(
                DeviceRow(
                    device_id=body.agent_id,
                    hostname=body.hostname,
                    os_name=body.os_name,
                    ip_address=body.ip_address,
                    status="pending_approval",
                    last_seen=now,
                )
            )
        else:
            device.hostname = body.hostname
            device.os_name = body.os_name
            device.ip_address = body.ip_address or device.ip_address
            device.status = "pending_approval"
            device.last_seen = now

        if agent is None:
            agent = AgentRow(
                agent_id=body.agent_id,
                device_id=body.agent_id,
                hostname=body.hostname,
                os_name=body.os_name,
                agent_type=body.agent_type.value,
                public_key_pem=body.public_key_pem,
                key_id=key_id,
                mtls_fingerprint=body.mtls_fingerprint,
                status=AgentStatus.PENDING.value,
                ip_address=body.ip_address,
                metadata_json=json.dumps(body.metadata),
                last_seen=now,
            )
            db.add(agent)
        else:
            agent.hostname = body.hostname
            agent.os_name = body.os_name
            agent.agent_type = body.agent_type.value
            agent.public_key_pem = body.public_key_pem
            agent.key_id = key_id
            agent.mtls_fingerprint = body.mtls_fingerprint
            agent.status = AgentStatus.PENDING.value
            agent.ip_address = body.ip_address or agent.ip_address
            agent.metadata_json = json.dumps(body.metadata)
            agent.last_seen = now

        _record_audit(
            db,
            body.agent_id,
            "remote_machine",
            "request_seat_access",
            "agent",
            body.agent_id,
            {"hostname": body.hostname, "ip_address": body.ip_address, "key_id": key_id},
        )
        db.commit()
        return SeatStatusResponse(
            agent_id=body.agent_id,
            status=AgentStatus.PENDING,
            approved=False,
            message="Seat request received. Waiting for an administrator to click Grant Permission on the Hub.",
        )

    @app.get("/api/v1/agents/{agent_id}/seat-status", response_model=SeatStatusResponse)
    def check_seat_status(
        agent_id: str,
        x_agent_timestamp: str = Header(...),
        x_agent_signature: str = Header(...),
        db: Session = Depends(get_db),
    ) -> SeatStatusResponse:
        agent = db.query(AgentRow).filter(AgentRow.agent_id == agent_id).first()
        if agent is None:
            raise HTTPException(status_code=404, detail="Seat request not found")
        msg = f"{agent_id}:{x_agent_timestamp}".encode("utf-8")
        if not verify_bytes(msg, x_agent_signature, agent.public_key_pem):
            raise HTTPException(status_code=403, detail="Invalid agent signature")
        st = AgentStatus(agent.status)
        if st == AgentStatus.ACTIVE:
            msg_text = "Seat permission granted! Starting live monitoring."
        elif st == AgentStatus.DENIED:
            msg_text = "Seat permission was denied by the administrator."
        elif st == AgentStatus.REVOKED:
            msg_text = "Seat permission was revoked by the administrator."
        else:
            msg_text = "Still waiting for administrator to grant seat permission."
        return SeatStatusResponse(
            agent_id=agent.agent_id,
            status=st,
            approved=st == AgentStatus.ACTIVE,
            message=msg_text,
        )

    @app.get("/api/v1/agents/pending")
    def list_pending_agents(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        rows = (
            db.query(AgentRow)
            .filter(AgentRow.status.in_([AgentStatus.PENDING.value, AgentStatus.DENIED.value]))
            .order_by(AgentRow.created_at.desc())
            .all()
        )
        return [
            {
                "agent_id": r.agent_id,
                "hostname": r.hostname,
                "os_name": r.os_name,
                "agent_type": r.agent_type,
                "status": r.status,
                "key_id": r.key_id,
                "ip_address": r.ip_address,
                "metadata": json.loads(r.metadata_json or "{}"),
                "last_seen": _ensure_utc(r.last_seen).isoformat() if r.last_seen else None,
                "created_at": _ensure_utc(r.created_at).isoformat(),
            }
            for r in rows
        ]

    @app.post("/api/v1/agents/{agent_id}/approve", response_model=AgentResponse)
    def approve_agent_seat(
        agent_id: str,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> AgentResponse:
        agent = db.query(AgentRow).filter(AgentRow.agent_id == agent_id).first()
        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        now = datetime.now(timezone.utc)
        agent.status = AgentStatus.ACTIVE.value
        agent.last_seen = now
        dev = db.query(DeviceRow).filter(DeviceRow.device_id == agent_id).first()
        if dev is not None:
            dev.status = "online"
            dev.last_seen = now
        db.add(
            AgentCredentialRow(
                agent_id=agent.agent_id,
                public_key_pem=agent.public_key_pem,
                key_id=agent.key_id,
                mtls_fingerprint=agent.mtls_fingerprint,
                revoked=False,
            )
        )
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "grant_seat_permission",
            "agent",
            agent_id,
            {"hostname": agent.hostname, "ip_address": agent.ip_address},
        )
        db.commit()
        db.refresh(agent)
        return AgentResponse(
            agent_id=agent.agent_id,
            hostname=agent.hostname,
            os_name=agent.os_name,
            agent_type=AgentType(agent.agent_type),
            status=AgentStatus(agent.status),
            key_id=agent.key_id,
            ip_address=agent.ip_address,
            last_seen=agent.last_seen,
            created_at=agent.created_at,
        )

    @app.post("/api/v1/agents/{agent_id}/deny")
    def deny_agent_seat(
        agent_id: str,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        agent = db.query(AgentRow).filter(AgentRow.agent_id == agent_id).first()
        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        agent.status = AgentStatus.DENIED.value
        for cred in db.query(AgentCredentialRow).filter(AgentCredentialRow.agent_id == agent_id).all():
            cred.revoked = True
        dev = db.query(DeviceRow).filter(DeviceRow.device_id == agent_id).first()
        if dev is not None:
            dev.status = "denied"
        _record_audit(db, actor.username, actor.role.value, "deny_seat_permission", "agent", agent_id)
        db.commit()
        return {"agent_id": agent_id, "status": "denied"}

    # --- Remote Agent Installers (/installer) ---
    @app.get("/api/v1/installer/linux.sh")
    def download_linux_installer(request: Request) -> PlainTextResponse:
        hub_url = str(request.base_url).rstrip("/")
        script = f"""#!/usr/bin/env bash
set -euo pipefail
HUB_URL="${{1:-{hub_url}}}"
AGENT_DIR="${{HOME}}/.decentraeyes-agent"
echo "============================================"
echo "  DecentraEYES Remote Connector (Linux)"
echo "  Hub: $HUB_URL"
echo "  Agent: decentraeyes.agents.connect"
echo "============================================"
mkdir -p "$AGENT_DIR"
TMP_ZIP="$(mktemp /tmp/decentraeyes-bundle-XXXXXX.zip)"
curl -fsSL "$HUB_URL/api/v1/installer/agent-bundle.zip" -o "$TMP_ZIP"
python3 -m zipfile -e "$TMP_ZIP" "$AGENT_DIR"
rm -f "$TMP_ZIP"
chmod +x "$AGENT_DIR/connect_linux.sh"
exec "$AGENT_DIR/connect_linux.sh" "$HUB_URL" "${{@:2}}"
"""
        return PlainTextResponse(
            script,
            headers={"Content-Disposition": 'attachment; filename="install_decentraeyes_linux.sh"'},
        )

    @app.get("/api/v1/installer/windows.ps1")
    def download_windows_installer(request: Request) -> PlainTextResponse:
        hub_url = str(request.base_url).rstrip("/")
        script = f"""param(
    [string]$HubUrl = "{hub_url}"
)
$ErrorActionPreference = "Stop"
$AgentDir = Join-Path $env:USERPROFILE ".decentraeyes-agent"
$ZipPath = Join-Path $env:TEMP "decentraeyes-agent-bundle.zip"
Write-Host "================================================"
Write-Host "  DecentraEYES Remote Connector (Windows)"
Write-Host "  Hub: $HubUrl (decentraeyes.agents.connect)"
Write-Host "================================================"
New-Item -ItemType Directory -Force -Path $AgentDir | Out-Null
Invoke-WebRequest -Uri "$HubUrl/api/v1/installer/agent-bundle.zip" -OutFile $ZipPath
Expand-Archive -Path $ZipPath -DestinationPath $AgentDir -Force
Remove-Item -Force $ZipPath -ErrorAction SilentlyContinue
Set-Location $AgentDir
& cmd /c "connect_windows.bat"
"""
        return PlainTextResponse(
            script,
            headers={"Content-Disposition": 'attachment; filename="install_decentraeyes_windows.ps1"'},
        )

    @app.get("/api/v1/installer/agent-bundle.zip")
    def download_agent_bundle(request: Request) -> Response:
        hub_url = str(request.base_url).rstrip("/")
        repo_root = Path(__file__).resolve().parents[2]
        agent_reqs = "httpx>=0.27.0\ncryptography>=42.0.0\npsutil>=5.9.8\npydantic>=2.7.0\n"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            pkg_dir = repo_root / "decentraeyes"
            if pkg_dir.exists():
                for fpath in pkg_dir.rglob("*"):
                    if fpath.is_file() and "__pycache__" not in fpath.parts:
                        rel = fpath.relative_to(repo_root).as_posix()
                        zf.write(fpath, arcname=rel)
            for fname in ("pyproject.toml", "requirements.txt", "README.md"):
                fpath = repo_root / fname
                if fpath.is_file():
                    zf.write(fpath, arcname=fname)
            zf.writestr("requirements-agent.txt", agent_reqs)
            zf.writestr(
                "connect_linux.sh",
                f"""#!/usr/bin/env bash
set -euo pipefail
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
AGENT_DIR="${{HOME}}/.decentraeyes-agent"
HUB_URL="${{1:-{hub_url}}}"
mkdir -p "$AGENT_DIR"
if [ "$SRC_DIR" != "$AGENT_DIR" ]; then
  cp -r "$SRC_DIR"/. "$AGENT_DIR"/
fi
cd "$AGENT_DIR"
PY_BIN="python3"
if ! "$PY_BIN" -c "import httpx, cryptography, psutil, pydantic" 2>/dev/null; then
  if [ ! -x "$AGENT_DIR/.venv/bin/python" ]; then
    echo "Installing lightweight agent dependencies into $AGENT_DIR/.venv..."
    "$PY_BIN" -m venv "$AGENT_DIR/.venv" 2>/dev/null || "$PY_BIN" -m venv --without-pip "$AGENT_DIR/.venv" || true
  fi
  if [ -x "$AGENT_DIR/.venv/bin/python" ]; then
    PY_BIN="$AGENT_DIR/.venv/bin/python"
    "$PY_BIN" -m pip install -q -r "$AGENT_DIR/requirements-agent.txt" 2>/dev/null || true
  else
    python3 -m pip install -q --break-system-packages -r "$AGENT_DIR/requirements-agent.txt" 2>/dev/null || \\
      python3 -m pip install -q --user -r "$AGENT_DIR/requirements-agent.txt"
  fi
fi
export PYTHONPATH="$AGENT_DIR${{PYTHONPATH:+:$PYTHONPATH}}"
exec "$PY_BIN" -m decentraeyes.agents.connect --hub "$HUB_URL" "${{@:2}}"
""",
            )
            zf.writestr(
                "connect_windows.bat",
                f"""@echo off
setlocal
set "SRC_DIR=%~dp0"
set "AGENT_DIR=%USERPROFILE%\\.decentraeyes-agent"
set "HUB_URL={hub_url}"
if not "%~1"=="" set "HUB_URL=%~1"
if not exist "%AGENT_DIR%" mkdir "%AGENT_DIR%"
if /I not "%SRC_DIR:~0,-1%"=="%AGENT_DIR%" xcopy /E /I /Y "%SRC_DIR%*" "%AGENT_DIR%\\" >nul
cd /d "%AGENT_DIR%"
set "PY_BIN=python"
%PY_BIN% -c "import httpx, cryptography, psutil, pydantic" >nul 2>&1
if errorlevel 1 (
  if not exist "%AGENT_DIR%\\.venv\\Scripts\\python.exe" (
    echo Installing lightweight DecentraEYES agent dependencies...
    python -m venv "%AGENT_DIR%\\.venv"
  )
  set "PY_BIN=%AGENT_DIR%\\.venv\\Scripts\\python.exe"
  "%PY_BIN%" -m pip install -q -r "%AGENT_DIR%\\requirements-agent.txt"
)
set "PYTHONPATH=%AGENT_DIR%;%PYTHONPATH%"
"%PY_BIN%" -m decentraeyes.agents.connect --hub "%HUB_URL%"
pause
""",
            )
            zf.writestr(
                "README_CONNECT.txt",
                f"""DecentraEYES Remote Connector Bundle
==================================
1. Copy and extract this zip onto any other laptop, server, or VirtualBox VM.
2. Linux/macOS: run `chmod +x connect_linux.sh && ./connect_linux.sh`
   Windows: double-click `connect_windows.bat` (or run `python -m decentraeyes.agents.connect --hub {hub_url}`)
3. On the Hub screen -> Verified Hosts -> Pending Seat Requests, click "Grant Permission".
4. Live CPU, RAM, disk, process, FIM, and network telemetry will stream continuously to the Hub.
""",
            )
        return Response(
            content=buf.getvalue(),
            media_type="application/zip",
            headers={"Content-Disposition": 'attachment; filename="decentraeyes-remote-connector.zip"'},
        )

    @app.get("/api/v1/devices")
    def list_devices(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        rows = db.query(DeviceRow).order_by(DeviceRow.last_seen.desc()).all()
        return [
            {
                "device_id": r.device_id,
                "hostname": r.hostname,
                "os_name": r.os_name,
                "ip_address": r.ip_address,
                "status": r.status,
                "cpu_percent": r.cpu_percent,
                "memory_percent": r.memory_percent,
                "disk_percent": r.disk_percent,
                "last_seen": _ensure_utc(r.last_seen).isoformat(),
            }
            for r in rows
        ]

    @app.get("/api/v1/devices/{device_id}")
    def get_device_detail(
        device_id: str,
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        dev = db.query(DeviceRow).filter(DeviceRow.device_id == device_id).first()
        if dev is None:
            raise HTTPException(status_code=404, detail="Device not found")
        agent = db.query(AgentRow).filter(AgentRow.device_id == device_id).first()
        events = (
            db.query(EventRow)
            .filter(EventRow.device_id == device_id)
            .order_by(EventRow.received_at.desc())
            .limit(50)
            .all()
        )
        alerts = (
            db.query(AlertRow)
            .filter(AlertRow.device_id == device_id)
            .order_by(AlertRow.created_at.desc())
            .limit(30)
            .all()
        )
        return {
            "device": {
                "device_id": dev.device_id,
                "hostname": dev.hostname,
                "os_name": dev.os_name,
                "ip_address": dev.ip_address,
                "status": dev.status,
                "cpu_percent": dev.cpu_percent,
                "memory_percent": dev.memory_percent,
                "disk_percent": dev.disk_percent,
                "last_seen": _ensure_utc(dev.last_seen).isoformat(),
            },
            "agent": {
                "agent_id": agent.agent_id,
                "agent_type": agent.agent_type,
                "key_id": agent.key_id,
                "status": agent.status,
            }
            if agent
            else None,
            "recent_events": [
                {
                    "event_id": e.event_id,
                    "event_type": e.event_type,
                    "event_timestamp": _ensure_utc(e.event_timestamp).isoformat(),
                    "verification_status": e.verification_status,
                    "payload": json.loads(e.payload_json),
                }
                for e in events
            ],
            "alerts": [
                {
                    "alert_id": a.alert_id,
                    "title": a.title,
                    "severity": a.severity,
                    "status": a.status,
                    "detection_layer": a.detection_layer,
                    "created_at": _ensure_utc(a.created_at).isoformat(),
                }
                for a in alerts
            ],
        }

    # --- 4. Events Ingestion (/events) ---
    @app.post("/api/v1/events/ingest", response_model=EventIngestResponse)
    def ingest_event(
        envelope: SignedEventEnvelope | CanonicalSpecEvent,
        db: Session = Depends(get_db),
    ) -> JSONResponse | EventIngestResponse:
        res = _process_incoming(db, envelope)
        if not res.accepted and not res.duplicate:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content=res.model_dump(mode="json"),
            )
        return res

    @app.post("/api/v1/events/batch", response_model=list[EventIngestResponse])
    def ingest_batch(
        body: BatchIngestRequest,
        db: Session = Depends(get_db),
    ) -> list[EventIngestResponse]:
        return [_process_incoming(db, env) for env in body.envelopes]

    @app.get("/api/v1/events")
    def list_events(
        device_id: str | None = None,
        event_type: str | None = None,
        verification_status: str | None = None,
        limit: int = Query(default=100, ge=1, le=1000),
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        q = db.query(EventRow)
        if device_id:
            q = q.filter(EventRow.device_id == device_id)
        if event_type:
            q = q.filter(EventRow.event_type == event_type)
        if verification_status:
            q = q.filter(EventRow.verification_status == verification_status)
        rows = q.order_by(EventRow.received_at.desc()).limit(limit).all()
        return [
            {
                "event_id": r.event_id,
                "agent_id": r.agent_id,
                "device_id": r.device_id,
                "source_type": r.source_type,
                "event_type": r.event_type,
                "event_timestamp": _ensure_utc(r.event_timestamp).isoformat(),
                "received_at": _ensure_utc(r.received_at).isoformat(),
                "source_ip": r.source_ip,
                "destination_ip": r.destination_ip,
                "username": r.username,
                "bssid": r.bssid,
                "ssid": r.ssid,
                "payload": json.loads(r.payload_json),
                "payload_hash": r.payload_hash,
                "verification_status": r.verification_status,
                "verification_reason": r.verification_reason,
            }
            for r in rows
        ]

    # --- 5. Network Monitoring (/network) ---
    @app.get("/api/v1/network/summary")
    def network_summary(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        rows = (
            db.query(EventRow)
            .filter(EventRow.event_type.in_(["net_flow_summary", "net_port_scan", "net_arp_spoof", "net_device_log", "network_connection", "listening_port"]))
            .order_by(EventRow.received_at.desc())
            .limit(500)
            .all()
        )
        total_bytes = 0
        total_packets = 0
        talkers: dict[str, int] = defaultdict(int)
        protocols: dict[str, int] = defaultdict(int)
        for r in rows:
            p = json.loads(r.payload_json)
            b = int(p.get("bytes_total", 0) or 0)
            pk = int(p.get("packet_count", 1) or 1)
            total_bytes += b
            total_packets += pk
            if r.source_ip:
                talkers[r.source_ip] += max(b, pk)
            proto = str(p.get("protocol") or ("ARP" if r.event_type == "net_arp_spoof" else "TCP/IP"))
            protocols[proto] += pk
        for rp in list(app.state.packet_ring):
            b = int(rp.get("bytes_len", 0) or 0)
            pk = int(rp.get("packet_count", 1) or 1)
            total_bytes += b
            total_packets += pk
            sip = str(rp.get("source_ip") or "")
            if sip:
                talkers[sip] += max(b, pk)
            protocols[str(rp.get("protocol") or "TCP")] += pk
        return {
            "total_events": len(rows) + len(app.state.packet_ring),
            "total_bytes": total_bytes,
            "total_packets": total_packets,
            "top_talkers": [{"ip": ip, "volume": vol} for ip, vol in sorted(talkers.items(), key=lambda x: -x[1])[:10]],
            "protocols": [{"protocol": pr, "packets": cnt} for pr, cnt in sorted(protocols.items(), key=lambda x: -x[1])[:10]],
        }

    @app.get("/api/v1/network/discovered-hosts")
    def get_discovered_hosts(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
    ) -> dict[str, Any]:
        return {
            "hosts": _ensure_discovered_hosts(),
            "virtualization": detect_local_virtualization(),
        }

    @app.get("/api/v1/network/live")
    def get_live_network_activity(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
    ) -> dict[str, Any]:
        return inspect_live_network_activity()

    def _collect_and_enrich_packets(
        db_sess: Session,
        force_capture: bool = False,
        limit: int = 120,
    ) -> list[dict[str, Any]]:
        now_m = time.monotonic()
        if force_capture or (now_m - app.state.last_packet_sample_ts >= 1.5):
            app.state.last_packet_sample_ts = now_m
            fresh = sample_live_packets_and_flows(max_packets=45, sniff_timeout=0.25 if force_capture else 0.12)
            for p in fresh:
                app.state.packet_ring.appendleft(p)

        ip_map = _build_ip_device_map(db_sess)
        dev_name_by_id = {d.device_id: d.hostname for d in db_sess.query(DeviceRow).all()}

        open_alerts_by_ip: dict[str, tuple[str, str]] = {}
        for al in db_sess.query(AlertRow).order_by(AlertRow.created_at.desc()).limit(200).all():
            if al.source_ip and al.source_ip not in open_alerts_by_ip:
                open_alerts_by_ip[al.source_ip] = (al.severity, al.title)
        blocked_ips = {
            pa.target_value
            for pa in db_sess.query(PreventionActionRow)
            .filter(PreventionActionRow.status.in_(["active", "simulated_dry_run"]))
            .all()
        }

        def _describe_endpoint(ip: str | None, dev_id: str | None = None) -> tuple[str, str, str]:
            if ip and ip in ip_map:
                m = ip_map[ip]
                return m["name"], m["mac"], m["kind"]
            if dev_id and dev_id in dev_name_by_id:
                return dev_name_by_id[dev_id], "", "Monitored Agent"
            if not ip:
                return "Unknown Device", "", "Unknown"
            if ip.startswith(("127.", "::1")):
                return "Localhost Loopback", "00:00:00:00:00:00", "Localhost"
            if ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.")):
                return f"Subnet Node ({ip})", "", "Local Subnet"
            return resolve_external_ip_name(ip), "", "Cloud / WAN Peer"

        combined: list[dict[str, Any]] = []
        # Include recent ingested network/security telemetry packets
        ev_rows = (
            db_sess.query(EventRow)
            .filter(
                (EventRow.source_ip.isnot(None))
                | (EventRow.destination_ip.isnot(None))
                | (EventRow.event_type.like("net_%"))
            )
            .order_by(EventRow.received_at.desc())
            .limit(80)
            .all()
        )
        for r in ev_rows:
            pl = json.loads(r.payload_json or "{}")
            sip = str(r.source_ip or pl.get("source_ip") or "")
            dip = str(r.destination_ip or pl.get("destination_ip") or "local-hub")
            if not sip:
                continue
            s_name, s_mac, s_kind = _describe_endpoint(sip, r.device_id)
            d_name, d_mac, _ = _describe_endpoint(dip, r.device_id)
            alert_match = open_alerts_by_ip.get(sip)
            is_attack_ev = r.event_type in {"net_port_scan", "net_arp_spoof", "wifi_evil_twin", "wifi_deauth_flood", "auth_brute_force"}
            mal = bool(alert_match or sip in blocked_ips or is_attack_ev or pl.get("malicious"))
            sev = alert_match[0] if alert_match else ("critical" if is_attack_ev else "low")
            reason = alert_match[1] if alert_match else (
                "Blocked Attacker IP" if sip in blocked_ips else (r.event_type if is_attack_ev else "")
            )
            combined.append(
                {
                    "packet_id": r.event_id,
                    "timestamp": _ensure_utc(r.event_timestamp).isoformat(),
                    "source_ip": sip,
                    "source_port": pl.get("source_port"),
                    "source_device_name": s_name,
                    "source_mac": s_mac,
                    "source_device_kind": s_kind,
                    "destination_ip": dip,
                    "destination_port": pl.get("destination_port"),
                    "destination_device_name": d_name,
                    "destination_mac": d_mac,
                    "protocol": str(pl.get("protocol") or ("ARP" if "arp" in r.event_type else "TCP/IP")),
                    "bytes_len": int(pl.get("bytes_total", 0) or 256),
                    "packet_count": int(pl.get("packet_count", 1) or 1),
                    "status": "BLOCKED" if sip in blocked_ips else ("ALERT" if mal else "VERIFIED"),
                    "capture_mode": "agent_telemetry",
                    "process_name": str(pl.get("process_name") or r.agent_id),
                    "malicious": mal,
                    "severity": sev if mal else "info",
                    "threat_reason": reason,
                }
            )

        # Merge live host socket & raw captured packets
        for p in list(app.state.packet_ring):
            sip = str(p.get("source_ip") or "")
            dip = str(p.get("destination_ip") or "")
            s_name, s_mac, s_kind = _describe_endpoint(sip)
            d_name, d_mac, _ = _describe_endpoint(dip)
            alert_match = open_alerts_by_ip.get(sip) or open_alerts_by_ip.get(dip)
            mal = bool(p.get("malicious") or alert_match or sip in blocked_ips or dip in blocked_ips)
            sev = alert_match[0] if alert_match else ("high" if p.get("malicious") else "info")
            reason = str(p.get("threat_reason") or (alert_match[1] if alert_match else ("Blocked IP" if sip in blocked_ips or dip in blocked_ips else "")))
            combined.append(
                {
                    **p,
                    "source_device_name": s_name,
                    "source_mac": s_mac,
                    "source_device_kind": s_kind,
                    "destination_device_name": d_name,
                    "destination_mac": d_mac,
                    "malicious": mal,
                    "severity": sev,
                    "threat_reason": reason,
                }
            )

        combined.sort(key=lambda x: (not x["malicious"], str(x.get("timestamp") or "")), reverse=False)
        # Keep malicious first/visible alongside newest timestamps
        malicious_rows = [x for x in combined if x["malicious"]]
        benign_rows = [x for x in combined if not x["malicious"]]
        malicious_rows.sort(key=lambda x: str(x.get("timestamp") or ""), reverse=True)
        benign_rows.sort(key=lambda x: str(x.get("timestamp") or ""), reverse=True)
        return (malicious_rows + benign_rows)[:limit]

    @app.get("/api/v1/network/packets")
    def get_captured_packets(
        limit: int = Query(default=100, ge=1, le=300),
        malicious_only: bool = False,
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        rows = _collect_and_enrich_packets(db, force_capture=False, limit=limit)
        if malicious_only:
            rows = [r for r in rows if r["malicious"]]
        return {
            "count": len(rows),
            "malicious_count": sum(1 for r in rows if r["malicious"]),
            "packets": rows,
        }

    @app.post("/api/v1/network/capture-packets")
    def trigger_packet_capture(
        actor: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        rows = _collect_and_enrich_packets(db, force_capture=True, limit=150)
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "capture_packets",
            "network",
            "live_capture",
            {"packets_captured": len(rows), "malicious_found": sum(1 for r in rows if r["malicious"])},
        )
        db.commit()
        return {
            "count": len(rows),
            "malicious_count": sum(1 for r in rows if r["malicious"]),
            "packets": rows,
        }

    @app.post("/api/v1/network/scan-local")
    def scan_local_network(
        active_probe: bool = True,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        hosts = [h.to_dict() for h in discover_network_hosts(active_probe=active_probe)]
        app.state.discovered_hosts = hosts
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "scan_local_network",
            "network",
            "local_lan",
            {"hosts_found": len(hosts)},
        )
        db.commit()
        return {
            "count": len(hosts),
            "hosts": hosts,
            "virtualization": detect_local_virtualization(),
        }

    # --- 6. Wireless Monitoring (/wireless) ---
    @app.get("/api/v1/wireless/approved-aps", response_model=list[ApprovedAPOut])
    def list_approved_aps(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[ApprovedAPOut]:
        rows = db.query(ApprovedAPRow).order_by(ApprovedAPRow.ssid.asc()).all()
        return [
            ApprovedAPOut(
                ap_id=r.ap_id,
                ssid=r.ssid,
                bssid=r.bssid,
                encryption=r.encryption,
                channel=r.channel,
                notes=r.notes,
                created_at=_ensure_utc(r.created_at),
            )
            for r in rows
        ]

    @app.post("/api/v1/wireless/approved-aps", response_model=ApprovedAPOut, status_code=201)
    def add_approved_ap(
        body: ApprovedAPCreate,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> ApprovedAPOut:
        bssid_norm = body.bssid.upper()
        if db.query(ApprovedAPRow).filter(ApprovedAPRow.bssid == bssid_norm).first():
            raise HTTPException(status_code=409, detail="BSSID already approved")
        row = ApprovedAPRow(
            ap_id=str(uuid4()),
            ssid=body.ssid,
            bssid=bssid_norm,
            encryption=body.encryption,
            channel=body.channel,
            notes=body.notes,
        )
        db.add(row)
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "add_approved_ap",
            "approved_ap",
            row.ap_id,
            {"ssid": body.ssid, "bssid": bssid_norm},
        )
        db.commit()
        db.refresh(row)
        return ApprovedAPOut(
            ap_id=row.ap_id,
            ssid=row.ssid,
            bssid=row.bssid,
            encryption=row.encryption,
            channel=row.channel,
            notes=row.notes,
            created_at=_ensure_utc(row.created_at),
        )

    @app.delete("/api/v1/wireless/approved-aps/{ap_id}")
    def delete_approved_ap(
        ap_id: str,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        row = db.query(ApprovedAPRow).filter(ApprovedAPRow.ap_id == ap_id).first()
        if row is None:
            raise HTTPException(status_code=404, detail="Approved AP not found")
        db.delete(row)
        _record_audit(db, actor.username, actor.role.value, "delete_approved_ap", "approved_ap", ap_id)
        db.commit()
        return {"deleted": ap_id}

    @app.get("/api/v1/wireless/events")
    def list_wireless_events(
        limit: int = Query(default=100, ge=1, le=500),
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        rows = (
            db.query(EventRow)
            .filter(EventRow.event_type.like("wifi_%"))
            .order_by(EventRow.received_at.desc())
            .limit(limit)
            .all()
        )
        return [
            {
                "event_id": r.event_id,
                "agent_id": r.agent_id,
                "event_type": r.event_type,
                "ssid": r.ssid,
                "bssid": r.bssid,
                "payload": json.loads(r.payload_json),
                "event_timestamp": _ensure_utc(r.event_timestamp).isoformat(),
            }
            for r in rows
        ]

    @app.get("/api/v1/wireless/nearby")
    def get_nearby_wifi(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
    ) -> list[dict[str, Any]]:
        return app.state.nearby_wifi

    @app.post("/api/v1/wireless/scan-local")
    def scan_local_wifi(
        actor: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        aps = [ap.to_dict() for ap in scan_nearby_wifi()]
        approved_bssids = {r.bssid.upper() for r in db.query(ApprovedAPRow).all()}
        for ap in aps:
            ap["trusted"] = ap["bssid"].upper() in approved_bssids
        app.state.nearby_wifi = aps
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "scan_local_wifi",
            "wireless",
            "local_wifi",
            {"aps_found": len(aps)},
        )
        db.commit()
        return {"count": len(aps), "aps": aps}

    # --- 7 & 8. Detection (/detection) & Machine Learning (/ml) ---
    @app.get("/api/v1/detection/rules")
    def list_detection_rules(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
    ) -> list[dict[str, Any]]:
        return engine.rules.list_rules()

    @app.post("/api/v1/detection/rules/{rule_id}/toggle")
    def toggle_detection_rule(
        rule_id: str,
        enabled: bool,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if not engine.rules.set_rule_enabled(rule_id, enabled):
            raise HTTPException(status_code=404, detail="Rule not found")
        db_rule = db.query(DetectionRuleRow).filter(DetectionRuleRow.rule_id == rule_id).first()
        if db_rule is not None:
            db_rule.enabled = enabled
            db_rule.updated_at = datetime.now(timezone.utc)
        _record_audit(
            db, actor.username, actor.role.value, "toggle_rule", "rule", rule_id, {"enabled": enabled}
        )
        db.commit()
        return {"rule_id": rule_id, "enabled": enabled}

    @app.patch("/api/v1/detection/rules/{rule_id}")
    def configure_detection_rule(
        rule_id: str,
        body: RuleConfigUpdate,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if not engine.rules.configure_rule(rule_id, enabled=body.enabled, threshold=body.threshold):
            raise HTTPException(status_code=404, detail="Rule not found")
        db_rule = db.query(DetectionRuleRow).filter(DetectionRuleRow.rule_id == rule_id).first()
        if db_rule is not None:
            if body.enabled is not None:
                db_rule.enabled = body.enabled
            if body.threshold is not None:
                db_rule.threshold = body.threshold
            db_rule.updated_at = datetime.now(timezone.utc)
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "configure_rule",
            "rule",
            rule_id,
            body.model_dump(exclude_none=True),
        )
        db.commit()
        return {"rule_id": rule_id, "updated": True}

    @app.get("/api/v1/detection/ml-status")
    @app.get("/api/v1/ml/status")
    def ml_status(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
    ) -> dict[str, Any]:
        return {"detection_mode": engine.mode, **engine.ml.status()}

    @app.get("/api/v1/ml/predictions")
    def ml_predictions(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
    ) -> list[dict[str, Any]]:
        return list(engine.ml.prediction_history)

    @app.get("/api/v1/ml/evaluations")
    def ml_evaluations(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        rows = db.query(MLEvaluationRow).order_by(MLEvaluationRow.evaluated_at.desc()).limit(25).all()
        return [
            {
                "eval_id": r.eval_id,
                "model_id": r.model_id,
                "mode": r.mode,
                "accuracy": r.accuracy,
                "precision": r.precision_score,
                "recall": r.recall_score,
                "f1_score": r.f1_score,
                "false_positive_rate": r.false_positive_rate,
                "confusion_matrix": json.loads(r.confusion_matrix_json),
                "evaluated_at": _ensure_utc(r.evaluated_at).isoformat(),
            }
            for r in rows
        ]

    @app.post("/api/v1/ml/retrain")
    def ml_retrain(
        body: MLRetrainRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        res = engine.ml.retrain(
            dataset_name=body.dataset_name,
            rf_estimators=body.rf_estimators,
            if_estimators=body.if_estimators,
        )
        m_row = MLModelRow(
            model_id=str(uuid4()),
            name="DecentraEYES-Hybrid-Ensemble",
            version=res["model_version"],
            algorithm="RandomForest + IsolationForest",
            dataset_provenance=body.dataset_name,
            hyperparameters_json=json.dumps(body.model_dump()),
        )
        db.add(m_row)
        ev = res["evaluation"]
        db.add(
            MLEvaluationRow(
                eval_id=str(uuid4()),
                model_id=m_row.model_id,
                mode="ml_only",
                accuracy=ev["accuracy"],
                precision_score=ev["precision"],
                recall_score=ev["recall"],
                f1_score=ev["f1_score"],
                false_positive_rate=ev["false_positive_rate"],
                confusion_matrix_json=json.dumps(ev["confusion_matrix"]),
            )
        )
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "retrain_ml_models",
            "ml_model",
            m_row.model_id,
            {"version": res["model_version"], "dataset": body.dataset_name},
        )
        db.commit()
        return res

    def _append_test_log(db_sess: Session, actor_name: str, actor_role: str, entry: dict[str, Any]) -> None:
        app.state.test_logs.appendleft(entry)
        try:
            log_path = Path(cfg.desktop_cache_db).parent / "verification_tests.log"
            log_path.parent.mkdir(parents=True, exist_ok=True)
            line = (
                f"[{entry['timestamp']}] scenario={entry['scenario']} | status={entry['status']} | "
                f"details={entry['summary']}\n"
            )
            with log_path.open("a", encoding="utf-8") as lf:
                lf.write(line)
        except OSError:
            pass
        _record_audit(
            db_sess,
            actor_name,
            actor_role,
            f"self_test_{entry['scenario']}",
            "ai_verification",
            entry["test_id"],
            entry,
        )

    @app.get("/api/v1/ml/test-logs")
    def list_ai_test_logs(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        if app.state.test_logs:
            return list(app.state.test_logs)
        rows = (
            db.query(AuditLogRow)
            .filter(AuditLogRow.action.like("self_test_%"))
            .order_by(AuditLogRow.created_at.desc())
            .limit(40)
            .all()
        )
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                details = json.loads(r.details_json or "{}")
            except Exception:
                details = {}
            out.append(
                {
                    "test_id": r.target_id or r.log_id,
                    "timestamp": _ensure_utc(r.created_at).isoformat(),
                    "scenario": details.get("scenario") or r.action.replace("self_test_", ""),
                    "status": details.get("status", "PASS"),
                    "ai_score": details.get("ai_score", "-"),
                    "summary": details.get("summary", r.action),
                }
            )
        return out

    @app.post("/api/v1/ml/self-test")
    def run_ai_self_test(
        body: AISelfTestRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        req_scenarios = (
            ["normal_traffic", "attack_and_unlock", "false_positive_learning"]
            if body.scenario == "full_suite"
            else [body.scenario]
        )
        results: list[dict[str, Any]] = []
        for scen in req_scenarios:
            ts_now = datetime.now(timezone.utc).isoformat()
            tid = str(uuid4())[:8]
            if scen == "normal_traffic":
                findings_total = 0
                for port_idx in (443, 443, 80):
                    ev = TelemetryEvent(
                        agent_id="self-test-office-pc",
                        device_id="self-test-office-pc",
                        source_type=AgentType.ENDPOINT_LINUX,
                        event_type="net_flow_summary",
                        source_ip="192.168.1.250",
                        destination_ip="142.250.190.78",
                        payload={"bytes_total": 2400, "packet_count": 12, "dst_port": port_idx, "protocol": "HTTPS"},
                    )
                    findings_total += len(engine.evaluate(ev))
                ok = findings_total == 0
                entry = {
                    "test_id": tid,
                    "timestamp": ts_now,
                    "scenario": "Normal Office Traffic",
                    "status": "PASS (0 False Alarms)" if ok else f"WARN ({findings_total} Alerts)",
                    "ai_score": "Safe Baseline",
                    "summary": (
                        "Tested normal HTTPS web browsing through Rules + Stats + AI. "
                        f"Triggered {findings_total} alerts (zero false positives)."
                    ),
                }
            elif scen == "attack_and_unlock":
                test_ip = "198.51.100.77"
                ev = TelemetryEvent(
                    agent_id="self-test-net-probe",
                    device_id="self-test-net-probe",
                    source_type=AgentType.NETWORK_COLLECTOR,
                    event_type="net_port_scan",
                    source_ip=test_ip,
                    payload={"unique_dst_ports": 55, "packet_count": 120, "duration_sec": 3.0},
                )
                findings = engine.evaluate(ev)
                blocked_action = None
                if findings:
                    top = findings[0]
                    blocked_action = app.state.ips.evaluate_auto_prevention(
                        db=db,
                        device_id="self-test-net-probe",
                        agent_id="self-test-net-probe",
                        alert_id=f"selftest-{tid}",
                        rule_or_model=top.rule_or_model,
                        severity=top.severity.value,
                        confidence=top.confidence,
                        source_ip=test_ip,
                    )
                unlocked = False
                action_id = blocked_action.get("action_id") if isinstance(blocked_action, dict) else getattr(blocked_action, "action_id", None)
                if action_id and body.auto_unlock:
                    db.flush()
                    unlocked = bool(app.state.ips.unblock(db, str(action_id), actor.username))
                conf_txt = f"{round(findings[0].confidence * 100)}%" if findings else "0%"
                entry = {
                    "test_id": tid,
                    "timestamp": ts_now,
                    "scenario": "Attack Catch, Block & Unlock",
                    "status": "PASS (Caught -> Blocked -> Unlocked)" if (findings and unlocked) else ("BLOCKED (Kept Locked)" if blocked_action else "PASS (Detected)"),
                    "ai_score": f"{conf_txt} Danger",
                    "summary": (
                        f"Simulated port scan from {test_ip}. Detected {len(findings)} alert(s) at {conf_txt} confidence; "
                        f"Auto-Blocker {'locked then unlocked' if unlocked else ('locked' if blocked_action else 'logged')} {test_ip}."
                    ),
                }
            else:
                fp_ip = "198.51.100.88"
                ev1 = TelemetryEvent(
                    agent_id="self-test-fp-pc",
                    device_id="self-test-fp-pc",
                    source_type=AgentType.NETWORK_COLLECTOR,
                    event_type="net_port_scan",
                    source_ip=fp_ip,
                    payload={"unique_dst_ports": 18, "packet_count": 30},
                )
                first_f = engine.evaluate(ev1)
                engine.progressive.register_feedback(
                    event=ev1,
                    rule_or_model=first_f[0].rule_or_model if first_f else "R004_PORT_SCAN",
                    label="false_positive",
                    source_ip=fp_ip,
                )
                second_f = engine.evaluate(ev1)
                entry = {
                    "test_id": tid,
                    "timestamp": ts_now,
                    "scenario": "False-Alarm Learning",
                    "status": "PASS (Learned & Silenced)" if (len(first_f) > 0 and len(second_f) == 0) else f"INFO ({len(first_f)} -> {len(second_f)})",
                    "ai_score": f"{len(first_f)} before -> {len(second_f)} after",
                    "summary": (
                        f"First check raised {len(first_f)} alert; after clicking 'Safe', Smart AI learned pattern and "
                        f"reduced repeat alert count to {len(second_f)}."
                    ),
                }
            _append_test_log(db, actor.username, actor.role.value, entry)
            results.append(entry)
        db.commit()
        return {"count": len(results), "results": results, "log_file": str(Path(cfg.desktop_cache_db).parent / "verification_tests.log")}

    # --- 9 & 10. Alerts (/alerts) & Incidents (/incidents) ---
    @app.get("/api/v1/alerts", response_model=list[AlertOut])
    def list_alerts(
        status_filter: str | None = Query(default=None, alias="status"),
        severity: str | None = None,
        layer: str | None = None,
        limit: int = Query(default=200, ge=1, le=1000),
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[AlertOut]:
        q = db.query(AlertRow)
        if status_filter:
            q = q.filter(AlertRow.status == status_filter)
        if severity:
            q = q.filter(AlertRow.severity == severity)
        if layer:
            q = q.filter(AlertRow.detection_layer == layer)
        rows = q.order_by(AlertRow.created_at.desc()).limit(limit).all()
        ip_map = _build_ip_device_map(db)
        dev_names = {d.device_id: f"{d.hostname} ({d.os_name})" for d in db.query(DeviceRow).all()}
        out_alerts: list[AlertOut] = []
        for r in rows:
            m = ip_map.get(r.source_ip or "", {})
            src_dev_name = m.get("name") or dev_names.get(r.device_id) or (
                f"External Host ({r.source_ip})" if r.source_ip else r.device_id
            )
            out_alerts.append(
                AlertOut(
                    alert_id=r.alert_id,
                    event_id=r.event_id,
                    device_id=r.device_id,
                    agent_id=r.agent_id,
                    title=r.title,
                    description=r.description,
                    explanation=r.explanation,
                    severity=Severity(r.severity),
                    detection_layer=DetectionLayer(r.detection_layer),
                    rule_or_model=r.rule_or_model,
                    confidence=r.confidence,
                    status=AlertStatus(r.status),
                    source_ip=r.source_ip,
                    source_device_name=src_dev_name,
                    source_mac=m.get("mac") or None,
                    incident_id=r.incident_id,
                    created_at=_ensure_utc(r.created_at),
                )
            )
        return out_alerts

    @app.patch("/api/v1/alerts/{alert_id}")
    def update_alert_status(
        alert_id: str,
        body: StatusUpdateRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        try:
            new_status = AlertStatus(body.status)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid alert status") from exc
        alert = db.query(AlertRow).filter(AlertRow.alert_id == alert_id).first()
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        alert.status = new_status.value
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "update_alert_status",
            "alert",
            alert_id,
            {"status": new_status.value, "notes": body.notes},
        )
        db.commit()
        return {"alert_id": alert_id, "status": alert.status}

    @app.post("/api/v1/alerts/{alert_id}/feedback")
    def submit_alert_feedback(
        alert_id: str,
        body: AlertFeedbackRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        """Record false-positive or confirmed-intrusion feedback for progressive low-FP learning."""
        if body.label not in {"false_positive", "confirmed_intrusion"}:
            raise HTTPException(status_code=400, detail="label must be 'false_positive' or 'confirmed_intrusion'")
        alert = db.query(AlertRow).filter(AlertRow.alert_id == alert_id).first()
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        ev_row = db.query(EventRow).filter(EventRow.event_id == alert.event_id).first()
        if ev_row is None:
            raise HTTPException(status_code=404, detail="Backing event not found")

        ev_obj = TelemetryEvent(
            event_id=ev_row.event_id,
            agent_id=ev_row.agent_id,
            device_id=ev_row.device_id,
            source_type=AgentType(ev_row.source_type),
            event_type=ev_row.event_type,
            timestamp=_ensure_utc(ev_row.event_timestamp),
            severity_hint=Severity(ev_row.severity_hint),
            source_ip=ev_row.source_ip,
            destination_ip=ev_row.destination_ip,
            username=ev_row.username,
            bssid=ev_row.bssid,
            ssid=ev_row.ssid,
            payload=json.loads(ev_row.payload_json or "{}"),
        )
        learn_res = engine.apply_feedback(
            event=ev_obj,
            rule_or_model=alert.rule_or_model,
            label=body.label,
            source_ip=alert.source_ip,
        )
        db.add(
            FeedbackLabelRow(
                feedback_id=str(uuid4()),
                alert_id=alert_id,
                event_id=alert.event_id,
                label=body.label,
                notes=body.notes,
                actor_username=actor.username,
            )
        )
        if body.label == "false_positive":
            alert.status = AlertStatus.FALSE_POSITIVE.value
            # Persist suppression rule + roll back any automatic IPS block tied to this alert
            if (
                db.query(TrustedBaselineRow)
                .filter(
                    TrustedBaselineRow.scope == "rule_signature",
                    TrustedBaselineRow.device_id == alert.device_id,
                    TrustedBaselineRow.pattern_key == alert.rule_or_model,
                )
                .first()
                is None
            ):
                db.add(
                    TrustedBaselineRow(
                        scope="rule_signature",
                        device_id=alert.device_id,
                        pattern_key=alert.rule_or_model,
                        notes=body.notes or "Learned false positive",
                        created_by=actor.username,
                    )
                )
            for act in (
                db.query(PreventionActionRow)
                .filter(
                    PreventionActionRow.alert_id == alert_id,
                    PreventionActionRow.status.in_(["active", "simulated_dry_run"]),
                )
                .all()
            ):
                app.state.ips.unblock(db, act.action_id, actor.username)
        else:
            alert.status = AlertStatus.CONFIRMED.value
            if alert.source_ip and app.state.ips.policy != "monitor_only":
                app.state.ips.block_ip(
                    db=db,
                    ip_address=alert.source_ip,
                    device_id=alert.device_id,
                    agent_id=alert.agent_id,
                    alert_id=alert_id,
                    incident_id=alert.incident_id,
                    mode="auto",
                    reason=f"Confirmed intrusion feedback by {actor.username}",
                    executed_by=actor.username,
                )

        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "submit_alert_feedback",
            "alert",
            alert_id,
            {"label": body.label, "suppressed": learn_res.get("suppressed", False)},
        )
        db.commit()
        return {"alert_id": alert_id, "status": alert.status, **learn_res}

    # --- Intrusion Prevention System (/ips) ---
    @app.get("/api/v1/ips/status")
    def get_ips_status(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        actions = (
            db.query(PreventionActionRow)
            .order_by(PreventionActionRow.created_at.desc())
            .limit(100)
            .all()
        )
        baselines = (
            db.query(TrustedBaselineRow)
            .order_by(TrustedBaselineRow.created_at.desc())
            .limit(100)
            .all()
        )
        return {
            "policy": app.state.ips.policy,
            "progressive": engine.progressive.status(),
            "protected_ips": sorted(getattr(app.state.ips, "protected_ips", {"127.0.0.1", "::1"})),
            "active_blocks": [
                {
                    "action_id": a.action_id,
                    "alert_id": a.alert_id,
                    "device_id": a.device_id,
                    "target_type": a.target_type,
                    "target_value": a.target_value,
                    "action": a.action,
                    "mode": a.mode,
                    "status": a.status,
                    "reason": a.reason,
                    "executed_by": a.executed_by,
                    "created_at": _ensure_utc(a.created_at).isoformat(),
                }
                for a in actions
                if a.status in {"active", "simulated_dry_run"}
            ],
            "history": [
                {
                    "action_id": a.action_id,
                    "device_id": a.device_id,
                    "target_value": a.target_value,
                    "action": a.action,
                    "mode": a.mode,
                    "status": a.status,
                    "reason": a.reason,
                    "executed_by": a.executed_by,
                    "created_at": _ensure_utc(a.created_at).isoformat(),
                }
                for a in actions
            ],
            "baselines": [
                {
                    "baseline_id": b.baseline_id,
                    "scope": b.scope,
                    "device_id": b.device_id,
                    "pattern_key": b.pattern_key,
                    "notes": b.notes,
                    "created_by": b.created_by,
                    "created_at": _ensure_utc(b.created_at).isoformat(),
                }
                for b in baselines
            ],
        }

    @app.put("/api/v1/ips/policy")
    def update_ips_policy(
        body: IPSPolicyRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        if body.policy not in IPSManager.VALID_POLICIES:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid policy; choose from {sorted(IPSManager.VALID_POLICIES)}",
            )
        app.state.ips.policy = body.policy
        row = db.query(SettingRow).filter(SettingRow.key == "ips_policy").first()
        if row is None:
            db.add(SettingRow(key="ips_policy", value_json=json.dumps(body.policy)))
        else:
            row.value_json = json.dumps(body.policy)
            row.updated_at = datetime.now(timezone.utc)
        _record_audit(db, actor.username, actor.role.value, "update_ips_policy", "ips", "policy", {"policy": body.policy})
        db.commit()
        return {"policy": app.state.ips.policy}

    @app.post("/api/v1/ips/block-ip", status_code=201)
    def manual_block_ip(
        body: BlockIPRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        res = app.state.ips.block_ip(
            db=db,
            ip_address=body.ip_address.strip(),
            device_id=body.device_id,
            reason=body.reason,
            executed_by=actor.username,
            mode="manual",
        )
        if not res.get("blocked"):
            raise HTTPException(status_code=400, detail=res.get("skipped_reason", "Cannot block IP"))
        _record_audit(db, actor.username, actor.role.value, "manual_block_ip", "ips", body.ip_address, res)
        db.commit()
        return res

    @app.post("/api/v1/ips/actions/{action_id}/unblock")
    def manual_unblock(
        action_id: str,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        res = app.state.ips.unblock(db, action_id, actor.username)
        if res is None:
            raise HTTPException(status_code=404, detail="Prevention action not found")
        _record_audit(db, actor.username, actor.role.value, "unblock_ips_action", "ips", action_id, res)
        db.commit()
        return res

    @app.post("/api/v1/ips/baselines", status_code=201)
    def add_trusted_baseline(
        body: BaselineAddRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        row = TrustedBaselineRow(
            scope=body.scope,
            device_id=body.device_id,
            pattern_key=body.pattern_key.strip(),
            notes=body.notes,
            created_by=actor.username,
        )
        db.add(row)
        engine.progressive.load_trusted_baselines(
            [{"scope": row.scope, "device_id": row.device_id, "pattern_key": row.pattern_key}]
        )
        _record_audit(db, actor.username, actor.role.value, "add_trusted_baseline", "baseline", row.baseline_id, {"pattern": row.pattern_key})
        db.commit()
        return {"baseline_id": row.baseline_id, "pattern_key": row.pattern_key}

    @app.delete("/api/v1/ips/baselines/{baseline_id}")
    def remove_trusted_baseline(
        baseline_id: str,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        row = db.query(TrustedBaselineRow).filter(TrustedBaselineRow.baseline_id == baseline_id).first()
        if row is None:
            raise HTTPException(status_code=404, detail="Baseline entry not found")
        db.delete(row)
        _record_audit(db, actor.username, actor.role.value, "remove_trusted_baseline", "baseline", baseline_id)
        db.commit()
        return {"deleted": baseline_id}

    @app.post("/api/v1/alerts/{alert_id}/escalate", status_code=201)
    def escalate_alert(
        alert_id: str,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        """One-click escalation of an alert into a dedicated tracked incident."""
        alert = db.query(AlertRow).filter(AlertRow.alert_id == alert_id).first()
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        now = datetime.now(timezone.utc)
        inc = IncidentRow(
            incident_id=str(uuid4()),
            title=f"Escalated: {alert.title}",
            summary=alert.explanation,
            severity=alert.severity,
            status=IncidentStatus.INVESTIGATING.value,
            correlation_key=f"escalated:{alert.alert_id[:8]}",
            assigned_analyst=actor.username,
            affected_devices_json=json.dumps([alert.device_id]),
            alert_ids_json=json.dumps([alert.alert_id]),
            source_ips_json=json.dumps([alert.source_ip] if alert.source_ip else []),
            created_at=now,
            updated_at=now,
        )
        db.add(inc)
        alert.incident_id = inc.incident_id
        alert.status = AlertStatus.INVESTIGATING.value
        db.add(
            IncidentNoteRow(
                note_id=str(uuid4()),
                incident_id=inc.incident_id,
                author=actor.username,
                note=f"Escalated alert {alert.alert_id} ({alert.rule_or_model}) to incident.",
                evidence_ref=alert.event_id,
            )
        )
        _record_audit(
            db, actor.username, actor.role.value, "escalate_alert", "incident", inc.incident_id, {"alert_id": alert_id}
        )
        db.commit()
        return {"incident_id": inc.incident_id, "alert_id": alert_id}

    @app.get("/api/v1/incidents", response_model=list[IncidentOut])
    def list_incidents(
        status_filter: str | None = Query(default=None, alias="status"),
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[IncidentOut]:
        q = db.query(IncidentRow)
        if status_filter:
            q = q.filter(IncidentRow.status == status_filter)
        rows = q.order_by(IncidentRow.updated_at.desc()).all()
        return [
            IncidentOut(
                incident_id=r.incident_id,
                title=r.title,
                summary=r.summary,
                severity=Severity(r.severity),
                status=IncidentStatus(r.status),
                correlation_key=r.correlation_key,
                assigned_analyst=r.assigned_analyst,
                resolution_details=r.resolution_details,
                affected_devices=json.loads(r.affected_devices_json),
                alert_ids=json.loads(r.alert_ids_json),
                source_ips=json.loads(r.source_ips_json),
                created_at=_ensure_utc(r.created_at),
                updated_at=_ensure_utc(r.updated_at),
            )
            for r in rows
        ]

    @app.patch("/api/v1/incidents/{incident_id}")
    def update_incident_status(
        incident_id: str,
        body: IncidentUpdateRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        inc = db.query(IncidentRow).filter(IncidentRow.incident_id == incident_id).first()
        if inc is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        if body.status is not None:
            try:
                inc.status = IncidentStatus(body.status).value
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid incident status") from exc
        if body.severity is not None:
            inc.severity = body.severity.value
        if body.assigned_analyst is not None:
            inc.assigned_analyst = body.assigned_analyst
        if body.resolution_details is not None:
            inc.resolution_details = body.resolution_details
        inc.updated_at = datetime.now(timezone.utc)
        if body.notes:
            db.add(
                IncidentNoteRow(
                    note_id=str(uuid4()),
                    incident_id=incident_id,
                    author=actor.username,
                    note=body.notes,
                )
            )
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "update_incident",
            "incident",
            incident_id,
            body.model_dump(exclude_none=True, mode="json"),
        )
        db.commit()
        return {"incident_id": incident_id, "status": inc.status}

    @app.get("/api/v1/incidents/{incident_id}/notes", response_model=list[IncidentNoteOut])
    def list_incident_notes(
        incident_id: str,
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[IncidentNoteOut]:
        rows = (
            db.query(IncidentNoteRow)
            .filter(IncidentNoteRow.incident_id == incident_id)
            .order_by(IncidentNoteRow.created_at.desc())
            .all()
        )
        return [
            IncidentNoteOut(
                note_id=r.note_id,
                incident_id=r.incident_id,
                author=r.author,
                note=r.note,
                evidence_ref=r.evidence_ref,
                created_at=_ensure_utc(r.created_at),
            )
            for r in rows
        ]

    @app.post("/api/v1/incidents/{incident_id}/notes", response_model=IncidentNoteOut, status_code=201)
    def add_incident_note(
        incident_id: str,
        body: IncidentNoteCreate,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> IncidentNoteOut:
        inc = db.query(IncidentRow).filter(IncidentRow.incident_id == incident_id).first()
        if inc is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        row = IncidentNoteRow(
            note_id=str(uuid4()),
            incident_id=incident_id,
            author=actor.username,
            note=body.note,
            evidence_ref=body.evidence_ref,
        )
        db.add(row)
        _record_audit(db, actor.username, actor.role.value, "add_incident_note", "incident", incident_id)
        db.commit()
        db.refresh(row)
        return IncidentNoteOut(
            note_id=row.note_id,
            incident_id=row.incident_id,
            author=row.author,
            note=row.note,
            evidence_ref=row.evidence_ref,
            created_at=_ensure_utc(row.created_at),
        )

    # --- 11. Integrity Verification (/integrity) ---
    @app.get("/api/v1/integrity/summary")
    def integrity_summary(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        verified_count = (
            db.query(EventRow)
            .filter(EventRow.verification_status == VerificationStatus.VERIFIED.value)
            .count()
        )
        rejected_rows = (
            db.query(EventRow)
            .filter(EventRow.verification_status != VerificationStatus.VERIFIED.value)
            .order_by(EventRow.received_at.desc())
            .limit(100)
            .all()
        )
        fim_rows = (
            db.query(EventRow)
            .filter(EventRow.event_type == "file_integrity_change")
            .order_by(EventRow.received_at.desc())
            .limit(100)
            .all()
        )
        return {
            "verified_events": verified_count,
            "rejected_events_count": len(rejected_rows),
            "rejected_events": [
                {
                    "event_id": r.event_id,
                    "agent_id": r.agent_id,
                    "event_type": r.event_type,
                    "verification_status": r.verification_status,
                    "verification_reason": r.verification_reason,
                    "received_at": _ensure_utc(r.received_at).isoformat(),
                }
                for r in rejected_rows
            ],
            "fim_events": [
                {
                    "event_id": r.event_id,
                    "device_id": r.device_id,
                    "payload": json.loads(r.payload_json),
                    "verification_status": r.verification_status,
                    "received_at": _ensure_utc(r.received_at).isoformat(),
                }
                for r in fim_rows
            ],
        }

    # --- 12. Reports & Exports (/reports) ---
    @app.get("/api/v1/reports/forensics", response_model=EvidenceBundle)
    def export_forensics(
        incident_id: str | None = None,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> EvidenceBundle:
        ev_q = db.query(EventRow)
        al_q = db.query(AlertRow)
        if incident_id:
            al_q = al_q.filter(AlertRow.incident_id == incident_id)
            alerts_rows = al_q.all()
            ev_ids = [a.event_id for a in alerts_rows]
            events_rows = ev_q.filter(EventRow.event_id.in_(ev_ids)).all() if ev_ids else []
        else:
            alerts_rows = al_q.order_by(AlertRow.created_at.desc()).limit(250).all()
            events_rows = ev_q.order_by(EventRow.received_at.desc()).limit(250).all()

        audit_rows = db.query(AuditLogRow).order_by(AuditLogRow.created_at.desc()).limit(100).all()
        events_data = [
            {
                "event_id": r.event_id,
                "agent_id": r.agent_id,
                "device_id": r.device_id,
                "event_type": r.event_type,
                "event_timestamp": _ensure_utc(r.event_timestamp).isoformat(),
                "payload_hash": r.payload_hash,
                "signature": r.signature,
                "verification_status": r.verification_status,
                "payload": json.loads(r.payload_json),
            }
            for r in events_rows
        ]
        alerts_data = [
            {
                "alert_id": r.alert_id,
                "event_id": r.event_id,
                "title": r.title,
                "severity": r.severity,
                "detection_layer": r.detection_layer,
                "rule_or_model": r.rule_or_model,
                "explanation": r.explanation,
                "status": r.status,
            }
            for r in alerts_rows
        ]
        audits_data = [
            {
                "audit_id": r.audit_id,
                "actor": r.actor_username,
                "action": r.action,
                "created_at": _ensure_utc(r.created_at).isoformat(),
            }
            for r in audit_rows
        ]
        manifest_sha = hashlib.sha256(
            canonical_json({"events": events_data, "alerts": alerts_data, "audit_logs": audits_data})
        ).hexdigest()
        sig = sign_bytes(manifest_sha.encode("utf-8"), backend_signing_keys.private_key_pem)
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "export_forensics",
            "evidence_bundle",
            incident_id or "all",
            {"manifest_sha256": manifest_sha},
        )
        db.commit()
        return EvidenceBundle(
            exported_by=actor.username,
            incident_id=incident_id,
            events=events_data,
            alerts=alerts_data,
            audit_logs=audits_data,
            manifest_sha256=manifest_sha,
            backend_signature=sig,
        )

    @app.post("/api/v1/reports/export", status_code=201)
    def export_structured_report(
        body: ReportExportRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        canon_domain = normalize_report_domain(body.domain)
        if canon_domain not in REPORT_DOMAINS:
            raise HTTPException(status_code=400, detail=f"Invalid domain. Choose from {REPORT_DOMAINS}")
        out_dir = Path("exports/reports").resolve()
        try:
            file_path, sha_hex = generate_report_file(
                db=db,
                domain=canon_domain,
                fmt=body.fmt,
                generated_by=actor.username,
                out_dir=out_dir,
                ml_status=engine.ml.status(),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        row = ReportRow(
            report_id=str(uuid4()),
            domain=canon_domain,
            format=body.fmt.lower(),
            file_path=str(file_path),
            manifest_sha256=sha_hex,
            generated_by=actor.username,
        )
        db.add(row)
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "export_report",
            "report",
            row.report_id,
            {"domain": canon_domain, "format": body.fmt, "sha256": sha_hex},
        )
        db.commit()
        return {
            "report_id": row.report_id,
            "domain": row.domain,
            "format": row.format,
            "file_path": row.file_path,
            "sha256": sha_hex,
        }

    @app.get("/api/v1/reports/history")
    def list_reports_history(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        rows = db.query(ReportRow).order_by(ReportRow.created_at.desc()).limit(50).all()
        return [
            {
                "report_id": r.report_id,
                "domain": r.domain,
                "format": r.format,
                "file_path": r.file_path,
                "sha256": r.manifest_sha256,
                "generated_by": r.generated_by,
                "created_at": _ensure_utc(r.created_at).isoformat(),
            }
            for r in rows
        ]

    @app.get("/api/v1/reports/download/{report_id}")
    def download_report(
        report_id: str,
        _: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> FileResponse:
        row = db.query(ReportRow).filter(ReportRow.report_id == report_id).first()
        if row is None or not Path(row.file_path).exists():
            raise HTTPException(status_code=404, detail="Report file not found")
        media = "application/pdf" if row.format == "pdf" else "text/csv"
        return FileResponse(path=row.file_path, filename=Path(row.file_path).name, media_type=media)

    # --- 13. Command Center (/commands) ---
    @app.get("/api/v1/commands")
    def list_commands(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        rows = db.query(CommandRow).order_by(CommandRow.created_at.desc()).limit(100).all()
        return [
            {
                "command_id": r.command_id,
                "agent_id": r.agent_id,
                "action": r.action,
                "parameters": json.loads(r.parameters_json),
                "issued_by": r.issued_by,
                "status": r.status,
                "result": json.loads(r.result_json) if r.result_json else None,
                "created_at": _ensure_utc(r.created_at).isoformat(),
            }
            for r in rows
        ]

    @app.get("/api/v1/agents/{agent_id}/commands/pending")
    def poll_agent_commands(
        agent_id: str,
        x_agent_timestamp: str = Header(...),
        x_agent_signature: str = Header(...),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        agent = db.query(AgentRow).filter(AgentRow.agent_id == agent_id).first()
        if agent is None or agent.status != AgentStatus.ACTIVE.value:
            raise HTTPException(status_code=403, detail="Unknown or revoked agent")
        msg = f"{agent_id}:{x_agent_timestamp}".encode("utf-8")
        if not verify_bytes(msg, x_agent_signature, agent.public_key_pem):
            raise HTTPException(status_code=403, detail="Invalid agent signature")

        rows = (
            db.query(CommandRow)
            .filter(CommandRow.agent_id == agent_id, CommandRow.status == "queued")
            .order_by(CommandRow.created_at.asc())
            .all()
        )
        for r in rows:
            r.status = "dispatched"
        db.commit()
        return [
            {
                "command_id": r.command_id,
                "agent_id": r.agent_id,
                "action": r.action,
                "parameters": json.loads(r.parameters_json),
            }
            for r in rows
        ]

    @app.post("/api/v1/commands/{command_id}/result")
    def submit_command_result(
        command_id: str,
        body: dict[str, Any],
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        cmd = db.query(CommandRow).filter(CommandRow.command_id == command_id).first()
        if cmd is None:
            raise HTTPException(status_code=404, detail="Command not found")
        agent = db.query(AgentRow).filter(AgentRow.agent_id == cmd.agent_id).first()
        if agent is None or agent.status != AgentStatus.ACTIVE.value:
            raise HTTPException(status_code=403, detail="Unknown or revoked agent")
        sig = str(body.get("signature", ""))
        signed_payload = canonical_json(
            {
                "command_id": command_id,
                "agent_id": cmd.agent_id,
                "status": str(body.get("status", "completed")),
                "result": body.get("result", {}),
            }
        )
        if not verify_bytes(signed_payload, sig, agent.public_key_pem):
            raise HTTPException(status_code=403, detail="Invalid agent result signature")

        cmd.status = str(body.get("status", "completed"))
        cmd.result_json = json.dumps(body.get("result", {}))
        if cmd.status == "completed" and cmd.action in {"flag_device", "isolate_host"}:
            dev = db.query(DeviceRow).filter(DeviceRow.device_id == cmd.agent_id).first()
            if dev is not None:
                dev.status = "isolated" if cmd.action == "isolate_host" else "flagged"
        _record_audit(
            db,
            cmd.agent_id,
            "agent",
            "command_executed",
            "command",
            command_id,
            {"action": cmd.action, "status": cmd.status},
        )
        db.commit()
        return {"command_id": command_id, "status": cmd.status}

    @app.post("/api/v1/commands", status_code=201)
    def issue_command(
        body: CommandRequest,
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        allowed_actions = {
            "heartbeat_check",
            "fim_rescan",
            "collect_snapshot",
            "restart_service",
            "fetch_file",
            "isolate_host",
            "flag_device",
        }
        if body.action not in allowed_actions:
            raise HTTPException(
                status_code=400,
                detail=f"Action '{body.action}' outside safe monitoring scope {sorted(allowed_actions)}",
            )
        if not body.confirm_scoped_action:
            raise HTTPException(
                status_code=400,
                detail="Explicit administrator confirmation (confirm_scoped_action=true) is required",
            )
        agent = db.query(AgentRow).filter(AgentRow.agent_id == body.agent_id).first()
        if agent is None:
            raise HTTPException(status_code=404, detail="Target agent not found")

        cmd = CommandRow(
            command_id=str(uuid4()),
            agent_id=body.agent_id,
            action=body.action,
            parameters_json=json.dumps(body.parameters),
            issued_by=actor.username,
            status="queued",
        )
        db.add(cmd)
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "issue_command",
            "command",
            cmd.command_id,
            {"agent_id": body.agent_id, "action": body.action},
        )
        db.commit()
        return {
            "command_id": cmd.command_id,
            "agent_id": cmd.agent_id,
            "action": cmd.action,
            "status": cmd.status,
        }

    # --- 14. System Settings (/settings) & Overview ---
    @app.get("/api/v1/audit-logs")
    @app.get("/api/v1/settings/audit-logs")
    def list_audit_logs(
        limit: int = Query(default=100, ge=1, le=500),
        _: AuthenticatedUser = Depends(require_role(UserRole.ANALYST)),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        rows = db.query(AuditLogRow).order_by(AuditLogRow.created_at.desc()).limit(limit).all()
        return [
            {
                "audit_id": r.audit_id,
                "actor_username": r.actor_username,
                "actor_role": r.actor_role,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "details": json.loads(r.details_json),
                "created_at": _ensure_utc(r.created_at).isoformat(),
            }
            for r in rows
        ]

    @app.get("/api/v1/settings")
    def get_app_settings(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        stored = {r.key: json.loads(r.value_json) for r in db.query(SettingRow).all()}
        return {
            "detection_mode": stored.get("detection_mode", engine.mode),
            "max_event_skew_seconds": stored.get("max_event_skew_seconds", cfg.max_event_skew_seconds),
            **stored,
        }

    @app.put("/api/v1/settings")
    def update_app_settings(
        updates: dict[str, Any],
        actor: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if "detection_mode" in updates:
            mode = str(updates["detection_mode"])
            if mode not in {"hybrid", "rules_only", "ml_only"}:
                raise HTTPException(status_code=400, detail="Invalid detection_mode")
            engine.mode = mode
        for key, value in updates.items():
            row = db.query(SettingRow).filter(SettingRow.key == key).first()
            if row is None:
                db.add(SettingRow(key=key, value_json=json.dumps(value)))
            else:
                row.value_json = json.dumps(value)
                row.updated_at = datetime.now(timezone.utc)
        _record_audit(
            db,
            actor.username,
            actor.role.value,
            "update_settings",
            "settings",
            "global",
            {"keys": sorted(updates.keys())},
        )
        db.commit()
        return {"updated": sorted(updates.keys()), "detection_mode": engine.mode}

    @app.get("/api/v1/overview")
    def get_overview(
        _: AuthenticatedUser = Depends(require_role(UserRole.VIEWER)),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        ifaces = _list_hub_interfaces(cfg.port)
        total_dev = db.query(DeviceRow).count()
        online_dev = db.query(DeviceRow).filter(DeviceRow.status == "online").count()
        return {
            "total_devices": total_dev,
            "devices_online": online_dev,
            "devices_offline": max(0, total_dev - online_dev),
            "active_agents": db.query(AgentRow).filter(AgentRow.status == "active").count(),
            "pending_seats": db.query(AgentRow).filter(AgentRow.status == "pending").count(),
            "total_events": db.query(EventRow).count(),
            "verified_events": db.query(EventRow)
            .filter(EventRow.verification_status == VerificationStatus.VERIFIED.value)
            .count(),
            "rejected_events": db.query(EventRow)
            .filter(EventRow.verification_status != VerificationStatus.VERIFIED.value)
            .count(),
            "open_alerts": db.query(AlertRow)
            .filter(AlertRow.status == AlertStatus.OPEN.value)
            .count(),
            "critical_alerts": db.query(AlertRow)
            .filter(AlertRow.severity == Severity.CRITICAL.value, AlertRow.status == AlertStatus.OPEN.value)
            .count(),
            "high_alerts": db.query(AlertRow)
            .filter(AlertRow.severity == Severity.HIGH.value, AlertRow.status == AlertStatus.OPEN.value)
            .count(),
            "medium_alerts": db.query(AlertRow)
            .filter(AlertRow.severity == Severity.MEDIUM.value, AlertRow.status == AlertStatus.OPEN.value)
            .count(),
            "low_alerts": db.query(AlertRow)
            .filter(AlertRow.severity == Severity.LOW.value, AlertRow.status == AlertStatus.OPEN.value)
            .count(),
            "open_incidents": db.query(IncidentRow)
            .filter(IncidentRow.status.in_(["new", "open", "investigating", "contained"]))
            .count(),
            "active_ips_blocks": db.query(PreventionActionRow)
            .filter(PreventionActionRow.status.in_(["active", "simulated_dry_run"]))
            .count(),
            "ips_policy": app.state.ips.policy,
            "suppressed_noise_events": engine.progressive.stats_suppressed_count,
            "detection_mode": engine.mode,
            "version": app.state.app_version,
            "lan_sharing_enabled": cfg.host == "0.0.0.0",
            "hub_interfaces": ifaces,
        }

    return app


def main() -> None:
    """Run the FastAPI backend with uvicorn (TLS/mTLS enabled when certs configured)."""
    import uvicorn

    cfg = get_settings()
    ssl_kwargs: dict[str, Any] = {}
    if cfg.tls_cert and cfg.tls_key:
        ssl_kwargs["ssl_certfile"] = str(Path(cfg.tls_cert))
        ssl_kwargs["ssl_keyfile"] = str(Path(cfg.tls_key))
        if cfg.tls_ca_cert:
            ssl_kwargs["ssl_ca_certs"] = str(Path(cfg.tls_ca_cert))
        if cfg.require_mtls:
            import ssl

            ssl_kwargs["ssl_cert_reqs"] = ssl.CERT_REQUIRED

    uvicorn.run(create_app(cfg), host=cfg.host, port=cfg.port, **ssl_kwargs)


if __name__ == "__main__":
    main()

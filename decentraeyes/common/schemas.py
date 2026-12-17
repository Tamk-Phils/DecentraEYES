"""Canonical Pydantic schemas for DecentraEYES telemetry, alerts, incidents, and APIs."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


class UserRole(str, Enum):
    """Role-based access control levels defined in Section 8."""

    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


class AgentType(str, Enum):
    """Supported monitoring agent and sensor types."""

    ENDPOINT_LINUX = "endpoint_linux"
    ENDPOINT_WINDOWS = "endpoint_windows"
    NETWORK_COLLECTOR = "network_collector"
    WIRELESS_SENSOR = "wireless_sensor"


class AgentStatus(str, Enum):
    PENDING = "pending"
    ACTIVE = "active"
    DENIED = "denied"
    REVOKED = "revoked"


class VerificationStatus(str, Enum):
    VERIFIED = "verified"
    REJECTED_INVALID_SIGNATURE = "rejected_invalid_signature"
    REJECTED_UNKNOWN_AGENT = "rejected_unknown_agent"
    REJECTED_REVOKED_AGENT = "rejected_revoked_agent"
    REJECTED_TAMPERED_HASH = "rejected_tampered_hash"
    REJECTED_STALE_TIMESTAMP = "rejected_stale_timestamp"
    REJECTED_REPLAY = "rejected_replay"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DetectionLayer(str, Enum):
    RULE = "rule"
    STATISTICAL = "statistical"
    ML_RANDOM_FOREST = "ml_random_forest"
    ML_ISOLATION_FOREST = "ml_isolation_forest"
    HYBRID = "hybrid"


class AlertStatus(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    CONFIRMED = "confirmed"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    DISMISSED = "dismissed"


class IncidentStatus(str, Enum):
    NEW = "new"
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class TelemetryEvent(BaseModel):
    """Standard JSON telemetry event collected by endpoint, network, or wireless sensors."""

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    agent_id: str
    device_id: str
    source_type: AgentType
    event_type: str
    timestamp: datetime = Field(default_factory=utc_now)
    sequence: int = Field(default=0, ge=0)
    severity_hint: Severity = Severity.LOW
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    bssid: str | None = None
    ssid: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


class SignedEventEnvelope(BaseModel):
    """Cryptographically signed event envelope sent from agents to the central backend."""

    event: TelemetryEvent
    payload_hash: str
    signature: str
    key_id: str | None = None


class IntegrityMetadata(BaseModel):
    """Section 8 canonical integrity block."""

    hash_algorithm: str = "SHA-256"
    signature_algorithm: str = "Ed25519"
    payload_hash: str | None = None
    signature: str


class CanonicalSpecEvent(BaseModel):
    """Section 8 canonical flat event envelope."""

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    agent_id: str
    device_id: str
    event_type: str
    source: str
    timestamp: datetime = Field(default_factory=utc_now)
    severity: Severity = Severity.LOW
    details: dict[str, Any] = Field(default_factory=dict)
    integrity: IntegrityMetadata

    def to_internal_event(self) -> TelemetryEvent:
        source_map = {
            "linux_agent": AgentType.ENDPOINT_LINUX,
            "endpoint_linux": AgentType.ENDPOINT_LINUX,
            "windows_agent": AgentType.ENDPOINT_WINDOWS,
            "endpoint_windows": AgentType.ENDPOINT_WINDOWS,
            "network_collector": AgentType.NETWORK_COLLECTOR,
            "wireless_sensor": AgentType.WIRELESS_SENSOR,
        }
        event_type_map = {
            "login_failure": "auth_login_failed",
            "login_success": "auth_login_success",
        }
        st = source_map.get(self.source.lower(), AgentType.ENDPOINT_LINUX)
        et = event_type_map.get(self.event_type, self.event_type)
        return TelemetryEvent(
            event_id=self.event_id,
            agent_id=self.agent_id,
            device_id=self.device_id,
            source_type=st,
            event_type=et,
            timestamp=self.timestamp,
            severity_hint=self.severity,
            source_ip=self.details.get("source_ip"),
            destination_ip=self.details.get("destination_ip"),
            username=self.details.get("username"),
            bssid=self.details.get("bssid"),
            ssid=self.details.get("ssid"),
            payload=self.details,
        )

    def canonical_signing_body(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "agent_id": self.agent_id,
            "device_id": self.device_id,
            "event_type": self.event_type,
            "source": self.source,
            "timestamp": self.timestamp,
            "severity": self.severity.value,
            "details": self.details,
        }


class BatchIngestRequest(BaseModel):
    """Batch upload payload used when flushing queued offline events."""

    envelopes: list[SignedEventEnvelope | CanonicalSpecEvent]


class AgentRegistrationRequest(BaseModel):
    agent_id: str
    hostname: str
    os_name: str
    agent_type: AgentType
    public_key_pem: str
    ip_address: str | None = None
    mtls_fingerprint: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class SeatStatusResponse(BaseModel):
    agent_id: str
    status: AgentStatus
    approved: bool
    message: str


class AgentResponse(BaseModel):
    agent_id: str
    hostname: str
    os_name: str
    agent_type: AgentType
    status: AgentStatus
    key_id: str
    ip_address: str | None = None
    last_seen: datetime | None = None
    created_at: datetime


class EventIngestResponse(BaseModel):
    event_id: str
    accepted: bool
    duplicate: bool = False
    verification_status: VerificationStatus
    alerts_triggered: list[str] = Field(default_factory=list)
    incident_id: str | None = None
    reason: str | None = None


class AlertOut(BaseModel):
    alert_id: str
    event_id: str
    device_id: str
    agent_id: str
    title: str
    description: str
    explanation: str
    severity: Severity
    detection_layer: DetectionLayer
    rule_or_model: str
    confidence: float = 1.0
    status: AlertStatus
    source_ip: str | None = None
    source_device_name: str | None = None
    source_mac: str | None = None
    incident_id: str | None = None
    created_at: datetime


class IncidentOut(BaseModel):
    incident_id: str
    title: str
    summary: str
    severity: Severity
    status: IncidentStatus
    correlation_key: str
    assigned_analyst: str | None = None
    resolution_details: str | None = None
    affected_devices: list[str] = Field(default_factory=list)
    alert_ids: list[str] = Field(default_factory=list)
    source_ips: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class IncidentNoteCreate(BaseModel):
    note: str
    evidence_ref: str | None = None


class IncidentNoteOut(BaseModel):
    note_id: str
    incident_id: str
    author: str
    note: str
    evidence_ref: str | None = None
    created_at: datetime


class IncidentUpdateRequest(BaseModel):
    status: str | None = None
    severity: Severity | None = None
    assigned_analyst: str | None = None
    resolution_details: str | None = None
    notes: str | None = None


class RuleConfigUpdate(BaseModel):
    enabled: bool | None = None
    threshold: int | None = Field(default=None, ge=1, le=10000)


class ReportExportRequest(BaseModel):
    domain: str = "security_overview"
    fmt: str = "pdf"
    incident_id: str | None = None


class MLRetrainRequest(BaseModel):
    dataset_name: str = "synthetic_hybrid_lab"
    rf_estimators: int = Field(default=25, ge=5, le=200)
    if_estimators: int = Field(default=40, ge=10, le=200)


class ApprovedAPCreate(BaseModel):
    ssid: str
    bssid: str
    encryption: str = "WPA2-PSK"
    channel: int | None = None
    notes: str | None = None


class ApprovedAPOut(ApprovedAPCreate):
    ap_id: str
    created_at: datetime


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: UserRole


class UserCreateRequest(BaseModel):
    username: str
    password: str
    role: UserRole = UserRole.VIEWER
    email: str | None = None


class StatusUpdateRequest(BaseModel):
    status: str
    notes: str | None = None


class CommandRequest(BaseModel):
    agent_id: str
    action: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    confirm_scoped_action: bool = False


class EvidenceBundle(BaseModel):
    """Tamper-evident forensic evidence package exported by analysts/admins."""

    bundle_id: str = Field(default_factory=lambda: str(uuid4()))
    exported_at: datetime = Field(default_factory=utc_now)
    exported_by: str
    incident_id: str | None = None
    events: list[dict[str, Any]]
    alerts: list[dict[str, Any]]
    audit_logs: list[dict[str, Any]]
    manifest_sha256: str
    backend_signature: str | None = None


class EvaluationMetrics(BaseModel):
    mode: str
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    recall: float
    false_positive_rate: float
    precision: float
    f1_score: float
    avg_detection_delay_ms: float
    integrity_rejection_rate: float = 0.0

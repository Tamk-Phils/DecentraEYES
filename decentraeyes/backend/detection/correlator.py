"""Cross-source alert correlation into unified Incidents."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy.orm import Session

from decentraeyes.backend.database import AlertRow, IncidentRow
from decentraeyes.common.schemas import Severity

SEVERITY_ORDER = {
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}


def _max_severity(a: str, b: str) -> str:
    return a if SEVERITY_ORDER.get(a, 1) >= SEVERITY_ORDER.get(b, 1) else b


class IncidentCorrelator:
    """Links related alerts across endpoint, network, and wireless sources."""

    def __init__(self, window_minutes: int = 15) -> None:
        self.window_minutes = window_minutes

    def correlate_alert(
        self,
        db: Session,
        alert: AlertRow,
        bssid: str | None = None,
    ) -> str:
        """Attach an alert to a matching active incident or create a new incident."""
        if alert.source_ip:
            corr_key = f"ip:{alert.source_ip}"
        elif bssid:
            corr_key = f"bssid:{bssid.upper()}"
        else:
            corr_key = f"device:{alert.device_id}"

        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(minutes=self.window_minutes)
        candidates = (
            db.query(IncidentRow)
            .filter(
                IncidentRow.correlation_key == corr_key,
                IncidentRow.status.in_(["open", "investigating"]),
            )
            .order_by(IncidentRow.updated_at.desc())
            .all()
        )

        matched: IncidentRow | None = None
        for inc in candidates:
            updated = inc.updated_at
            if updated.tzinfo is None:
                updated = updated.replace(tzinfo=timezone.utc)
            if updated >= cutoff:
                matched = inc
                break

        if matched is None:
            incident_id = str(uuid4())
            title = (
                f"Correlated activity from {alert.source_ip}"
                if alert.source_ip
                else f"Security incident on {alert.device_id}"
            )
            matched = IncidentRow(
                incident_id=incident_id,
                title=title,
                summary=alert.description,
                severity=alert.severity,
                status="open",
                correlation_key=corr_key,
                affected_devices_json=json.dumps([alert.device_id]),
                alert_ids_json=json.dumps([alert.alert_id]),
                source_ips_json=json.dumps([alert.source_ip] if alert.source_ip else []),
                created_at=now,
                updated_at=now,
            )
            db.add(matched)
            db.flush()
            alert.incident_id = incident_id
            return incident_id

        devices = set(json.loads(matched.affected_devices_json))
        devices.add(alert.device_id)
        alert_ids = list(json.loads(matched.alert_ids_json))
        if alert.alert_id not in alert_ids:
            alert_ids.append(alert.alert_id)
        ips = set(json.loads(matched.source_ips_json))
        if alert.source_ip:
            ips.add(alert.source_ip)

        matched.severity = _max_severity(matched.severity, alert.severity)
        matched.affected_devices_json = json.dumps(sorted(devices))
        matched.alert_ids_json = json.dumps(alert_ids)
        matched.source_ips_json = json.dumps(sorted(ips))
        matched.summary = (
            f"{len(alert_ids)} linked alerts across {len(devices)} device(s): latest '{alert.title}'."
        )
        matched.updated_at = now
        alert.incident_id = matched.incident_id
        return matched.incident_id

"""PDF and CSV security & forensic report generation across all 8 DecentraEYES domains."""

from __future__ import annotations

import csv
import hashlib
import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from decentraeyes.backend.database import (
    AlertRow,
    ApprovedAPRow,
    DeviceRow,
    EventRow,
    IncidentRow,
    IntegrityRecordRow,
)

REPORT_DOMAINS = (
    "security_overview",
    "endpoint_activity",
    "network_monitoring",
    "wireless_security",
    "threat_detection",
    "incident_history",
    "integrity_verification",
    "ml_evaluation",
)


def _gather_domain_rows(
    db: Session,
    domain: str,
    ml_status: dict[str, Any],
) -> tuple[str, dict[str, Any], list[str], list[list[Any]]]:
    """Collect title, summary KPIs, headers, and rows for a requested report domain."""
    if domain == "endpoint_activity":
        devices = db.query(DeviceRow).all()
        headers = ["Device ID", "Hostname", "OS", "IP", "CPU %", "Memory %", "Status"]
        rows = [
            [d.device_id, d.hostname, d.os_name, d.ip_address or "", d.cpu_percent, d.memory_percent, d.status]
            for d in devices
        ]
        summary = {"total_devices": len(devices), "online": sum(1 for d in devices if d.status == "online")}
        return "Endpoint Activity Report", summary, headers, rows

    if domain == "network_monitoring":
        events = db.query(EventRow).filter(EventRow.event_type.like("net_%")).order_by(EventRow.received_at.desc()).limit(250).all()
        headers = ["Event ID", "Agent", "Type", "Source IP", "Dest IP", "Verified", "Timestamp"]
        rows = [
            [e.event_id[:8], e.agent_id, e.event_type, e.source_ip or "", e.destination_ip or "", e.verification_status, e.event_timestamp.isoformat()]
            for e in events
        ]
        summary = {"network_events": len(events)}
        return "Network Monitoring Report", summary, headers, rows

    if domain == "wireless_security":
        aps = db.query(ApprovedAPRow).all()
        events = db.query(EventRow).filter(EventRow.event_type.like("wifi_%")).order_by(EventRow.received_at.desc()).limit(250).all()
        headers = ["Event ID", "Type", "SSID", "BSSID", "Verified", "Timestamp"]
        rows = [
            [e.event_id[:8], e.event_type, e.ssid or "", e.bssid or "", e.verification_status, e.event_timestamp.isoformat()]
            for e in events
        ]
        summary = {"approved_aps": len(aps), "wireless_events": len(events)}
        return "Wireless Security Report", summary, headers, rows

    if domain == "threat_detection":
        alerts = db.query(AlertRow).order_by(AlertRow.created_at.desc()).limit(250).all()
        headers = ["Alert ID", "Severity", "Layer", "Rule/Model", "Device", "Status", "Title"]
        rows = [
            [a.alert_id[:8], a.severity, a.detection_layer, a.rule_or_model, a.device_id, a.status, a.title]
            for a in alerts
        ]
        summary = {"total_alerts": len(alerts), "open_alerts": sum(1 for a in alerts if a.status == "open")}
        return "Threat Detection Report", summary, headers, rows

    if domain == "incident_history":
        incs = db.query(IncidentRow).order_by(IncidentRow.updated_at.desc()).limit(200).all()
        headers = ["Incident ID", "Severity", "Status", "Key", "Analyst", "Title"]
        rows = [
            [i.incident_id[:8], i.severity, i.status, i.correlation_key, i.assigned_analyst or "unassigned", i.title]
            for i in incs
        ]
        summary = {"total_incidents": len(incs)}
        return "Incident History Report", summary, headers, rows

    if domain == "integrity_verification":
        recs = db.query(IntegrityRecordRow).order_by(IntegrityRecordRow.created_at.desc()).limit(250).all()
        headers = ["Record ID", "Event ID", "Agent", "Status", "Payload Hash", "Reason"]
        rows = [
            [r.record_id[:8], r.event_id[:8], r.agent_id, r.verification_status, r.payload_hash[:16], r.reason or ""]
            for r in recs
        ]
        summary = {
            "total_records": len(recs),
            "verified": sum(1 for r in recs if r.verification_status == "verified"),
            "rejected": sum(1 for r in recs if r.verification_status != "verified"),
        }
        return "Cryptographic Integrity Verification Report", summary, headers, rows

    if domain == "ml_evaluation":
        ev = ml_status.get("last_evaluation", {})
        headers = ["Model Version", "Provenance", "Accuracy", "Precision", "Recall", "F1-Score", "FPR"]
        rows = [[
            ml_status.get("model_version", "v1.0.0"),
            ml_status.get("dataset_provenance", ""),
            ev.get("accuracy", 0.0),
            ev.get("precision", 0.0),
            ev.get("recall", 0.0),
            ev.get("f1_score", 0.0),
            ev.get("false_positive_rate", 0.0),
        ]]
        summary = {"trained_samples": ml_status.get("trained_samples", 0), "confusion_matrix": ev.get("confusion_matrix", [])}
        return "Machine Learning Evaluation Report", summary, headers, rows

    # Default: security_overview
    alerts = db.query(AlertRow).order_by(AlertRow.created_at.desc()).limit(100).all()
    headers = ["Alert ID", "Severity", "Layer", "Device", "Status", "Title"]
    rows = [[a.alert_id[:8], a.severity, a.detection_layer, a.device_id, a.status, a.title] for a in alerts]
    summary = {
        "devices": db.query(DeviceRow).count(),
        "events": db.query(EventRow).count(),
        "alerts": db.query(AlertRow).count(),
        "incidents": db.query(IncidentRow).count(),
    }
    return "Security Overview Report", summary, headers, rows


def generate_report_file(
    db: Session,
    domain: str,
    fmt: str,
    generated_by: str,
    out_dir: Path,
    ml_status: dict[str, Any],
) -> tuple[Path, str]:
    """Generate a PDF or CSV report and return (file_path, sha256_hex)."""
    if domain not in REPORT_DOMAINS:
        raise ValueError(f"Unsupported report domain '{domain}'. Valid: {REPORT_DOMAINS}")
    fmt_low = fmt.lower()
    if fmt_low not in {"pdf", "csv"}:
        raise ValueError("Report format must be 'pdf' or 'csv'")

    title, summary, headers, rows = _gather_domain_rows(db, domain, ml_status)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_path = out_dir / f"decentraeyes_{domain}_{ts_tag}.{fmt_low}"

    if fmt_low == "csv":
        with out_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Report", title])
            writer.writerow(["Generated By", generated_by])
            writer.writerow(["Generated At (UTC)", datetime.now(timezone.utc).isoformat()])
            writer.writerow(["Summary", json.dumps(summary)])
            writer.writerow([])
            writer.writerow(headers)
            writer.writerows(rows)
    else:
        summary_html = "".join(
            f"<li><b>{html.escape(str(k))}:</b> {html.escape(str(v))}</li>"
            for k, v in summary.items()
        )
        th_html = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
        tr_html = "".join(
            "<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in r) + "</tr>"
            for r in rows
        )
        doc_html = f"""<!DOCTYPE html>
        <html><head><meta charset="utf-8"><style>
        body {{ font-family: sans-serif; color: #17243a; margin: 28px; }}
        h1 {{ color: #102b55; border-bottom: 2px solid #174ea6; padding-bottom: 6px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 14px; font-size: 11px; }}
        th, td {{ border: 1px solid #cbd5e1; padding: 6px; text-align: left; }}
        th {{ background: #eaf1ff; color: #102b55; }}
        .meta {{ color: #475569; font-size: 12px; margin-bottom: 12px; }}
        </style></head><body>
        <h1>DecentraEYES — {html.escape(title)}</h1>
        <div class="meta">Generated by <b>{html.escape(generated_by)}</b> at {datetime.now(timezone.utc).isoformat()}</div>
        <ul>{summary_html}</ul>
        <table><thead><tr>{th_html}</tr></thead><tbody>{tr_html}</tbody></table>
        </body></html>"""
        import weasyprint

        pdf_bytes = weasyprint.HTML(string=doc_html).write_pdf()
        out_path.write_bytes(pdf_bytes)

    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    return out_path, digest

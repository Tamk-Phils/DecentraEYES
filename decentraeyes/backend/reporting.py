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

DOMAIN_ALIASES: dict[str, str] = {
    "executive": "security_overview",
    "overview": "security_overview",
    "alerts": "threat_detection",
    "threats": "threat_detection",
    "devices": "endpoint_activity",
    "endpoints": "endpoint_activity",
    "network": "network_monitoring",
    "networks": "network_monitoring",
    "wireless": "wireless_security",
    "wifi": "wireless_security",
    "incidents": "incident_history",
    "integrity": "integrity_verification",
    "fim": "integrity_verification",
    "ml": "ml_evaluation",
}


def normalize_report_domain(domain: str) -> str:
    """Resolve friendly report domain aliases to canonical REPORT_DOMAINS values."""
    clean = str(domain or "").strip().lower()
    return DOMAIN_ALIASES.get(clean, clean)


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


def _build_minimal_pdf(lines: list[str]) -> bytes:
    """Zero-dependency valid PDF-1.4 fallback when WeasyPrint native libs are unavailable."""
    def _esc(s: str) -> str:
        ascii_s = s.encode("latin-1", "replace").decode("latin-1")
        return ascii_s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    text_cmds = ["BT", "/F1 11 Tf", "50 760 Td", "15 TL"]
    for idx, ln in enumerate(lines[:44]):
        text_cmds.append(f"({_esc(ln[:105])}) Tj" if idx == 0 else f"T* ({_esc(ln[:105])}) Tj")
    text_cmds.append("ET")
    stream_bytes = "\n".join(text_cmds).encode("latin-1")

    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("latin-1") + stream_bytes + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("latin-1"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
    out.extend(f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1"))
    return bytes(out)


def generate_report_file(
    db: Session,
    domain: str,
    fmt: str,
    generated_by: str,
    out_dir: Path,
    ml_status: dict[str, Any],
) -> tuple[Path, str]:
    """Generate a PDF or CSV report and return (file_path, sha256_hex)."""
    domain = normalize_report_domain(domain)
    if domain not in REPORT_DOMAINS:
        raise ValueError(f"Unsupported report domain '{domain}'. Valid: {REPORT_DOMAINS}")
    fmt_low = fmt.lower()
    if fmt_low not in {"pdf", "csv"}:
        raise ValueError("Report format must be 'pdf' or 'csv'")

    title, summary, headers, rows = _gather_domain_rows(db, domain, ml_status)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    out_path = (out_dir / f"decentraeyes_{domain}_{ts_tag}.{fmt_low}").resolve()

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
        try:
            import weasyprint

            pdf_bytes = weasyprint.HTML(string=doc_html).write_pdf()
        except (ImportError, OSError):
            plain_lines = [
                f"DecentraEYES - {title}",
                f"Generated by {generated_by} at {datetime.now(timezone.utc).isoformat()}",
                f"Summary: {json.dumps(summary)}",
                " | ".join(headers),
                "-" * 85,
            ] + [" | ".join(str(c) for c in r) for r in rows]
            pdf_bytes = _build_minimal_pdf(plain_lines)
        out_path.write_bytes(pdf_bytes)

    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    return out_path, digest

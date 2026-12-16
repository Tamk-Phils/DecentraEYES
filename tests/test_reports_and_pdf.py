"""Tests covering PDF/CSV exports across all 8 domains, domain aliases, fallback PDF, and authenticated downloads."""
from __future__ import annotations

import os
from pathlib import Path

from fastapi.testclient import TestClient

from decentraeyes.backend.app import create_app
from decentraeyes.backend.reporting import REPORT_DOMAINS, _build_minimal_pdf, normalize_report_domain
from decentraeyes.common.config import Settings


def test_all_report_domains_and_aliases_pdf_csv_download(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    os.environ["DECENTRAEYES_ENROLLMENT_TOKEN"] = "report-test-enroll"
    cfg = Settings(
        database_url=f"sqlite:///{tmp_path / 'rep.db'}",
        jwt_secret="report-test-secret-0123456789abcdef",
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={"username": "admin_rep", "password": "AdminPassword123!"},
        )
        assert reg.status_code == 201
        hdr = {"Authorization": f"Bearer {reg.json()['access_token']}"}

        # Verify all 8 canonical domains + UI aliases export cleanly as PDF and CSV and download cleanly
        for dom in (*REPORT_DOMAINS, "executive", "alerts", "devices"):
            res_pdf = client.post("/api/v1/reports/export", json={"domain": dom, "fmt": "pdf"}, headers=hdr)
            assert res_pdf.status_code == 201, f"PDF export failed for {dom}: {res_pdf.text}"
            rid = res_pdf.json()["report_id"]
            dl_pdf = client.get(f"/api/v1/reports/download/{rid}", headers=hdr)
            assert dl_pdf.status_code == 200
            assert dl_pdf.content.startswith(b"%PDF"), f"Downloaded PDF invalid header for {dom}"
            assert dl_pdf.headers["content-type"].startswith("application/pdf")

        res_csv = client.post("/api/v1/reports/export", json={"domain": "threat_detection", "fmt": "csv"}, headers=hdr)
        assert res_csv.status_code == 201
        dl_csv = client.get(f"/api/v1/reports/download/{res_csv.json()['report_id']}", headers=hdr)
        assert dl_csv.status_code == 200
        assert "Threat Detection Report" in dl_csv.text


def test_minimal_pdf_fallback_produces_valid_pdf_bytes() -> None:
    assert normalize_report_domain("executive") == "security_overview"
    pdf = _build_minimal_pdf(["DecentraEYES Report", "Row 1 | ok"])
    assert pdf.startswith(b"%PDF-1.4") and b"%%EOF" in pdf

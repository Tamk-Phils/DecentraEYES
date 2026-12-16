# DecentraEYES

Hybrid distributed-centralized cybersecurity monitoring platform for **endpoints (Windows & Linux)**, **networks (TShark & Scapy)**, and **Wi-Fi (Kismet)**, built according to [DecentraEYES_Interactive_Implementation_Guide.html](DecentraEYES_Interactive_Implementation_Guide.html).

## Architecture Overview

- **Desktop Control Centre (`decentraeyes/desktop`)**: PySide6 (with PyQt6 fallback) desktop app implementing all 10 administrator modules, backed by a local SQLite cache and pending-action sync queue for temporary backend outages.
- **Central Backend (`decentraeyes/backend`)**: FastAPI service with Ed25519 signature + SHA-256 hash verification, JWT/Supabase-compatible RBAC (`viewer`, `analyst`, `admin`), PostgreSQL/Supabase schema (`decentraeyes/backend/migrations/001_initial_schema.sql`), SQLite dev fallback, audit logging, scoped Command Center, and signed forensic evidence export.
- **3-Layer Hybrid Detection Engine (`decentraeyes/backend/detection`)**:
  1. **Rules**: Brute-force login, suspicious processes, File Integrity Monitoring (FIM), port scans, ARP spoofing, rogue AP, evil twin, deauth flood, weak encryption.
  2. **Statistical Baselines**: Rolling Z-score anomaly checks on host metrics, traffic volume, and wireless frames.
  3. **Machine Learning**: Random Forest classifier + Isolation Forest anomaly detector over normalized telemetry vectors (`UNSW-NB15` / `CICIDS2017` CSV adapter included).
  4. **Incident Correlator**: Links related endpoint, network, and wireless alerts into unified incidents.
- **Monitoring Agents & Sensors (`decentraeyes/agents`)**:
  - `endpoint_linux.py` & `endpoint_windows.py` (logins, processes, SHA-256 FIM, connections/ports, CPU/mem/disk, SQLite FIFO offline queue).
  - `network_collector.py` (Scapy packet/PCAP analysis, TShark capture parsing, firewall/switch syslog parsing).
  - `wireless_sensor.py` (Kismet REST API ingestion, rogue AP / evil twin / deauth flood / weak encryption detection).
- **Controlled Laboratory Evaluation (`decentraeyes/evaluation`)**: Self-contained benchmark comparing `rules_only`, `ml_only`, and `hybrid` modes across Recall, Precision, FPR, F1, detection delay, integrity rejection rate, offline queue recovery, and agent resource footprint.

## Quick Start (One Command — Real Data Only)

To launch the complete DecentraEYES stack (**FastAPI Backend + Live Local Endpoint Agent + Desktop Control Centre UI**) using **real local data only** (no simulated demo data):

```bash
python3 run_decentraeyes.py --reset
```

To allow other machines or virtual machines (Ubuntu/Windows VMs) to connect over your network:

```bash
python3 run_decentraeyes.py --lan --reset
```

When the window opens, you are automatically signed in as `admin` and can explore all 11+ modules (Security Overview, Endpoint Management, Network Operations, Wireless Security, Threat Detection, AI Analytics, Incident Response, Integrity Monitoring, Command Center, Reports & Forensics, System Settings, and About).

## Manual / Distributed Deployment

1. Copy `.env.example` to `.env` and configure secrets (do not commit `.env`).
2. Start the backend:
   ```bash
   DECENTRAEYES_BOOTSTRAP_ADMIN_USER=admin \
   DECENTRAEYES_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
   DECENTRAEYES_ENROLLMENT_TOKEN='<enroll-secret>' \
   python3 -m decentraeyes.backend.app
   ```
3. Run an endpoint agent, network collector, or wireless sensor:
   ```bash
   python3 -m decentraeyes.agents.endpoint_linux --agent-id linux-1 --enroll-token '<enroll-secret>'
   python3 -m decentraeyes.agents.network_collector --agent-id net-1 --pcap capture.pcap --once
   python3 -m decentraeyes.agents.wireless_sensor --agent-id wifi-1 --check-interface
   ```
4. Launch the desktop control centre:
   ```bash
   python3 -m decentraeyes.desktop.app
   ```
5. Run the controlled evaluation benchmark:
   ```bash
   python3 -m decentraeyes.evaluation.simulator
   ```
6. Run the automated test suite:
   ```bash
   pytest -v
   ```

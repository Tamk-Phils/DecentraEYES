# DecentraEYES System Architecture

## Hybrid Distributed–Centralized Design

DecentraEYES is structured around six interconnected Python components:

1. **DecentraEYES Desktop (`decentraeyes/desktop`)**: Native Qt Control Centre (`PySide6` with `PyQt6` fallback) implementing 11 operational modules, Light/Dark QSS themes, non-blocking `QThread` background refresh, and local SQLite caching.
2. **Windows Monitoring Agent (`decentraeyes/agents/endpoint_windows.py`)**: Background collector for Windows Security Event Logs (`4624`, `4625`, `4688`, `7045`), processes, services, SHA-256 FIM, sockets, and CPU/RAM/disk.
3. **Linux Monitoring Agent (`decentraeyes/agents/endpoint_linux.py`)**: Systemd-ready collector for `/var/log/auth.log`, processes, systemd service changes, SHA-256 FIM, listening ports, and host metrics.
4. **Wireless Security Sensor (`decentraeyes/agents/wireless_sensor.py`)**: Dedicated Linux sensor integrating with Kismet REST API and monitor-mode interfaces (`iw`) to detect rogue APs, evil twins, deauthentication floods, and weak encryption.
5. **Network Monitoring Collector (`decentraeyes/agents/network_collector.py`)**: TShark and Scapy packet/flow summarizer detecting horizontal/vertical port scans, ARP cache poisoning, and device syslog anomalies.
6. **Central FastAPI Backend (`decentraeyes/backend`)**: Enforces Ed25519 + SHA-256 signature verification, replay/duplicate protection, 3-layer hybrid detection (Rules + Rolling Z-Score + Random Forest / Isolation Forest), cross-source incident correlation, RBAC (`viewer`, `analyst`, `admin`), PDF/CSV/forensic reporting, and Supabase PostgreSQL persistence (`decentraeyes/backend/migrations/001_initial_schema.sql` & `002_full_22_table_rls_schema.sql`).

## Cryptographic Integrity & Offline Resilience

- Every event is hashed (SHA-256 over canonical JSON) and signed (Ed25519) using the agent's private key stored outside source code.
- Both `SignedEventEnvelope` and the Section 8 flat `CanonicalSpecEvent` JSON format are verified on ingestion.
- Invalid signatures, tampered payloads, stale timestamps, or revoked agents are rejected with HTTP `403` and recorded in `integrity_records`.
- Agents persist undelivered envelopes in a local SQLite WAL queue (`PersistentEventQueue`) and flush with exponential backoff + `event_id` deduplication upon reconnection.

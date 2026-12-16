-- DecentraEYES Supabase PostgreSQL Schema
-- Covers: Users, Devices, Agents, Events, Alerts, Incidents, Approved APs, Audit Logs, Settings, Commands

CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'analyst', 'admin')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    os_name TEXT NOT NULL,
    ip_address TEXT,
    status TEXT NOT NULL DEFAULT 'online',
    cpu_percent DOUBLE PRECISION DEFAULT 0,
    memory_percent DOUBLE PRECISION DEFAULT 0,
    disk_percent DOUBLE PRECISION DEFAULT 0,
    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    hostname TEXT NOT NULL,
    os_name TEXT NOT NULL,
    agent_type TEXT NOT NULL CHECK (agent_type IN ('endpoint_linux', 'endpoint_windows', 'network_collector', 'wireless_sensor')),
    public_key_pem TEXT NOT NULL,
    key_id TEXT NOT NULL,
    mtls_fingerprint TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    ip_address TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    last_seen TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'contained', 'resolved')),
    correlation_key TEXT NOT NULL,
    affected_devices_json TEXT NOT NULL DEFAULT '[]',
    alert_ids_json TEXT NOT NULL DEFAULT '[]',
    source_ips_json TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    event_type TEXT NOT NULL,
    event_timestamp TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sequence INTEGER NOT NULL DEFAULT 0,
    severity_hint TEXT NOT NULL DEFAULT 'low',
    source_ip TEXT,
    destination_ip TEXT,
    username TEXT,
    bssid TEXT,
    ssid TEXT,
    payload_json TEXT NOT NULL DEFAULT '{}',
    payload_hash TEXT NOT NULL,
    signature TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    verification_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_device_time ON events(device_id, event_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_verification ON events(verification_status);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    explanation TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    detection_layer TEXT NOT NULL CHECK (detection_layer IN ('rule', 'statistical', 'ml_random_forest', 'ml_isolation_forest', 'hybrid')),
    rule_or_model TEXT NOT NULL,
    confidence DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'investigating', 'resolved', 'false_positive')),
    source_ip TEXT,
    incident_id TEXT REFERENCES incidents(incident_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alerts_status_severity ON alerts(status, severity);

CREATE TABLE IF NOT EXISTS approved_aps (
    ap_id TEXT PRIMARY KEY,
    ssid TEXT NOT NULL,
    bssid TEXT NOT NULL UNIQUE,
    encryption TEXT NOT NULL DEFAULT 'WPA2-PSK',
    channel INTEGER,
    notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id TEXT PRIMARY KEY,
    actor_username TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS commands (
    command_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    parameters_json TEXT NOT NULL DEFAULT '{}',
    issued_by TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    result_json TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- DecentraEYES Full 22-Table Supabase PostgreSQL Schema & Row-Level Security (Section 7)
-- Complements 001_initial_schema.sql with all 22 domain tables, indexes, and RLS policies.

-- Ensure columns added in v0.2 exist on pre-existing installations
ALTER TABLE IF EXISTS incidents ADD COLUMN IF NOT EXISTS assigned_analyst TEXT;
ALTER TABLE IF EXISTS incidents ADD COLUMN IF NOT EXISTS resolution_details TEXT;

CREATE TABLE IF NOT EXISTS roles (
    role_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE CHECK (name IN ('admin', 'analyst', 'viewer')),
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS permissions (
    permission_id TEXT PRIMARY KEY,
    role_name TEXT NOT NULL REFERENCES roles(name) ON DELETE CASCADE,
    resource TEXT NOT NULL,
    action TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS profiles (
    profile_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL UNIQUE,
    email TEXT,
    role TEXT NOT NULL DEFAULT 'viewer' REFERENCES roles(name),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent_credentials (
    credential_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
    public_key_pem TEXT NOT NULL,
    key_id TEXT NOT NULL,
    mtls_fingerprint TEXT,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS security_events (
    event_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    event_timestamp TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS network_events (
    network_event_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    source_ip TEXT,
    destination_ip TEXT,
    protocol TEXT,
    bytes_total BIGINT NOT NULL DEFAULT 0,
    packet_count INTEGER NOT NULL DEFAULT 0,
    unique_dst_ports INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS wireless_access_points (
    ap_id TEXT PRIMARY KEY,
    ssid TEXT NOT NULL,
    bssid TEXT NOT NULL UNIQUE,
    encryption TEXT NOT NULL DEFAULT 'WPA2-PSK',
    channel INTEGER,
    signal_dbm INTEGER,
    approved BOOLEAN NOT NULL DEFAULT FALSE,
    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS wireless_events (
    wireless_event_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    ssid TEXT,
    bssid TEXT,
    encryption TEXT,
    deauth_count INTEGER NOT NULL DEFAULT 0,
    event_type TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS detection_rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    threshold INTEGER NOT NULL DEFAULT 5,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS machine_learning_models (
    model_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    dataset_provenance TEXT NOT NULL,
    artifact_path TEXT,
    hyperparameters_json TEXT NOT NULL DEFAULT '{}',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    trained_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS model_evaluations (
    eval_id TEXT PRIMARY KEY,
    model_id TEXT NOT NULL REFERENCES machine_learning_models(model_id) ON DELETE CASCADE,
    mode TEXT NOT NULL,
    accuracy DOUBLE PRECISION NOT NULL,
    precision_score DOUBLE PRECISION NOT NULL,
    recall_score DOUBLE PRECISION NOT NULL,
    f1_score DOUBLE PRECISION NOT NULL,
    false_positive_rate DOUBLE PRECISION NOT NULL,
    confusion_matrix_json TEXT NOT NULL DEFAULT '[[0,0],[0,0]]',
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS detection_results (
    result_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    layer TEXT NOT NULL,
    rule_or_model TEXT NOT NULL,
    score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    triggered BOOLEAN NOT NULL DEFAULT FALSE,
    explanation TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incident_notes (
    note_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    note TEXT NOT NULL,
    evidence_ref TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS integrity_records (
    record_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    reason TEXT,
    payload_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    format TEXT NOT NULL CHECK (format IN ('pdf', 'csv', 'json')),
    file_path TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    generated_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Compatibility aliases for Section 7 names when queried directly
CREATE OR REPLACE VIEW command_history AS SELECT * FROM commands;
CREATE OR REPLACE VIEW system_settings AS SELECT * FROM settings;

-- Enable Row Level Security (RLS) for Supabase PostgreSQL
ALTER TABLE IF EXISTS users ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS agent_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS events ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS incident_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS integrity_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS commands ENABLE ROW LEVEL SECURITY;

-- Example authenticated Supabase policies (service backend uses DB role; client reads obey JWT role claims)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'alerts' AND policyname = 'alerts_read_authenticated') THEN
        CREATE POLICY alerts_read_authenticated ON alerts FOR SELECT TO authenticated USING (true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'incidents' AND policyname = 'incidents_read_authenticated') THEN
        CREATE POLICY incidents_read_authenticated ON incidents FOR SELECT TO authenticated USING (true);
    END IF;
END $$;

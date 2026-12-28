-- MuhaiminX Part 4 & 6: PostgreSQL HA Immutable Hash-Chained Schema

CREATE TABLE IF NOT EXISTS invoices (
    id TEXT PRIMARY KEY,
    vendor TEXT NOT NULL,
    amount NUMERIC(14, 2) NOT NULL CHECK (amount >= 0),
    file_url TEXT,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'PAID_VERIFIED', 'STEP_UP_REVIEW', 'HARD_LOCK', 'APPROVED', 'REJECTED')),
    hash CHAR(64) NOT NULL,
    vendor_id TEXT,
    currency CHAR(3) NOT NULL DEFAULT 'USD',
    extracted_text TEXT,
    submitted_by_agent TEXT DEFAULT 'api-gateway',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS anomaly_logs (
    seq BIGSERIAL PRIMARY KEY,
    invoice_id TEXT NOT NULL REFERENCES invoices(id),
    entropy TEXT NOT NULL,
    signals JSONB NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    wipe_marker TEXT NOT NULL DEFAULT 'NONE' CHECK (wipe_marker IN ('NONE', 'WIPED_0x000000')),
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS approvals (
    seq BIGSERIAL PRIMARY KEY,
    invoice_id TEXT NOT NULL REFERENCES invoices(id),
    cfo_id TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('APPROVED', 'REJECTED')),
    signature TEXT NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('CFO', 'Finance', 'Compliance', 'Admin')),
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL,
    mfa_secret TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS receipts (
    seq BIGSERIAL PRIMARY KEY,
    invoice_id TEXT NOT NULL REFERENCES invoices(id),
    sha256 CHAR(64) NOT NULL,
    nonce TEXT NOT NULL UNIQUE,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    wipe_marker TEXT NOT NULL DEFAULT 'NONE' CHECK (wipe_marker IN ('NONE', 'WIPED_0x000000')),
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS tamper_events (
    seq BIGSERIAL PRIMARY KEY,
    table_name TEXT NOT NULL,
    reason TEXT NOT NULL,
    wipe_marker TEXT NOT NULL DEFAULT 'WIPED_0x000000' CHECK (wipe_marker IN ('WIPED_0x000000')),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL UNIQUE
);

CREATE OR REPLACE FUNCTION enforce_immutable_log()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'IMMUTABLE_LOG_VIOLATION: % rows cannot be modified or deleted', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_anomaly_logs_immutable
BEFORE UPDATE OR DELETE ON anomaly_logs
FOR EACH ROW EXECUTE FUNCTION enforce_immutable_log();

CREATE TRIGGER trg_approvals_immutable
BEFORE UPDATE OR DELETE ON approvals
FOR EACH ROW EXECUTE FUNCTION enforce_immutable_log();

CREATE TRIGGER trg_receipts_immutable
BEFORE UPDATE OR DELETE ON receipts
FOR EACH ROW EXECUTE FUNCTION enforce_immutable_log();

CREATE TRIGGER trg_tamper_events_immutable
BEFORE UPDATE OR DELETE ON tamper_events
FOR EACH ROW EXECUTE FUNCTION enforce_immutable_log();

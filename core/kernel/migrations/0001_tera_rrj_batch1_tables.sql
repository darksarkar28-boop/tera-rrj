-- Migration 0001: Batch 1 Persistent State Tables (R34-F01 .. R34-F05) & Immutable Usage Ledger
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS tera_rrj_core_f01_state_f01 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f01_tenant_status ON tera_rrj_core_f01_state_f01 (tenant_id, status, deleted_at_ms);

CREATE TABLE IF NOT EXISTS tera_rrj_core_f02_state_f02 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f02_tenant_status ON tera_rrj_core_f02_state_f02 (tenant_id, status, deleted_at_ms);

CREATE TABLE IF NOT EXISTS tera_rrj_core_f03_state_f03 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f03_tenant_status ON tera_rrj_core_f03_state_f03 (tenant_id, status, deleted_at_ms);

CREATE TABLE IF NOT EXISTS tera_rrj_core_f04_state_f04 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f04_tenant_status ON tera_rrj_core_f04_state_f04 (tenant_id, status, deleted_at_ms);

CREATE TABLE IF NOT EXISTS tera_rrj_core_f05_state_f05 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f05_tenant_status ON tera_rrj_core_f05_state_f05 (tenant_id, status, deleted_at_ms);

CREATE TABLE IF NOT EXISTS tera_rrj_usage_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    units_consumed BIGINT NOT NULL,
    recorded_at_ms BIGINT NOT NULL,
    entry_checksum TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_usage_ledger_tenant_feature ON tera_rrj_usage_ledger (tenant_id, feature_id);

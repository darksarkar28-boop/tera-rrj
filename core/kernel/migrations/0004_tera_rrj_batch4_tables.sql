-- Batch 4 (R34-F16..R34-F20) idempotent PostgreSQL DDL migrations
-- Composite tenant-scoped unique/query indexes and ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS tera_rrj_api_key_grants_f16 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    deleted BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    CONSTRAINT uq_f16_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f16_tenant_active ON tera_rrj_api_key_grants_f16 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_storage_partition_catalog_f17 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    deleted BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    CONSTRAINT uq_f17_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f17_tenant_active ON tera_rrj_storage_partition_catalog_f17 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_security_audit_ledger_f18 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    deleted BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    CONSTRAINT uq_f18_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f18_tenant_active ON tera_rrj_security_audit_ledger_f18 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_onboarding_progress_f19 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    deleted BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    CONSTRAINT uq_f19_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f19_tenant_active ON tera_rrj_onboarding_progress_f19 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_billing_entitlements_f20 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    deleted BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    CONSTRAINT uq_f20_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f20_tenant_active ON tera_rrj_billing_entitlements_f20 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_billing_usage_windows_f20 (
    window_id TEXT PRIMARY KEY,
    entitlement_id TEXT NOT NULL REFERENCES tera_rrj_billing_entitlements_f20(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    period_start_ms BIGINT NOT NULL,
    period_end_ms BIGINT NOT NULL,
    metered_units BIGINT NOT NULL,
    overage_cents BIGINT NOT NULL DEFAULT 0,
    created_at_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f20_usage_windows ON tera_rrj_billing_usage_windows_f20 (tenant_id, entitlement_id, period_start_ms DESC);

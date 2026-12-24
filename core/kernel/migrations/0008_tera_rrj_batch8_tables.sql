-- Batch 8 (R34-F36..R34-F40) idempotent PostgreSQL DDL migrations
-- Composite tenant-scoped unique/query indexes and ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS tera_rrj_regional_shard_directory_f36 (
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
    CONSTRAINT uq_f36_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f36_tenant_active ON tera_rrj_regional_shard_directory_f36 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_ecosystem_federation_links_f37 (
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
    CONSTRAINT uq_f37_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f37_tenant_active ON tera_rrj_ecosystem_federation_links_f37 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_web_workspace_sessions_f38 (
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
    CONSTRAINT uq_f38_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f38_tenant_active ON tera_rrj_web_workspace_sessions_f38 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_desktop_sync_state_f39 (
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
    CONSTRAINT uq_f39_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f39_tenant_active ON tera_rrj_desktop_sync_state_f39 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_platform_integration_bindings_f40 (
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
    CONSTRAINT uq_f40_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f40_tenant_active ON tera_rrj_platform_integration_bindings_f40 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_platform_workflow_hops_f40 (
    hop_id TEXT PRIMARY KEY,
    binding_id TEXT NOT NULL REFERENCES tera_rrj_platform_integration_bindings_f40(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    repo_code TEXT NOT NULL,
    hop_order INT NOT NULL,
    hop_overhead_ms INT NOT NULL,
    trace_blake3 TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f40_workflow_hops ON tera_rrj_platform_workflow_hops_f40 (tenant_id, binding_id, hop_order ASC);

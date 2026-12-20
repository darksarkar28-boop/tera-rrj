-- Batch 13 (R34-F61..R34-F65) idempotent PostgreSQL DDL migrations
-- Composite tenant-scoped unique/query indexes and ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS tera_rrj_agentic_mcp_parses_f61 (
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
    CONSTRAINT uq_f61_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f61_tenant_active ON tera_rrj_agentic_mcp_parses_f61 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_sovereign_gpu_appliances_f62 (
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
    CONSTRAINT uq_f62_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f62_tenant_active ON tera_rrj_sovereign_gpu_appliances_f62 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_cost_telemetry_f63 (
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
    CONSTRAINT uq_f63_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f63_tenant_active ON tera_rrj_cost_telemetry_f63 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_skill_studio_adapters_f64 (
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
    CONSTRAINT uq_f64_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f64_tenant_active ON tera_rrj_skill_studio_adapters_f64 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_reading_order_graphs_f65 (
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
    CONSTRAINT uq_f65_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f65_tenant_active ON tera_rrj_reading_order_graphs_f65 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_reading_order_blocks_f65 (
    block_id TEXT PRIMARY KEY,
    graph_id TEXT NOT NULL REFERENCES tera_rrj_reading_order_graphs_f65(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    semantic_kind TEXT NOT NULL,
    order_index INT NOT NULL,
    created_at_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f65_blocks_tenant ON tera_rrj_reading_order_blocks_f65 (tenant_id, graph_id, order_index ASC);

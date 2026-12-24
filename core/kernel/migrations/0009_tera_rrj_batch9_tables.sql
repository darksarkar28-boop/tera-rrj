-- Batch 9 (R34-F41..R34-F45) idempotent PostgreSQL DDL migrations
-- Composite tenant-scoped unique/query indexes and ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS tera_rrj_page_router_probes_f41 (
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
    CONSTRAINT uq_f41_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f41_tenant_active ON tera_rrj_page_router_probes_f41 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_vlm_cascade_runs_f42 (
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
    CONSTRAINT uq_f42_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f42_tenant_active ON tera_rrj_vlm_cascade_runs_f42 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_bbox_citation_anchors_f43 (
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
    CONSTRAINT uq_f43_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f43_tenant_active ON tera_rrj_bbox_citation_anchors_f43 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_multipage_tables_f44 (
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
    CONSTRAINT uq_f44_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f44_tenant_active ON tera_rrj_multipage_tables_f44 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_multilingual_sota_jobs_f45 (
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
    CONSTRAINT uq_f45_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f45_tenant_active ON tera_rrj_multilingual_sota_jobs_f45 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_multilingual_script_spans_f45 (
    span_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES tera_rrj_multilingual_sota_jobs_f45(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    script_code TEXT NOT NULL,
    engine_name TEXT NOT NULL,
    cer_percent DOUBLE PRECISION NOT NULL,
    span_blake3 TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f45_script_spans ON tera_rrj_multilingual_script_spans_f45 (tenant_id, job_id, script_code ASC);

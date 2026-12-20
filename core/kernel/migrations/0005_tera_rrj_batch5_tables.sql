-- Batch 5 (R34-F21..R34-F25) idempotent PostgreSQL DDL migrations
-- Composite tenant-scoped unique/query indexes and ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS tera_rrj_perf_benchmark_runs_f21 (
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
    CONSTRAINT uq_f21_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f21_tenant_active ON tera_rrj_perf_benchmark_runs_f21 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_collab_crdt_snapshots_f22 (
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
    CONSTRAINT uq_f22_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f22_tenant_active ON tera_rrj_collab_crdt_snapshots_f22 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_report_schedules_f23 (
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
    CONSTRAINT uq_f23_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f23_tenant_active ON tera_rrj_report_schedules_f23 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_document_export_jobs_f24 (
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
    CONSTRAINT uq_f24_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f24_tenant_active ON tera_rrj_document_export_jobs_f24 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_experiment_assignments_f25 (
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
    CONSTRAINT uq_f25_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f25_tenant_active ON tera_rrj_experiment_assignments_f25 (tenant_id, deleted, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_experiment_exposures_f25 (
    exposure_id TEXT PRIMARY KEY,
    assignment_id TEXT NOT NULL REFERENCES tera_rrj_experiment_assignments_f25(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    flag_key TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    bucket_bps INT NOT NULL,
    variant TEXT NOT NULL,
    evaluated_at_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f25_exposures ON tera_rrj_experiment_exposures_f25 (tenant_id, assignment_id, evaluated_at_ms DESC);

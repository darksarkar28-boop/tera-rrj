-- Batch 16 (`R34-F76`..`R34-F80`, Part of #2) idempotent PostgreSQL DDL migration.
-- Composite tenant-scoped unique/query indexes and ON DELETE CASCADE child audit tables.

CREATE TABLE IF NOT EXISTS tera_rrj_financial_xbrl_reconciler_f76 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    document_id TEXT NOT NULL,
    accounting_standard TEXT NOT NULL,
    accounting_balanced BOOLEAN NOT NULL DEFAULT TRUE,
    variance_cents BIGINT NOT NULL DEFAULT 0,
    provenance_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f76_tenant_idem
    ON tera_rrj_financial_xbrl_reconciler_f76 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f76_tenant_active
    ON tera_rrj_financial_xbrl_reconciler_f76 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_financial_xbrl_reconciler_f76_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_financial_xbrl_reconciler_f76(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tera_rrj_metered_edge_api_f77 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    edge_region TEXT NOT NULL,
    tier TEXT NOT NULL,
    page_count BIGINT NOT NULL,
    estimated_cost_usd DOUBLE PRECISION NOT NULL,
    meter_receipt_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f77_tenant_idem
    ON tera_rrj_metered_edge_api_f77 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f77_tenant_active
    ON tera_rrj_metered_edge_api_f77 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_metered_edge_api_f77_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_metered_edge_api_f77(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tera_rrj_clause_diff_api_f78 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    base_doc_id TEXT NOT NULL,
    revised_doc_id TEXT NOT NULL,
    r08_encrypted_diff BOOLEAN NOT NULL DEFAULT TRUE,
    f1_sla_met BOOLEAN NOT NULL DEFAULT TRUE,
    diff_stream_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f78_tenant_idem
    ON tera_rrj_clause_diff_api_f78 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f78_tenant_active
    ON tera_rrj_clause_diff_api_f78 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_clause_diff_api_f78_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_clause_diff_api_f78(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tera_rrj_open_weight_model_matrix_f79 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    recommended_model TEXT NOT NULL,
    max_vram_gb DOUBLE PRECISION NOT NULL,
    matrix_digest_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f79_tenant_idem
    ON tera_rrj_open_weight_model_matrix_f79 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f79_tenant_active
    ON tera_rrj_open_weight_model_matrix_f79 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_open_weight_model_matrix_f79_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_open_weight_model_matrix_f79(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tera_rrj_autonomous_nl_execution_f80 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    document_id TEXT NOT NULL,
    zero_data_retention BOOLEAN NOT NULL DEFAULT TRUE,
    hitl_flagged_cells INTEGER NOT NULL,
    estimated_gpu_usd DOUBLE PRECISION NOT NULL,
    plan_digest_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f80_tenant_idem
    ON tera_rrj_autonomous_nl_execution_f80 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f80_tenant_active
    ON tera_rrj_autonomous_nl_execution_f80 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_autonomous_nl_execution_f80_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_autonomous_nl_execution_f80(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

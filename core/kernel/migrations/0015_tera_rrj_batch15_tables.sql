-- Batch 15 (`R34-F71`..`R34-F75`, Part of #2) idempotent PostgreSQL DDL migration.
-- Composite tenant-scoped unique/query indexes and ON DELETE CASCADE child audit tables.

CREATE TABLE IF NOT EXISTS tera_rrj_accessibility_narrator_f71 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    document_id TEXT NOT NULL,
    target_locale TEXT NOT NULL,
    alt_text_coverage_pct DOUBLE PRECISION NOT NULL,
    wcag_ada_compliant BOOLEAN NOT NULL DEFAULT TRUE,
    ssml_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f71_tenant_idem
    ON tera_rrj_accessibility_narrator_f71 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f71_tenant_active
    ON tera_rrj_accessibility_narrator_f71 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_accessibility_narrator_f71_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_accessibility_narrator_f71(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tera_rrj_golden_eval_ci_f72 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    suite_name TEXT NOT NULL,
    candidate_model_tag TEXT NOT NULL,
    baseline_model_tag TEXT NOT NULL,
    release_gate_passed BOOLEAN NOT NULL DEFAULT TRUE,
    r07_telemetry_digest TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f72_tenant_idem
    ON tera_rrj_golden_eval_ci_f72 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f72_tenant_active
    ON tera_rrj_golden_eval_ci_f72 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_golden_eval_ci_f72_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_golden_eval_ci_f72(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tera_rrj_watch_folder_triggers_f73 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    source_uri TEXT NOT NULL,
    dispatched_count INTEGER NOT NULL,
    deduplicated_count INTEGER NOT NULL,
    ingest_sla_met BOOLEAN NOT NULL DEFAULT TRUE,
    manifest_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f73_tenant_idem
    ON tera_rrj_watch_folder_triggers_f73 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f73_tenant_active
    ON tera_rrj_watch_folder_triggers_f73 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_watch_folder_triggers_f73_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_watch_folder_triggers_f73(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tera_rrj_offline_edge_sdk_f74 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    target_runtime TEXT NOT NULL,
    quantization TEXT NOT NULL,
    model_size_mb DOUBLE PRECISION NOT NULL,
    footprint_budget_met BOOLEAN NOT NULL DEFAULT TRUE,
    latency_sla_met BOOLEAN NOT NULL DEFAULT TRUE,
    bundle_manifest_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f74_tenant_idem
    ON tera_rrj_offline_edge_sdk_f74 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f74_tenant_active
    ON tera_rrj_offline_edge_sdk_f74 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_offline_edge_sdk_f74_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_offline_edge_sdk_f74(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tera_rrj_pii_redaction_feeds_f75 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    document_id TEXT NOT NULL,
    redaction_span_count INTEGER NOT NULL,
    cross_line_stitches INTEGER NOT NULL,
    zero_plaintext_retained BOOLEAN NOT NULL DEFAULT TRUE,
    recall_sla_met BOOLEAN NOT NULL DEFAULT TRUE,
    redaction_feed_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f75_tenant_idem
    ON tera_rrj_pii_redaction_feeds_f75 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f75_tenant_active
    ON tera_rrj_pii_redaction_feeds_f75 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_pii_redaction_feeds_f75_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_pii_redaction_feeds_f75(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

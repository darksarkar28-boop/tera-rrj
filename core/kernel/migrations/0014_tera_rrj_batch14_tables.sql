-- Batch 14 (`R34-F66`..`R34-F70`, Part of #2) idempotent PostgreSQL DDL migration.
-- Composite tenant-scoped unique/query indexes and ON DELETE CASCADE child audit tables.

CREATE TABLE IF NOT EXISTS tera_rrj_boilerplate_stripper_f66 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    document_id TEXT NOT NULL,
    total_pages INTEGER NOT NULL,
    noise_reduction_pct DOUBLE PRECISION NOT NULL,
    noise_sla_met BOOLEAN NOT NULL DEFAULT TRUE,
    metadata_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f66_tenant_idem
    ON tera_rrj_boilerplate_stripper_f66 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f66_tenant_active
    ON tera_rrj_boilerplate_stripper_f66 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_boilerplate_stripper_f66_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_boilerplate_stripper_f66(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tera_rrj_kg_entity_hooks_f67 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    document_id TEXT NOT NULL,
    r42_graph_namespace TEXT NOT NULL,
    entity_count INTEGER NOT NULL,
    relation_count INTEGER NOT NULL,
    cost_sla_met BOOLEAN NOT NULL DEFAULT TRUE,
    graph_stream_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f67_tenant_idem
    ON tera_rrj_kg_entity_hooks_f67 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f67_tenant_active
    ON tera_rrj_kg_entity_hooks_f67 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_kg_entity_hooks_f67_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_kg_entity_hooks_f67(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tera_rrj_legal_redline_parses_f68 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    document_id TEXT NOT NULL,
    vdr_room_id TEXT NOT NULL,
    r08_vdr_encrypted BOOLEAN NOT NULL DEFAULT TRUE,
    strikeout_recall DOUBLE PRECISION NOT NULL,
    recall_sla_met BOOLEAN NOT NULL DEFAULT TRUE,
    redline_digest_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f68_tenant_idem
    ON tera_rrj_legal_redline_parses_f68 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f68_tenant_active
    ON tera_rrj_legal_redline_parses_f68 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_legal_redline_parses_f68_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_legal_redline_parses_f68(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tera_rrj_cad_symbol_parses_f69 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    drawing_id TEXT NOT NULL,
    sheet_size TEXT NOT NULL,
    render_dpi INTEGER NOT NULL,
    bom_total_units BIGINT NOT NULL,
    accuracy_sla_met BOOLEAN NOT NULL DEFAULT TRUE,
    bom_digest_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f69_tenant_idem
    ON tera_rrj_cad_symbol_parses_f69 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f69_tenant_active
    ON tera_rrj_cad_symbol_parses_f69 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_cad_symbol_parses_f69_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_cad_symbol_parses_f69(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tera_rrj_pdfa_text_overlays_f70 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    document_id TEXT NOT NULL,
    page_index INTEGER NOT NULL,
    overlay_format TEXT NOT NULL,
    alignment_error_px DOUBLE PRECISION NOT NULL,
    alignment_sla_met BOOLEAN NOT NULL DEFAULT TRUE,
    overlay_blake3 TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    deleted_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f70_tenant_idem
    ON tera_rrj_pdfa_text_overlays_f70 (tenant_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_f70_tenant_active
    ON tera_rrj_pdfa_text_overlays_f70 (tenant_id, deleted_at_ms, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS tera_rrj_pdfa_text_overlays_f70_events (
    event_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES tera_rrj_pdfa_text_overlays_f70(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

-- Common lifecycle state for feature services. Feature-specific tables remain separate.
CREATE TABLE IF NOT EXISTS tera_rrj_feature_state (
    feature_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL CHECK (payload_json::jsonb IS NOT NULL),
    audit_checksum TEXT NOT NULL,
    version BIGINT NOT NULL CHECK (version > 0),
    deleted_at_ms BIGINT NULL CHECK (deleted_at_ms >= 0),
    created_at_ms BIGINT NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms BIGINT NOT NULL CHECK (updated_at_ms >= created_at_ms),
    CHECK ((deleted_at_ms IS NOT NULL) = (status = 'deleted')),
    PRIMARY KEY (feature_id, tenant_id, id),
    UNIQUE (feature_id, tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_tera_rrj_feature_active
    ON tera_rrj_feature_state (feature_id, tenant_id, id)
    WHERE deleted_at_ms IS NULL;

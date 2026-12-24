-- Append-only for the operator role; no credential material belongs here.
CREATE TABLE tera_rrj_operator_audit (
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    operator_login TEXT NOT NULL DEFAULT SESSION_USER,
    operation TEXT NOT NULL CHECK (operation IN ('register-key', 'revoke-key', 'set-quota')),
    tenant_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    change_ref TEXT NOT NULL,
    previous_limit BIGINT,
    new_limit BIGINT,
    CHECK ((operation = 'set-quota' AND new_limit IS NOT NULL)
        OR (operation <> 'set-quota' AND previous_limit IS NULL AND new_limit IS NULL))
);
CREATE INDEX idx_operator_audit_tenant_time ON tera_rrj_operator_audit (tenant_id, occurred_at);

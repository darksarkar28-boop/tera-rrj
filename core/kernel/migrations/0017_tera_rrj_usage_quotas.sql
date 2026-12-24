-- PostgreSQL-backed quota ceilings and idempotent per-job usage charges.
CREATE TABLE IF NOT EXISTS tera_rrj_usage_quotas (
    tenant_id TEXT PRIMARY KEY,
    max_units BIGINT NOT NULL CHECK (max_units >= 0)
);

ALTER TABLE tera_rrj_usage_ledger
    ADD CONSTRAINT usage_units_nonnegative CHECK (units_consumed >= 0);

CREATE UNIQUE INDEX IF NOT EXISTS idx_usage_ledger_tenant_feature_job
    ON tera_rrj_usage_ledger (tenant_id, feature_id, job_id);

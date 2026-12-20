-- Migration 0001: Centralized Auth API Keys & Sessions (tera-rrj Phase 0)
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS tera_rrj_auth_api_keys (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    key_hash_sha256 TEXT NOT NULL UNIQUE,
    roles_json TEXT NOT NULL,
    revoked_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tera_rrj_auth_api_keys_tenant
    ON tera_rrj_auth_api_keys (tenant_id, revoked_at_ms);

CREATE TABLE IF NOT EXISTS tera_rrj_auth_sessions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    session_hash_sha256 TEXT NOT NULL UNIQUE,
    roles_json TEXT NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    revoked_at_ms BIGINT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tera_rrj_auth_sessions_tenant_exp
    ON tera_rrj_auth_sessions (tenant_id, expires_at_ms);

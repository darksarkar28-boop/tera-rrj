//! Pooled PostgreSQL implementation of the synchronous authentication store.
use std::time::Duration;

use native_tls::TlsConnector;
use postgres_native_tls::MakeTlsConnector;
use r2d2_postgres::{
    PostgresConnectionManager,
    postgres::{Client, Config, config::SslMode, types::ToSql},
    r2d2::{ManageConnection, Pool, PooledConnection},
};

use crate::{ApiKeyRecord, AuthConfigError, AuthStore, SessionRecord};

pub type TlsPgAuthStore = PgAuthStore<PostgresConnectionManager<MakeTlsConnector>>;

pub struct PgAuthStore<M: ManageConnection<Connection = Client>> {
    pool: Pool<M>,
}

fn storage_error(reason: &'static str) -> AuthConfigError {
    AuthConfigError::PostgresStorage(reason)
}

fn timestamp(value: u64) -> Result<i64, AuthConfigError> {
    i64::try_from(value).map_err(|_| storage_error("timestamp exceeds PostgreSQL bigint"))
}

impl TlsPgAuthStore {
    /// Connect with mandatory TLS and native certificate and hostname verification.
    /// Supply a hostname matching the server certificate and configure the OS trust store.
    pub fn connect(dsn: &str, max_connections: u32) -> Result<Self, AuthConfigError> {
        if max_connections == 0 {
            return Err(storage_error("pool size must be positive"));
        }
        let mut config: Config = dsn
            .parse()
            .map_err(|_| storage_error("invalid connection configuration"))?;
        config
            .ssl_mode(SslMode::Require)
            .connect_timeout(Duration::from_secs(5));
        let connector = TlsConnector::new().map_err(|_| storage_error("cannot configure TLS"))?;
        let pool = Pool::builder()
            .max_size(max_connections)
            .min_idle(Some(1))
            .connection_timeout(Duration::from_secs(5))
            .build(PostgresConnectionManager::new(
                config,
                MakeTlsConnector::new(connector),
            ))
            .map_err(|_| storage_error("cannot initialize connection pool"))?;
        Ok(Self::from_pool(pool))
    }
}

impl<M: ManageConnection<Connection = Client>> PgAuthStore<M> {
    /// Use a caller-managed pool. The caller is responsible for its transport policy and timeouts.
    pub fn from_pool(pool: Pool<M>) -> Self {
        Self { pool }
    }

    fn connection(&self) -> Result<PooledConnection<M>, AuthConfigError> {
        self.pool
            .get()
            .map_err(|_| storage_error("pool connection unavailable"))
    }

    fn execute(
        &self,
        statement: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<bool, AuthConfigError> {
        self.connection()?
            .execute(statement, params)
            .map(|rows| rows == 1)
            .map_err(|_| storage_error("credential write failed"))
    }
}

impl<M: ManageConnection<Connection = Client>> AuthStore for PgAuthStore<M> {
    fn lookup_api_key_by_hash(&self, hash: &str) -> Option<ApiKeyRecord> {
        let row = self.connection().ok()?.query_opt(
            "SELECT id, tenant_id, actor_id, roles_json, revoked_at_ms, created_at_ms, updated_at_ms
             FROM tera_rrj.tera_rrj_auth_api_keys WHERE key_hash_sha256 = $1",
            &[&hash],
        ).ok()??;
        let revoked: Option<i64> = row.try_get(4).ok()?;
        Some(ApiKeyRecord {
            id: row.try_get(0).ok()?,
            tenant_id: row.try_get(1).ok()?,
            actor_id: row.try_get(2).ok()?,
            key_hash_sha256: hash.to_owned(),
            roles: serde_json::from_str(row.try_get::<_, &str>(3).ok()?).ok()?,
            revoked_at_ms: revoked.map(u64::try_from).transpose().ok()?,
            created_at_ms: u64::try_from(row.try_get::<_, i64>(5).ok()?).ok()?,
            updated_at_ms: u64::try_from(row.try_get::<_, i64>(6).ok()?).ok()?,
        })
    }

    fn lookup_session_by_hash(&self, hash: &str) -> Option<SessionRecord> {
        let row = self.connection().ok()?.query_opt(
            "SELECT id, tenant_id, actor_id, roles_json, expires_at_ms, revoked_at_ms, created_at_ms
             FROM tera_rrj.tera_rrj_auth_sessions WHERE session_hash_sha256 = $1",
            &[&hash],
        ).ok()??;
        let revoked: Option<i64> = row.try_get(5).ok()?;
        Some(SessionRecord {
            id: row.try_get(0).ok()?,
            tenant_id: row.try_get(1).ok()?,
            actor_id: row.try_get(2).ok()?,
            session_hash_sha256: hash.to_owned(),
            roles: serde_json::from_str(row.try_get::<_, &str>(3).ok()?).ok()?,
            expires_at_ms: u64::try_from(row.try_get::<_, i64>(4).ok()?).ok()?,
            revoked_at_ms: revoked.map(u64::try_from).transpose().ok()?,
            created_at_ms: u64::try_from(row.try_get::<_, i64>(6).ok()?).ok()?,
        })
    }

    fn upsert_api_key(&self, r: ApiKeyRecord) -> Result<(), AuthConfigError> {
        let changed = self.execute(
            "INSERT INTO tera_rrj.tera_rrj_auth_api_keys AS old
              (id, tenant_id, actor_id, key_hash_sha256, roles_json, revoked_at_ms, created_at_ms, updated_at_ms)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (key_hash_sha256) DO UPDATE SET
              roles_json = EXCLUDED.roles_json,
              revoked_at_ms = COALESCE(old.revoked_at_ms, EXCLUDED.revoked_at_ms),
              updated_at_ms = EXCLUDED.updated_at_ms
             WHERE (old.id, old.tenant_id, old.actor_id) =
                   (EXCLUDED.id, EXCLUDED.tenant_id, EXCLUDED.actor_id)
               AND old.updated_at_ms <= EXCLUDED.updated_at_ms",
            &[&r.id, &r.tenant_id, &r.actor_id, &r.key_hash_sha256, &serde_json::to_string(&r.roles)?,
              &r.revoked_at_ms.map(timestamp).transpose()?, &timestamp(r.created_at_ms)?, &timestamp(r.updated_at_ms)?],
        )?;
        changed
            .then_some(())
            .ok_or_else(|| storage_error("credential ownership or version conflict"))
    }

    fn revoke_api_key(&self, hash: &str, now_ms: u64) -> Result<bool, AuthConfigError> {
        self.execute(
            "UPDATE tera_rrj.tera_rrj_auth_api_keys
             SET revoked_at_ms = COALESCE(revoked_at_ms, $2), updated_at_ms = GREATEST(updated_at_ms, $2)
             WHERE key_hash_sha256 = $1",
            &[&hash, &timestamp(now_ms)?],
        )
    }

    fn upsert_session(&self, r: SessionRecord) -> Result<(), AuthConfigError> {
        let changed = self.execute(
            "INSERT INTO tera_rrj.tera_rrj_auth_sessions AS old
              (id, tenant_id, actor_id, session_hash_sha256, roles_json, expires_at_ms, revoked_at_ms, created_at_ms)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (session_hash_sha256) DO UPDATE SET
              roles_json = EXCLUDED.roles_json, expires_at_ms = EXCLUDED.expires_at_ms,
              revoked_at_ms = COALESCE(old.revoked_at_ms, EXCLUDED.revoked_at_ms)
             WHERE (old.id, old.tenant_id, old.actor_id) =
                   (EXCLUDED.id, EXCLUDED.tenant_id, EXCLUDED.actor_id)",
            &[&r.id, &r.tenant_id, &r.actor_id, &r.session_hash_sha256, &serde_json::to_string(&r.roles)?,
              &timestamp(r.expires_at_ms)?, &r.revoked_at_ms.map(timestamp).transpose()?, &timestamp(r.created_at_ms)?],
        )?;
        changed
            .then_some(())
            .ok_or_else(|| storage_error("credential ownership conflict"))
    }

    fn revoke_session(&self, hash: &str, now_ms: u64) -> Result<bool, AuthConfigError> {
        self.execute(
            "UPDATE tera_rrj.tera_rrj_auth_sessions SET revoked_at_ms = COALESCE(revoked_at_ms, $2)
             WHERE session_hash_sha256 = $1",
            &[&hash, &timestamp(now_ms)?],
        )
    }
}

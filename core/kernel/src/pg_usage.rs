//! Durable, tenant-scoped PostgreSQL quota and usage accounting.
use std::io;
use std::time::Duration;

use native_tls::TlsConnector;
use postgres_native_tls::MakeTlsConnector;
use r2d2_postgres::{
    PostgresConnectionManager,
    postgres::{Client, Config, GenericClient, IsolationLevel, Transaction, config::SslMode},
    r2d2::{ManageConnection, Pool, PooledConnection},
};

use crate::{KernelError, UsageLedgerEntry, blake3_hex, now_ms};

pub type TlsPgUsageLedger = PgUsageLedger<PostgresConnectionManager<MakeTlsConnector>>;

pub struct PgUsageLedger<M: ManageConnection<Connection = Client>> {
    pool: Pool<M>,
}

fn unavailable(reason: &'static str) -> KernelError {
    KernelError::Io(io::Error::other(reason))
}

fn numeric(value: u64) -> Result<i64, KernelError> {
    i64::try_from(value)
        .map_err(|_| KernelError::Validation("usage exceeds PostgreSQL bigint".into()))
}

fn stored(value: i64) -> Result<u64, KernelError> {
    u64::try_from(value).map_err(|_| KernelError::Corruption("negative units or timestamp".into()))
}

impl TlsPgUsageLedger {
    /// Connect with mandatory TLS and OS certificate/hostname verification.
    pub fn connect(dsn: &str, max_connections: u32) -> Result<Self, KernelError> {
        Ok(Self::from_pool(tls_pool(dsn, max_connections)?))
    }
}

pub(crate) fn tls_pool(
    dsn: &str,
    max_connections: u32,
) -> Result<Pool<PostgresConnectionManager<MakeTlsConnector>>, KernelError> {
    if max_connections == 0 {
        return Err(KernelError::Validation("pool size must be positive".into()));
    }
    let mut config: Config = dsn
        .parse()
        .map_err(|_| KernelError::Validation("invalid database configuration".into()))?;
    config
        .ssl_mode(SslMode::Require)
        .connect_timeout(Duration::from_secs(5));
    let tls = TlsConnector::new().map_err(|_| unavailable("unable to configure PostgreSQL TLS"))?;
    let pool = Pool::builder()
        .max_size(max_connections)
        .min_idle(Some(1))
        .connection_timeout(Duration::from_secs(5))
        .build(PostgresConnectionManager::new(
            config,
            MakeTlsConnector::new(tls),
        ))
        .map_err(|_| unavailable("cannot initialize PostgreSQL usage pool"))?;
    Ok(pool)
}

impl<M: ManageConnection<Connection = Client>> PgUsageLedger<M> {
    /// Use a caller-managed pool with transport security and timeouts configured by the caller.
    pub fn from_pool(pool: Pool<M>) -> Self {
        Self { pool }
    }

    fn connection(&self) -> Result<PooledConnection<M>, KernelError> {
        self.pool
            .get()
            .map_err(|_| unavailable("PostgreSQL usage pool unavailable"))
    }

    /// Return an explicit error, never zero, if a tenant total cannot be read.
    pub fn tenant_total_units(&self, tenant_id: &str) -> Result<u64, KernelError> {
        Self::total(&mut *self.connection()?, tenant_id)
    }

    fn total(client: &mut impl GenericClient, tenant_id: &str) -> Result<u64, KernelError> {
        let row = client.query_one(
            "SELECT COALESCE(SUM(units_consumed), 0)::text FROM tera_rrj.tera_rrj_usage_ledger WHERE tenant_id = $1",
            &[&tenant_id],
        ).map_err(|_| unavailable("cannot read tenant usage"))?;
        row.get::<_, String>(0)
            .parse()
            .map_err(|_| KernelError::Corruption("tenant totals exceed supported bounds".into()))
    }

    /// Atomically charge a job once across replicas. Replays return the original
    /// charge; conflicting replays and tenants without a quota fail closed.
    pub fn record_usage_once(
        &self,
        tenant_id: &str,
        feature_id: &str,
        job_id: &str,
        units: u64,
    ) -> Result<(UsageLedgerEntry, bool), KernelError> {
        let mut connection = self.connection()?;
        let mut tx = connection
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(|_| unavailable("cannot begin usage transaction"))?;
        let result = Self::charge_in_transaction(&mut tx, tenant_id, feature_id, job_id, units)?;
        tx.commit()
            .map_err(|_| unavailable("cannot commit usage transaction"))?;
        Ok(result)
    }

    // Used by lifecycle operations that must commit their state and charge together.
    pub(crate) fn charge_in_transaction(
        tx: &mut Transaction<'_>,
        tenant_id: &str,
        feature_id: &str,
        job_id: &str,
        units: u64,
    ) -> Result<(UsageLedgerEntry, bool), KernelError> {
        if units == 0
            || [tenant_id, feature_id, job_id]
                .iter()
                .any(|value| value.trim().is_empty())
        {
            return Err(KernelError::Validation(
                "usage requires nonempty IDs and positive units".into(),
            ));
        }
        let units_db = numeric(units)?;
        // Serializes writers for this tenant across connections and service replicas.
        tx.query_one(
            "SELECT pg_catalog.pg_advisory_xact_lock(721836, pg_catalog.hashtext($1))",
            &[&tenant_id],
        )
        .map_err(|_| unavailable("cannot lock tenant usage"))?;
        if let Some(row) = tx.query_opt(
            "SELECT entry_id, units_consumed, recorded_at_ms, entry_checksum
             FROM tera_rrj.tera_rrj_usage_ledger WHERE tenant_id = $1 AND feature_id = $2 AND job_id = $3",
            &[&tenant_id, &feature_id, &job_id],
        ).map_err(|_| unavailable("cannot read prior usage charge"))? {
            if stored(row.get(1))? != units {
                return Err(KernelError::IdempotencyConflict("job was already charged a different amount".into()));
            }
            let entry = UsageLedgerEntry {
                entry_id: row.get(0), tenant_id: tenant_id.into(), feature_id: feature_id.into(),
                job_id: job_id.into(), units_consumed: units, recorded_at_ms: stored(row.get(2))?,
                entry_checksum: row.get(3),
            };
            return Ok((entry, true));
        }
        let quota = tx
            .query_opt(
                "SELECT max_units FROM tera_rrj.tera_rrj_usage_quotas WHERE tenant_id = $1",
                &[&tenant_id],
            )
            .map_err(|_| unavailable("cannot read usage quota"))?
            .ok_or_else(|| {
                KernelError::RateLimited("no usage quota configured for tenant".into())
            })?;
        let limit = stored(quota.get(0))?;
        let used = Self::total(tx, tenant_id)?;
        if used.checked_add(units).is_none_or(|next| next > limit) {
            return Err(KernelError::RateLimited(
                "tenant usage would exceed configured quota".into(),
            ));
        }
        let ts = now_ms();
        let entry_id = format!(
            "usg-{}",
            blake3_hex(&serde_json::to_vec(&(tenant_id, feature_id, job_id))?)
        );
        let entry_checksum = blake3_hex(&serde_json::to_vec(&(
            &entry_id, tenant_id, feature_id, job_id, units, ts,
        ))?);
        tx.execute(
            "INSERT INTO tera_rrj.tera_rrj_usage_ledger
             (entry_id, tenant_id, feature_id, job_id, units_consumed, recorded_at_ms, entry_checksum)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            &[&entry_id, &tenant_id, &feature_id, &job_id, &units_db, &numeric(ts)?, &entry_checksum],
        ).map_err(|_| unavailable("cannot persist usage charge"))?;
        Ok((
            UsageLedgerEntry {
                entry_id,
                tenant_id: tenant_id.into(),
                feature_id: feature_id.into(),
                job_id: job_id.into(),
                units_consumed: units,
                recorded_at_ms: ts,
                entry_checksum,
            },
            false,
        ))
    }
}

//! Shared PostgreSQL lifecycle state for feature services.
use std::io;

use postgres_native_tls::MakeTlsConnector;
use r2d2_postgres::{
    PostgresConnectionManager,
    postgres::{Client, IsolationLevel, Row, Transaction},
    r2d2::{ManageConnection, Pool, PooledConnection},
};

use crate::{
    FeatureStateRecord, KernelError, now_ms,
    pg_usage::{PgUsageLedger, tls_pool},
};

pub type TlsPgFeatureStore = PgFeatureStore<PostgresConnectionManager<MakeTlsConnector>>;

pub struct PgFeatureStore<M: ManageConnection<Connection = Client>> {
    pool: Pool<M>,
    feature_id: String,
}

const COLUMNS: &str = "id, tenant_id, idempotency_key, request_fingerprint, status, payload_json,
    audit_checksum, version, deleted_at_ms, created_at_ms, updated_at_ms";

fn db_error(reason: &'static str) -> KernelError {
    KernelError::Io(io::Error::other(reason))
}

fn validate_present(values: &[&str]) -> Result<(), KernelError> {
    if values.iter().any(|value| value.trim().is_empty()) {
        return Err(KernelError::Validation(
            "feature state identifiers cannot be empty".into(),
        ));
    }
    Ok(())
}

fn sql_num(value: u64) -> Result<i64, KernelError> {
    i64::try_from(value)
        .map_err(|_| KernelError::Validation("value exceeds PostgreSQL bigint".into()))
}

fn from_sql(value: i64) -> Result<u64, KernelError> {
    u64::try_from(value)
        .map_err(|_| KernelError::Corruption("negative feature state version or timestamp".into()))
}

fn decode(row: Row) -> Result<FeatureStateRecord, KernelError> {
    Ok(FeatureStateRecord {
        id: row.get(0),
        tenant_id: row.get(1),
        idempotency_key: row.get(2),
        request_fingerprint: row.get(3),
        status: row.get(4),
        payload_json: row.get(5),
        audit_checksum: row.get(6),
        version: from_sql(row.get(7))?,
        deleted_at_ms: row.get::<_, Option<i64>>(8).map(from_sql).transpose()?,
        created_at_ms: from_sql(row.get(9))?,
        updated_at_ms: from_sql(row.get(10))?,
    })
}

fn live_payload(status: &str, payload_json: &str) -> Result<(), KernelError> {
    if status.trim().is_empty() || status == "deleted" {
        return Err(KernelError::Validation(
            "invalid active state status".into(),
        ));
    }
    serde_json::from_str::<serde_json::Value>(payload_json)
        .map_err(|_| KernelError::Validation("feature state must contain valid JSON".into()))?;
    Ok(())
}

impl TlsPgFeatureStore {
    /// Open a feature namespace using mandatory verified TLS.
    pub fn connect(dsn: &str, max_connections: u32, feature_id: &str) -> Result<Self, KernelError> {
        Self::from_pool(tls_pool(dsn, max_connections)?, feature_id)
    }
}

impl<M: ManageConnection<Connection = Client>> PgFeatureStore<M> {
    /// Bind a caller-managed pool to one feature namespace.
    pub fn from_pool(pool: Pool<M>, feature_id: &str) -> Result<Self, KernelError> {
        validate_present(&[feature_id])?;
        Ok(Self {
            pool,
            feature_id: feature_id.into(),
        })
    }

    fn connection(&self) -> Result<PooledConnection<M>, KernelError> {
        self.pool
            .get()
            .map_err(|_| db_error("PostgreSQL feature state pool unavailable"))
    }

    /// Returns the existing record for an equal replay, never a duplicate.
    pub fn create_idempotent(
        &self,
        record: FeatureStateRecord,
    ) -> Result<(FeatureStateRecord, bool), KernelError> {
        self.create(record, None)
    }

    /// Admit a new feature job and charge its server-calculated units in one transaction.
    /// The record ID is the job ID. Matching state replays are never charged again;
    /// a pre-existing charge without the corresponding state is an integrity conflict.
    pub fn create_metered(
        &self,
        record: FeatureStateRecord,
        units: std::num::NonZeroU64,
    ) -> Result<(FeatureStateRecord, bool), KernelError> {
        sql_num(units.get())?;
        self.create(record, Some(units.get()))
    }

    fn create(
        &self,
        record: FeatureStateRecord,
        units: Option<u64>,
    ) -> Result<(FeatureStateRecord, bool), KernelError> {
        validate_present(&[
            &record.tenant_id,
            &record.id,
            &record.idempotency_key,
            &record.request_fingerprint,
        ])?;
        live_payload(&record.status, &record.payload_json)?;
        if record.version != 1
            || record.deleted_at_ms.is_some()
            || record.updated_at_ms < record.created_at_ms
        {
            return Err(KernelError::Validation(
                "invalid initial feature state".into(),
            ));
        }
        let mut conn = self.connection()?;
        let mut tx = conn
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(|_| db_error("cannot begin feature state transaction"))?;
        let inserted = tx
            .execute(
                "INSERT INTO tera_rrj.tera_rrj_feature_state
             (feature_id, tenant_id, id, idempotency_key, request_fingerprint, status, payload_json,
              audit_checksum, version, deleted_at_ms, created_at_ms, updated_at_ms)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1,NULL,$9,$10)
             ON CONFLICT DO NOTHING",
                &[
                    &self.feature_id,
                    &record.tenant_id,
                    &record.id,
                    &record.idempotency_key,
                    &record.request_fingerprint,
                    &record.status,
                    &record.payload_json,
                    &record.audit_checksum,
                    &sql_num(record.created_at_ms)?,
                    &sql_num(record.updated_at_ms)?,
                ],
            )
            .map_err(|_| db_error("cannot insert feature state"))?;
        let result = if inserted == 1 {
            if let Some(units) = units {
                let (_, replay) = PgUsageLedger::<M>::charge_in_transaction(
                    &mut tx,
                    &record.tenant_id,
                    &self.feature_id,
                    &record.id,
                    units,
                )?;
                if replay {
                    return Err(KernelError::IdempotencyConflict(
                        "job already has a usage charge without matching state".into(),
                    ));
                }
            }
            (record, false)
        } else {
            let stmt = format!(
                "SELECT {COLUMNS} FROM tera_rrj.tera_rrj_feature_state
                WHERE feature_id=$1 AND tenant_id=$2 AND idempotency_key=$3 FOR UPDATE"
            );
            let row = tx
                .query_opt(
                    &stmt,
                    &[&self.feature_id, &record.tenant_id, &record.idempotency_key],
                )
                .map_err(|_| db_error("cannot read feature state for replay"))?
                .ok_or_else(|| {
                    KernelError::IdempotencyConflict("record ID is already in use".into())
                })?;
            let existing = decode(row)?;
            if existing.request_fingerprint != record.request_fingerprint {
                return Err(KernelError::IdempotencyConflict(
                    "idempotency key is bound to a different request".into(),
                ));
            }
            if existing.deleted_at_ms.is_some() {
                return Err(KernelError::NotFound("feature record was deleted".into()));
            }
            (existing, true)
        };
        tx.commit()
            .map_err(|_| db_error("cannot commit feature state"))?;
        Ok(result)
    }

    pub fn get_for_tenant(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<FeatureStateRecord>, KernelError> {
        let stmt = format!(
            "SELECT {COLUMNS} FROM tera_rrj.tera_rrj_feature_state
            WHERE feature_id=$1 AND tenant_id=$2 AND id=$3 AND deleted_at_ms IS NULL"
        );
        self.connection()?
            .query_opt(&stmt, &[&self.feature_id, &tenant_id, &id])
            .map_err(|_| db_error("cannot read feature state"))?
            .map(decode)
            .transpose()
    }

    /// Keyset pagination by record ID; the next cursor is the last returned ID.
    pub fn list_for_tenant(
        &self,
        tenant_id: &str,
        after_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<FeatureStateRecord>, KernelError> {
        if !(1..=1000).contains(&limit) {
            return Err(KernelError::Validation(
                "page size must be between 1 and 1000".into(),
            ));
        }
        let stmt = format!("SELECT {COLUMNS} FROM tera_rrj.tera_rrj_feature_state
            WHERE feature_id=$1 AND tenant_id=$2 AND deleted_at_ms IS NULL AND ($3::text IS NULL OR id > $3)
            ORDER BY id LIMIT $4");
        self.connection()?
            .query(
                &stmt,
                &[&self.feature_id, &tenant_id, &after_id, &i64::from(limit)],
            )
            .map_err(|_| db_error("cannot list feature state"))?
            .into_iter()
            .map(decode)
            .collect()
    }

    // Hold the row lock through the mutation so competing writes cannot both consume a version.
    fn lock_version(
        &self,
        tx: &mut Transaction<'_>,
        tenant_id: &str,
        id: &str,
        expected_version: u64,
    ) -> Result<(), KernelError> {
        let version: i64 = tx
            .query_opt(
                "SELECT version FROM tera_rrj.tera_rrj_feature_state
             WHERE feature_id=$1 AND tenant_id=$2 AND id=$3 AND deleted_at_ms IS NULL FOR UPDATE",
                &[&self.feature_id, &tenant_id, &id],
            )
            .map_err(|_| db_error("cannot lock feature state"))?
            .ok_or_else(|| KernelError::NotFound("feature record not found".into()))?
            .get(0);
        let actual = from_sql(version)?;
        if actual != expected_version {
            return Err(KernelError::VersionConflict {
                expected: expected_version,
                actual,
            });
        }
        Ok(())
    }

    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        expected_version: u64,
        status: &str,
        payload_json: &str,
        audit_checksum: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        live_payload(status, payload_json)?;
        let mut conn = self.connection()?;
        let mut tx = conn
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(|_| db_error("cannot begin feature state update"))?;
        self.lock_version(&mut tx, tenant_id, id, expected_version)?;
        let stmt = format!(
            "UPDATE tera_rrj.tera_rrj_feature_state SET status=$4, payload_json=$5,
            audit_checksum=$6, updated_at_ms=GREATEST(updated_at_ms,$7), version=version+1
            WHERE feature_id=$1 AND tenant_id=$2 AND id=$3 RETURNING {COLUMNS}"
        );
        let result = decode(
            tx.query_one(
                &stmt,
                &[
                    &self.feature_id,
                    &tenant_id,
                    &id,
                    &status,
                    &payload_json,
                    &audit_checksum,
                    &sql_num(now_ms())?,
                ],
            )
            .map_err(|_| db_error("cannot update feature state"))?,
        )?;
        tx.commit()
            .map_err(|_| db_error("cannot commit feature state update"))?;
        Ok(result)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
        expected_version: u64,
    ) -> Result<FeatureStateRecord, KernelError> {
        let mut conn = self.connection()?;
        let mut tx = conn
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(|_| db_error("cannot begin feature state delete"))?;
        self.lock_version(&mut tx, tenant_id, id, expected_version)?;
        let stmt = format!("UPDATE tera_rrj.tera_rrj_feature_state SET status='deleted',
            deleted_at_ms=GREATEST(updated_at_ms,$4), updated_at_ms=GREATEST(updated_at_ms,$4), version=version+1
            WHERE feature_id=$1 AND tenant_id=$2 AND id=$3 AND deleted_at_ms IS NULL RETURNING {COLUMNS}");
        let row = tx
            .query_one(
                &stmt,
                &[&self.feature_id, &tenant_id, &id, &sql_num(now_ms())?],
            )
            .map_err(|_| db_error("cannot delete feature state"))?;
        let deleted = decode(row)?;
        tx.commit()
            .map_err(|_| db_error("cannot commit feature state delete"))?;
        Ok(deleted)
    }
}

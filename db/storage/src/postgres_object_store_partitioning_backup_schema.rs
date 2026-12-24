//! Schema, validation, and deterministic BLAKE3 sharding/manifest contracts for Feature `R34-F17`
//! (Postgres/Object-Store Partitioning & Backup).

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{AuditTransition, DagEdge, DagNode, KernelError};

pub const FEATURE_ID: &str = "R34-F17";
pub const ENTITY_TABLE: &str = "tera_rrj_storage_partition_catalog_f17";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/storage";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/postgres-object-store-partitioning-backup";
pub const EVENT_TYPE: &str = "com.signet.r34.postgres_object_store_partitioning_backup.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";

pub const MIN_PARTITION_COUNT: u32 = 1;
pub const MAX_PARTITION_COUNT: u32 = 1024;
pub const MIN_TIME_RANGE_DAYS: u32 = 1;
pub const MAX_TIME_RANGE_DAYS: u32 = 365;
pub const DEGRADED_REPLICA_READ_SLA_MS: u32 = 85;

/// Error type for storage partitioning and backup operations, aligned with `tera-rrj-kernel`.
pub type StoragePartitionError = KernelError;

/// Request payload to register a tenant-hash + time-range partitioned table and PITR backup policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePartitionRequest {
    pub id: Option<String>,
    pub table_name: String,
    pub partition_count: u32,
    pub time_range_days: u32,
    pub retention_days: u32,
    pub object_store_prefix: String,
    pub pitr_enabled: bool,
    pub p95_read_sla_ms: u32,
    #[serde(default)]
    pub dag: Vec<DagNode>,
    #[serde(default)]
    pub dag_edges: Vec<DagEdge>,
    pub correlation_id: Option<String>,
}

/// Request payload to update a partition catalog entry with optimistic concurrency control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePartitionUpdateRequest {
    pub expected_version: u64,
    pub retention_days: Option<u32>,
    pub pitr_enabled: Option<bool>,
    pub backup_status: Option<String>,
}

/// Persisted Postgres/Object-Store partition and PITR backup catalog record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePartitionRecord {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub backup_status: String,
    pub table_name: String,
    pub partition_count: u32,
    pub tenant_shard: u32,
    pub partition_key: String,
    pub time_range_days: u32,
    pub retention_days: u32,
    pub object_store_prefix: String,
    pub pitr_enabled: bool,
    pub p95_read_sla_ms: u32,
    pub effective_read_sla_ms: u32,
    pub read_route: String,
    pub backup_manifest_blake3: String,
    pub degraded_fallback: bool,
    pub execution_plan: Vec<String>,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Response payload returned by `StoragePartitionService` CRUD endpoints.
pub type StoragePartitionResponse = StoragePartitionRecord;

/// Deterministically maps a `tenant_id` into `[0, partition_count)` using cryptographic BLAKE3.
#[must_use]
pub fn blake3_tenant_shard(tenant_id: &str, partition_count: u32) -> u32 {
    let count = partition_count.max(1);
    let digest = blake3::hash(tenant_id.as_bytes());
    let bytes = digest.as_bytes();
    let hash_u64 = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    (hash_u64 % u64::from(count)) as u32
}

/// Computes a deterministic lowercase-hex BLAKE3 checksum for the backup manifest metadata.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_backup_manifest_blake3(
    tenant_id: &str,
    table_name: &str,
    partition_count: u32,
    tenant_shard: u32,
    time_range_days: u32,
    retention_days: u32,
    object_store_prefix: &str,
    pitr_enabled: bool,
    backup_status: &str,
) -> String {
    let canonical = format!(
        "v2|{tenant_id}|{table_name}|{partition_count}|{tenant_shard}|{time_range_days}|{retention_days}|{object_store_prefix}|{pitr_enabled}|{backup_status}"
    );
    hex::encode(blake3::hash(canonical.as_bytes()).as_bytes())
}

/// Validates a [`StoragePartitionRequest`] against identifier, range, retention, and path-safety rules.
pub fn validate_request(req: &StoragePartitionRequest) -> Result<(), StoragePartitionError> {
    let table = req.table_name.trim();
    if table.is_empty() || table.len() > 63 {
        return Err(KernelError::Validation(
            "table_name must be between 1 and 63 characters".into(),
        ));
    }
    if !table
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(KernelError::Validation(
            "table_name must contain only ASCII alphanumeric characters and underscores".into(),
        ));
    }
    if !(MIN_PARTITION_COUNT..=MAX_PARTITION_COUNT).contains(&req.partition_count) {
        return Err(KernelError::Validation(format!(
            "partition_count must be within {MIN_PARTITION_COUNT}..={MAX_PARTITION_COUNT}"
        )));
    }
    if !(MIN_TIME_RANGE_DAYS..=MAX_TIME_RANGE_DAYS).contains(&req.time_range_days) {
        return Err(KernelError::Validation(format!(
            "time_range_days must be within {MIN_TIME_RANGE_DAYS}..={MAX_TIME_RANGE_DAYS}"
        )));
    }
    if req.retention_days < req.time_range_days {
        return Err(KernelError::Validation(format!(
            "retention_days ({}) must be greater than or equal to time_range_days ({})",
            req.retention_days, req.time_range_days
        )));
    }
    let prefix = req.object_store_prefix.trim();
    if prefix.is_empty()
        || prefix.contains("..")
        || prefix.contains('\\')
        || prefix.chars().any(char::is_control)
    {
        return Err(KernelError::Validation(
            "object_store_prefix must be non-empty and must not contain path traversal or control characters".into(),
        ));
    }
    if req.p95_read_sla_ms == 0 {
        return Err(KernelError::Validation(
            "p95_read_sla_ms must be greater than zero".into(),
        ));
    }
    Ok(())
}

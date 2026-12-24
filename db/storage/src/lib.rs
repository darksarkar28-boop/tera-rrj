//! Feature `R34-F17`: Postgres/Object-Store Partitioning & Backup (`tera-rrj-storage`).

pub mod postgres_object_store_partitioning_backup_adapter;
pub mod postgres_object_store_partitioning_backup_schema;
pub mod postgres_object_store_partitioning_backup_service;

pub use postgres_object_store_partitioning_backup_adapter::StoragePartitionAdapter;
pub use postgres_object_store_partitioning_backup_schema::{
    DEGRADED_REPLICA_READ_SLA_MS, ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, MAX_PARTITION_COUNT,
    MAX_TIME_RANGE_DAYS, MIN_PARTITION_COUNT, MIN_TIME_RANGE_DAYS, ROUTE_ALIAS, ROUTE_SHORT,
    SCHEMA_VERSION_V2, StoragePartitionError, StoragePartitionRecord, StoragePartitionRequest,
    StoragePartitionResponse, StoragePartitionUpdateRequest, blake3_tenant_shard,
    compute_backup_manifest_blake3, validate_request,
};
pub use postgres_object_store_partitioning_backup_service::StoragePartitionService;

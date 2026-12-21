//! Yjs v1 document update integration with tenant-scoped, versioned local snapshots.
//!
//! This is the single-node document layer, not the WebSocket or presence protocol.

use std::path::Path;
use tera_rrj_kernel::{FeatureStateRecord, KernelError, WalEntityRepository, blake3_hex, now_ms};
use yrs::{
    Doc, ReadTxn, StateVector, Transact, Update,
    updates::{decoder::Decode, encoder::Encode},
};

const MAX_UPDATE_BYTES: usize = 256 * 1024;
const MAX_VECTOR_BYTES: usize = 64 * 1024;
const MAX_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;
const STATUS: &str = "yjs_v1";

/// Must be derived from authenticated, authorized room context by the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomKey {
    tenant: String,
    id: String,
}

impl RoomKey {
    pub fn new(tenant: &str, document: &str) -> Result<Self, KernelError> {
        fn valid(x: &str) -> bool {
            !x.is_empty() && x.len() <= 128 && x.trim() == x && !x.chars().any(char::is_control)
        }
        if !valid(tenant) || !valid(document) {
            return Err(KernelError::Validation(
                "Invalid room tenant or document identifier".into(),
            ));
        }
        let address = serde_json::to_vec(&("r34-f22-yjs-v1", tenant, document))?;
        Ok(Self {
            tenant: tenant.into(),
            id: blake3_hex(&address),
        })
    }
}

#[derive(Debug)]
pub struct RoomSync {
    pub version: u64,
    pub state_vector_v1: Vec<u8>,
    pub update_v1: Vec<u8>,
}

/// Own one instance per WAL file. The underlying WAL is not a distributed lock.
pub struct YjsRoomStore {
    repo: WalEntityRepository,
}

impl YjsRoomStore {
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, KernelError> {
        Ok(Self {
            repo: WalEntityRepository::open(directory.as_ref().join("r34_f22_yjs_v1.wal"))?,
        })
    }

    pub fn create(&self, key: &RoomKey) -> Result<u64, KernelError> {
        let doc = Doc::new();
        let bytes = snapshot(&doc)?;
        let now = now_ms();
        let (stored, _) = self.repo.create_idempotent(FeatureStateRecord {
            id: key.id.clone(),
            tenant_id: key.tenant.clone(),
            idempotency_key: key.id.clone(),
            request_fingerprint: key.id.clone(),
            status: STATUS.into(),
            payload_json: serde_json::to_string(&hex::encode(&bytes))?,
            audit_checksum: blake3_hex(&bytes),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: now,
            updated_at_ms: now,
        })?;
        Ok(stored.version)
    }

    /// Integrate a bounded encoded document update; version conflict never overwrites another editor.
    /// Reload the current version and resend the CRDT update on a conflict.
    pub fn apply(
        &self,
        key: &RoomKey,
        expected_version: u64,
        update_v1: &[u8],
    ) -> Result<u64, KernelError> {
        if update_v1.is_empty() || update_v1.len() > MAX_UPDATE_BYTES {
            return Err(KernelError::Validation("Invalid Yjs update size".into()));
        }
        let existing = self.record(key)?;
        if existing.version != expected_version {
            return Err(KernelError::VersionConflict {
                expected: expected_version,
                actual: existing.version,
            });
        }
        let doc = decode_snapshot(&existing)?;
        let update = Update::decode_v1(update_v1)
            .map_err(|_| KernelError::Validation("Invalid Yjs v1 update".into()))?;
        doc.transact_mut()
            .apply_update(update)
            .map_err(|_| KernelError::Validation("Yjs update could not be integrated".into()))?;
        // A full state update also preserves unresolved dependencies for offline/reordered updates.
        let bytes = snapshot(&doc)?;
        let stored = self.repo.update_optimistic(
            &key.tenant,
            &key.id,
            expected_version,
            STATUS.into(),
            serde_json::to_string(&hex::encode(&bytes))?,
            blake3_hex(&bytes),
        )?;
        Ok(stored.version)
    }

    /// Read a single consistent room snapshot and compute the update the peer is missing.
    pub fn sync(
        &self,
        key: &RoomKey,
        peer_state_v1: Option<&[u8]>,
    ) -> Result<RoomSync, KernelError> {
        let remote = peer_state_v1
            .map(|bytes| {
                if bytes.is_empty() || bytes.len() > MAX_VECTOR_BYTES {
                    return Err(KernelError::Validation(
                        "Invalid Yjs state-vector size".into(),
                    ));
                }
                StateVector::decode_v1(bytes)
                    .map_err(|_| KernelError::Validation("Invalid Yjs v1 state vector".into()))
            })
            .transpose()?;
        let record = self.record(key)?;
        let doc = decode_snapshot(&record)?;
        let txn = doc.transact();
        let state_vector_v1 = txn.state_vector().encode_v1();
        let update_v1 = if let Some(remote) = remote {
            txn.encode_diff_v1(&remote)
        } else {
            txn.encode_state_as_update_v1(&StateVector::default())
        };
        if state_vector_v1.len() > MAX_VECTOR_BYTES || update_v1.len() > MAX_SNAPSHOT_BYTES {
            return Err(KernelError::Validation(
                "Yjs sync output exceeds snapshot limits".into(),
            ));
        }
        Ok(RoomSync {
            version: record.version,
            state_vector_v1,
            update_v1,
        })
    }

    /// Tombstone an existing room so local WAL replays cannot recreate it.
    pub fn delete(&self, key: &RoomKey) -> Result<(), KernelError> {
        self.repo.soft_delete(&key.tenant, &key.id)?;
        Ok(())
    }

    fn record(&self, key: &RoomKey) -> Result<FeatureStateRecord, KernelError> {
        self.repo
            .get_for_tenant(&key.tenant, &key.id)
            .ok_or_else(|| KernelError::NotFound("Collaboration room not found".into()))
    }
}

fn snapshot(doc: &Doc) -> Result<Vec<u8>, KernelError> {
    let txn = doc.transact();
    let bytes = txn.encode_state_as_update_v1(&StateVector::default());
    if bytes.len() > MAX_SNAPSHOT_BYTES || txn.state_vector().encode_v1().len() > MAX_VECTOR_BYTES {
        return Err(KernelError::Validation(
            "Yjs room exceeds snapshot limits".into(),
        ));
    }
    Ok(bytes)
}

fn decode_snapshot(record: &FeatureStateRecord) -> Result<Doc, KernelError> {
    let invalid = || KernelError::Corruption("Invalid persisted Yjs room snapshot".into());
    if record.status != STATUS || record.payload_json.len() > MAX_SNAPSHOT_BYTES * 2 + 2 {
        return Err(invalid());
    }
    let encoded: String = serde_json::from_str(&record.payload_json).map_err(|_| invalid())?;
    let bytes = hex::decode(encoded).map_err(|_| invalid())?;
    if blake3_hex(&bytes) != record.audit_checksum {
        return Err(invalid());
    }
    let update = Update::decode_v1(&bytes).map_err(|_| invalid())?;
    let doc = Doc::new();
    doc.transact_mut()
        .apply_update(update)
        .map_err(|_| invalid())?;
    Ok(doc)
}

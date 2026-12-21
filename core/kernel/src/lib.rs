//! Shared production kernel for `tera-rrj` (`OWN-02`).
//!
//! Provides:
//! - Real file-backed WAL persistent repository (`WalEntityRepository`) with per-frame BLAKE3
//!   integrity checksums, fsync durability, atomic compaction, tenant isolation, optimistic
//!   locking (`expected_version -> 409`), idempotency deduplication, and non-resurrecting soft-delete.
//! - Immutable append-only `WalUsageLedger` (DELETE operations never refund consumed quota).
//! - Per-tenant sliding-window `TenantCircuitBreaker` (5 failures / 30s) & `TenantRateLimiter` (429).
//! - Per-tenant degraded-mode registry (never a global cross-tenant singleton).
//! - Cryptographic BLAKE3 + SHA-256 + HMAC-SHA256 `AuditChain` with constant-time verification.
//! - Bounded-complexity Kahn topological `DagValidator` (max 64 nodes, max depth 12, cycle rejection).
//! - CloudEvents 1.0 envelope & `[SES-2]` structured error envelope.
//! - Bounded 1000-event non-blocking `OtelRingBuffer`.

#[cfg(feature = "postgres")]
pub mod pg_state;
#[cfg(feature = "postgres")]
pub mod pg_usage;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

pub const MAX_DAG_NODES: usize = 64;
pub const MAX_DAG_DEPTH: usize = 12;
pub const OTEL_RING_CAPACITY: usize = 1000;
pub const CIRCUIT_BREAKER_THRESHOLD: u32 = 5;
pub const CIRCUIT_BREAKER_WINDOW_MS: u64 = 30_000;
pub const CIRCUIT_BREAKER_PROBE_MS: u64 = 15_000;

/// Current UNIX epoch milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Computes lowercase hex BLAKE3 digest.
#[must_use]
pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Computes lowercase hex SHA-256 digest.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Computes lowercase hex HMAC-SHA256 tag.
#[must_use]
pub fn hmac_sha256_hex(secret: &[u8], data: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time verification of a lowercase hex HMAC-SHA256 tag.
#[must_use]
pub fn verify_hmac_sha256_hex(secret: &[u8], data: &[u8], provided_hex: &str) -> bool {
    let expected = hmac_sha256_hex(secret, data);
    expected.len() == provided_hex.len()
        && bool::from(expected.as_bytes().ct_eq(provided_hex.as_bytes()))
}

/// Standardized `[SES-2]` error envelope returned across all `OWN-02` routes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Ses2ErrorEnvelope {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub degraded_fallback_used: bool,
    pub correlation_id: String,
}

/// Kernel errors mapped deterministically to HTTP status codes.
#[derive(Debug, Error)]
pub enum KernelError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("idempotency conflict: {0}")]
    IdempotencyConflict(String),
    #[error("optimistic version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("rate limit or quota exceeded: {0}")]
    RateLimited(String),
    #[error("storage integrity corruption: {0}")]
    Corruption(String),
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

impl KernelError {
    #[must_use]
    pub fn status_code(&self) -> u16 {
        match self {
            KernelError::Validation(_) => 400,
            KernelError::NotFound(_) => 404,
            KernelError::IdempotencyConflict(_) | KernelError::VersionConflict { .. } => 409,
            KernelError::RateLimited(_) => 429,
            KernelError::Corruption(_) | KernelError::Io(_) | KernelError::Serde(_) => 500,
        }
    }

    #[must_use]
    pub fn to_envelope(&self, correlation_id: &str) -> Ses2ErrorEnvelope {
        let (code, retryable) = match self {
            KernelError::Validation(_) => ("OWN02_VALIDATION_ERROR", false),
            KernelError::IdempotencyConflict(_) => ("OWN02_IDEMPOTENCY_CONFLICT", false),
            KernelError::VersionConflict { .. } => ("OWN02_VERSION_CONFLICT", false),
            KernelError::NotFound(_) => ("OWN02_NOT_FOUND", false),
            KernelError::RateLimited(_) => ("OWN02_RATE_LIMITED", true),
            KernelError::Corruption(_) => ("OWN02_STORAGE_CORRUPTION", false),
            KernelError::Io(_) | KernelError::Serde(_) => ("OWN02_INTERNAL_ERROR", true),
        };
        Ses2ErrorEnvelope {
            code: code.to_string(),
            message: self.to_string(),
            retryable,
            degraded_fallback_used: false,
            correlation_id: correlation_id.to_string(),
        }
    }
}

/// Persistent state entity matching `tera_rrj_core_fXX_state_fXX`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FeatureStateRecord {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub request_fingerprint: String,
    pub status: String,
    pub payload_json: String,
    pub audit_checksum: String,
    pub version: u64,
    pub deleted_at_ms: Option<u64>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct WalFrame {
    record: FeatureStateRecord,
    frame_checksum: String,
}

impl WalFrame {
    fn new(record: FeatureStateRecord) -> Result<Self, KernelError> {
        let raw = serde_json::to_vec(&record)?;
        let frame_checksum = blake3_hex(&raw);
        Ok(Self {
            record,
            frame_checksum,
        })
    }

    fn verify(&self) -> Result<(), KernelError> {
        let raw = serde_json::to_vec(&self.record)?;
        let expected = blake3_hex(&raw);
        if !bool::from(expected.as_bytes().ct_eq(self.frame_checksum.as_bytes())) {
            return Err(KernelError::Corruption(format!(
                "WAL checksum mismatch for record {}",
                self.record.id
            )));
        }
        Ok(())
    }
}

#[derive(Default)]
struct RepoIndex {
    by_id: BTreeMap<String, FeatureStateRecord>,
    by_idem: BTreeMap<(String, String), String>,
    deleted_ids: HashSet<String>,
}

/// Durable append-only WAL repository backed by real disk I/O (`sync_data()` + atomic compaction).
pub struct WalEntityRepository {
    wal_path: PathBuf,
    index: RwLock<RepoIndex>,
}

impl WalEntityRepository {
    /// Opens an existing WAL file (replaying and verifying every frame) or creates a new one.
    pub fn open(wal_path: impl AsRef<Path>) -> Result<Self, KernelError> {
        let wal_path = wal_path.as_ref().to_path_buf();
        if let Some(parent) = wal_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut idx = RepoIndex::default();
        if wal_path.exists() {
            let file = OpenOptions::new().read(true).open(&wal_path)?;
            for (line_no, line_res) in BufReader::new(file).lines().enumerate() {
                let line = line_res?;
                if line.trim().is_empty() {
                    continue;
                }
                let frame: WalFrame = serde_json::from_str(&line).map_err(|e| {
                    KernelError::Corruption(format!(
                        "corrupt WAL JSON at line {}: {e}",
                        line_no + 1
                    ))
                })?;
                frame.verify()?;
                let rec = frame.record;
                if rec.deleted_at_ms.is_some() {
                    idx.deleted_ids.insert(rec.id.clone());
                }
                idx.by_idem.insert(
                    (rec.tenant_id.clone(), rec.idempotency_key.clone()),
                    rec.id.clone(),
                );
                idx.by_id.insert(rec.id.clone(), rec);
            }
        }
        Ok(Self {
            wal_path,
            index: RwLock::new(idx),
        })
    }

    fn append_frame(&self, record: &FeatureStateRecord) -> Result<(), KernelError> {
        let frame = WalFrame::new(record.clone())?;
        let serialized = serde_json::to_string(&frame)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)?;
        writeln!(file, "{serialized}")?;
        file.sync_data()?;
        Ok(())
    }

    /// Inserts a new record or returns an existing record for `(tenant_id, idempotency_key)`.
    /// Returns `Ok((record, is_replay))` or `Err(KernelError::IdempotencyConflict)` on payload mismatch.
    pub fn create_idempotent(
        &self,
        record: FeatureStateRecord,
    ) -> Result<(FeatureStateRecord, bool), KernelError> {
        let mut idx = self.index.write().expect("repo write lock poisoned");
        let idem_key = (record.tenant_id.clone(), record.idempotency_key.clone());

        if let Some(existing_id) = idx.by_idem.get(&idem_key).cloned()
            && let Some(existing) = idx.by_id.get(&existing_id).cloned()
        {
            if existing.request_fingerprint != record.request_fingerprint {
                return Err(KernelError::IdempotencyConflict(format!(
                    "idempotency key '{}' already bound to different payload",
                    record.idempotency_key
                )));
            }
            if existing.deleted_at_ms.is_some() {
                return Err(KernelError::NotFound(format!(
                    "record '{}' was deleted and cannot be resurrected",
                    existing.id
                )));
            }
            return Ok((existing, true));
        }

        if idx.deleted_ids.contains(&record.id) {
            return Err(KernelError::IdempotencyConflict(format!(
                "record '{}' was previously deleted and cannot be resurrected",
                record.id
            )));
        }

        self.append_frame(&record)?;
        idx.by_idem.insert(idem_key, record.id.clone());
        idx.by_id.insert(record.id.clone(), record.clone());
        Ok((record, false))
    }

    /// Gets a non-deleted record scoped strictly to `tenant_id`.
    #[must_use]
    pub fn get_for_tenant(&self, tenant_id: &str, id: &str) -> Option<FeatureStateRecord> {
        let idx = self.index.read().ok()?;
        let rec = idx.by_id.get(id)?;
        if rec.tenant_id != tenant_id || rec.deleted_at_ms.is_some() {
            return None;
        }
        Some(rec.clone())
    }

    /// Lists all active (non-deleted) records belonging strictly to `tenant_id`.
    #[must_use]
    pub fn list_for_tenant(&self, tenant_id: &str) -> Vec<FeatureStateRecord> {
        let Ok(idx) = self.index.read() else {
            return Vec::new();
        };
        idx.by_id
            .values()
            .filter(|r| r.tenant_id == tenant_id && r.deleted_at_ms.is_none())
            .cloned()
            .collect()
    }

    /// Updates a record with optimistic locking (`expected_version -> 409 Conflict`).
    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        expected_version: u64,
        new_status: String,
        new_payload_json: String,
        new_audit_checksum: String,
    ) -> Result<FeatureStateRecord, KernelError> {
        let mut idx = self.index.write().expect("repo write lock poisoned");
        let existing = idx
            .by_id
            .get(id)
            .filter(|r| r.tenant_id == tenant_id && r.deleted_at_ms.is_none())
            .cloned()
            .ok_or_else(|| KernelError::NotFound(format!("record '{id}' not found")))?;

        if existing.version != expected_version {
            return Err(KernelError::VersionConflict {
                expected: expected_version,
                actual: existing.version,
            });
        }

        let updated = FeatureStateRecord {
            status: new_status,
            payload_json: new_payload_json,
            audit_checksum: new_audit_checksum,
            version: existing.version + 1,
            updated_at_ms: now_ms(),
            ..existing
        };
        self.append_frame(&updated)?;
        idx.by_id.insert(id.to_string(), updated.clone());
        Ok(updated)
    }

    /// Soft-deletes a record so it can never be resurrected and leaves usage ledgers untouched.
    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        let mut idx = self.index.write().expect("repo write lock poisoned");
        let existing = idx
            .by_id
            .get(id)
            .filter(|r| r.tenant_id == tenant_id && r.deleted_at_ms.is_none())
            .cloned()
            .ok_or_else(|| KernelError::NotFound(format!("record '{id}' not found")))?;

        let ts = now_ms();
        let deleted = FeatureStateRecord {
            status: "deleted".to_string(),
            version: existing.version + 1,
            deleted_at_ms: Some(ts),
            updated_at_ms: ts,
            ..existing
        };
        self.append_frame(&deleted)?;
        idx.deleted_ids.insert(id.to_string());
        idx.by_id.insert(id.to_string(), deleted.clone());
        Ok(deleted)
    }

    /// Atomically compacts the WAL file keeping latest state of every record (including tombstones).
    pub fn compact(&self) -> Result<(), KernelError> {
        let idx = self.index.read().expect("repo read lock poisoned");
        let tmp_path = self.wal_path.with_extension("wal.tmp");
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        for rec in idx.by_id.values() {
            let frame = WalFrame::new(rec.clone())?;
            writeln!(file, "{}", serde_json::to_string(&frame)?)?;
        }
        file.sync_all()?;
        fs::rename(&tmp_path, &self.wal_path)?;
        Ok(())
    }
}

/// Immutable append-only usage ledger entry (never decremented on DELETE).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UsageLedgerEntry {
    pub entry_id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub job_id: String,
    pub units_consumed: u64,
    pub recorded_at_ms: u64,
    pub entry_checksum: String,
}

/// Persistent append-only usage ledger enforcing per-tenant quota ceilings.
pub struct WalUsageLedger {
    path: PathBuf,
    entries: RwLock<Vec<UsageLedgerEntry>>,
    max_units_per_tenant: u64,
}

impl WalUsageLedger {
    pub fn open(path: impl AsRef<Path>, max_units_per_tenant: u64) -> Result<Self, KernelError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut entries = Vec::new();
        if path.exists() {
            let file = OpenOptions::new().read(true).open(&path)?;
            for line in BufReader::new(file).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                entries.push(serde_json::from_str(&line)?);
            }
        }
        Ok(Self {
            path,
            entries: RwLock::new(entries),
            max_units_per_tenant,
        })
    }

    #[must_use]
    pub fn tenant_total_units(&self, tenant_id: &str) -> u64 {
        let Ok(guard) = self.entries.read() else {
            return 0;
        };
        guard
            .iter()
            .filter(|e| e.tenant_id == tenant_id)
            .map(|e| e.units_consumed)
            .sum()
    }

    pub fn record_usage(
        &self,
        tenant_id: &str,
        feature_id: &str,
        job_id: &str,
        units: u64,
    ) -> Result<UsageLedgerEntry, KernelError> {
        let mut guard = self.entries.write().expect("ledger write lock poisoned");
        let used: u64 = guard
            .iter()
            .filter(|e| e.tenant_id == tenant_id)
            .map(|e| e.units_consumed)
            .sum();
        if used.saturating_add(units) > self.max_units_per_tenant {
            return Err(KernelError::RateLimited(format!(
                "tenant '{tenant_id}' exceeded usage quota ({used} + {units} > {})",
                self.max_units_per_tenant
            )));
        }
        let ts = now_ms();
        let entry_id = format!(
            "usg-{}",
            &blake3_hex(format!("{tenant_id}:{feature_id}:{job_id}:{ts}:{used}").as_bytes())[..16]
        );
        let entry_checksum = blake3_hex(
            format!("{entry_id}:{tenant_id}:{feature_id}:{job_id}:{units}:{ts}").as_bytes(),
        );
        let entry = UsageLedgerEntry {
            entry_id,
            tenant_id: tenant_id.to_string(),
            feature_id: feature_id.to_string(),
            job_id: job_id.to_string(),
            units_consumed: units,
            recorded_at_ms: ts,
            entry_checksum,
        };
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{}", serde_json::to_string(&entry)?)?;
        file.sync_data()?;
        guard.push(entry.clone());
        Ok(entry)
    }
}

/// Cryptographic state-transition audit chain (BLAKE3).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditTransition {
    pub sequence: u32,
    pub from_status: String,
    pub to_status: String,
    pub reason: String,
    pub timestamp_ms: u64,
    pub prev_checksum: String,
    pub audit_checksum: String,
}

#[derive(Clone, Debug)]
pub struct AuditChain {
    head: String,
    transitions: Vec<AuditTransition>,
}

impl AuditChain {
    #[must_use]
    pub fn new(feature_id: &str, tenant_id: &str, job_id: &str, idempotency_key: &str) -> Self {
        let genesis = blake3_hex(
            format!("{feature_id}:GENESIS:{tenant_id}:{job_id}:{idempotency_key}").as_bytes(),
        );
        Self {
            head: genesis,
            transitions: Vec::new(),
        }
    }

    pub fn push(&mut self, from_status: &str, to_status: &str, reason: &str) -> &AuditTransition {
        let sequence = (self.transitions.len() as u32) + 1;
        let timestamp_ms = now_ms();
        let prev_checksum = self.head.clone();
        let audit_checksum = blake3_hex(
            format!("{prev_checksum}|{sequence}|{from_status}|{to_status}|{reason}|{timestamp_ms}")
                .as_bytes(),
        );
        self.head = audit_checksum.clone();
        self.transitions.push(AuditTransition {
            sequence,
            from_status: from_status.to_string(),
            to_status: to_status.to_string(),
            reason: reason.to_string(),
            timestamp_ms,
            prev_checksum,
            audit_checksum,
        });
        self.transitions.last().expect("just pushed")
    }

    #[must_use]
    pub fn head(&self) -> &str {
        &self.head
    }

    #[must_use]
    pub fn transitions(&self) -> &[AuditTransition] {
        &self.transitions
    }
}

/// Verifies integrity of a serialized [`AuditTransition`] chain.
#[must_use]
pub fn verify_audit_chain(transitions: &[AuditTransition]) -> bool {
    if transitions.is_empty() {
        return false;
    }
    for (i, t) in transitions.iter().enumerate() {
        if t.sequence != (i as u32) + 1 {
            return false;
        }
        if i > 0 && t.prev_checksum != transitions[i - 1].audit_checksum {
            return false;
        }
        let expected = blake3_hex(
            format!(
                "{}|{}|{}|{}|{}|{}",
                t.prev_checksum, t.sequence, t.from_status, t.to_status, t.reason, t.timestamp_ms
            )
            .as_bytes(),
        );
        if !bool::from(expected.as_bytes().ct_eq(t.audit_checksum.as_bytes())) {
            return false;
        }
    }
    true
}

/// Bounded DAG specification and Kahn topological compiler.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DagNode {
    pub id: String,
    pub stage: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DagEdge {
    pub from: String,
    pub to: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DagSpec {
    pub nodes: Vec<DagNode>,
    pub edges: Vec<DagEdge>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompiledDag {
    pub execution_order: Vec<String>,
    pub max_depth: usize,
    pub plan_hash: String,
}

/// Compiles and validates a DAG using Kahn's algorithm with deterministic lexicographical order.
pub fn compile_bounded_dag(spec: &DagSpec) -> Result<CompiledDag, KernelError> {
    if spec.nodes.is_empty() {
        return Err(KernelError::Validation(
            "DAG must contain at least 1 node".into(),
        ));
    }
    if spec.nodes.len() > MAX_DAG_NODES {
        return Err(KernelError::Validation(format!(
            "DAG node count {} exceeds max {}",
            spec.nodes.len(),
            MAX_DAG_NODES
        )));
    }

    let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in &spec.nodes {
        let id = node.id.trim();
        if id.is_empty() || id.chars().any(char::is_control) {
            return Err(KernelError::Validation("invalid DAG node id".into()));
        }
        if indegree.insert(id.to_string(), 0).is_some() {
            return Err(KernelError::Validation(format!(
                "duplicate DAG node '{id}'"
            )));
        }
        adj.insert(id.to_string(), Vec::new());
    }

    let mut seen_edges = HashSet::new();
    for edge in &spec.edges {
        if edge.from == edge.to {
            return Err(KernelError::Validation(format!(
                "self-loop detected on DAG node '{}'",
                edge.from
            )));
        }
        if !indegree.contains_key(&edge.from) || !indegree.contains_key(&edge.to) {
            return Err(KernelError::Validation(format!(
                "dangling DAG edge '{}' -> '{}'",
                edge.from, edge.to
            )));
        }
        if !seen_edges.insert((edge.from.clone(), edge.to.clone())) {
            return Err(KernelError::Validation(format!(
                "duplicate DAG edge '{}' -> '{}'",
                edge.from, edge.to
            )));
        }
        adj.get_mut(&edge.from)
            .expect("exists")
            .push(edge.to.clone());
        *indegree.get_mut(&edge.to).expect("exists") += 1;
    }

    let mut ready: BTreeSet<String> = indegree
        .iter()
        .filter(|&(_, deg)| *deg == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut depth: BTreeMap<String, usize> = ready.iter().map(|id| (id.clone(), 1)).collect();
    let mut order = Vec::with_capacity(spec.nodes.len());

    while let Some(curr) = ready.pop_first() {
        let curr_depth = *depth.get(&curr).unwrap_or(&1);
        order.push(curr.clone());
        if let Some(neighbors) = adj.get(&curr) {
            for next in neighbors {
                let d = depth.entry(next.clone()).or_insert(1);
                if curr_depth + 1 > *d {
                    *d = curr_depth + 1;
                }
                let deg = indegree.get_mut(next).expect("exists");
                *deg -= 1;
                if *deg == 0 {
                    ready.insert(next.clone());
                }
            }
        }
    }

    if order.len() != spec.nodes.len() {
        return Err(KernelError::Validation(
            "cycle detected in pipeline DAG".into(),
        ));
    }
    let max_depth = depth.values().copied().max().unwrap_or(1);
    if max_depth > MAX_DAG_DEPTH {
        return Err(KernelError::Validation(format!(
            "DAG depth {max_depth} exceeds max {MAX_DAG_DEPTH}"
        )));
    }

    let plan_hash = blake3_hex(order.join("->").as_bytes());
    Ok(CompiledDag {
        execution_order: order,
        max_depth,
        plan_hash,
    })
}

/// Per-tenant sliding-window circuit breaker (5 failures / 30s) & per-tenant degraded registry.
pub struct TenantResilienceController {
    failures: RwLock<HashMap<String, VecDeque<u64>>>,
    degraded_tenants: RwLock<HashSet<String>>,
    rate_buckets: RwLock<HashMap<String, (f64, u64)>>,
    rate_capacity: f64,
    refill_per_sec: f64,
}

impl TenantResilienceController {
    #[must_use]
    pub fn new(rate_capacity: f64, refill_per_sec: f64) -> Self {
        Self {
            failures: RwLock::new(HashMap::new()),
            degraded_tenants: RwLock::new(HashSet::new()),
            rate_buckets: RwLock::new(HashMap::new()),
            rate_capacity,
            refill_per_sec,
        }
    }

    pub fn set_tenant_degraded(&self, tenant_id: &str, degraded: bool) {
        let mut guard = self
            .degraded_tenants
            .write()
            .expect("degraded lock poisoned");
        if degraded {
            guard.insert(tenant_id.to_string());
        } else {
            guard.remove(tenant_id);
        }
    }

    #[must_use]
    pub fn is_tenant_degraded(&self, tenant_id: &str) -> bool {
        self.degraded_tenants
            .read()
            .map(|g| g.contains(tenant_id))
            .unwrap_or(false)
    }

    pub fn record_pool_failure(&self, tenant_id: &str, ts_ms: u64) -> bool {
        let mut guard = self.failures.write().expect("cb lock poisoned");
        let q = guard.entry(tenant_id.to_string()).or_default();
        while let Some(&front) = q.front() {
            if ts_ms.saturating_sub(front) > CIRCUIT_BREAKER_WINDOW_MS {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back(ts_ms);
        q.len() as u32 >= CIRCUIT_BREAKER_THRESHOLD
    }

    #[must_use]
    pub fn is_circuit_open(&self, tenant_id: &str, ts_ms: u64) -> bool {
        let Ok(guard) = self.failures.read() else {
            return false;
        };
        let Some(q) = guard.get(tenant_id) else {
            return false;
        };
        let recent = q
            .iter()
            .filter(|&&t| ts_ms.saturating_sub(t) <= CIRCUIT_BREAKER_WINDOW_MS)
            .count();
        recent as u32 >= CIRCUIT_BREAKER_THRESHOLD
    }

    pub fn check_rate_limit(&self, tenant_id: &str, ts_ms: u64) -> Result<(), KernelError> {
        let mut guard = self.rate_buckets.write().expect("rate lock poisoned");
        let (tokens, last_ms) = guard
            .entry(tenant_id.to_string())
            .or_insert((self.rate_capacity, ts_ms));
        let elapsed_secs = ts_ms.saturating_sub(*last_ms) as f64 / 1000.0;
        *tokens = (*tokens + elapsed_secs * self.refill_per_sec).min(self.rate_capacity);
        *last_ms = ts_ms;
        if *tokens < 1.0 {
            return Err(KernelError::RateLimited(format!(
                "tenant '{tenant_id}' exceeded per-tenant token-bucket rate limit"
            )));
        }
        *tokens -= 1.0;
        Ok(())
    }
}

/// CloudEvents 1.0 structured event envelope for SSE streaming.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub time_ms: u64,
    pub tenant_id: String,
    pub correlation_id: String,
    pub audit_checksum: String,
    pub degraded_fallback_used: bool,
    pub data: serde_json::Value,
}

impl CloudEventEnvelope {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        event_type: &str,
        source: &str,
        subject: &str,
        tenant_id: &str,
        correlation_id: &str,
        audit_checksum: &str,
        degraded_fallback_used: bool,
        data: serde_json::Value,
    ) -> Self {
        let ts = now_ms();
        let id = format!(
            "evt-{}",
            &blake3_hex(format!("{event_type}:{subject}:{ts}:{audit_checksum}").as_bytes())[..16]
        );
        Self {
            specversion: "1.0".to_string(),
            id,
            source: source.to_string(),
            event_type: event_type.to_string(),
            subject: subject.to_string(),
            time_ms: ts,
            tenant_id: tenant_id.to_string(),
            correlation_id: correlation_id.to_string(),
            audit_checksum: audit_checksum.to_string(),
            degraded_fallback_used,
            data,
        }
    }
}

/// Bounded 1000-event non-blocking OTel telemetry ring buffer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OtelEvent {
    pub feature_id: String,
    pub tenant_id: String,
    pub correlation_id: String,
    pub action: String,
    pub latency_ms: u64,
    pub degraded: bool,
    pub timestamp_ms: u64,
}

pub struct OtelRingBuffer {
    events: RwLock<VecDeque<OtelEvent>>,
    capacity: usize,
}

impl OtelRingBuffer {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            events: RwLock::new(VecDeque::with_capacity(capacity)),
            capacity: capacity.max(1),
        }
    }

    pub fn push(&self, event: OtelEvent) {
        if let Ok(mut guard) = self.events.write() {
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(event);
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.events.read().map(|g| g.len()).unwrap_or(0)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<OtelEvent> {
        self.events
            .read()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn wal_repository_persists_enforces_optimistic_lock_and_prevents_resurrection() {
        let dir = tempdir().expect("tempdir");
        let wal = dir.path().join("f01.wal");
        let repo = WalEntityRepository::open(&wal).expect("open");

        let rec = FeatureStateRecord {
            id: "job-1".into(),
            tenant_id: "tenant-a".into(),
            idempotency_key: "idem-1".into(),
            request_fingerprint: "fp-1".into(),
            status: "completed".into(),
            payload_json: "{\"ok\":true}".into(),
            audit_checksum: "abc".into(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: 100,
            updated_at_ms: 100,
        };
        let (created, replay) = repo.create_idempotent(rec.clone()).expect("create");
        assert!(!replay);
        assert_eq!(created.version, 1);

        // Optimistic lock mismatch -> 409
        let err = repo
            .update_optimistic(
                "tenant-a",
                "job-1",
                99,
                "running".into(),
                "{}".into(),
                "def".into(),
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 409);

        // Valid update -> version 2
        let updated = repo
            .update_optimistic(
                "tenant-a",
                "job-1",
                1,
                "verified".into(),
                "{}".into(),
                "def".into(),
            )
            .expect("update");
        assert_eq!(updated.version, 2);

        // Soft delete prevents resurrection and persists across restart
        repo.soft_delete("tenant-a", "job-1").expect("delete");
        assert!(repo.get_for_tenant("tenant-a", "job-1").is_none());

        repo.compact().expect("compact");
        let reloaded = WalEntityRepository::open(&wal).expect("reload");
        assert!(reloaded.get_for_tenant("tenant-a", "job-1").is_none());
        let res_err = reloaded.create_idempotent(rec).unwrap_err();
        assert!(res_err.status_code() == 404 || res_err.status_code() == 409);
    }

    #[test]
    fn dag_compiler_rejects_cycles_and_orders_deterministically() {
        let cyclic = DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "s1".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "s2".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "a".into(),
                    to: "b".into(),
                },
                DagEdge {
                    from: "b".into(),
                    to: "a".into(),
                },
            ],
        };
        assert_eq!(compile_bounded_dag(&cyclic).unwrap_err().status_code(), 400);

        let valid = DagSpec {
            nodes: vec![
                DagNode {
                    id: "n2".into(),
                    stage: "s2".into(),
                },
                DagNode {
                    id: "n1".into(),
                    stage: "s1".into(),
                },
            ],
            edges: vec![DagEdge {
                from: "n1".into(),
                to: "n2".into(),
            }],
        };
        let compiled = compile_bounded_dag(&valid).expect("valid");
        assert_eq!(compiled.execution_order, vec!["n1", "n2"]);
    }

    #[test]
    fn usage_ledger_is_immutable_and_enforces_quota() {
        let dir = tempdir().expect("tempdir");
        let ledger = WalUsageLedger::open(dir.path().join("usage.wal"), 10).expect("open");
        ledger
            .record_usage("tenant-a", "R34-F01", "job-1", 6)
            .expect("ok");
        assert_eq!(ledger.tenant_total_units("tenant-a"), 6);
        let err = ledger
            .record_usage("tenant-a", "R34-F01", "job-2", 5)
            .unwrap_err();
        assert_eq!(err.status_code(), 429);
    }

    #[test]
    fn resilience_controller_isolates_tenants() {
        let ctrl = TenantResilienceController::new(2.0, 0.0);
        ctrl.set_tenant_degraded("tenant-a", true);
        assert!(ctrl.is_tenant_degraded("tenant-a"));
        assert!(!ctrl.is_tenant_degraded("tenant-b"));
        assert!(ctrl.check_rate_limit("tenant-a", 1000).is_ok());
        assert!(ctrl.check_rate_limit("tenant-a", 1000).is_ok());
        assert_eq!(
            ctrl.check_rate_limit("tenant-a", 1000)
                .unwrap_err()
                .status_code(),
            429
        );
        assert!(ctrl.check_rate_limit("tenant-b", 1000).is_ok());
    }
}

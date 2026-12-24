//! Feature `R34-F77`: Metered Global Edge Parse & Extract Developer API (`ocr/metered-edge-api`).
//!
//! Computes deterministic self-serve pay-as-you-go metering (`page_count`, `tier`,
//! `estimated_cost_usd` with zero monthly minimum), routes requests to regional edge nodes
//! (`eu`, `us`, `in`), applies R38 smart tier routing with spot K8s + batch-queue burst dispatch
//! when `burst_mode` is true or `page_count > 1000`, and emits `meter_receipt_blake3` for
//! R07/R22 billing audit.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError,
    OtelEvent, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    blake3_hex, compile_bounded_dag, now_ms, verify_audit_chain,
};

pub const FEATURE_ID: &str = "R34-F77";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/metered-edge-api";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/metered-global-edge-parse-extract-developer-api";
pub const EVENT_TYPE: &str = "com.signet.r34.metered_global_edge_parse_extract_developer_api.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_metered_edge_api_f77";

pub const FAST_USD_PER_1K: f64 = 0.50;
pub const LAYOUT_USD_PER_1K: f64 = 2.00;
pub const VLM_USD_PER_1K: f64 = 4.00;
pub const BURST_PAGE_THRESHOLD: u64 = 1000;
pub const ALLOWED_REGIONS: &[&str] = &["eu", "us", "in"];
pub const ALLOWED_TIERS: &[&str] = &["fast", "layout", "vlm"];
pub const DEFAULT_MAX_USAGE_UNITS_PER_TENANT: u64 = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeteredEdgeApiRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub edge_region: String,
    pub tier: String,
    pub page_count: u64,
    #[serde(default)]
    pub burst_mode: bool,
    #[serde(default)]
    pub document_id: Option<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeteredEdgeApiUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub edge_region: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub page_count: Option<u64>,
    #[serde(default)]
    pub burst_mode: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeteredEdgeApiResponse {
    pub id: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub edge_region: String,
    pub edge_node: String,
    pub tier: String,
    pub page_count: u64,
    pub rate_usd_per_1k: f64,
    pub estimated_cost_usd: f64,
    pub monthly_minimum_usd: f64,
    pub burst_mode: bool,
    pub burst_dispatch_used: bool,
    pub dispatch_queue: String,
    pub routing_policy: String,
    pub meter_receipt_blake3: String,
    pub document_id: Option<String>,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub audit_chain: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn validate_region(region: &str) -> Result<String, KernelError> {
    let lower = region.trim().to_ascii_lowercase();
    if !ALLOWED_REGIONS.contains(&lower.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported edge_region: {region}"
        )));
    }
    Ok(lower)
}

fn validate_tier(tier: &str) -> Result<String, KernelError> {
    let lower = tier.trim().to_ascii_lowercase();
    if !ALLOWED_TIERS.contains(&lower.as_str()) {
        return Err(KernelError::Validation(format!("unsupported tier: {tier}")));
    }
    Ok(lower)
}

pub fn validate_request(req: &MeteredEdgeApiRequest) -> Result<(), KernelError> {
    if req.page_count == 0 {
        return Err(KernelError::Validation(
            "page_count must be greater than zero".into(),
        ));
    }
    validate_region(&req.edge_region)?;
    validate_tier(&req.tier)?;
    Ok(())
}

#[must_use]
pub fn tier_rate_usd_per_1k(tier: &str) -> f64 {
    match tier {
        "fast" => FAST_USD_PER_1K,
        "layout" => LAYOUT_USD_PER_1K,
        "vlm" => VLM_USD_PER_1K,
        _ => 0.0,
    }
}

#[must_use]
pub fn estimate_cost_usd(page_count: u64, tier: &str) -> f64 {
    let raw = (page_count as f64 / 1000.0) * tier_rate_usd_per_1k(tier);
    (raw * 1_000_000.0).round() / 1_000_000.0
}

#[must_use]
pub fn edge_node_for_region(region: &str) -> &'static str {
    match region {
        "eu" => "edge-eu-central-1",
        "us" => "edge-us-east-1",
        "in" => "edge-in-south-1",
        _ => "edge-unknown",
    }
}

#[must_use]
pub fn is_burst_dispatch(burst_mode: bool, page_count: u64) -> bool {
    burst_mode || page_count > BURST_PAGE_THRESHOLD
}

fn dispatch_metadata(burst_dispatch_used: bool) -> (&'static str, &'static str) {
    if burst_dispatch_used {
        ("spot_k8s_batch_queue", "r38_smart_tier_spot_batch")
    } else {
        ("regional_edge_sync", "r38_smart_tier_direct")
    }
}

/// Computes deterministic BLAKE3 metering receipt hash for R07/R22 billing audit.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_meter_receipt_blake3(
    tenant_id: &str,
    id: &str,
    edge_region: &str,
    tier: &str,
    page_count: u64,
    estimated_cost_usd: f64,
    burst_dispatch_used: bool,
    dispatch_queue: &str,
) -> String {
    let canonical = format!(
        "{FEATURE_ID}|{tenant_id}|{id}|{edge_region}|{tier}|{page_count}|{estimated_cost_usd:.6}|min:0.00|{burst_dispatch_used}|{dispatch_queue}"
    );
    blake3_hex(canonical.as_bytes())
}

fn evaluate_status(degraded: bool, burst_dispatch_used: bool) -> String {
    if degraded {
        "degraded_edge_queued".to_string()
    } else if burst_dispatch_used {
        "dispatched_spot_batch_queue".to_string()
    } else {
        "metered_edge_completed".to_string()
    }
}

fn append_transition(
    chain: &mut Vec<AuditTransition>,
    from_status: &str,
    to_status: &str,
    reason: &str,
    timestamp_ms: u64,
) -> String {
    let sequence = (chain.len() as u32) + 1;
    let prev_checksum = chain
        .last()
        .map(|t| t.audit_checksum.clone())
        .unwrap_or_default();
    let audit_checksum = blake3_hex(
        format!("{prev_checksum}|{sequence}|{from_status}|{to_status}|{reason}|{timestamp_ms}")
            .as_bytes(),
    );
    chain.push(AuditTransition {
        sequence,
        from_status: from_status.to_string(),
        to_status: to_status.to_string(),
        reason: reason.to_string(),
        timestamp_ms,
        prev_checksum,
        audit_checksum: audit_checksum.clone(),
    });
    audit_checksum
}

fn count_wal_lines(path: &Path) -> usize {
    let Ok(file) = File::open(path) else {
        return 0;
    };
    BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter(|line| !line.trim().is_empty())
        .count()
}

pub struct MeteredEdgeApiService {
    repo: WalEntityRepository,
    ledger: WalUsageLedger,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
    usage_entries: RwLock<usize>,
}

impl MeteredEdgeApiService {
    pub fn new(
        wal_root: impl AsRef<Path>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let root = wal_root.as_ref();
        let repo_path = root.join(format!("{ENTITY_TABLE}.wal"));
        let ledger_path = root.join(format!("{ENTITY_TABLE}_usage.wal"));
        let repo = WalEntityRepository::open(repo_path)?;
        let ledger = WalUsageLedger::open(&ledger_path, DEFAULT_MAX_USAGE_UNITS_PER_TENANT)?;
        let initial_count = count_wal_lines(&ledger_path);
        Ok(Self {
            repo,
            ledger,
            resilience,
            otel,
            usage_entries: RwLock::new(initial_count),
        })
    }

    pub fn execute(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: &str,
        req: MeteredEdgeApiRequest,
    ) -> Result<(MeteredEdgeApiResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "edge_region_route".to_string(),
                "r38_smart_tier_meter".to_string(),
                "spot_k8s_batch_dispatch".to_string(),
                "r07_r22_receipt_seal".to_string(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "mep-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let edge_region = validate_region(&req.edge_region)?;
        let edge_node = edge_node_for_region(&edge_region).to_string();
        let tier = validate_tier(&req.tier)?;
        let rate_usd_per_1k = tier_rate_usd_per_1k(&tier);
        let estimated_cost_usd = estimate_cost_usd(req.page_count, &tier);
        let burst_dispatch_used = is_burst_dispatch(req.burst_mode, req.page_count);
        let (dispatch_queue, routing_policy) = dispatch_metadata(burst_dispatch_used);

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = evaluate_status(degraded, burst_dispatch_used);

        let meter_receipt_blake3 = compute_meter_receipt_blake3(
            tenant_id,
            &id,
            &edge_region,
            &tier,
            req.page_count,
            estimated_cost_usd,
            burst_dispatch_used,
            dispatch_queue,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("METER_CALCULATED", routing_policy, actor_id);
        chain.push(routing_policy, &status, &meter_receipt_blake3[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = MeteredEdgeApiResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            edge_region,
            edge_node,
            tier,
            page_count: req.page_count,
            rate_usd_per_1k,
            estimated_cost_usd,
            monthly_minimum_usd: 0.0,
            burst_mode: req.burst_mode,
            burst_dispatch_used,
            dispatch_queue: dispatch_queue.to_string(),
            routing_policy: routing_policy.to_string(),
            meter_receipt_blake3,
            document_id: req.document_id,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
            audit_chain: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&response)?;
        let (record, replayed) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: request_digest,
            status,
            payload_json,
            audit_checksum: response.audit_checksum.clone(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        })?;

        if !replayed {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, req.page_count)?;
            let mut count = self
                .usage_entries
                .write()
                .expect("usage_entries lock poisoned");
            *count += 1;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "metered_edge_execute".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: MeteredEdgeApiResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<MeteredEdgeApiResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("metered edge job {id} not found")))?;
        let mut out: MeteredEdgeApiResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<MeteredEdgeApiResponse>, KernelError> {
        let mut results = Vec::new();
        for rec in self.repo.list_for_tenant(tenant_id) {
            let mut out: MeteredEdgeApiResponse = serde_json::from_str(&rec.payload_json)?;
            out.version = rec.version;
            out.status = rec.status;
            out.audit_checksum = rec.audit_checksum;
            out.updated_at_ms = rec.updated_at_ms;
            results.push(out);
        }
        Ok(results)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: MeteredEdgeApiUpdateRequest,
    ) -> Result<MeteredEdgeApiResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        let prev_status = current.status.clone();

        if let Some(region) = req.edge_region {
            current.edge_region = validate_region(&region)?;
            current.edge_node = edge_node_for_region(&current.edge_region).to_string();
        }
        if let Some(tier) = req.tier {
            current.tier = validate_tier(&tier)?;
        }
        if let Some(page_count) = req.page_count {
            if page_count == 0 {
                return Err(KernelError::Validation(
                    "page_count must be greater than zero".into(),
                ));
            }
            current.page_count = page_count;
        }
        if let Some(burst_mode) = req.burst_mode {
            current.burst_mode = burst_mode;
        }

        current.rate_usd_per_1k = tier_rate_usd_per_1k(&current.tier);
        current.estimated_cost_usd = estimate_cost_usd(current.page_count, &current.tier);
        current.monthly_minimum_usd = 0.0;
        current.burst_dispatch_used = is_burst_dispatch(current.burst_mode, current.page_count);
        let (dispatch_queue, routing_policy) = dispatch_metadata(current.burst_dispatch_used);
        current.dispatch_queue = dispatch_queue.to_string();
        current.routing_policy = routing_policy.to_string();

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.actor_id = actor_id.to_string();
        current.status = evaluate_status(degraded, current.burst_dispatch_used);
        current.meter_receipt_blake3 = compute_meter_receipt_blake3(
            tenant_id,
            &current.id,
            &current.edge_region,
            &current.tier,
            current.page_count,
            current.estimated_cost_usd,
            current.burst_dispatch_used,
            &current.dispatch_queue,
        );

        let new_checksum = append_transition(
            &mut current.audit_chain,
            &prev_status,
            &current.status,
            &format!("{actor_id}:{}", &current.meter_receipt_blake3[..16]),
            ts,
        );
        current.audit_checksum = new_checksum;
        current.latency_ms = start.elapsed().as_millis() as u64;
        current.updated_at_ms = ts;

        let payload_json = serde_json::to_string(&current)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            current.status.clone(),
            payload_json,
            current.audit_checksum.clone(),
        )?;
        current.version = updated.version;
        current.updated_at_ms = updated.updated_at_ms;
        Ok(current)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<MeteredEdgeApiResponse, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let mut current = self.get(tenant_id, id)?;
        let prev_status = current.status.clone();
        let new_checksum = append_transition(
            &mut current.audit_chain,
            &prev_status,
            "deleted",
            &format!("soft_delete:{actor_id}"),
            ts,
        );
        current.audit_checksum = new_checksum;
        current.status = "deleted".to_string();
        current.updated_at_ms = ts;

        let deleted = self.repo.soft_delete(tenant_id, id)?;
        current.version = deleted.version;
        current.updated_at_ms = deleted.updated_at_ms;
        Ok(current)
    }

    pub fn stream_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let resp = self.get(tenant_id, id)?;
        let events = resp
            .audit_chain
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_SHORT,
                    &resp.id,
                    &resp.tenant_id,
                    &resp.id,
                    &t.audit_checksum,
                    resp.degraded_mode,
                    serde_json::json!({
                        "sequence": t.sequence,
                        "from_status": t.from_status,
                        "to_status": t.to_status,
                        "edge_region": resp.edge_region,
                        "edge_node": resp.edge_node,
                        "tier": resp.tier,
                        "page_count": resp.page_count,
                        "estimated_cost_usd": resp.estimated_cost_usd,
                        "monthly_minimum_usd": resp.monthly_minimum_usd,
                        "burst_dispatch_used": resp.burst_dispatch_used,
                        "dispatch_queue": resp.dispatch_queue,
                        "meter_receipt_blake3": resp.meter_receipt_blake3,
                    }),
                )
            })
            .collect();
        Ok(events)
    }

    #[must_use]
    pub fn audit_chain_valid(&self, tenant_id: &str) -> bool {
        self.repo.list_for_tenant(tenant_id).into_iter().all(|rec| {
            let Ok(resp) = serde_json::from_str::<MeteredEdgeApiResponse>(&rec.payload_json) else {
                return false;
            };
            verify_audit_chain(&resp.audit_chain)
                && resp
                    .audit_chain
                    .last()
                    .is_some_and(|t| t.audit_checksum == resp.audit_checksum)
        })
    }

    #[must_use]
    pub fn usage_ledger_len(&self) -> usize {
        self.usage_entries.read().map(|g| *g).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service() -> (
        tempfile::TempDir,
        MeteredEdgeApiService,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().expect("tempdir");
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = MeteredEdgeApiService::new(dir.path(), Arc::clone(&resilience), otel)
            .expect("create service");
        (dir, svc, resilience)
    }

    fn sample_req() -> MeteredEdgeApiRequest {
        MeteredEdgeApiRequest {
            id: None,
            edge_region: "eu".into(),
            tier: "fast".into(),
            page_count: 500,
            burst_mode: false,
            document_id: Some("doc-f77-01".into()),
            dag: None,
            correlation_id: Some("corr-f77".into()),
        }
    }

    #[test]
    fn computes_fast_layout_and_vlm_pricing_with_zero_minimum() {
        let (_dir, svc, _) = make_service();

        let (fast, replayed) = svc
            .execute("t1", "actor-1", "idem-fast", sample_req())
            .unwrap();
        assert!(!replayed);
        assert!((fast.rate_usd_per_1k - 0.50).abs() < f64::EPSILON);
        assert!((fast.estimated_cost_usd - 0.25).abs() < 1e-6);
        assert!((fast.monthly_minimum_usd - 0.0).abs() < f64::EPSILON);
        assert_eq!(fast.meter_receipt_blake3.len(), 64);
        assert!(svc.audit_chain_valid("t1"));

        let mut layout_req = sample_req();
        layout_req.tier = "layout".into();
        layout_req.page_count = 1000;
        let (layout, _) = svc
            .execute("t1", "actor-1", "idem-layout", layout_req)
            .unwrap();
        assert!((layout.rate_usd_per_1k - 2.00).abs() < f64::EPSILON);
        assert!((layout.estimated_cost_usd - 2.00).abs() < 1e-6);

        let mut vlm_req = sample_req();
        vlm_req.tier = "vlm".into();
        vlm_req.page_count = 2500;
        let (vlm, _) = svc.execute("t1", "actor-1", "idem-vlm", vlm_req).unwrap();
        assert!((vlm.rate_usd_per_1k - 4.00).abs() < f64::EPSILON);
        assert!((vlm.estimated_cost_usd - 10.00).abs() < 1e-6);
        assert!(vlm.burst_dispatch_used);

        assert_eq!(svc.usage_ledger_len(), 3);
        let events = svc.stream_events("t1", &fast.id).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].specversion, "1.0");
        assert_eq!(events[0].event_type, EVENT_TYPE);
    }

    #[test]
    fn routes_eu_us_in_regions_and_triggers_spot_k8s_burst_queue() {
        let (_dir, svc, _) = make_service();

        let (eu, _) = svc
            .execute("t1", "actor-1", "idem-eu", sample_req())
            .unwrap();
        assert_eq!(eu.edge_node, "edge-eu-central-1");
        assert!(!eu.burst_dispatch_used);
        assert_eq!(eu.dispatch_queue, "regional_edge_sync");
        assert_eq!(eu.status, "metered_edge_completed");

        let mut us_req = sample_req();
        us_req.edge_region = "us".into();
        us_req.burst_mode = true;
        let (us, _) = svc.execute("t1", "actor-1", "idem-us", us_req).unwrap();
        assert_eq!(us.edge_node, "edge-us-east-1");
        assert!(us.burst_dispatch_used);
        assert_eq!(us.dispatch_queue, "spot_k8s_batch_queue");
        assert_eq!(us.status, "dispatched_spot_batch_queue");

        let mut in_req = sample_req();
        in_req.edge_region = "in".into();
        in_req.page_count = 1500;
        let (india, _) = svc.execute("t1", "actor-1", "idem-in", in_req).unwrap();
        assert_eq!(india.edge_node, "edge-in-south-1");
        assert!(india.burst_dispatch_used);
        assert_eq!(india.dispatch_queue, "spot_k8s_batch_queue");
        assert_eq!(india.routing_policy, "r38_smart_tier_spot_batch");
    }

    #[test]
    fn rejects_zero_pages_and_invalid_region_or_tier() {
        let (_dir, svc, _) = make_service();

        let mut zero_pages = sample_req();
        zero_pages.page_count = 0;
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-zero", zero_pages)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_region = sample_req();
        bad_region.edge_region = "ap-mars".into();
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-reg", bad_region)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_tier = sample_req();
        bad_tier.tier = "quantum".into();
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-tier", bad_tier)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn idempotency_replay_and_payload_mismatch_conflict() {
        let (_dir, svc, _) = make_service();
        let (r1, rep1) = svc
            .execute("t1", "actor-1", "idem-dup", sample_req())
            .unwrap();
        let (r2, rep2) = svc
            .execute("t1", "actor-1", "idem-dup", sample_req())
            .unwrap();
        assert!(!rep1 && rep2);
        assert_eq!(r1.id, r2.id);
        assert_eq!(svc.usage_ledger_len(), 1);

        let mut modified = sample_req();
        modified.tier = "vlm".into();
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-dup", modified)
                .unwrap_err()
                .status_code(),
            409
        );
    }

    #[test]
    fn optimistic_locking_conflict_and_valid_update() {
        let (_dir, svc, _) = make_service();
        let (created, _) = svc
            .execute("t1", "actor-1", "idem-u", sample_req())
            .unwrap();

        let updated = svc
            .update(
                "t1",
                "actor-2",
                &created.id,
                MeteredEdgeApiUpdateRequest {
                    expected_version: 1,
                    edge_region: Some("in".into()),
                    tier: Some("layout".into()),
                    page_count: Some(1200),
                    burst_mode: Some(true),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.edge_region, "in");
        assert_eq!(updated.edge_node, "edge-in-south-1");
        assert_eq!(updated.tier, "layout");
        assert!((updated.estimated_cost_usd - 2.40).abs() < 1e-6);
        assert!(updated.burst_dispatch_used);
        assert_eq!(updated.audit_chain.len(), 3);
        assert!(svc.audit_chain_valid("t1"));

        let err = svc
            .update(
                "t1",
                "actor-2",
                &created.id,
                MeteredEdgeApiUpdateRequest {
                    expected_version: 1,
                    edge_region: Some("us".into()),
                    tier: None,
                    page_count: None,
                    burst_mode: None,
                },
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
    }

    #[test]
    fn soft_delete_is_non_resurrecting_and_returns_404() {
        let (_dir, svc, _) = make_service();
        let (created, _) = svc
            .execute("t1", "actor-1", "idem-del", sample_req())
            .unwrap();
        let deleted = svc.delete("t1", "actor-admin", &created.id).unwrap();
        assert_eq!(deleted.status, "deleted");
        assert_eq!(deleted.version, 2);

        assert_eq!(svc.get("t1", &created.id).unwrap_err().status_code(), 404);
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-del", sample_req())
                .unwrap_err()
                .status_code(),
            404
        );
        assert_eq!(svc.usage_ledger_len(), 1);
    }

    #[test]
    fn enforces_cross_tenant_isolation() {
        let (_dir, svc, _) = make_service();
        let (created, _) = svc
            .execute("tenant-a", "actor-a", "idem-ta", sample_req())
            .unwrap();
        assert_eq!(
            svc.get("tenant-b", &created.id).unwrap_err().status_code(),
            404
        );
        assert!(svc.list("tenant-b").unwrap().is_empty());
        assert_eq!(svc.list("tenant-a").unwrap().len(), 1);
    }

    #[test]
    fn rejects_cyclic_kahn_dag() {
        let (_dir, svc, _) = make_service();
        let mut req = sample_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "route".into(),
                    stage: "route".into(),
                },
                DagNode {
                    id: "meter".into(),
                    stage: "meter".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "route".into(),
                    to: "meter".into(),
                },
                DagEdge {
                    from: "meter".into(),
                    to: "route".into(),
                },
            ],
        });
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-cyc", req)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn degraded_mode_sets_flag_and_status_per_tenant() {
        let (_dir, svc, resilience) = make_service();
        resilience.set_tenant_degraded("t-deg", true);
        let (deg, _) = svc
            .execute("t-deg", "actor-d", "idem-deg", sample_req())
            .unwrap();
        assert!(deg.degraded_mode);
        assert_eq!(deg.status, "degraded_edge_queued");

        let (norm, _) = svc
            .execute("t-ok", "actor-o", "idem-ok", sample_req())
            .unwrap();
        assert!(!norm.degraded_mode);
        assert_eq!(norm.status, "metered_edge_completed");
    }

    #[test]
    fn wal_reload_preserves_state_and_usage_count_across_restart() {
        let dir = tempdir().expect("tempdir");
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));

        let created_id = {
            let svc =
                MeteredEdgeApiService::new(dir.path(), Arc::clone(&resilience), Arc::clone(&otel))
                    .expect("open 1");
            let (resp, _) = svc
                .execute("t1", "actor-1", "idem-r", sample_req())
                .unwrap();
            assert_eq!(svc.usage_ledger_len(), 1);
            resp.id
        };

        let reloaded = MeteredEdgeApiService::new(dir.path(), resilience, otel).expect("open 2");
        let fetched = reloaded.get("t1", &created_id).unwrap();
        assert_eq!(fetched.id, created_id);
        assert_eq!(fetched.status, "metered_edge_completed");
        assert!(reloaded.audit_chain_valid("t1"));
        assert_eq!(reloaded.usage_ledger_len(), 1);
    }
}

//! Feature `R34-F37`: Cross-Org Federated Sharing & Data Marketplace (`enterprise/federation`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagEdge, DagNode, DagSpec, FeatureStateRecord, KernelError,
    OtelEvent, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F37";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/federation";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/cross-org-federated-sharing-data-marketplace";
pub const EVENT_TYPE: &str = "com.signet.r34.cross_org_federated_sharing_data_marketplace.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_ecosystem_federation_links_f37";

pub const SLA_NEGOTIATION_MS: u32 = 50;
pub const ALLOWED_CAPABILITIES: &[&str] = &[
    "ocr.extract",
    "table.csv",
    "schema.json",
    "pii.redact",
    "marketplace.read",
];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

fn extract_host(url: &str) -> Result<String, KernelError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| KernelError::Validation("partner_endpoint_url must use https://".into()))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(KernelError::Validation(
            "partner_endpoint_url must contain a non-empty host".into(),
        ));
    }
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if host_port.starts_with('[') {
        let Some(end) = host_port.find(']') else {
            return Err(KernelError::Validation(
                "malformed IPv6 host in partner_endpoint_url".into(),
            ));
        };
        return Ok(host_port[..=end].to_ascii_lowercase());
    }
    let host = host_port.split(':').next().unwrap_or("");
    if host.is_empty() {
        return Err(KernelError::Validation(
            "partner_endpoint_url must contain a valid host".into(),
        ));
    }
    Ok(host.to_ascii_lowercase())
}

fn validate_partner_org_id(org_id: &str) -> Result<(), KernelError> {
    if org_id.is_empty()
        || !org_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(KernelError::Validation(
            "partner_org_id must be non-empty and contain only alphanumeric, '-', or '_' characters"
                .into(),
        ));
    }
    Ok(())
}

fn validate_endpoint_url(url: &str) -> Result<(), KernelError> {
    let host = extract_host(url)?;
    let blocked_exact = [
        "localhost",
        "127.0.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "[::1]",
        "::1",
    ];
    if blocked_exact.contains(&host.as_str())
        || host.ends_with(".internal")
        || host.ends_with(".local")
    {
        return Err(KernelError::Validation(format!(
            "SSRF protection blocked partner_endpoint_url host '{host}'"
        )));
    }
    Ok(())
}

fn validate_capabilities(capabilities: &[String]) -> Result<(), KernelError> {
    if capabilities.is_empty() {
        return Err(KernelError::Validation(
            "negotiated_capabilities must not be empty".into(),
        ));
    }
    for cap in capabilities {
        if cap == "*" || cap == "admin:all" {
            return Err(KernelError::Validation(format!(
                "privileged or wildcard capability '{cap}' is forbidden"
            )));
        }
        if !ALLOWED_CAPABILITIES.contains(&cap.as_str()) {
            return Err(KernelError::Validation(format!(
                "capability '{cap}' is not in the federation allowlist"
            )));
        }
    }
    Ok(())
}

fn validate_sha256_hex(fingerprint: &str) -> Result<(), KernelError> {
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(KernelError::Validation(
            "e2ee_key_fingerprint_sha256 must be exactly 64 hex characters".into(),
        ));
    }
    Ok(())
}

fn validate_workflow_dag(edges: &[(String, String)]) -> Result<(), KernelError> {
    if edges.is_empty() {
        return Ok(());
    }
    let mut node_ids = BTreeSet::new();
    let mut dag_edges = Vec::with_capacity(edges.len());
    for (from, to) in edges {
        node_ids.insert(from.clone());
        node_ids.insert(to.clone());
        dag_edges.push(DagEdge {
            from: from.clone(),
            to: to.clone(),
        });
    }
    let nodes = node_ids
        .into_iter()
        .map(|id| DagNode {
            id,
            stage: "federation".to_string(),
        })
        .collect();
    compile_bounded_dag(&DagSpec {
        nodes,
        edges: dag_edges,
    })?;
    Ok(())
}

fn compute_handshake_digest(
    tenant_id: &str,
    partner_org_id: &str,
    partner_endpoint_url: &str,
    capabilities: &[String],
    fingerprint: &str,
    access_mode: &str,
) -> String {
    let caps = capabilities.join(",");
    blake3_hex(
        format!(
            "{FEATURE_ID}|{tenant_id}|{partner_org_id}|{partner_endpoint_url}|{caps}|{fingerprint}|{access_mode}"
        )
        .as_bytes(),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationLinkRequest {
    #[serde(default)]
    pub idempotency_key: String,
    pub partner_org_id: String,
    pub partner_endpoint_url: String,
    pub negotiated_capabilities: Vec<String>,
    pub e2ee_key_fingerprint_sha256: String,
    pub negotiation_latency_ms: u32,
    #[serde(default)]
    pub workflow_edges: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationLinkUpdateRequest {
    pub expected_version: u64,
    pub negotiated_capabilities: Option<Vec<String>>,
    pub negotiation_latency_ms: Option<u32>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct FederationLinkRecord {
    pub id: String,
    pub tenant_id: String,
    pub partner_org_id: String,
    pub partner_endpoint_url: String,
    pub negotiated_capabilities: Vec<String>,
    pub e2ee_key_fingerprint_sha256: String,
    pub negotiation_latency_ms: u32,
    pub sla_met: bool,
    pub handshake_digest_blake3: String,
    pub access_mode: String,
    pub degraded: bool,
    pub version: u64,
    pub status: String,
    pub deleted: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub struct FederationService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl FederationService {
    pub fn new(
        repo: Arc<WalEntityRepository>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Self {
        Self {
            repo,
            ledger,
            resilience,
            otel,
        }
    }

    pub fn create(
        &self,
        tenant_id: &str,
        req: FederationLinkRequest,
    ) -> Result<(FederationLinkRecord, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        if req.idempotency_key.trim().is_empty() {
            return Err(KernelError::Validation(
                "idempotency_key must not be empty".into(),
            ));
        }
        validate_partner_org_id(&req.partner_org_id)?;
        validate_endpoint_url(&req.partner_endpoint_url)?;
        validate_capabilities(&req.negotiated_capabilities)?;
        validate_sha256_hex(&req.e2ee_key_fingerprint_sha256)?;
        validate_workflow_dag(&req.workflow_edges)?;

        let request_fingerprint = blake3_hex(&serde_json::to_vec(&req)?);
        let id = format!("f37-{}", &request_fingerprint[..12]);
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let access_mode = if degraded {
            "read_only_cached_mirror".to_string()
        } else {
            "federated_bidirectional".to_string()
        };
        let status = if degraded {
            "degraded_read_only".to_string()
        } else {
            "active".to_string()
        };
        let sla_met = req.negotiation_latency_ms < SLA_NEGOTIATION_MS;
        let handshake_digest_blake3 = compute_handshake_digest(
            tenant_id,
            &req.partner_org_id,
            &req.partner_endpoint_url,
            &req.negotiated_capabilities,
            &req.e2ee_key_fingerprint_sha256,
            &access_mode,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, &req.idempotency_key);
        chain.push("NEGOTIATING", &status, "federation_handshake_verified");
        let audit_checksum = chain.head().to_string();

        let draft = FederationLinkRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            partner_org_id: req.partner_org_id,
            partner_endpoint_url: req.partner_endpoint_url,
            negotiated_capabilities: req.negotiated_capabilities,
            e2ee_key_fingerprint_sha256: req.e2ee_key_fingerprint_sha256,
            negotiation_latency_ms: req.negotiation_latency_ms,
            sla_met,
            handshake_digest_blake3,
            access_mode,
            degraded,
            version: 1,
            status: status.clone(),
            deleted: false,
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&draft)?;
        let (stored, replayed) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: req.idempotency_key,
            request_fingerprint,
            status,
            payload_json,
            audit_checksum,
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        })?;

        if !replayed {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &stored.id, 1)?;
        }

        let latency_ms = start.elapsed().as_millis() as u64;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: stored.id.clone(),
            action: "create".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: FederationLinkRecord = serde_json::from_str(&stored.payload_json)?;
        out.version = stored.version;
        out.status = stored.status;
        out.deleted = stored.deleted_at_ms.is_some();
        out.updated_at_ms = stored.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<FederationLinkRecord, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("federation link {id} not found")))?;
        let mut out: FederationLinkRecord = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.deleted = record.deleted_at_ms.is_some();
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<FederationLinkRecord> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|record| {
                let mut out: FederationLinkRecord =
                    serde_json::from_str(&record.payload_json).ok()?;
                out.version = record.version;
                out.status = record.status;
                out.deleted = record.deleted_at_ms.is_some();
                out.updated_at_ms = record.updated_at_ms;
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: FederationLinkUpdateRequest,
    ) -> Result<FederationLinkRecord, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(caps) = req.negotiated_capabilities {
            validate_capabilities(&caps)?;
            current.negotiated_capabilities = caps;
        }
        if let Some(lat) = req.negotiation_latency_ms {
            current.negotiation_latency_ms = lat;
            current.sla_met = lat < SLA_NEGOTIATION_MS;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded = degraded;
        current.access_mode = if degraded {
            "read_only_cached_mirror".to_string()
        } else {
            "federated_bidirectional".to_string()
        };
        current.status = if degraded {
            "degraded_read_only".to_string()
        } else {
            "active".to_string()
        };
        current.handshake_digest_blake3 = compute_handshake_digest(
            tenant_id,
            &current.partner_org_id,
            &current.partner_endpoint_url,
            &current.negotiated_capabilities,
            &current.e2ee_key_fingerprint_sha256,
            &current.access_mode,
        );
        current.updated_at_ms = ts;

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("ACTIVE", &current.status, "federation_link_updated");
        let audit_checksum = chain.head().to_string();

        let payload_json = serde_json::to_string(&current)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            current.status.clone(),
            payload_json,
            audit_checksum,
        )?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: id.to_string(),
            action: "update".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded,
            timestamp_ms: ts,
        });

        current.version = updated.version;
        current.updated_at_ms = updated.updated_at_ms;
        Ok(current)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        let ts = now_ms();
        let rec = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: id.to_string(),
            action: "delete".to_string(),
            latency_ms: 0,
            degraded: self.resilience.is_tenant_degraded(tenant_id),
            timestamp_ms: ts,
        });
        Ok(rec)
    }

    pub fn emit_event(&self, tenant_id: &str, id: &str) -> Result<CloudEventEnvelope, KernelError> {
        let stored = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("federation link {id} not found")))?;
        let item: FederationLinkRecord = serde_json::from_str(&stored.payload_json)?;
        Ok(CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &item.id,
            tenant_id,
            &item.id,
            &stored.audit_checksum,
            item.degraded,
            serde_json::json!({
                "partner_org_id": item.partner_org_id,
                "access_mode": item.access_mode,
                "sla_met": item.sla_met,
                "handshake_digest_blake3": item.handshake_digest_blake3,
                "negotiated_capabilities": item.negotiated_capabilities,
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const VALID_FP: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn setup_service(
        rate_capacity: f64,
    ) -> (
        TempDir,
        FederationService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = TempDir::new().unwrap();
        let repo = Arc::new(
            WalEntityRepository::open(dir.path().join(format!("{ENTITY_TABLE}.wal"))).unwrap(),
        );
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(128));
        let service =
            FederationService::new(repo, ledger.clone(), resilience.clone(), otel.clone());
        (dir, service, ledger, resilience, otel)
    }

    fn sample_req(idem: &str) -> FederationLinkRequest {
        FederationLinkRequest {
            idempotency_key: idem.to_string(),
            partner_org_id: "acme-partner_01".to_string(),
            partner_endpoint_url: "https://fed.acme-partner.example/v1/share".to_string(),
            negotiated_capabilities: vec!["ocr.extract".into(), "marketplace.read".into()],
            e2ee_key_fingerprint_sha256: VALID_FP.to_string(),
            negotiation_latency_ms: 28,
            workflow_edges: vec![
                ("handshake".into(), "verify".into()),
                ("verify".into(), "sync".into()),
            ],
        }
    }

    #[test]
    fn create_valid_link_computes_blake3_sla_and_idempotency_dedup() {
        let (_dir, service, ledger, _res, _otel) = setup_service(10.0);
        let (created, replayed) = service.create("tenant-a", sample_req("idem-1")).unwrap();
        assert!(!replayed);
        assert!(created.sla_met);
        assert_eq!(created.access_mode, "federated_bidirectional");
        assert!(!created.degraded);
        assert!(!created.deleted);
        assert_eq!(created.handshake_digest_blake3.len(), 64);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let (again, replayed2) = service.create("tenant-a", sample_req("idem-1")).unwrap();
        assert!(replayed2);
        assert_eq!(again.id, created.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);
    }

    #[test]
    fn idempotency_key_conflict_on_mismatched_payload() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        service.create("tenant-a", sample_req("idem-c")).unwrap();

        let mut modified = sample_req("idem-c");
        modified.negotiation_latency_ms = 65;
        let err = service.create("tenant-a", modified).unwrap_err();
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
        assert_eq!(err.status_code(), 409);
    }

    #[test]
    fn rejects_non_https_and_ssrf_endpoints() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        let bad_urls = [
            "http://fed.acme.example/v1",
            "https://localhost/api",
            "https://127.0.0.1:8443/api",
            "https://169.254.169.254/latest/meta-data",
            "https://0.0.0.0/api",
            "https://[::1]/api",
            "https://metadata.internal/api",
            "https://service.local/api",
        ];
        for (i, url) in bad_urls.iter().enumerate() {
            let mut req = sample_req(&format!("idem-ssrf-{i}"));
            req.partner_endpoint_url = (*url).to_string();
            let err = service.create("tenant-a", req).unwrap_err();
            assert!(
                matches!(err, KernelError::Validation(_)),
                "expected Validation error for {url}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_invalid_partner_org_id() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        for (i, bad_id) in ["", "org with spaces", "org/slash", "org@domain"]
            .iter()
            .enumerate()
        {
            let mut req = sample_req(&format!("idem-org-{i}"));
            req.partner_org_id = (*bad_id).to_string();
            assert!(matches!(
                service.create("tenant-a", req).unwrap_err(),
                KernelError::Validation(_)
            ));
        }
    }

    #[test]
    fn rejects_empty_unknown_wildcard_and_admin_capabilities() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        let cases: &[Vec<&str>] = &[
            vec![],
            vec!["unknown.cap"],
            vec!["*"],
            vec!["admin:all"],
            vec!["ocr.extract", "admin:all"],
        ];
        for (i, caps) in cases.iter().enumerate() {
            let mut req = sample_req(&format!("idem-cap-{i}"));
            req.negotiated_capabilities = caps.iter().map(|s| (*s).to_string()).collect();
            assert!(matches!(
                service.create("tenant-a", req).unwrap_err(),
                KernelError::Validation(_)
            ));
        }
    }

    #[test]
    fn rejects_invalid_e2ee_sha256_fingerprint() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        for (i, fp) in [
            "abcd",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            &format!("{VALID_FP}00"),
        ]
        .iter()
        .enumerate()
        {
            let mut req = sample_req(&format!("idem-fp-{i}"));
            req.e2ee_key_fingerprint_sha256 = (*fp).to_string();
            assert!(matches!(
                service.create("tenant-a", req).unwrap_err(),
                KernelError::Validation(_)
            ));
        }
    }

    #[test]
    fn rejects_cyclic_and_self_loop_workflow_dag() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        let mut cyc = sample_req("idem-cyc");
        cyc.workflow_edges = vec![("a".into(), "b".into()), ("b".into(), "a".into())];
        assert!(matches!(
            service.create("tenant-a", cyc).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut loop_req = sample_req("idem-loop");
        loop_req.workflow_edges = vec![("a".into(), "a".into())];
        assert!(matches!(
            service.create("tenant-a", loop_req).unwrap_err(),
            KernelError::Validation(_)
        ));
    }

    #[test]
    fn tenant_isolation_and_optimistic_locking_version_conflict() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        let (created, _) = service.create("tenant-a", sample_req("idem-iso")).unwrap();
        assert!(service.get("tenant-b", &created.id).is_err());
        assert!(service.list("tenant-b").is_empty());

        let conflict = service
            .update(
                "tenant-a",
                &created.id,
                FederationLinkUpdateRequest {
                    expected_version: 99,
                    negotiated_capabilities: Some(vec!["schema.json".into()]),
                    negotiation_latency_ms: Some(20),
                },
            )
            .unwrap_err();
        assert!(matches!(conflict, KernelError::VersionConflict { .. }));
        assert_eq!(conflict.status_code(), 409);

        let updated = service
            .update(
                "tenant-a",
                &created.id,
                FederationLinkUpdateRequest {
                    expected_version: 1,
                    negotiated_capabilities: Some(vec!["table.csv".into(), "pii.redact".into()]),
                    negotiation_latency_ms: Some(55),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert!(!updated.sla_met);
        assert_ne!(
            updated.handshake_digest_blake3,
            created.handshake_digest_blake3
        );
    }

    #[test]
    fn per_tenant_degraded_mode_read_only_mirror_and_rate_limit() {
        let (_dir, service, _ledger, res, _otel) = setup_service(1.0);
        res.set_tenant_degraded("tenant-a", true);
        let (resp, _) = service.create("tenant-a", sample_req("idem-deg")).unwrap();
        assert!(resp.degraded);
        assert_eq!(resp.access_mode, "read_only_cached_mirror");

        let err = service
            .create("tenant-a", sample_req("idem-deg-2"))
            .unwrap_err();
        assert!(matches!(err, KernelError::RateLimited(_)));
        assert_eq!(err.status_code(), 429);
    }

    #[test]
    fn soft_delete_does_not_resurrect_and_ledger_remains_immutable() {
        let (_dir, service, ledger, _res, _otel) = setup_service(10.0);
        let (created, _) = service.create("tenant-a", sample_req("idem-del")).unwrap();
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let deleted_rec = service.delete("tenant-a", &created.id).unwrap();
        assert!(deleted_rec.deleted_at_ms.is_some());
        assert!(service.get("tenant-a", &created.id).is_err());
        assert!(service.list("tenant-a").is_empty());
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let resurrect = service.create("tenant-a", sample_req("idem-del"));
        assert!(resurrect.is_err());
    }

    #[test]
    fn wal_persistence_across_restart_and_emit_event() {
        let (dir, service, ledger, res, otel) = setup_service(10.0);
        let (created, _) = service.create("tenant-a", sample_req("idem-wal")).unwrap();
        let event = service.emit_event("tenant-a", &created.id).unwrap();
        assert_eq!(event.event_type, EVENT_TYPE);
        assert_eq!(event.source, ROUTE_SHORT);
        assert_eq!(event.tenant_id, "tenant-a");
        assert_eq!(event.subject, created.id);
        drop(service);

        let reopened_repo = Arc::new(
            WalEntityRepository::open(dir.path().join(format!("{ENTITY_TABLE}.wal"))).unwrap(),
        );
        let reopened = FederationService::new(reopened_repo, ledger, res, otel);
        let loaded = reopened.get("tenant-a", &created.id).unwrap();
        assert_eq!(loaded.id, created.id);
        assert_eq!(
            loaded.handshake_digest_blake3,
            created.handshake_digest_blake3
        );
    }
}

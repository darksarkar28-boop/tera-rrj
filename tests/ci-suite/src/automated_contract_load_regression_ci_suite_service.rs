//! OpenAPI/Pact schema drift detection, SLA & IDOR gate engine, and WAL CRUD service for `R34-F15`.

use crate::automated_contract_load_regression_ci_suite_schema::{
    CiQualityRequest, CiQualityResponse, CiQualityUpdateRequest, DriftFinding, EVENT_TYPE,
    FEATURE_ID, ROUTE_SHORT, SchemaFieldSpec, validate_request,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger, compile_bounded_dag,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

/// Detects breaking and non-breaking schema drift between baseline and candidate contracts.
#[must_use]
pub fn detect_schema_drift(
    baseline: &[SchemaFieldSpec],
    candidate: &[SchemaFieldSpec],
) -> Vec<DriftFinding> {
    let mut findings = Vec::new();
    let cand_map: BTreeMap<&str, &SchemaFieldSpec> =
        candidate.iter().map(|f| (f.name.as_str(), f)).collect();
    let base_map: BTreeMap<&str, &SchemaFieldSpec> =
        baseline.iter().map(|f| (f.name.as_str(), f)).collect();

    for b in baseline {
        match cand_map.get(b.name.as_str()) {
            None => findings.push(DriftFinding {
                severity: "breaking".into(),
                field_name: b.name.clone(),
                detail: format!("removed field '{}' from contract", b.name),
            }),
            Some(c) => {
                if c.field_type != b.field_type {
                    findings.push(DriftFinding {
                        severity: "breaking".into(),
                        field_name: b.name.clone(),
                        detail: format!(
                            "type changed from '{}' to '{}'",
                            b.field_type, c.field_type
                        ),
                    });
                }
                if !b.required && c.required {
                    findings.push(DriftFinding {
                        severity: "breaking".into(),
                        field_name: b.name.clone(),
                        detail: "optional field tightened to required".into(),
                    });
                }
            }
        }
    }

    for c in candidate {
        if !base_map.contains_key(c.name.as_str()) {
            findings.push(DriftFinding {
                severity: if c.required { "breaking" } else { "additive" }.into(),
                field_name: c.name.clone(),
                detail: if c.required {
                    "added new required field without default".into()
                } else {
                    "added optional field".into()
                },
            });
        }
    }
    findings
}

pub struct CiSuiteService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl CiSuiteService {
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
        idempotency_key: &str,
        req: CiQualityRequest,
    ) -> Result<(CiQualityResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "schema_diff".into(),
                "idor_fuzz".into(),
                "sla_check".into(),
                "snapshot_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("ci-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let drift_findings = detect_schema_drift(&req.baseline_fields, &req.candidate_fields);
        let breaking_drift_count = drift_findings
            .iter()
            .filter(|f| f.severity == "breaking")
            .count();
        let idor_ok = req.idor_cases_passed == req.idor_cases_tested;
        let sla_ok = req.p95_latency_ms <= req.sla_budget_ms;
        let gate_passed = breaking_drift_count == 0 && idor_ok && sla_ok;
        let status = if degraded {
            "DEGRADED_SNAPSHOT"
        } else if gate_passed {
            "PASSED"
        } else {
            "FAILED_GATE"
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "EVALUATED", "drift_idor_sla_evaluated");
        chain.push("EVALUATED", status, "ci_snapshot_persisted");

        let response = CiQualityResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.to_string(),
            suite_name: req.suite_name,
            gate_passed,
            breaking_drift_count,
            drift_findings,
            p95_latency_ms: req.p95_latency_ms,
            sla_budget_ms: req.sla_budget_ms,
            idor_cases_tested: req.idor_cases_tested,
            idor_cases_passed: req.idor_cases_passed,
            snapshot_blake3: request_digest.clone(),
            degraded_fallback: degraded,
            execution_plan,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&response)?;
        let (record, replay) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: request_digest,
            status: status.to_string(),
            payload_json,
            audit_checksum: chain.head().to_string(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        })?;

        if !replay {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, 1)?;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "create".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: CiQualityResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replay))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<CiQualityResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("CI snapshot '{id}' not found")))?;
        let mut resp: CiQualityResponse = serde_json::from_str(&rec.payload_json)?;
        resp.version = rec.version;
        resp.status = rec.status;
        resp.audit_checksum = rec.audit_checksum;
        resp.updated_at_ms = rec.updated_at_ms;
        Ok(resp)
    }

    pub fn list(&self, tenant_id: &str) -> Vec<CiQualityResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut resp: CiQualityResponse = serde_json::from_str(&rec.payload_json).ok()?;
                resp.version = rec.version;
                resp.status = rec.status;
                resp.audit_checksum = rec.audit_checksum;
                resp.updated_at_ms = rec.updated_at_ms;
                Some(resp)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: CiQualityUpdateRequest,
    ) -> Result<CiQualityResponse, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let existing = self.get(tenant_id, id)?;
        let new_p95 = req.p95_latency_ms.unwrap_or(existing.p95_latency_ms);
        let gate_passed = existing.breaking_drift_count == 0
            && existing.idor_cases_passed == existing.idor_cases_tested
            && new_p95 <= existing.sla_budget_ms;
        let new_status = if gate_passed { "PASSED" } else { "FAILED_GATE" };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, "update");
        chain.push(
            &existing.status,
            new_status,
            req.status_note.as_deref().unwrap_or("ci_snapshot_updated"),
        );
        let mut transitions = existing.transitions;
        transitions.extend(chain.transitions().iter().cloned());

        let updated = CiQualityResponse {
            id: existing.id,
            tenant_id: existing.tenant_id,
            version: existing.version + 1,
            status: new_status.to_string(),
            suite_name: existing.suite_name,
            gate_passed,
            breaking_drift_count: existing.breaking_drift_count,
            drift_findings: existing.drift_findings,
            p95_latency_ms: new_p95,
            sla_budget_ms: existing.sla_budget_ms,
            idor_cases_tested: existing.idor_cases_tested,
            idor_cases_passed: existing.idor_cases_passed,
            snapshot_blake3: existing.snapshot_blake3,
            degraded_fallback: existing.degraded_fallback,
            execution_plan: existing.execution_plan,
            audit_checksum: chain.head().to_string(),
            transitions,
            created_at_ms: existing.created_at_ms,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&updated)?;
        let rec = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            new_status.to_string(),
            payload_json,
            chain.head().to_string(),
        )?;
        let mut out: CiQualityResponse = serde_json::from_str(&rec.payload_json)?;
        out.version = rec.version;
        out.audit_checksum = rec.audit_checksum;
        out.updated_at_ms = rec.updated_at_ms;
        Ok(out)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        self.repo.soft_delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let resp = self.get(tenant_id, id)?;
        Ok(resp
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_SHORT,
                    &resp.id,
                    &resp.tenant_id,
                    &resp.id,
                    &resp.audit_checksum,
                    resp.degraded_fallback,
                    serde_json::json!({
                        "feature_id": FEATURE_ID,
                        "from_status": t.from_status,
                        "to_status": t.to_status,
                        "gate_passed": resp.gate_passed,
                        "breaking_drift_count": resp.breaking_drift_count,
                    }),
                )
            })
            .collect())
    }
}

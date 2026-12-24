//! Frozen v1.0 OpenAPI/gRPC contract service, typed SDK manifest generator, and WAL CRUD engine
//! for Feature `R34-F16`.

use crate::frozen_v1_0_openapi_grpc_typed_client_sdks_schema::{
    EVENT_TYPE, FEATURE_ID, FROZEN_API_VERSION, OPENAPI_SPEC_VERSION, ROUTE_SHORT, SdkV1Record,
    SdkV1Request, SdkV1Response, SdkV1UpdateRequest, blake3_digest_hex,
    compute_contract_fingerprint, compute_schema_freeze_checksum, validate_grant_scopes,
    validate_request, validate_target_languages,
};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag, now_ms,
};

/// Domain error type mapped deterministically to HTTP status codes (`400`, `404`, `409`, `429`, `500`).
pub type SdkV1Error = KernelError;

fn sdk_package_artifact(language: &str, contract_name: &str, freeze_checksum: &str) -> String {
    let short_hash = &freeze_checksum[..12];
    match language {
        "typescript" => format!("@tera-rrj/{contract_name}-sdk@1.0.0+{short_hash}"),
        "python" => format!("tera-rrj-{contract_name}-sdk==1.0.0+{short_hash}"),
        "rust" => format!("tera-rrj-{contract_name}-sdk:1.0.0+{short_hash}"),
        "go" => format!("github.com/tera-rrj/sdk-v1/{contract_name}@v1.0.0-{short_hash}"),
        "java" => format!("io.terarrj:{contract_name}-sdk:1.0.0-{short_hash}"),
        _ => format!("tera-rrj-{contract_name}-{language}:1.0.0+{short_hash}"),
    }
}

fn build_cached_v1_manifest(
    contract_name: &str,
    languages: &[String],
    openapi_paths: &[String],
    grpc_methods: &[String],
    freeze_checksum: &str,
    degraded: bool,
) -> String {
    serde_json::json!({
        "mode": if degraded { "degraded_cached_v1_0_manifest" } else { "live_v1_0_manifest" },
        "contract": contract_name,
        "api_version": FROZEN_API_VERSION,
        "openapi": OPENAPI_SPEC_VERSION,
        "schema_freeze_checksum": freeze_checksum,
        "languages": languages,
        "openapi_path_count": openapi_paths.len(),
        "grpc_method_count": grpc_methods.len(),
    })
    .to_string()
}

/// Core service for Feature `R34-F16` backed by durable WAL storage, immutable usage ledger,
/// per-tenant resilience/rate-limit controls, and OTel audit telemetry.
pub struct SdkV1Service {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl SdkV1Service {
    #[must_use]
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
        req: SdkV1Request,
    ) -> Result<(SdkV1Response, bool), SdkV1Error> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let (target_languages, grant_scopes) = validate_request(&req)?;

        let execution_plan = if !req.dag.is_empty() || !req.dag_edges.is_empty() {
            let spec = DagSpec {
                nodes: req.dag.clone(),
                edges: req.dag_edges.clone(),
            };
            compile_bounded_dag(&spec)?.execution_order
        } else {
            vec![
                "openapi_3_1_freeze".into(),
                "grpc_v1_0_verify".into(),
                "typed_sdk_codegen".into(),
                "api_key_grant_issue".into(),
            ]
        };

        let request_digest = blake3_digest_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("sdkv1-{}", &request_digest[..12]));

        let contract_fingerprint = compute_contract_fingerprint(
            &req.contract_name,
            &req.api_version,
            &target_languages,
            &req.openapi_paths,
            &req.grpc_methods,
            &grant_scopes,
            req.sla_auth_budget_ms,
        );
        let schema_freeze_checksum =
            compute_schema_freeze_checksum(&req.api_version, &req.openapi_paths, &req.grpc_methods);

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        let generated_sdks: Vec<String> = target_languages
            .iter()
            .map(|lang| {
                sdk_package_artifact(lang, req.contract_name.trim(), &schema_freeze_checksum)
            })
            .collect();
        let cached_manifest = build_cached_v1_manifest(
            req.contract_name.trim(),
            &target_languages,
            &req.openapi_paths,
            &req.grpc_methods,
            &schema_freeze_checksum,
            degraded,
        );

        let status = if degraded {
            "DEGRADED_CACHED_MANIFEST"
        } else {
            "FROZEN_ACTIVE"
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push(
            "INIT",
            "VALIDATED",
            "frozen_v1_0_schema_and_scopes_verified",
        );
        chain.push(
            "VALIDATED",
            status,
            if degraded {
                "cached_v1_0_manifest_emitted"
            } else {
                "typed_sdks_and_grant_persisted"
            },
        );

        let domain_record = SdkV1Record {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.to_string(),
            contract_name: req.contract_name.trim().to_string(),
            api_version: FROZEN_API_VERSION.to_string(),
            openapi_spec_version: OPENAPI_SPEC_VERSION.to_string(),
            target_languages,
            openapi_paths: req.openapi_paths,
            grpc_methods: req.grpc_methods,
            grant_scopes,
            sla_auth_budget_ms: req.sla_auth_budget_ms,
            contract_fingerprint,
            schema_freeze_checksum,
            generated_sdks,
            cached_manifest,
            deprecated: false,
            degraded_fallback: degraded,
            execution_plan,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&domain_record)?;
        let (stored, replay) = self.repo.create_idempotent(FeatureStateRecord {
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
                .record_usage(tenant_id, FEATURE_ID, &stored.id, 1)?;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| stored.id.clone()),
            action: "create".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: SdkV1Record = serde_json::from_str(&stored.payload_json)?;
        out.version = stored.version;
        out.status = stored.status;
        out.audit_checksum = stored.audit_checksum;
        out.updated_at_ms = stored.updated_at_ms;
        Ok((SdkV1Response::from(out), replay))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<SdkV1Response, SdkV1Error> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("SDK v1 grant '{id}' not found")))?;
        let mut parsed: SdkV1Record = serde_json::from_str(&rec.payload_json)?;
        parsed.version = rec.version;
        parsed.status = rec.status;
        parsed.audit_checksum = rec.audit_checksum;
        parsed.updated_at_ms = rec.updated_at_ms;
        Ok(SdkV1Response::from(parsed))
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<SdkV1Response> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut parsed: SdkV1Record = serde_json::from_str(&rec.payload_json).ok()?;
                parsed.version = rec.version;
                parsed.status = rec.status;
                parsed.audit_checksum = rec.audit_checksum;
                parsed.updated_at_ms = rec.updated_at_ms;
                Some(SdkV1Response::from(parsed))
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: SdkV1UpdateRequest,
    ) -> Result<SdkV1Response, SdkV1Error> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let existing = self.get(tenant_id, id)?;
        let target_languages = match req.target_languages {
            Some(langs) => validate_target_languages(&langs)?,
            None => existing.target_languages.clone(),
        };
        let grant_scopes = match req.grant_scopes {
            Some(scopes) => validate_grant_scopes(&scopes)?,
            None => existing.grant_scopes.clone(),
        };
        let deprecated = req.deprecate_grant.unwrap_or(existing.deprecated);
        let new_status = if deprecated {
            "DEPRECATED"
        } else if existing.degraded_fallback {
            "DEGRADED_CACHED_MANIFEST"
        } else {
            "FROZEN_ACTIVE"
        };

        let contract_fingerprint = compute_contract_fingerprint(
            &existing.contract_name,
            &existing.api_version,
            &target_languages,
            &existing.openapi_paths,
            &existing.grpc_methods,
            &grant_scopes,
            existing.sla_auth_budget_ms,
        );
        let generated_sdks: Vec<String> = target_languages
            .iter()
            .map(|lang| {
                sdk_package_artifact(
                    lang,
                    &existing.contract_name,
                    &existing.schema_freeze_checksum,
                )
            })
            .collect();
        let cached_manifest = build_cached_v1_manifest(
            &existing.contract_name,
            &target_languages,
            &existing.openapi_paths,
            &existing.grpc_methods,
            &existing.schema_freeze_checksum,
            existing.degraded_fallback,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, "update");
        chain.push(
            &existing.status,
            new_status,
            if deprecated {
                "api_key_grant_deprecated"
            } else {
                "sdk_v1_grant_updated"
            },
        );
        let mut transitions = existing.transitions;
        transitions.extend(chain.transitions().iter().cloned());

        let updated = SdkV1Record {
            id: existing.id,
            tenant_id: existing.tenant_id,
            version: existing.version + 1,
            status: new_status.to_string(),
            contract_name: existing.contract_name,
            api_version: existing.api_version,
            openapi_spec_version: existing.openapi_spec_version,
            target_languages,
            openapi_paths: existing.openapi_paths,
            grpc_methods: existing.grpc_methods,
            grant_scopes,
            sla_auth_budget_ms: existing.sla_auth_budget_ms,
            contract_fingerprint,
            schema_freeze_checksum: existing.schema_freeze_checksum,
            generated_sdks,
            cached_manifest,
            deprecated,
            degraded_fallback: existing.degraded_fallback,
            execution_plan: existing.execution_plan,
            audit_checksum: chain.head().to_string(),
            transitions,
            created_at_ms: existing.created_at_ms,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&updated)?;
        let stored = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            new_status.to_string(),
            payload_json,
            chain.head().to_string(),
        )?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: stored.id.clone(),
            action: "update".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded: existing.degraded_fallback,
            timestamp_ms: ts,
        });

        let mut out: SdkV1Record = serde_json::from_str(&stored.payload_json)?;
        out.version = stored.version;
        out.status = stored.status;
        out.audit_checksum = stored.audit_checksum;
        out.updated_at_ms = stored.updated_at_ms;
        Ok(SdkV1Response::from(out))
    }

    pub fn soft_delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, SdkV1Error> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let deleted = self.repo.soft_delete(tenant_id, id)?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: deleted.id.clone(),
            action: "soft_delete".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded: self.resilience.is_tenant_degraded(tenant_id),
            timestamp_ms: ts,
        });

        Ok(deleted)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, SdkV1Error> {
        self.soft_delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, SdkV1Error> {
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
                        "contract_name": resp.contract_name,
                        "api_version": resp.api_version,
                        "contract_fingerprint": resp.contract_fingerprint,
                        "schema_freeze_checksum": resp.schema_freeze_checksum,
                        "from_status": t.from_status,
                        "to_status": t.to_status,
                        "deprecated": resp.deprecated,
                    }),
                )
            })
            .collect())
    }
}

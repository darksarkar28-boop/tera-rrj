//! Service kernel for R34-F10 R38 Unified AI Router & DLP Guardrails.

use crate::r38_unified_ai_router_dlp_guardrails_schema::{
    AiRouteRequest, AiRouteResponse, AiRouteUpdateRequest, EVENT_TYPE, FEATURE_ID, ParetoCandidate,
    ROUTE_ALIAS, RouteConstraints, SCHEMA_VERSION_V2, default_ai_router_dag, validate_dlp_mode,
};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms,
};

pub const FALLBACK_LOCAL_MODEL: &str = "local-tesseract-ocr";

/// Static model catalog entry used for Pareto cost-latency-quality routing.
#[derive(Clone, Copy, Debug)]
pub struct ModelCatalogEntry {
    pub model_id: &'static str,
    pub cost_per_1k_tokens_microusd: u64,
    pub base_latency_ms: u32,
    pub quality_score: f32,
}

const MODEL_CATALOG: [ModelCatalogEntry; 5] = [
    ModelCatalogEntry {
        model_id: "local-tesseract-ocr",
        cost_per_1k_tokens_microusd: 10,
        base_latency_ms: 45,
        quality_score: 0.62,
    },
    ModelCatalogEntry {
        model_id: "paddleocr-v4",
        cost_per_1k_tokens_microusd: 25,
        base_latency_ms: 80,
        quality_score: 0.76,
    },
    ModelCatalogEntry {
        model_id: "deepseek-vlm-fast",
        cost_per_1k_tokens_microusd: 180,
        base_latency_ms: 220,
        quality_score: 0.88,
    },
    ModelCatalogEntry {
        model_id: "gemini-2.5-flash",
        cost_per_1k_tokens_microusd: 350,
        base_latency_ms: 310,
        quality_score: 0.93,
    },
    ModelCatalogEntry {
        model_id: "gemini-2.5-pro",
        cost_per_1k_tokens_microusd: 1250,
        base_latency_ms: 650,
        quality_score: 0.98,
    },
];

/// Roadmap F79 explicitly quarantines these model families. Exact catalog IDs
/// are also required: unknown aliases never become eligible by omission.
fn quarantined_model(id: &str) -> bool {
    let normalized = id.to_ascii_lowercase();
    ["surya", "marker", "chandra", "hunyuan"]
        .iter()
        .any(|family| normalized.contains(family))
}

fn eligible_model(id: &str) -> bool {
    !quarantined_model(id) && MODEL_CATALOG.iter().any(|m| m.model_id == id)
}

fn validate_candidate_models(models: &[String]) -> Result<(), KernelError> {
    if models.len() > MODEL_CATALOG.len() {
        return Err(KernelError::Validation("too many candidate models".into()));
    }
    for (index, id) in models.iter().enumerate() {
        if !eligible_model(id) || models[..index].contains(id) {
            return Err(KernelError::Validation(
                "unknown, quarantined or duplicate candidate model".into(),
            ));
        }
    }
    Ok(())
}

/// Returns the built-in AI routing model catalog.
#[must_use]
pub fn model_catalog() -> &'static [ModelCatalogEntry] {
    &MODEL_CATALOG
}

/// Outcome of running the DLP guardrail scanner on a prompt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DlpScanResult {
    pub sanitized_prompt: String,
    pub detected_patterns: Vec<String>,
}

fn is_token_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            ',' | ';' | '"' | '\'' | ')' | ']' | '}' | '>' | '\n' | '\r'
        )
}

fn redact_prefix_tokens(input: &str, prefix: &str, replacement: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut matched = false;
    while let Some(rel) = input[cursor..].find(prefix) {
        let start = cursor + rel;
        out.push_str(&input[cursor..start]);
        let after_prefix = start + prefix.len();
        let end = input[after_prefix..]
            .find(is_token_delimiter)
            .map_or(input.len(), |offset| after_prefix + offset);
        out.push_str(replacement);
        cursor = end;
        matched = true;
    }
    out.push_str(&input[cursor..]);
    (out, matched)
}

fn redact_private_key_pem(input: &str) -> (String, bool) {
    const BEGIN_MARKER: &str = "-----BEGIN PRIVATE KEY-----";
    const END_MARKER: &str = "-----END PRIVATE KEY-----";
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut matched = false;
    while let Some(rel) = input[cursor..].find(BEGIN_MARKER) {
        let start = cursor + rel;
        out.push_str(&input[cursor..start]);
        let search_end_from = start + BEGIN_MARKER.len();
        let end = input[search_end_from..]
            .find(END_MARKER)
            .map_or(input.len(), |offset| {
                search_end_from + offset + END_MARKER.len()
            });
        out.push_str("[REDACTED_PRIVATE_KEY]");
        cursor = end;
        matched = true;
    }
    out.push_str(&input[cursor..]);
    (out, matched)
}

fn redact_case_insensitive_kv(input: &str, key_with_eq: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut matched = false;
    let key_len = key_with_eq.len();
    for (byte_idx, _) in input.char_indices() {
        if byte_idx < cursor {
            continue;
        }
        if let Some(slice) = input.get(byte_idx..byte_idx + key_len)
            && slice.eq_ignore_ascii_case(key_with_eq)
        {
            out.push_str(&input[cursor..byte_idx]);
            let val_start = byte_idx + key_len;
            let val_end = input[val_start..]
                .find(is_token_delimiter)
                .map_or(input.len(), |offset| val_start + offset);
            out.push_str(key_with_eq);
            out.push_str("[REDACTED]");
            cursor = val_end;
            matched = true;
        }
    }
    out.push_str(&input[cursor..]);
    (out, matched)
}

/// Scans `prompt` for secret tokens and PII keywords, enforcing `block`, `redact`, or `audit`.
pub fn scan_and_apply_dlp(prompt: &str, dlp_mode: &str) -> Result<DlpScanResult, KernelError> {
    validate_dlp_mode(dlp_mode)?;
    let mut patterns = Vec::new();
    let mut working = prompt.to_string();

    let (next, found_pem) = redact_private_key_pem(&working);
    if found_pem {
        patterns.push("secret_private_key_pem".to_string());
        if dlp_mode == "redact" {
            working = next;
        }
    }

    let secret_prefixes = [
        ("sk-", "secret_sk_token"),
        ("ghp_", "secret_github_pat"),
        ("AKIA", "secret_aws_access_key"),
    ];
    for (prefix, label) in secret_prefixes {
        let (next, found) = redact_prefix_tokens(&working, prefix, "[REDACTED]");
        if found {
            patterns.push(label.to_string());
            if dlp_mode == "redact" {
                working = next;
            }
        }
    }

    let pii_keywords = [("ssn=", "pii_ssn"), ("password=", "pii_password")];
    for (keyword, label) in pii_keywords {
        let (next, found) = redact_case_insensitive_kv(&working, keyword);
        if found {
            patterns.push(label.to_string());
            if dlp_mode == "redact" {
                working = next;
            }
        }
    }

    if dlp_mode == "block" && !patterns.is_empty() {
        return Err(KernelError::Validation(format!(
            "DLP guardrail blocked prompt containing {} sensitive pattern(s): {}",
            patterns.len(),
            patterns.join(", ")
        )));
    }

    let sanitized_prompt = if dlp_mode == "redact" {
        working
    } else {
        prompt.to_string()
    };

    Ok(DlpScanResult {
        sanitized_prompt,
        detected_patterns: patterns,
    })
}

/// Computes Pareto dominance flags over a list of candidate model evaluations.
///
/// Candidate `other` dominates `candidate` if `other` has lower or equal cost, lower or equal
/// latency, higher or equal quality, and is strictly better on at least one objective.
#[must_use]
pub fn compute_pareto_frontier(mut candidates: Vec<ParetoCandidate>) -> Vec<ParetoCandidate> {
    let snapshot = candidates.clone();
    for (i, candidate) in candidates.iter_mut().enumerate() {
        candidate.dominated = snapshot.iter().enumerate().any(|(j, other)| {
            if i == j {
                return false;
            }
            let no_worse = other.est_cost_microusd <= candidate.est_cost_microusd
                && other.est_latency_ms <= candidate.est_latency_ms
                && other.quality_score >= candidate.quality_score;
            let strictly_better = other.est_cost_microusd < candidate.est_cost_microusd
                || other.est_latency_ms < candidate.est_latency_ms
                || other.quality_score > candidate.quality_score;
            no_worse && strictly_better
        });
    }
    candidates
}

fn estimate_candidate(entry: ModelCatalogEntry, prompt_length_tokens: u32) -> ParetoCandidate {
    let token_blocks = u64::from(prompt_length_tokens.max(1)).div_ceil(1000);
    let est_cost_microusd = entry
        .cost_per_1k_tokens_microusd
        .saturating_mul(token_blocks);
    let est_latency_ms = entry
        .base_latency_ms
        .saturating_add(prompt_length_tokens / 500);
    ParetoCandidate {
        model_id: entry.model_id.to_string(),
        est_cost_microusd,
        est_latency_ms,
        quality_score: entry.quality_score,
        dominated: false,
    }
}

fn select_optimal_candidate(
    frontier: &[ParetoCandidate],
    limits: &RouteConstraints,
    tenant_degraded: bool,
) -> Result<(ParetoCandidate, bool), KernelError> {
    let mut feasible: Vec<&ParetoCandidate> = frontier
        .iter()
        .filter(|c| {
            eligible_model(&c.model_id)
                && (if tenant_degraded {
                    c.model_id == FALLBACK_LOCAL_MODEL
                } else {
                    !c.dominated
                })
                && c.est_cost_microusd <= limits.max_cost_microusd
                && c.est_latency_ms <= limits.max_latency_ms
                && c.quality_score >= limits.min_quality_score
        })
        .collect();
    feasible.sort_by(|a, b| {
        b.quality_score
            .total_cmp(&a.quality_score)
            .then_with(|| a.est_cost_microusd.cmp(&b.est_cost_microusd))
            .then_with(|| a.est_latency_ms.cmp(&b.est_latency_ms))
            .then_with(|| a.model_id.cmp(&b.model_id))
    });
    feasible
        .first()
        .map(|best| ((*best).clone(), tenant_degraded))
        .ok_or_else(|| {
            KernelError::Validation("no eligible model satisfies all route limits".into())
        })
}

fn blake3_prompt_digest(prompt: &str) -> String {
    hex::encode(blake3::hash(prompt.as_bytes()).as_bytes())
}

pub struct AiRouterService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl AiRouterService {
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
        req: AiRouteRequest,
    ) -> Result<(AiRouteResponse, bool), KernelError> {
        let started = Instant::now();
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 128 {
            return Err(KernelError::Validation("invalid Idempotency-Key".into()));
        }
        req.validate()?;
        validate_candidate_models(&req.candidate_models)?;
        self.resilience.check_rate_limit(tenant_id, now_ms())?;

        let dag_spec = req.dag.clone().unwrap_or_else(default_ai_router_dag);
        let execution_plan = compile_bounded_dag(&dag_spec)?;

        let dlp = scan_and_apply_dlp(&req.prompt_summary, &req.dlp_mode)?;
        let prompt_blake3 = blake3_prompt_digest(&dlp.sanitized_prompt);

        let catalog_candidates = MODEL_CATALOG
            .iter()
            .copied()
            .filter(|m| {
                eligible_model(m.model_id)
                    && (req.candidate_models.is_empty()
                        || req.candidate_models.iter().any(|c| c == m.model_id))
            })
            .map(|m| estimate_candidate(m, req.prompt_length_tokens))
            .collect();
        let pareto_frontier = compute_pareto_frontier(catalog_candidates);
        let tenant_degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, now_ms());
        let limits = RouteConstraints {
            max_cost_microusd: req.max_cost_microusd,
            max_latency_ms: req.max_latency_ms,
            min_quality_score: req.min_quality_score,
        };
        let (selected, degraded_fallback) =
            select_optimal_candidate(&pareto_frontier, &limits, tenant_degraded)?;

        // This adapter estimates routing metadata; no model has executed.
        let status = if degraded_fallback {
            "degraded_planned"
        } else {
            "planned"
        }
        .to_string();

        let fp = req.canonical_fingerprint();
        let job_id = match req.id.as_deref() {
            Some(custom) => custom.trim().to_string(),
            None => format!(
                "f10-{}",
                &blake3_hex(format!("{tenant_id}:{idempotency_key}:{fp}").as_bytes())[..20]
            ),
        };
        let corr = req
            .correlation_id
            .clone()
            .unwrap_or_else(|| format!("corr-f10-{}", &blake3_hex(job_id.as_bytes())[..8]));

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &job_id, idempotency_key);
        chain.push(
            "pending",
            "dlp_checked",
            &format!(
                "dlp_mode={} matched_patterns_count={}",
                req.dlp_mode,
                dlp.detected_patterns.len()
            ),
        );
        chain.push(
            "dlp_checked",
            "compiled",
            &format!(
                "compiled DAG nodes={} depth={}",
                execution_plan.execution_order.len(),
                execution_plan.max_depth
            ),
        );
        chain.push(
            "compiled",
            &status,
            &format!(
                "selected={} cost_microusd={} latency_ms={} quality={:.2} degraded={}",
                selected.model_id,
                selected.est_cost_microusd,
                selected.est_latency_ms,
                selected.quality_score,
                degraded_fallback
            ),
        );

        let ts = now_ms();
        let response = AiRouteResponse {
            id: job_id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.clone(),
            selected_model: selected.model_id,
            est_cost_microusd: selected.est_cost_microusd,
            est_latency_ms: selected.est_latency_ms,
            quality_score: selected.quality_score,
            dlp_mode: req.dlp_mode,
            dlp_blocked_patterns: dlp.detected_patterns,
            prompt_blake3,
            pareto_frontier,
            route_constraints: Some(limits),
            degraded_fallback,
            execution_plan,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let state = FeatureStateRecord {
            id: job_id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: fp,
            status,
            payload_json: serde_json::to_string(&response)?,
            audit_checksum: response.audit_checksum.clone(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let (stored, is_replay) = self.repo.create_idempotent(state)?;
        if !is_replay {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &stored.id, 1)?;
        }

        let mut final_resp: AiRouteResponse = serde_json::from_str(&stored.payload_json)?;
        if is_replay
            && (final_resp.selected_model != response.selected_model
                || final_resp.degraded_fallback != response.degraded_fallback
                || final_resp.route_constraints != response.route_constraints)
        {
            return Err(KernelError::IdempotencyConflict(
                "stored plan differs from current policy; submit a new routing request".into(),
            ));
        }
        final_resp.version = stored.version;
        final_resp.created_at_ms = stored.created_at_ms;
        final_resp.updated_at_ms = stored.updated_at_ms;

        let latency_ms = started.elapsed().as_millis() as u64;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: corr,
            action: if is_replay { "replay" } else { "create" }.to_string(),
            latency_ms,
            degraded: final_resp.degraded_fallback,
            timestamp_ms: now_ms(),
        });

        Ok((final_resp, is_replay))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<AiRouteResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("route '{id}' not found")))?;
        let mut resp: AiRouteResponse = serde_json::from_str(&rec.payload_json)?;
        resp.version = rec.version;
        resp.created_at_ms = rec.created_at_ms;
        resp.updated_at_ms = rec.updated_at_ms;
        Ok(resp)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<AiRouteResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut resp: AiRouteResponse = serde_json::from_str(&rec.payload_json).ok()?;
                resp.version = rec.version;
                resp.created_at_ms = rec.created_at_ms;
                resp.updated_at_ms = rec.updated_at_ms;
                Some(resp)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: AiRouteUpdateRequest,
    ) -> Result<AiRouteResponse, KernelError> {
        let started = Instant::now();
        req.validate()?;
        let existing = self.get(tenant_id, id)?;
        let mut updated = existing.clone();

        if req.expected_version != existing.version {
            return Err(KernelError::VersionConflict {
                expected: req.expected_version,
                actual: existing.version,
            });
        }
        if req
            .dlp_mode
            .as_ref()
            .is_some_and(|mode| mode != &existing.dlp_mode)
        {
            // Only a digest of the scanned prompt was retained, so a different
            // DLP policy cannot honestly be applied to this existing record.
            return Err(KernelError::Validation(
                "DLP changes require a new routing request with the original prompt".into(),
            ));
        }
        let mut limits = existing.route_constraints.clone().ok_or_else(|| {
            KernelError::Validation("legacy trace requires new routing request".into())
        })?;
        if let Some(new_cap) = req.max_cost_microusd {
            if new_cap > limits.max_cost_microusd {
                return Err(KernelError::Validation(
                    "relaxing cost limits requires a new routing request".into(),
                ));
            }
            limits.max_cost_microusd = new_cap;
        }
        let tenant_degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, now_ms());
        let (selected, degraded) =
            select_optimal_candidate(&updated.pareto_frontier, &limits, tenant_degraded)?;
        updated.selected_model = selected.model_id;
        updated.est_cost_microusd = selected.est_cost_microusd;
        updated.est_latency_ms = selected.est_latency_ms;
        updated.quality_score = selected.quality_score;
        updated.degraded_fallback = degraded;
        updated.status = if degraded {
            "degraded_planned"
        } else {
            "planned"
        }
        .into();
        updated.route_constraints = Some(limits);

        let seq = (updated.transitions.len() as u32) + 1;
        let ts = now_ms();
        let reason = req.status_note.unwrap_or_else(|| {
            format!(
                "updated dlp_mode={} model={}",
                updated.dlp_mode, updated.selected_model
            )
        });
        let prev_checksum = existing.audit_checksum.clone();
        let next_checksum = blake3_hex(
            format!(
                "{prev_checksum}|{seq}|{}|{}|{reason}|{ts}",
                existing.status, updated.status
            )
            .as_bytes(),
        );
        updated.transitions.push(AuditTransition {
            sequence: seq,
            from_status: existing.status,
            to_status: updated.status.clone(),
            reason,
            timestamp_ms: ts,
            prev_checksum,
            audit_checksum: next_checksum.clone(),
        });
        updated.audit_checksum = next_checksum;
        updated.version = req.expected_version + 1;
        updated.updated_at_ms = ts;

        let stored = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            updated.status.clone(),
            serde_json::to_string(&updated)?,
            updated.audit_checksum.clone(),
        )?;
        updated.version = stored.version;
        updated.updated_at_ms = stored.updated_at_ms;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f10-{}", &blake3_hex(id.as_bytes())[..8]),
            action: "update".to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            degraded: updated.degraded_fallback,
            timestamp_ms: now_ms(),
        });

        Ok(updated)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        let started = Instant::now();
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f10-{}", &blake3_hex(id.as_bytes())[..8]),
            action: "delete".to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            degraded: false,
            timestamp_ms: now_ms(),
        });
        Ok(deleted)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let route = self.get(tenant_id, id)?;
        let corr = format!("corr-f10-{}", &blake3_hex(route.id.as_bytes())[..8]);
        let events = route
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_ALIAS,
                    &route.id,
                    &route.tenant_id,
                    &corr,
                    &t.audit_checksum,
                    route.degraded_fallback,
                    serde_json::json!({
                        "schema_version": SCHEMA_VERSION_V2,
                        "sequence": t.sequence,
                        "status": t.to_status,
                        "reason": t.reason,
                        "selected_model": route.selected_model,
                        "dlp_mode": route.dlp_mode,
                        "dlp_blocked_count": route.dlp_blocked_patterns.len(),
                        "est_cost_microusd": route.est_cost_microusd,
                        "est_latency_ms": route.est_latency_ms,
                        "quality_score": route.quality_score,
                    }),
                )
            })
            .collect();
        Ok(events)
    }
}

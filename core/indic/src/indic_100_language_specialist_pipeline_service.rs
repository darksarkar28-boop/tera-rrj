//! Service layer for Feature `R34-F03` (Indic & 100-Language Specialist Pipeline).
//!
//! Provides:
//! - Real Unicode block script detection across 9 Indic scripts + Arabic, CJK, Cyrillic, Latin.
//! - Commutative Last-Write-Wins (LWW) Lamport delta reconciliation with deterministic
//!   lexicographical `replica_id` tie-breaking.
//! - Durable WAL persistence, immutable usage ledger accounting, per-tenant rate limiting,
//!   DAG cycle validation, cryptographic audit chains, SSE CloudEvents 1.0, and `< 500ms`
//!   offline degraded fallback (`indra_ocr` -> `tesseract_indic_offline`).

use crate::indic_100_language_specialist_pipeline_schema::{
    EVENT_TYPE, FEATURE_ID, IndicDeltaOp, IndicPipelineRequest, IndicPipelineResponse,
    IndicUpdateRequest, ROUTE_SHORT,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms,
};

const ENGINE_PRIMARY: &str = "indra_ocr";
const ENGINE_OFFLINE_FALLBACK: &str = "tesseract_indic_offline";

/// Persisted LWW metadata for a single reconciled segment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LwwSegmentWinner {
    pub replica_id: String,
    pub lamport_ts: u64,
    pub text: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct PersistedIndicPayload {
    document_id: String,
    source_text: String,
    language_hints: Vec<String>,
    detected_scripts: Vec<String>,
    primary_language: String,
    recommended_engine: String,
    lww_winners: BTreeMap<String, LwwSegmentWinner>,
    reconciled_segments: BTreeMap<String, String>,
    lamport_clock: u64,
    snapshot_checksum: String,
    degraded_fallback_used: bool,
    transitions: Vec<AuditTransition>,
    correlation_id: String,
}

/// Detects Unicode scripts present in `text`, ordered deterministically by descending
/// character frequency and then ascending script name.
#[must_use]
pub fn detect_scripts(text: &str) -> Vec<String> {
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for ch in text.chars() {
        if let Some(script) = classify_char_script(ch) {
            *counts.entry(script).or_insert(0) += 1;
        }
    }
    let mut ranked: Vec<(&'static str, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    ranked
        .into_iter()
        .map(|(name, _)| name.to_string())
        .collect()
}

fn classify_char_script(ch: char) -> Option<&'static str> {
    match ch {
        '\u{0900}'..='\u{097F}' => Some("Devanagari"),
        '\u{0980}'..='\u{09FF}' => Some("Bengali"),
        '\u{0A00}'..='\u{0A7F}' => Some("Gurmukhi"),
        '\u{0A80}'..='\u{0AFF}' => Some("Gujarati"),
        '\u{0B00}'..='\u{0B7F}' => Some("Oriya"),
        '\u{0B80}'..='\u{0BFF}' => Some("Tamil"),
        '\u{0C00}'..='\u{0C7F}' => Some("Telugu"),
        '\u{0C80}'..='\u{0CFF}' => Some("Kannada"),
        '\u{0D00}'..='\u{0D7F}' => Some("Malayalam"),
        '\u{0600}'..='\u{06FF}' => Some("Arabic"),
        '\u{4E00}'..='\u{9FFF}' => Some("CJK"),
        '\u{0400}'..='\u{04FF}' => Some("Cyrillic"),
        'A'..='Z' | 'a'..='z' | '\u{00C0}'..='\u{024F}' => Some("Latin"),
        _ => None,
    }
}

/// Reconciles delta operations using conflict-free Last-Write-Wins (LWW) Lamport ordering.
///
/// Resolution rules (strictly commutative and associative regardless of input order):
/// 1. Higher `lamport_ts` wins.
/// 2. On equal `lamport_ts`, lexicographically greater `replica_id` wins.
/// 3. On equal `lamport_ts` and `replica_id`, lexicographically greater `text` wins.
///
/// Returns `(reconciled_segments, lamport_clock, snapshot_checksum)`.
#[must_use]
pub fn reconcile_deltas(deltas: &[IndicDeltaOp]) -> (BTreeMap<String, String>, u64, String) {
    let mut winners = BTreeMap::new();
    let (segments, clock, checksum) = reconcile_deltas_into(&mut winners, 0, deltas);
    (segments, clock, checksum)
}

fn reconcile_deltas_into(
    winners: &mut BTreeMap<String, LwwSegmentWinner>,
    current_clock: u64,
    deltas: &[IndicDeltaOp],
) -> (BTreeMap<String, String>, u64, String) {
    let mut clock = current_clock;
    for op in deltas {
        if op.lamport_ts > clock {
            clock = op.lamport_ts;
        }
        let replace = match winners.get(&op.segment_id) {
            None => true,
            Some(existing) => is_lww_winner(op, existing),
        };
        if replace {
            winners.insert(
                op.segment_id.clone(),
                LwwSegmentWinner {
                    replica_id: op.replica_id.clone(),
                    lamport_ts: op.lamport_ts,
                    text: op.text.clone(),
                },
            );
        }
    }

    let segments: BTreeMap<String, String> = winners
        .iter()
        .map(|(seg_id, winner)| (seg_id.clone(), winner.text.clone()))
        .collect();
    let checksum = compute_snapshot_checksum(&segments, clock);
    (segments, clock, checksum)
}

fn is_lww_winner(candidate: &IndicDeltaOp, existing: &LwwSegmentWinner) -> bool {
    (
        candidate.lamport_ts,
        candidate.replica_id.as_str(),
        candidate.text.as_str(),
    ) > (
        existing.lamport_ts,
        existing.replica_id.as_str(),
        existing.text.as_str(),
    )
}

fn compute_snapshot_checksum(segments: &BTreeMap<String, String>, lamport_clock: u64) -> String {
    let canonical = serde_json::json!({
        "lamport_clock": lamport_clock,
        "segments": segments,
    });
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    blake3_hex(&bytes)
}

fn infer_primary_language(scripts: &[String], language_hints: &[String]) -> String {
    if let Some(first_script) = scripts.first().map(String::as_str) {
        let hinted_match = language_hints.iter().find(|h| {
            let norm = h.trim().to_ascii_lowercase();
            script_matches_hint(first_script, &norm)
        });
        if let Some(matched) = hinted_match {
            return matched.trim().to_ascii_lowercase();
        }
        return match first_script {
            "Devanagari" => "hi",
            "Bengali" => "bn",
            "Gurmukhi" => "pa",
            "Gujarati" => "gu",
            "Oriya" => "or",
            "Tamil" => "ta",
            "Telugu" => "te",
            "Kannada" => "kn",
            "Malayalam" => "ml",
            "Arabic" => "ar",
            "CJK" => "zh",
            "Cyrillic" => "ru",
            "Latin" => "en",
            _ => "und",
        }
        .to_string();
    }
    language_hints
        .first()
        .map(|h| h.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "und".to_string())
}

fn script_matches_hint(script: &str, hint: &str) -> bool {
    let base = hint.split(['-', '_']).next().unwrap_or(hint);
    match script {
        "Devanagari" => matches!(base, "hi" | "mr" | "ne" | "sa" | "mai" | "kok" | "bho"),
        "Bengali" => matches!(base, "bn" | "as" | "bpy"),
        "Gurmukhi" => matches!(base, "pa"),
        "Gujarati" => matches!(base, "gu"),
        "Oriya" => matches!(base, "or" | "ory"),
        "Tamil" => matches!(base, "ta"),
        "Telugu" => matches!(base, "te"),
        "Kannada" => matches!(base, "kn"),
        "Malayalam" => matches!(base, "ml"),
        "Arabic" => matches!(base, "ar" | "ur" | "fa" | "ps" | "sd" | "ks"),
        "CJK" => matches!(base, "zh" | "ja" | "yue" | "wuu"),
        "Cyrillic" => matches!(base, "ru" | "uk" | "bg" | "sr" | "be" | "kk"),
        "Latin" => matches!(base, "en" | "fr" | "de" | "es" | "pt" | "it" | "id" | "vi"),
        _ => false,
    }
}

fn select_recommended_engine(degraded: bool) -> String {
    if degraded {
        ENGINE_OFFLINE_FALLBACK.to_string()
    } else {
        ENGINE_PRIMARY.to_string()
    }
}

fn combined_text_corpus(source_text: &str, segments: &BTreeMap<String, String>) -> String {
    let mut corpus = String::with_capacity(source_text.len() + segments.len() * 32);
    corpus.push_str(source_text);
    for seg_text in segments.values() {
        corpus.push('\n');
        corpus.push_str(seg_text);
    }
    corpus
}

fn compute_usage_units(source_text: &str, deltas: &[IndicDeltaOp]) -> u64 {
    let text_units = (source_text.chars().count() as u64).div_ceil(256).max(1);
    let delta_units = deltas.len() as u64;
    text_units.saturating_add(delta_units)
}

fn validate_non_empty_header(name: &str, value: &str) -> Result<(), KernelError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        return Err(KernelError::Validation(format!(
            "invalid {name}: must be 1..=128 non-control characters"
        )));
    }
    Ok(())
}

/// Core production service for Feature `R34-F03`.
pub struct IndicPipelineService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl IndicPipelineService {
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

    /// Creates a new Indic & 100-Language pipeline record (idempotent per `(tenant_id, idempotency_key)`).
    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: &IndicPipelineRequest,
    ) -> Result<IndicPipelineResponse, KernelError> {
        let started = Instant::now();
        validate_non_empty_header("tenant_id", tenant_id)?;
        validate_non_empty_header("idempotency_key", idempotency_key)?;
        req.validate()?;

        let ts_ms = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts_ms)?;

        let dag_summary = if let Some(ref dag_spec) = req.dag {
            let compiled = compile_bounded_dag(dag_spec)?;
            format!("dag_plan:{}", compiled.plan_hash)
        } else {
            "dag_plan:default".to_string()
        };

        let simulated_degraded = req.simulate_pool_degraded.unwrap_or(false);
        if simulated_degraded {
            self.resilience.record_pool_failure(tenant_id, ts_ms);
        }
        let degraded = simulated_degraded
            || self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts_ms);

        let correlation_id = req.correlation_id.clone().unwrap_or_else(|| {
            format!(
                "corr-{}",
                &blake3_hex(
                    format!("{FEATURE_ID}:{tenant_id}:{idempotency_key}:{ts_ms}").as_bytes()
                )[..16]
            )
        });

        let id = format!(
            "ind-{}",
            &blake3_hex(format!("{FEATURE_ID}:{tenant_id}:{idempotency_key}").as_bytes())[..16]
        );
        let fingerprint = req.fingerprint();

        let mut winners = BTreeMap::new();
        let (reconciled_segments, lamport_clock, snapshot_checksum) =
            reconcile_deltas_into(&mut winners, 0, &req.deltas);

        let corpus = combined_text_corpus(&req.source_text, &reconciled_segments);
        let detected_scripts = detect_scripts(&corpus);
        let primary_language = infer_primary_language(&detected_scripts, &req.language_hints);
        let recommended_engine = select_recommended_engine(degraded);

        let status = if degraded {
            "completed_degraded".to_string()
        } else {
            "completed".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("received", "validated", &dag_summary);
        chain.push(
            "validated",
            "reconciled",
            &format!(
                "scripts={} lamport_clock={lamport_clock}",
                detected_scripts.join(",")
            ),
        );
        chain.push(
            "reconciled",
            &status,
            if degraded {
                "degraded offline fallback tesseract_indic_offline activated"
            } else {
                "primary indra_ocr specialist pipeline completed"
            },
        );
        let audit_checksum = chain.head().to_string();
        let transitions = chain.transitions().to_vec();

        let persisted = PersistedIndicPayload {
            document_id: req.document_id.trim().to_string(),
            source_text: req.source_text.clone(),
            language_hints: req.language_hints.clone(),
            detected_scripts,
            primary_language,
            recommended_engine,
            lww_winners: winners,
            reconciled_segments,
            lamport_clock,
            snapshot_checksum,
            degraded_fallback_used: degraded,
            transitions,
            correlation_id: correlation_id.clone(),
        };
        let payload_json = serde_json::to_string(&persisted)?;

        let record = FeatureStateRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: fingerprint,
            status,
            payload_json,
            audit_checksum,
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts_ms,
            updated_at_ms: ts_ms,
        };

        let (stored, is_replay) = self.repo.create_idempotent(record)?;
        if !is_replay {
            let units = compute_usage_units(&req.source_text, &req.deltas);
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &stored.id, units)?;
        }

        let latency_ms = started.elapsed().as_millis() as u64;
        let response = record_to_response(&stored, is_replay, latency_ms)?;
        self.record_otel(
            tenant_id,
            &response.correlation_id,
            if is_replay { "create_replay" } else { "create" },
            latency_ms,
            response.degraded_fallback_used,
        );
        Ok(response)
    }

    /// Retrieves a single active pipeline record scoped strictly to `tenant_id`.
    pub fn get(&self, tenant_id: &str, id: &str) -> Result<IndicPipelineResponse, KernelError> {
        let started = Instant::now();
        validate_non_empty_header("tenant_id", tenant_id)?;
        validate_non_empty_header("id", id)?;

        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("indic pipeline '{id}' not found")))?;
        let latency_ms = started.elapsed().as_millis() as u64;
        let response = record_to_response(&record, false, latency_ms)?;
        self.record_otel(
            tenant_id,
            &response.correlation_id,
            "get",
            latency_ms,
            response.degraded_fallback_used,
        );
        Ok(response)
    }

    /// Lists all active pipeline records scoped strictly to `tenant_id`.
    pub fn list(&self, tenant_id: &str) -> Result<Vec<IndicPipelineResponse>, KernelError> {
        let started = Instant::now();
        validate_non_empty_header("tenant_id", tenant_id)?;

        let records = self.repo.list_for_tenant(tenant_id);
        let latency_ms = started.elapsed().as_millis() as u64;
        let mut out = Vec::with_capacity(records.len());
        for rec in &records {
            out.push(record_to_response(rec, false, latency_ms)?);
        }
        self.record_otel(
            tenant_id,
            &format!("list-{tenant_id}"),
            "list",
            latency_ms,
            false,
        );
        Ok(out)
    }

    /// Updates an existing pipeline record with optimistic locking (`expected_version -> 409`)
    /// and commutative LWW Lamport delta reconciliation.
    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: &IndicUpdateRequest,
    ) -> Result<IndicPipelineResponse, KernelError> {
        let started = Instant::now();
        validate_non_empty_header("tenant_id", tenant_id)?;
        validate_non_empty_header("id", id)?;
        req.validate()?;

        let ts_ms = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts_ms)?;

        let existing = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("indic pipeline '{id}' not found")))?;

        if existing.version != req.expected_version {
            return Err(KernelError::VersionConflict {
                expected: req.expected_version,
                actual: existing.version,
            });
        }

        let mut payload: PersistedIndicPayload = serde_json::from_str(&existing.payload_json)?;
        if !req.language_hints.is_empty() {
            payload.language_hints = req.language_hints.clone();
        }

        let (reconciled_segments, lamport_clock, snapshot_checksum) =
            reconcile_deltas_into(&mut payload.lww_winners, payload.lamport_clock, &req.deltas);
        payload.reconciled_segments = reconciled_segments;
        payload.lamport_clock = lamport_clock;
        payload.snapshot_checksum = snapshot_checksum;

        let corpus = combined_text_corpus(&payload.source_text, &payload.reconciled_segments);
        payload.detected_scripts = detect_scripts(&corpus);
        payload.primary_language =
            infer_primary_language(&payload.detected_scripts, &payload.language_hints);

        let degraded = payload.degraded_fallback_used
            || self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts_ms);
        payload.degraded_fallback_used = degraded;
        payload.recommended_engine = select_recommended_engine(degraded);

        let new_status = if degraded {
            "updated_degraded".to_string()
        } else {
            "updated".to_string()
        };

        let next_transition = append_chained_transition(
            &payload.transitions,
            &existing.audit_checksum,
            &existing.status,
            &new_status,
            &format!(
                "applied {} delta(s); lamport_clock={}",
                req.deltas.len(),
                payload.lamport_clock
            ),
        );
        let new_audit_checksum = next_transition.audit_checksum.clone();
        payload.transitions.push(next_transition);

        let new_payload_json = serde_json::to_string(&payload)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            new_status,
            new_payload_json,
            new_audit_checksum,
        )?;

        if !req.deltas.is_empty() {
            self.ledger.record_usage(
                tenant_id,
                FEATURE_ID,
                &updated.id,
                req.deltas.len() as u64,
            )?;
        }

        let latency_ms = started.elapsed().as_millis() as u64;
        let response = record_to_response(&updated, false, latency_ms)?;
        self.record_otel(
            tenant_id,
            &response.correlation_id,
            "update",
            latency_ms,
            response.degraded_fallback_used,
        );
        Ok(response)
    }

    /// Soft-deletes a record without refunding immutable usage ledger entries.
    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<IndicPipelineResponse, KernelError> {
        let started = Instant::now();
        validate_non_empty_header("tenant_id", tenant_id)?;
        validate_non_empty_header("id", id)?;

        let deleted = self.repo.soft_delete(tenant_id, id)?;
        let latency_ms = started.elapsed().as_millis() as u64;
        let response = record_to_response(&deleted, false, latency_ms)?;
        self.record_otel(
            tenant_id,
            &response.correlation_id,
            "delete",
            latency_ms,
            response.degraded_fallback_used,
        );
        Ok(response)
    }

    /// Builds CloudEvents 1.0 SSE envelopes from a pipeline response.
    #[must_use]
    pub fn build_sse_events(&self, response: &IndicPipelineResponse) -> Vec<CloudEventEnvelope> {
        let mut events = Vec::with_capacity(response.transitions.len() + 1);
        for transition in &response.transitions {
            events.push(CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &response.id,
                &response.tenant_id,
                &response.correlation_id,
                &transition.audit_checksum,
                response.degraded_fallback_used,
                serde_json::json!({
                    "sequence": transition.sequence,
                    "from_status": transition.from_status,
                    "to_status": transition.to_status,
                    "reason": transition.reason,
                    "version": response.version,
                }),
            ));
        }
        events.push(CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &response.id,
            &response.tenant_id,
            &response.correlation_id,
            &response.audit_checksum,
            response.degraded_fallback_used,
            serde_json::json!({
                "status": response.status,
                "detected_scripts": response.detected_scripts,
                "primary_language": response.primary_language,
                "recommended_engine": response.recommended_engine,
                "lamport_clock": response.lamport_clock,
                "snapshot_checksum": response.snapshot_checksum,
                "version": response.version,
            }),
        ));
        events
    }

    fn record_otel(
        &self,
        tenant_id: &str,
        correlation_id: &str,
        action: &str,
        latency_ms: u64,
        degraded: bool,
    ) {
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: correlation_id.to_string(),
            action: action.to_string(),
            latency_ms,
            degraded,
            timestamp_ms: now_ms(),
        });
    }
}

fn append_chained_transition(
    existing_transitions: &[AuditTransition],
    fallback_prev_checksum: &str,
    from_status: &str,
    to_status: &str,
    reason: &str,
) -> AuditTransition {
    let sequence = (existing_transitions.len() as u32) + 1;
    let timestamp_ms = now_ms();
    let prev_checksum = existing_transitions
        .last()
        .map(|t| t.audit_checksum.clone())
        .unwrap_or_else(|| fallback_prev_checksum.to_string());
    let audit_checksum = blake3_hex(
        format!("{prev_checksum}|{sequence}|{from_status}|{to_status}|{reason}|{timestamp_ms}")
            .as_bytes(),
    );
    AuditTransition {
        sequence,
        from_status: from_status.to_string(),
        to_status: to_status.to_string(),
        reason: reason.to_string(),
        timestamp_ms,
        prev_checksum,
        audit_checksum,
    }
}

fn record_to_response(
    record: &FeatureStateRecord,
    idempotent_replay: bool,
    latency_ms: u64,
) -> Result<IndicPipelineResponse, KernelError> {
    let payload: PersistedIndicPayload = serde_json::from_str(&record.payload_json)?;
    Ok(IndicPipelineResponse {
        id: record.id.clone(),
        tenant_id: record.tenant_id.clone(),
        idempotency_key: record.idempotency_key.clone(),
        idempotent_replay,
        version: record.version,
        status: record.status.clone(),
        detected_scripts: payload.detected_scripts,
        primary_language: payload.primary_language,
        recommended_engine: payload.recommended_engine,
        reconciled_segments: payload.reconciled_segments,
        lamport_clock: payload.lamport_clock,
        snapshot_checksum: payload.snapshot_checksum,
        degraded_fallback_used: payload.degraded_fallback_used,
        audit_checksum: record.audit_checksum.clone(),
        transitions: payload.transitions,
        latency_ms,
        correlation_id: payload.correlation_id,
        error_envelope: None,
    })
}

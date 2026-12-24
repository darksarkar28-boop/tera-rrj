//! Service kernel and pure-Rust PII detector for R34-F07 Automated PII Detection & Redaction Coords.

use crate::automated_pii_detection_redaction_coords_schema::{
    EVENT_TYPE, FEATURE_ID, PiiRedactionRequest, PiiRedactionResponse, PiiRedactionUpdateRequest,
    ROUTE_ALIAS, RedactionCoord, SCHEMA_VERSION_V2, TextTokenBox, default_pii_redaction_dag,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredPiiPayload {
    response: PiiRedactionResponse,
    correlation_id: String,
}

struct DetectedEntity {
    entity_type: &'static str,
    masked_preview: String,
    confidence: f32,
}

fn token_blake3_hex(raw: &str) -> String {
    let digest = blake3::hash(raw.as_bytes());
    hex::encode(digest.as_bytes())
}

fn trim_surrounding_punct(input: &str) -> &str {
    input.trim_matches(|c: char| {
        matches!(
            c,
            '(' | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
                | ','
                | ';'
                | ':'
                | '"'
                | '\''
                | '!'
                | '?'
        ) || c.is_whitespace()
    })
}

fn is_valid_email_local(local: &str) -> bool {
    if local.is_empty() || local.len() > 64 {
        return false;
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
}

fn is_valid_email_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    let tld = labels[labels.len() - 1];
    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

fn detect_email(candidate: &str, degraded: bool) -> Option<DetectedEntity> {
    let cleaned = candidate.trim_end_matches('.');
    let mut parts = cleaned.split('@');
    let local = parts.next()?;
    let domain = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if is_valid_email_local(local) && is_valid_email_domain(domain) {
        Some(DetectedEntity {
            entity_type: "email",
            masked_preview: format!("***@{domain}"),
            confidence: if degraded { 0.90 } else { 0.98 },
        })
    } else {
        None
    }
}

fn detect_ssn(candidate: &str, degraded: bool) -> Option<DetectedEntity> {
    let bytes = candidate.as_bytes();
    if bytes.len() != 11 || bytes[3] != b'-' || bytes[6] != b'-' {
        return None;
    }
    let digit_indices = [0, 1, 2, 4, 5, 7, 8, 9, 10];
    if !digit_indices.iter().all(|&i| bytes[i].is_ascii_digit()) {
        return None;
    }
    if digit_indices.iter().all(|&i| bytes[i] == b'0') {
        return None;
    }
    Some(DetectedEntity {
        entity_type: "ssn",
        masked_preview: "***-**-****".to_string(),
        confidence: if degraded { 0.89 } else { 0.97 },
    })
}

fn luhn_valid(digits: &[u8]) -> bool {
    if !(13..=19).contains(&digits.len()) || digits.iter().all(|&d| d == 0) {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = u32::from(d);
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.rem_euclid(10) == 0
}

fn detect_credit_card(candidate: &str, degraded: bool) -> Option<DetectedEntity> {
    let bytes = candidate.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() || !bytes[bytes.len() - 1].is_ascii_digit() {
        return None;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b' '))
    {
        return None;
    }
    let digits: Vec<u8> = bytes
        .iter()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect();
    if luhn_valid(&digits) {
        Some(DetectedEntity {
            entity_type: "credit_card",
            masked_preview: "****-****-****-****".to_string(),
            confidence: if degraded { 0.91 } else { 0.99 },
        })
    } else {
        None
    }
}

fn detect_ipv4(candidate: &str, degraded: bool) -> Option<DetectedEntity> {
    let cleaned = candidate.trim_end_matches('.');
    let octets: Vec<&str> = cleaned.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    for octet in octets {
        if octet.is_empty() || octet.len() > 3 || !octet.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if octet.len() > 1 && octet.starts_with('0') {
            return None;
        }
        if octet.parse::<u8>().is_err() {
            return None;
        }
    }
    Some(DetectedEntity {
        entity_type: "ipv4",
        masked_preview: "***.***.***.***".to_string(),
        confidence: if degraded { 0.88 } else { 0.95 },
    })
}

fn detect_phone(candidate: &str, degraded: bool) -> Option<DetectedEntity> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let has_plus = bytes[0] == b'+';
    let body = if has_plus { &bytes[1..] } else { bytes };
    if body.is_empty() {
        return None;
    }
    if !body
        .iter()
        .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b' ' | b'.' | b'(' | b')'))
    {
        return None;
    }
    let digit_count = body.iter().filter(|b| b.is_ascii_digit()).count();
    if !(10..=15).contains(&digit_count) {
        return None;
    }
    let masked_preview = if has_plus {
        "+**-***-***-****".to_string()
    } else {
        "***-***-****".to_string()
    };
    Some(DetectedEntity {
        entity_type: "phone",
        masked_preview,
        confidence: if degraded { 0.85 } else { 0.93 },
    })
}

fn classify_candidate(candidate: &str, degraded: bool) -> Option<DetectedEntity> {
    let cleaned = trim_surrounding_punct(candidate);
    if cleaned.is_empty() {
        return None;
    }
    detect_email(cleaned, degraded)
        .or_else(|| detect_ssn(cleaned, degraded))
        .or_else(|| detect_credit_card(cleaned, degraded))
        .or_else(|| detect_ipv4(cleaned, degraded))
        .or_else(|| detect_phone(cleaned, degraded))
}

/// Scans OCR token boxes and emits masked, BLAKE3-hashed [`RedactionCoord`] findings without raw PII.
#[must_use]
pub fn detect_pii_redactions(tokens: &[TextTokenBox], degraded: bool) -> Vec<RedactionCoord> {
    let mut findings = Vec::new();
    for box_item in tokens {
        if let Some(hit) = classify_candidate(&box_item.token, degraded) {
            let cleaned = trim_surrounding_punct(&box_item.token);
            findings.push(RedactionCoord {
                entity_type: hit.entity_type.to_string(),
                masked_preview: hit.masked_preview,
                token_blake3: token_blake3_hex(cleaned),
                page: box_item.page,
                x0: box_item.x0,
                y0: box_item.y0,
                x1: box_item.x1,
                y1: box_item.y1,
                confidence: hit.confidence,
            });
            continue;
        }

        if box_item.token.contains(char::is_whitespace) {
            for part in box_item.token.split_whitespace() {
                if let Some(hit) = classify_candidate(part, degraded) {
                    let cleaned = trim_surrounding_punct(part);
                    findings.push(RedactionCoord {
                        entity_type: hit.entity_type.to_string(),
                        masked_preview: hit.masked_preview,
                        token_blake3: token_blake3_hex(cleaned),
                        page: box_item.page,
                        x0: box_item.x0,
                        y0: box_item.y0,
                        x1: box_item.x1,
                        y1: box_item.y1,
                        confidence: hit.confidence,
                    });
                }
            }
        }
    }
    findings
}

pub struct PiiRedactionService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl PiiRedactionService {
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
        req: PiiRedactionRequest,
    ) -> Result<(PiiRedactionResponse, bool), KernelError> {
        let started = Instant::now();
        if tenant_id.trim().is_empty() {
            return Err(KernelError::Validation(
                "tenant_id must be non-empty".into(),
            ));
        }
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 128 {
            return Err(KernelError::Validation("invalid Idempotency-Key".into()));
        }
        req.validate()?;
        self.resilience.check_rate_limit(tenant_id, now_ms())?;

        let dag_spec = req.dag.clone().unwrap_or_else(default_pii_redaction_dag);
        let compiled = compile_bounded_dag(&dag_spec)?;
        let fp = req.canonical_fingerprint();

        let job_id = req.id.as_deref().map_or_else(
            || {
                format!(
                    "f07-{}",
                    &blake3_hex(format!("{tenant_id}:{idempotency_key}:{fp}").as_bytes())[..20]
                )
            },
            |raw| raw.trim().to_string(),
        );
        let corr = req
            .correlation_id
            .clone()
            .unwrap_or_else(|| format!("corr-f07-{}", &blake3_hex(job_id.as_bytes())[..8]));
        let policy = req.resolved_policy().to_string();

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &job_id, idempotency_key);
        chain.push(
            "pending",
            "compiled",
            &format!(
                "compiled DAG nodes={} depth={}",
                compiled.execution_order.len(),
                compiled.max_depth
            ),
        );
        chain.push(
            "compiled",
            "running",
            &format!("executing PII detection with policy={policy}"),
        );

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, now_ms());
        let redactions = detect_pii_redactions(&req.tokens, degraded);
        let findings_count = redactions.len();

        let status = if degraded {
            "degraded_completed".to_string()
        } else if policy == "audit_only" {
            "audit_only_completed".to_string()
        } else {
            "completed".to_string()
        };

        chain.push(
            "running",
            &status,
            &format!("findings={findings_count} degraded={degraded}"),
        );

        let ts = now_ms();
        let response = PiiRedactionResponse {
            id: job_id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id.trim().to_string(),
            policy,
            findings_count,
            redactions,
            degraded_fallback: degraded,
            execution_plan: compiled.execution_order,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let stored_payload = StoredPiiPayload {
            response: response.clone(),
            correlation_id: corr.clone(),
        };

        let state = FeatureStateRecord {
            id: job_id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: fp,
            status,
            payload_json: serde_json::to_string(&stored_payload)?,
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

        let mut payload: StoredPiiPayload = serde_json::from_str(&stored.payload_json)?;
        payload.response.version = stored.version;
        payload.response.created_at_ms = stored.created_at_ms;
        payload.response.updated_at_ms = stored.updated_at_ms;

        let latency_ms = started.elapsed().as_millis() as u64;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: payload.correlation_id,
            action: if is_replay { "replay" } else { "create" }.to_string(),
            latency_ms,
            degraded: payload.response.degraded_fallback,
            timestamp_ms: now_ms(),
        });

        Ok((payload.response, is_replay))
    }

    fn load_stored(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<(FeatureStateRecord, StoredPiiPayload), KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("job '{id}' not found")))?;
        let mut payload: StoredPiiPayload = serde_json::from_str(&rec.payload_json)?;
        payload.response.version = rec.version;
        payload.response.created_at_ms = rec.created_at_ms;
        payload.response.updated_at_ms = rec.updated_at_ms;
        Ok((rec, payload))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<PiiRedactionResponse, KernelError> {
        let (_, payload) = self.load_stored(tenant_id, id)?;
        Ok(payload.response)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<PiiRedactionResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut payload: StoredPiiPayload = serde_json::from_str(&rec.payload_json).ok()?;
                payload.response.version = rec.version;
                payload.response.created_at_ms = rec.created_at_ms;
                payload.response.updated_at_ms = rec.updated_at_ms;
                Some(payload.response)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: PiiRedactionUpdateRequest,
    ) -> Result<PiiRedactionResponse, KernelError> {
        let started = Instant::now();
        req.validate()?;

        let (_, mut payload) = self.load_stored(tenant_id, id)?;
        let prev_status = payload.response.status.clone();
        if let Some(policy) = req.policy {
            payload.response.policy = policy;
        }
        let next_status = if payload.response.degraded_fallback {
            "degraded_completed".to_string()
        } else if payload.response.policy == "audit_only" {
            "audit_only_completed".to_string()
        } else {
            "completed".to_string()
        };
        payload.response.status = next_status.clone();

        let sequence = (payload.response.transitions.len() as u32) + 1;
        let timestamp_ms = now_ms();
        let prev_checksum = payload.response.audit_checksum.clone();
        let reason = req.status_note.unwrap_or_else(|| {
            format!(
                "updated policy={} v{}",
                payload.response.policy,
                req.expected_version + 1
            )
        });
        let audit_checksum = blake3_hex(
            format!(
                "{prev_checksum}|{sequence}|{prev_status}|{next_status}|{reason}|{timestamp_ms}"
            )
            .as_bytes(),
        );
        payload.response.transitions.push(AuditTransition {
            sequence,
            from_status: prev_status,
            to_status: next_status.clone(),
            reason,
            timestamp_ms,
            prev_checksum,
            audit_checksum: audit_checksum.clone(),
        });
        payload.response.audit_checksum = audit_checksum.clone();
        payload.response.version = req.expected_version + 1;
        payload.response.updated_at_ms = timestamp_ms;

        let stored = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            next_status,
            serde_json::to_string(&payload)?,
            audit_checksum,
        )?;
        payload.response.version = stored.version;
        payload.response.updated_at_ms = stored.updated_at_ms;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: payload.correlation_id,
            action: "update".to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            degraded: payload.response.degraded_fallback,
            timestamp_ms: now_ms(),
        });

        Ok(payload.response)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        let started = Instant::now();
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f07-{}", &blake3_hex(id.as_bytes())[..8]),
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
        let (_, payload) = self.load_stored(tenant_id, id)?;
        let job = &payload.response;
        let events = job
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_ALIAS,
                    &job.id,
                    &job.tenant_id,
                    &payload.correlation_id,
                    &t.audit_checksum,
                    job.degraded_fallback,
                    serde_json::json!({
                        "schema_version": SCHEMA_VERSION_V2,
                        "sequence": t.sequence,
                        "status": t.to_status,
                        "reason": t.reason,
                        "document_id": job.document_id,
                        "policy": job.policy,
                        "findings_count": job.findings_count,
                    }),
                )
            })
            .collect();
        Ok(events)
    }
}

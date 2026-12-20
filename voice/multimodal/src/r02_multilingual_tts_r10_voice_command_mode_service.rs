//! Silero-style VAD gating, safe voice command parsing, multilingual TTS, and WAL CRUD service for `R34-F29`.

use crate::r02_multilingual_tts_r10_voice_command_mode_schema::{
    EVENT_TYPE, FEATURE_ID, ROUTE_SHORT, TTFA_SLA_MS, VoiceSessionRequest, VoiceSessionResponse,
    VoiceSessionUpdateRequest, validate_language_code, validate_request, validate_sample_rate_hz,
    validate_vad_threshold, validate_voice_profile,
};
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

/// Pure deterministic Silero-style VAD speech frame gating.
/// Returns `(speech_frames, total_frames)`.
#[must_use]
pub fn segment_vad_speech_frames(frame_energies: &[f32], threshold: f32) -> (usize, usize) {
    let total_frames = frame_energies.len();
    let speech_frames = frame_energies
        .iter()
        .filter(|&&energy| energy.is_finite() && energy >= threshold)
        .count();
    (speech_frames, total_frames)
}

/// Pure deterministic voice command parser.
/// Rejects shell metacharacters (`;`, `|`, `` ` ``, `$`, `&&`) and maps safe commands
/// to canonical intents, or `"dictate"` for clean free text.
pub fn parse_voice_command(transcript: &str) -> Result<String, KernelError> {
    if transcript.contains(';')
        || transcript.contains('|')
        || transcript.contains('`')
        || transcript.contains('$')
        || transcript.contains("&&")
    {
        return Err(KernelError::Validation(
            "voice command transcript rejected: shell metacharacters are not allowed".into(),
        ));
    }

    let normalized = transcript
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();

    if normalized.is_empty() {
        return Err(KernelError::Validation(
            "voice command transcript must not be empty".into(),
        ));
    }

    let intent = match normalized.as_str() {
        "read summary" => "read_summary",
        "next page" => "next_page",
        "export pdf" => "export_pdf",
        "pause" => "pause",
        "resume" => "resume",
        "translate" => "translate",
        _ => "dictate",
    };

    Ok(intent.to_string())
}

#[allow(clippy::too_many_arguments)]
fn compute_audio_session_digest(
    tenant_id: &str,
    language_code: &str,
    voice_profile: &str,
    sample_rate_hz: u32,
    speech_frames: usize,
    total_frames: usize,
    command_intent: &str,
    tts_text: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tenant_id.as_bytes());
    hasher.update(b":");
    hasher.update(language_code.as_bytes());
    hasher.update(b":");
    hasher.update(voice_profile.as_bytes());
    hasher.update(b":");
    hasher.update(&sample_rate_hz.to_be_bytes());
    hasher.update(b":");
    hasher.update(&(speech_frames as u64).to_be_bytes());
    hasher.update(b":");
    hasher.update(&(total_frames as u64).to_be_bytes());
    hasher.update(b":");
    hasher.update(command_intent.as_bytes());
    hasher.update(b":");
    hasher.update(tts_text.as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

pub struct VoiceMultimodalService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl VoiceMultimodalService {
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

    pub fn set_tenant_degraded(&self, tenant_id: &str, degraded: bool) {
        self.resilience.set_tenant_degraded(tenant_id, degraded);
    }

    #[must_use]
    pub fn usage_units(&self, tenant_id: &str) -> u64 {
        self.ledger.tenant_total_units(tenant_id)
    }

    #[must_use]
    pub fn otel_snapshot(&self) -> Vec<OtelEvent> {
        self.otel.snapshot()
    }

    pub fn create_or_replay(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: VoiceSessionRequest,
    ) -> Result<(VoiceSessionResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;
        let command_intent = parse_voice_command(&req.transcript)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "silero_vad_gate".into(),
                "voice_command_parse".into(),
                "multilingual_tts_synthesize".into(),
                "wal_audio_session_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f29-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let (speech_frames, total_frames) =
            segment_vad_speech_frames(&req.frame_energies, req.vad_threshold);
        let sla_met = req.ttfa_ms <= TTFA_SLA_MS;
        let effective_intent = if degraded {
            "degraded_text_fallback".to_string()
        } else {
            command_intent
        };
        let status = if degraded {
            "degraded_safe_default".to_string()
        } else if speech_frames == 0 && total_frames > 0 {
            "silence_gated".to_string()
        } else {
            "synthesized".to_string()
        };

        let audio_session_digest_blake3 = compute_audio_session_digest(
            tenant_id,
            &req.language_code,
            &req.voice_profile,
            req.sample_rate_hz,
            speech_frames,
            total_frames,
            &effective_intent,
            &req.tts_text,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "VAD_GATED", "silero_vad_speech_frames_segmented");
        chain.push("VAD_GATED", &status, "audio_session_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = VoiceSessionResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            language_code: req.language_code,
            voice_profile: req.voice_profile,
            sample_rate_hz: req.sample_rate_hz,
            vad_threshold: req.vad_threshold,
            speech_frames,
            total_frames,
            transcript: req.transcript,
            command_intent: effective_intent,
            tts_text: req.tts_text,
            ttfa_ms: req.ttfa_ms,
            sla_met,
            audio_session_digest_blake3,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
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
            audit_checksum: chain.head().to_string(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        })?;

        if !replayed {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, 1)?;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "create".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: VoiceSessionResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<VoiceSessionResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("voice session {id} not found")))?;
        let mut out: VoiceSessionResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<VoiceSessionResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: VoiceSessionResponse = serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                out.status = rec.status;
                out.audit_checksum = rec.audit_checksum;
                out.updated_at_ms = rec.updated_at_ms;
                Some(out)
            })
            .collect()
    }

    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        req: VoiceSessionUpdateRequest,
    ) -> Result<VoiceSessionResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(language_code) = req.language_code {
            validate_language_code(&language_code)?;
            current.language_code = language_code;
        }
        if let Some(voice_profile) = req.voice_profile {
            validate_voice_profile(&voice_profile)?;
            current.voice_profile = voice_profile;
        }
        if let Some(sample_rate_hz) = req.sample_rate_hz {
            validate_sample_rate_hz(sample_rate_hz)?;
            current.sample_rate_hz = sample_rate_hz;
        }
        if let Some(vad_threshold) = req.vad_threshold {
            validate_vad_threshold(vad_threshold)?;
            current.vad_threshold = vad_threshold;
        }
        if let Some(frame_energies) = req.frame_energies {
            if frame_energies.iter().any(|e| !e.is_finite() || *e < 0.0) {
                return Err(KernelError::Validation(
                    "frame_energies must contain only finite non-negative values".into(),
                ));
            }
            let (speech_frames, total_frames) =
                segment_vad_speech_frames(&frame_energies, current.vad_threshold);
            current.speech_frames = speech_frames;
            current.total_frames = total_frames;
        }
        if let Some(transcript) = req.transcript {
            let parsed_intent = parse_voice_command(&transcript)?;
            current.transcript = transcript;
            current.command_intent = parsed_intent;
        }
        if let Some(tts_text) = req.tts_text {
            if tts_text.len() > 8_192 {
                return Err(KernelError::Validation(
                    "tts_text cannot exceed 8192 bytes".into(),
                ));
            }
            current.tts_text = tts_text;
        }
        if let Some(ttfa_ms) = req.ttfa_ms {
            current.ttfa_ms = ttfa_ms;
            current.sla_met = ttfa_ms <= TTFA_SLA_MS;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        if degraded {
            current.command_intent = "degraded_text_fallback".to_string();
        }
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_safe_default".to_string()
        } else if current.speech_frames == 0 && current.total_frames > 0 {
            "silence_gated".to_string()
        } else {
            "synthesized".to_string()
        };
        current.audio_session_digest_blake3 = compute_audio_session_digest(
            tenant_id,
            &current.language_code,
            &current.voice_profile,
            current.sample_rate_hz,
            current.speech_frames,
            current.total_frames,
            &current.command_intent,
            &current.tts_text,
        );

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("SYNTHESIZED", &current.status, "voice_session_updated");
        let audit_checksum = chain.head().to_string();
        current.audit_checksum = audit_checksum.clone();
        current.updated_at_ms = ts;
        current.latency_ms = start.elapsed().as_millis() as u64;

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
            correlation_id: req.correlation_id.unwrap_or_else(|| id.to_string()),
            action: "update".to_string(),
            latency_ms: current.latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        current.version = updated.version;
        current.updated_at_ms = updated.updated_at_ms;
        Ok(current)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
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

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let item = self.get(tenant_id, id)?;
        Ok(vec![
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &item.id,
                tenant_id,
                &item.id,
                &item.audit_checksum,
                item.degraded_mode,
                serde_json::json!({
                    "stage": "vad_gated",
                    "speech_frames": item.speech_frames,
                    "total_frames": item.total_frames,
                    "vad_threshold": item.vad_threshold,
                }),
            ),
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &item.id,
                tenant_id,
                &item.id,
                &item.audit_checksum,
                item.degraded_mode,
                serde_json::json!({
                    "stage": "synthesized",
                    "language_code": item.language_code,
                    "command_intent": item.command_intent,
                    "ttfa_ms": item.ttfa_ms,
                    "sla_met": item.sla_met,
                }),
            ),
        ])
    }
}

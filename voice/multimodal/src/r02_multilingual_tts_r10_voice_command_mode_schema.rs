//! Schema and validation for `R34-F29` R02 Multilingual TTS & R10 Voice Command Mode.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F29";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/voice";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r02-multilingual-tts-r10-voice-command-mode";
pub const EVENT_TYPE: &str = "com.signet.r34.r02_multilingual_tts_r10_voice_command_mode.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_audio_media_sessions_f29";

pub const TTFA_SLA_MS: u64 = 300;
pub const SUPPORTED_LOCALES: &[&str] = &[
    "en-US", "hi-IN", "pa-IN", "ta-IN", "es-ES", "fr-FR", "de-DE", "ja-JP", "ar-SA",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceSessionRequest {
    pub id: Option<String>,
    pub language_code: String,
    pub voice_profile: String,
    #[serde(default = "default_sample_rate_hz")]
    pub sample_rate_hz: u32,
    #[serde(default = "default_vad_threshold")]
    pub vad_threshold: f32,
    #[serde(default)]
    pub frame_energies: Vec<f32>,
    pub transcript: String,
    #[serde(default)]
    pub tts_text: String,
    #[serde(default = "default_ttfa_ms")]
    pub ttfa_ms: u64,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
}

fn default_sample_rate_hz() -> u32 {
    24_000
}

fn default_vad_threshold() -> f32 {
    0.35
}

fn default_ttfa_ms() -> u64 {
    180
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceSessionUpdateRequest {
    pub expected_version: u64,
    pub language_code: Option<String>,
    pub voice_profile: Option<String>,
    pub sample_rate_hz: Option<u32>,
    pub vad_threshold: Option<f32>,
    pub frame_energies: Option<Vec<f32>>,
    pub transcript: Option<String>,
    pub tts_text: Option<String>,
    pub ttfa_ms: Option<u64>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceSessionResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub language_code: String,
    pub voice_profile: String,
    pub sample_rate_hz: u32,
    pub vad_threshold: f32,
    pub speech_frames: usize,
    pub total_frames: usize,
    pub transcript: String,
    pub command_intent: String,
    pub tts_text: String,
    pub ttfa_ms: u64,
    pub sla_met: bool,
    pub audio_session_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn validate_language_code(language_code: &str) -> Result<(), KernelError> {
    if !SUPPORTED_LOCALES.contains(&language_code) {
        return Err(KernelError::Validation(format!(
            "unsupported BCP-47 language_code '{language_code}'; allowed: {}",
            SUPPORTED_LOCALES.join(", ")
        )));
    }
    Ok(())
}

pub fn validate_sample_rate_hz(sample_rate_hz: u32) -> Result<(), KernelError> {
    if !matches!(sample_rate_hz, 16_000 | 24_000 | 48_000) {
        return Err(KernelError::Validation(format!(
            "unsupported sample_rate_hz {sample_rate_hz}; allowed: 16000, 24000, 48000"
        )));
    }
    Ok(())
}

pub fn validate_vad_threshold(vad_threshold: f32) -> Result<(), KernelError> {
    if !vad_threshold.is_finite() || !(0.05..=0.95).contains(&vad_threshold) {
        return Err(KernelError::Validation(format!(
            "vad_threshold {vad_threshold} must be finite and within 0.05..=0.95"
        )));
    }
    Ok(())
}

pub fn validate_voice_profile(voice_profile: &str) -> Result<(), KernelError> {
    if voice_profile.trim().is_empty() || voice_profile.len() > 128 {
        return Err(KernelError::Validation(
            "voice_profile must be between 1 and 128 characters".into(),
        ));
    }
    Ok(())
}

pub fn validate_request(req: &VoiceSessionRequest) -> Result<(), KernelError> {
    validate_language_code(&req.language_code)?;
    validate_voice_profile(&req.voice_profile)?;
    validate_sample_rate_hz(req.sample_rate_hz)?;
    validate_vad_threshold(req.vad_threshold)?;
    if req
        .frame_energies
        .iter()
        .any(|e| !e.is_finite() || *e < 0.0)
    {
        return Err(KernelError::Validation(
            "frame_energies must contain only finite non-negative values".into(),
        ));
    }
    if req.tts_text.len() > 8_192 {
        return Err(KernelError::Validation(
            "tts_text cannot exceed 8192 bytes".into(),
        ));
    }
    Ok(())
}

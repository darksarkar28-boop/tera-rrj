//! Feature `R34-F29`: R02 Multilingual TTS & R10 Voice Command Mode (`OWN-09`, `voice/multimodal`).

pub mod r02_multilingual_tts_r10_voice_command_mode_adapter;
pub mod r02_multilingual_tts_r10_voice_command_mode_schema;
pub mod r02_multilingual_tts_r10_voice_command_mode_service;

pub use r02_multilingual_tts_r10_voice_command_mode_adapter::VoiceMultimodalAdapter;
pub use r02_multilingual_tts_r10_voice_command_mode_schema::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS, ROUTE_SHORT, SUPPORTED_LOCALES, TTFA_SLA_MS,
    VoiceSessionRequest, VoiceSessionResponse, VoiceSessionUpdateRequest, validate_language_code,
    validate_request, validate_sample_rate_hz, validate_vad_threshold,
};
pub use r02_multilingual_tts_r10_voice_command_mode_service::{
    VoiceMultimodalService, parse_voice_command, segment_vad_speech_frames,
};

//! Bounded, opt-in OpenAI-compatible loopback transport for R38 integration.
//! Configuration belongs to the trusted server, never to an incoming tool call.
//! This is not the canonical OWN-04 wire contract or an authenticated public route.

use crate::r38_unified_ai_router_dlp_guardrails_schema::RouteConstraints;
use crate::r38_unified_ai_router_dlp_guardrails_service::{model_catalog, scan_and_apply_dlp};
use regex::Regex;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::num::NonZeroU16;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_INPUT_BYTES: usize = 32 * 1024;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_OUTPUT_TOKENS: u32 = 2048;
const MAX_TIMEOUT_MS: u32 = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DlpPolicy {
    Block,
    Redact,
}

#[derive(Debug, Eq, PartialEq)]
pub enum DispatchError {
    InvalidPolicy,
    InvalidInput,
    PolicyDenied,
    LimitsExceeded,
    Busy,
    ProviderUnavailable,
    InvalidResponse,
}

impl std::fmt::Display for DispatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never disclose request content, provider body, headers or URLs.
        write!(f, "R38 loopback dispatch: {self:?}")
    }
}
impl std::error::Error for DispatchError {}

/// Operator-owned settings. A numeric port permits only 127.0.0.1.
/// Model estimates are still the static planning catalog, not verified tariffs.
pub struct LoopbackPolicy {
    pub port: NonZeroU16,
    pub model_id: String,
    pub system_prompt: String,
    pub dlp: DlpPolicy,
    pub max_output_tokens: u32,
    pub limits: RouteConstraints,
}

pub struct LoopbackProvider {
    policy: LoopbackPolicy,
    client: Client,
    in_flight: Mutex<()>,
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'static str,
    content: &'a str,
}

#[derive(Serialize)]
struct ProviderRequest<'a> {
    model: &'a str,
    messages: [Message<'a>; 2],
    max_tokens: u32,
    stream: bool,
}

#[derive(Deserialize)]
struct ProviderReply {
    model: String,
    choices: Vec<Choice>,
}
#[derive(Deserialize)]
struct Choice {
    index: u32,
    message: ProviderMessage,
    finish_reason: String,
}
#[derive(Deserialize)]
struct ProviderMessage {
    role: String,
    content: String,
}

pub struct DispatchReceipt {
    pub model_id: String,
    pub content: String,
    pub finish_reason: String,
    pub elapsed_ms: u64,
    pub dlp_matches: usize,
}

impl std::fmt::Debug for DispatchReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DispatchReceipt")
            .field("model_id", &self.model_id)
            .field("finish_reason", &self.finish_reason)
            .field("elapsed_ms", &self.elapsed_ms)
            .field("dlp_matches", &self.dlp_matches)
            .finish_non_exhaustive()
    }
}

/// Match exposed credentials and labeled PII before serializing decoded message
/// text. This intentionally over-redacts ambiguous unquoted values. It is a
/// bounded heuristic, not general-purpose PII recognition.
fn sensitive_values() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(
        r#"(?i)(?:\b(?:password|passwd|ssn|api[_ -]?key|access[_ -]?token|authorization)\b["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|["'][\s\S]*$|[^\r\n,;}]*)|\bBearer\s+[A-Za-z0-9._~+/=-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"#
    ).expect("static DLP pattern"))
}

fn sanitize(content: &str, policy: DlpPolicy) -> Result<(String, usize), DispatchError> {
    let pattern = sensitive_values();
    let count = pattern.find_iter(content).count();
    if policy == DlpPolicy::Block && count != 0 {
        return Err(DispatchError::PolicyDenied);
    }
    let working = pattern.replace_all(content, "[REDACTED]").into_owned();
    let mode = if policy == DlpPolicy::Block {
        "block"
    } else {
        "redact"
    };
    // Existing detector handles secret prefixes including sk-/ghp_/AKIA.
    let scan = scan_and_apply_dlp(&working, mode).map_err(|_| DispatchError::PolicyDenied)?;
    Ok((scan.sanitized_prompt, count + scan.detected_patterns.len()))
}

fn allowed_chat_model(id: &str) -> bool {
    // OCR-only model IDs cannot silently substitute for a chat completion.
    matches!(
        id,
        "deepseek-vlm-fast" | "gemini-2.5-flash" | "gemini-2.5-pro"
    ) && model_catalog().iter().any(|entry| entry.model_id == id)
}

impl LoopbackProvider {
    pub fn new(policy: LoopbackPolicy) -> Result<Self, DispatchError> {
        let limits = &policy.limits;
        if !allowed_chat_model(&policy.model_id)
            || policy.system_prompt.len() > MAX_INPUT_BYTES
            || policy.max_output_tokens == 0
            || policy.max_output_tokens > MAX_OUTPUT_TOKENS
            || limits.max_latency_ms == 0
            || limits.max_latency_ms > MAX_TIMEOUT_MS
            || !limits.min_quality_score.is_finite()
            || !(0.0..=1.0).contains(&limits.min_quality_score)
        {
            return Err(DispatchError::InvalidPolicy);
        }
        // Explicitly turn off environment proxy discovery, redirects and retries.
        let timeout = Duration::from_millis(u64::from(limits.max_latency_ms));
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(timeout)
            .timeout(timeout)
            .build()
            .map_err(|_| DispatchError::InvalidPolicy)?;
        Ok(Self {
            policy,
            client,
            in_flight: Mutex::new(()),
        })
    }

    /// Send exactly the two DLP-scanned messages, through the fixed local URL.
    /// No caller-supplied URL, headers, model, system message or DLP override.
    pub fn dispatch(&self, input: &str) -> Result<DispatchReceipt, DispatchError> {
        let _permit = self.in_flight.try_lock().map_err(|_| DispatchError::Busy)?;
        let started = Instant::now();
        if input.trim().is_empty()
            || input.len().saturating_add(self.policy.system_prompt.len()) > MAX_INPUT_BYTES
        {
            return Err(DispatchError::InvalidInput);
        }
        let (system, system_matches) = sanitize(&self.policy.system_prompt, self.policy.dlp)?;
        let (user, user_matches) = sanitize(input, self.policy.dlp)?;
        let request = ProviderRequest {
            model: &self.policy.model_id,
            messages: [
                Message {
                    role: "system",
                    content: &system,
                },
                Message {
                    role: "user",
                    content: &user,
                },
            ],
            max_tokens: self.policy.max_output_tokens,
            stream: false,
        };
        let body = serde_json::to_vec(&request).map_err(|_| DispatchError::InvalidInput)?;
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(DispatchError::InvalidInput);
        }
        let entry = model_catalog()
            .iter()
            .find(|m| m.model_id == self.policy.model_id)
            .ok_or(DispatchError::InvalidPolicy)?;
        // Planning budget based on serialized UTF-8 bytes + reserved output.
        // This is deliberately conservative but NOT a provider billing guarantee.
        let estimated_tokens = body.len() as u64 + u64::from(self.policy.max_output_tokens);
        let estimated_cost = entry.cost_per_1k_tokens_microusd * estimated_tokens.div_ceil(1000);
        let estimated_latency = u64::from(entry.base_latency_ms) + estimated_tokens / 500;
        if estimated_cost > self.policy.limits.max_cost_microusd
            || estimated_latency > u64::from(self.policy.limits.max_latency_ms)
            || entry.quality_score < self.policy.limits.min_quality_score
        {
            return Err(DispatchError::LimitsExceeded);
        }
        let remaining = Duration::from_millis(u64::from(self.policy.limits.max_latency_ms))
            .checked_sub(started.elapsed())
            .ok_or(DispatchError::LimitsExceeded)?;
        let url = format!("http://127.0.0.1:{}/v1/chat/completions", self.policy.port);
        let response = self
            .client
            .post(url)
            .timeout(remaining)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .map_err(|_| DispatchError::ProviderUnavailable)?;
        if !response.status().is_success() {
            return Err(DispatchError::ProviderUnavailable);
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_RESPONSE_BYTES as u64)
        {
            return Err(DispatchError::InvalidResponse);
        }
        let mut bytes = Vec::new();
        response
            .take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| DispatchError::ProviderUnavailable)?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(DispatchError::InvalidResponse);
        }
        let mut reply: ProviderReply =
            serde_json::from_slice(&bytes).map_err(|_| DispatchError::InvalidResponse)?;
        if reply.model != self.policy.model_id || reply.choices.len() != 1 {
            return Err(DispatchError::InvalidResponse);
        }
        let choice = reply.choices.pop().ok_or(DispatchError::InvalidResponse)?;
        if choice.index != 0
            || choice.message.role != "assistant"
            || choice.message.content.trim().is_empty()
            || !matches!(choice.finish_reason.as_str(), "stop" | "length")
        {
            return Err(DispatchError::InvalidResponse);
        }
        let (content, output_matches) = sanitize(&choice.message.content, self.policy.dlp)?;
        if started.elapsed() > Duration::from_millis(u64::from(self.policy.limits.max_latency_ms)) {
            return Err(DispatchError::ProviderUnavailable);
        }
        Ok(DispatchReceipt {
            model_id: reply.model,
            content,
            finish_reason: choice.finish_reason,
            elapsed_ms: started.elapsed().as_millis() as u64,
            dlp_matches: system_matches + user_matches + output_matches,
        })
    }
}

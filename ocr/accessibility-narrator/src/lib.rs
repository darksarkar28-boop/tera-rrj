//! Feature `R34-F71`: Audio-Synced Document Accessibility Narrator Prep
//! (`ocr/accessibility-narrator`).
//!
//! Generates a deterministic semantic SSML reading tree targeting R02 646-language TTS with
//! per-node audio-sync timestamps (`start_ms` / `end_ms`), enforces WCAG/ADA compliance and 100%
//! alt-text coverage (synthesizing R38 fallback descriptions for figures missing alt-text), and
//! converts complex tables into concise row-by-row narration segments instead of verbose
//! cell-by-cell dumps.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError,
    OtelEvent, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    blake3_hex, compile_bounded_dag, now_ms, verify_audit_chain,
};

pub const FEATURE_ID: &str = "R34-F71";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/accessibility-narrator";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/audio-synced-document-accessibility-narrator-prep";
pub const EVENT_TYPE: &str = "com.signet.r34.audio_synced_document_accessibility_narrator_prep.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_accessibility_narrator_f71";
pub const DEFAULT_LEDGER_QUOTA: u64 = 10_000;
pub const MIN_SPEECH_RATE_WPM: u16 = 60;
pub const MAX_SPEECH_RATE_WPM: u16 = 400;
pub const MIN_SEGMENT_DURATION_MS: u64 = 250;
pub const NODE_PAUSE_MS: u64 = 150;
pub const TABLE_ROW_PAUSE_MS: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocumentNodeKind {
    Heading,
    Paragraph,
    Figure,
    Table,
    ListItem,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableInput {
    pub table_id: String,
    #[serde(default)]
    pub caption: Option<String>,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentNodeInput {
    pub node_id: String,
    pub kind: DocumentNodeKind,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub alt_text: Option<String>,
    #[serde(default)]
    pub heading_level: Option<u8>,
    #[serde(default)]
    pub table: Option<TableInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadingNode {
    pub node_id: String,
    pub kind: DocumentNodeKind,
    pub spoken_text: String,
    pub alt_text_source: Option<String>,
    pub start_ms: u64,
    pub end_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableRowNarration {
    pub table_id: String,
    pub row_index: usize,
    pub narration_text: String,
    pub start_ms: u64,
    pub end_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessibilityNarratorRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    #[serde(default = "default_locale")]
    pub target_locale: String,
    #[serde(default = "default_speech_rate_wpm")]
    pub speech_rate_wpm: u16,
    pub nodes: Vec<DocumentNodeInput>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_locale() -> String {
    "en-US".into()
}

fn default_speech_rate_wpm() -> u16 {
    150
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessibilityNarratorUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub target_locale: Option<String>,
    #[serde(default)]
    pub speech_rate_wpm: Option<u16>,
    #[serde(default)]
    pub nodes: Option<Vec<DocumentNodeInput>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessibilityNarratorResponse {
    pub id: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub target_locale: String,
    pub speech_rate_wpm: u16,
    pub ssml_tree: String,
    pub ssml_blake3: String,
    pub reading_nodes: Vec<ReadingNode>,
    pub table_row_narrations: Vec<TableRowNarration>,
    pub total_duration_ms: u64,
    pub figure_count: usize,
    pub alt_text_covered_count: usize,
    pub alt_text_coverage_pct: f64,
    pub wcag_ada_compliant: bool,
    pub synthesized_alt_text_count: usize,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub audit_transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub struct NarrationArtifact {
    pub ssml_tree: String,
    pub ssml_blake3: String,
    pub reading_nodes: Vec<ReadingNode>,
    pub table_row_narrations: Vec<TableRowNarration>,
    pub total_duration_ms: u64,
    pub figure_count: usize,
    pub alt_text_covered_count: usize,
    pub alt_text_coverage_pct: f64,
    pub wcag_ada_compliant: bool,
    pub synthesized_alt_text_count: usize,
}

fn escape_xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn estimate_duration_ms(text: &str, speech_rate_wpm: u16) -> u64 {
    let words = text.split_whitespace().count().max(1) as f64;
    let wpm = f64::from(speech_rate_wpm.max(MIN_SPEECH_RATE_WPM));
    let raw_ms = ((words / wpm) * 60_000.0).round() as u64;
    raw_ms.max(MIN_SEGMENT_DURATION_MS)
}

fn validate_locale(locale: &str) -> Result<(), KernelError> {
    let trimmed = locale.trim();
    if trimmed.len() < 2
        || trimmed.len() > 35
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(KernelError::Validation(format!(
            "invalid target_locale '{locale}': must be a valid BCP-47 locale tag"
        )));
    }
    Ok(())
}

fn validate_nodes(nodes: &[DocumentNodeInput]) -> Result<(), KernelError> {
    if nodes.is_empty() {
        return Err(KernelError::Validation(
            "nodes must contain at least one document node".into(),
        ));
    }
    let mut seen_ids = HashSet::with_capacity(nodes.len());
    for node in nodes {
        let nid = node.node_id.trim();
        if nid.is_empty() || nid.chars().any(char::is_control) {
            return Err(KernelError::Validation(
                "node_id must be a non-empty safe identifier".into(),
            ));
        }
        if !seen_ids.insert(nid.to_string()) {
            return Err(KernelError::Validation(format!(
                "duplicate node_id '{nid}'"
            )));
        }
        if let Some(level) = node.heading_level
            && !(1..=6).contains(&level)
        {
            return Err(KernelError::Validation(format!(
                "heading_level {level} for node '{nid}' must be in 1..=6"
            )));
        }
        if node.kind == DocumentNodeKind::Table {
            let table = node.table.as_ref().ok_or_else(|| {
                KernelError::Validation(format!(
                    "table node '{nid}' must include structured table data"
                ))
            })?;
            if table.table_id.trim().is_empty() {
                return Err(KernelError::Validation(format!(
                    "table node '{nid}' has empty table_id"
                )));
            }
            if table.headers.is_empty() || table.headers.iter().all(|h| h.trim().is_empty()) {
                return Err(KernelError::Validation(format!(
                    "table '{}' must include at least one non-empty header",
                    table.table_id
                )));
            }
            if table.rows.is_empty() {
                return Err(KernelError::Validation(format!(
                    "table '{}' must include at least one data row",
                    table.table_id
                )));
            }
        } else if node.kind != DocumentNodeKind::Figure && node.text.trim().is_empty() {
            return Err(KernelError::Validation(format!(
                "node '{nid}' text cannot be empty"
            )));
        }
    }
    Ok(())
}

pub fn validate_request(req: &AccessibilityNarratorRequest) -> Result<(), KernelError> {
    let doc = req.document_id.trim();
    if doc.is_empty() || doc.contains("..") || doc.starts_with('/') {
        return Err(KernelError::Validation(
            "document_id must be a non-empty safe identifier".into(),
        ));
    }
    validate_locale(&req.target_locale)?;
    if !(MIN_SPEECH_RATE_WPM..=MAX_SPEECH_RATE_WPM).contains(&req.speech_rate_wpm) {
        return Err(KernelError::Validation(format!(
            "speech_rate_wpm {} must be in {MIN_SPEECH_RATE_WPM}..={MAX_SPEECH_RATE_WPM}",
            req.speech_rate_wpm
        )));
    }
    validate_nodes(&req.nodes)?;
    Ok(())
}

fn synthesize_r38_alt_text(document_id: &str, node: &DocumentNodeInput, degraded: bool) -> String {
    let hint = node.text.trim();
    if degraded {
        if hint.is_empty() {
            format!(
                "Figure {} in document {document_id} (basic fallback description)",
                node.node_id.trim()
            )
        } else {
            format!("Figure {}: {hint} (basic fallback)", node.node_id.trim())
        }
    } else if hint.is_empty() {
        format!(
            "R38 visual description for figure {} in document {document_id}",
            node.node_id.trim()
        )
    } else {
        format!(
            "R38 visual description for figure {}: {hint}",
            node.node_id.trim()
        )
    }
}

fn format_table_row(headers: &[String], row: &[String], row_idx: usize) -> String {
    let mut parts = Vec::with_capacity(headers.len());
    for (col_idx, header) in headers.iter().enumerate() {
        let h = header.trim();
        let val = row.get(col_idx).map(|s| s.trim()).unwrap_or("");
        if !h.is_empty() && !val.is_empty() {
            parts.push(format!("{h} is {val}"));
        } else if !val.is_empty() {
            parts.push(val.to_string());
        }
    }
    if parts.is_empty() {
        format!("Row {}: empty.", row_idx + 1)
    } else {
        format!("Row {}: {}.", row_idx + 1, parts.join(", "))
    }
}

/// Builds the deterministic semantic SSML reading tree, audio-sync timestamps, concise
/// row-by-row table narrations, and WCAG/ADA alt-text coverage metrics.
#[must_use]
pub fn build_narration_artifact(
    document_id: &str,
    target_locale: &str,
    speech_rate_wpm: u16,
    nodes: &[DocumentNodeInput],
    degraded: bool,
) -> NarrationArtifact {
    let rate_pct = ((f64::from(speech_rate_wpm) / 150.0) * 100.0).round() as u32;
    let locale_esc = escape_xml(target_locale.trim());
    let mut ssml = format!(
        "<speak version=\"1.1\" xmlns=\"http://www.w3.org/2001/10/synthesis\" xml:lang=\"{locale_esc}\"><prosody rate=\"{rate_pct}%\">"
    );

    let mut reading_nodes = Vec::with_capacity(nodes.len());
    let mut table_row_narrations = Vec::new();
    let mut cursor_ms: u64 = 0;
    let mut figure_count: usize = 0;
    let mut alt_text_covered_count: usize = 0;
    let mut synthesized_alt_text_count: usize = 0;

    for node in nodes {
        let nid = node.node_id.trim();
        let nid_esc = escape_xml(nid);
        match node.kind {
            DocumentNodeKind::Heading => {
                let text = node.text.trim();
                let dur = estimate_duration_ms(text, speech_rate_wpm);
                let start_ms = cursor_ms;
                let end_ms = start_ms + dur;
                let level = node.heading_level.unwrap_or(1);
                let text_esc = escape_xml(text);
                ssml.push_str(&format!(
                    "<mark name=\"{nid_esc}_start\"/><p role=\"heading\" aria-level=\"{level}\"><emphasis level=\"moderate\">{text_esc}</emphasis></p><break time=\"{NODE_PAUSE_MS}ms\"/><mark name=\"{nid_esc}_end\"/>"
                ));
                reading_nodes.push(ReadingNode {
                    node_id: nid.to_string(),
                    kind: node.kind,
                    spoken_text: text.to_string(),
                    alt_text_source: None,
                    start_ms,
                    end_ms,
                });
                cursor_ms = end_ms + NODE_PAUSE_MS;
            }
            DocumentNodeKind::Paragraph => {
                let text = node.text.trim();
                let dur = estimate_duration_ms(text, speech_rate_wpm);
                let start_ms = cursor_ms;
                let end_ms = start_ms + dur;
                let text_esc = escape_xml(text);
                ssml.push_str(&format!(
                    "<mark name=\"{nid_esc}_start\"/><p>{text_esc}</p><break time=\"{NODE_PAUSE_MS}ms\"/><mark name=\"{nid_esc}_end\"/>"
                ));
                reading_nodes.push(ReadingNode {
                    node_id: nid.to_string(),
                    kind: node.kind,
                    spoken_text: text.to_string(),
                    alt_text_source: None,
                    start_ms,
                    end_ms,
                });
                cursor_ms = end_ms + NODE_PAUSE_MS;
            }
            DocumentNodeKind::ListItem => {
                let text = node.text.trim();
                let spoken = format!("List item: {text}");
                let dur = estimate_duration_ms(&spoken, speech_rate_wpm);
                let start_ms = cursor_ms;
                let end_ms = start_ms + dur;
                let spoken_esc = escape_xml(&spoken);
                ssml.push_str(&format!(
                    "<mark name=\"{nid_esc}_start\"/><s>{spoken_esc}</s><break time=\"{NODE_PAUSE_MS}ms\"/><mark name=\"{nid_esc}_end\"/>"
                ));
                reading_nodes.push(ReadingNode {
                    node_id: nid.to_string(),
                    kind: node.kind,
                    spoken_text: spoken,
                    alt_text_source: None,
                    start_ms,
                    end_ms,
                });
                cursor_ms = end_ms + NODE_PAUSE_MS;
            }
            DocumentNodeKind::Figure => {
                figure_count += 1;
                let (alt_text, source) = match node.alt_text.as_deref().map(str::trim) {
                    Some(existing) if !existing.is_empty() => {
                        alt_text_covered_count += 1;
                        (existing.to_string(), "provided".to_string())
                    }
                    _ => {
                        let synthesized = synthesize_r38_alt_text(document_id, node, degraded);
                        if !synthesized.trim().is_empty() {
                            alt_text_covered_count += 1;
                            synthesized_alt_text_count += 1;
                        }
                        (synthesized, "r38_synthesized".to_string())
                    }
                };
                let dur = estimate_duration_ms(&alt_text, speech_rate_wpm);
                let start_ms = cursor_ms;
                let end_ms = start_ms + dur;
                let alt_esc = escape_xml(&alt_text);
                ssml.push_str(&format!(
                    "<mark name=\"{nid_esc}_start\"/><desc xml:id=\"{nid_esc}\" source=\"{source}\">{alt_esc}</desc><break time=\"{NODE_PAUSE_MS}ms\"/><mark name=\"{nid_esc}_end\"/>"
                ));
                reading_nodes.push(ReadingNode {
                    node_id: nid.to_string(),
                    kind: node.kind,
                    spoken_text: alt_text,
                    alt_text_source: Some(source),
                    start_ms,
                    end_ms,
                });
                cursor_ms = end_ms + NODE_PAUSE_MS;
            }
            DocumentNodeKind::Table => {
                let start_ms = cursor_ms;
                ssml.push_str(&format!("<mark name=\"{nid_esc}_start\"/>"));
                let mut spoken_parts = Vec::new();
                if let Some(table) = &node.table {
                    let caption = table
                        .caption
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let intro = match caption {
                        Some(cap) => format!("Table {cap}, {} rows.", table.rows.len()),
                        None => format!(
                            "Table {}, {} rows.",
                            table.table_id.trim(),
                            table.rows.len()
                        ),
                    };
                    let intro_dur = estimate_duration_ms(&intro, speech_rate_wpm);
                    ssml.push_str(&format!(
                        "<p role=\"table-intro\">{}</p><break time=\"{TABLE_ROW_PAUSE_MS}ms\"/>",
                        escape_xml(&intro)
                    ));
                    cursor_ms += intro_dur + TABLE_ROW_PAUSE_MS;
                    spoken_parts.push(intro);

                    for (row_idx, row) in table.rows.iter().enumerate() {
                        let row_text = format_table_row(&table.headers, row, row_idx);
                        let row_dur = estimate_duration_ms(&row_text, speech_rate_wpm);
                        let row_start = cursor_ms;
                        let row_end = row_start + row_dur;
                        ssml.push_str(&format!(
                            "<s data-table=\"{}\" data-row=\"{}\">{}</s><break time=\"{TABLE_ROW_PAUSE_MS}ms\"/>",
                            escape_xml(table.table_id.trim()),
                            row_idx + 1,
                            escape_xml(&row_text)
                        ));
                        table_row_narrations.push(TableRowNarration {
                            table_id: table.table_id.trim().to_string(),
                            row_index: row_idx,
                            narration_text: row_text.clone(),
                            start_ms: row_start,
                            end_ms: row_end,
                        });
                        spoken_parts.push(row_text);
                        cursor_ms = row_end + TABLE_ROW_PAUSE_MS;
                    }
                }
                let end_ms = cursor_ms.max(start_ms + MIN_SEGMENT_DURATION_MS);
                ssml.push_str(&format!(
                    "<break time=\"{NODE_PAUSE_MS}ms\"/><mark name=\"{nid_esc}_end\"/>"
                ));
                reading_nodes.push(ReadingNode {
                    node_id: nid.to_string(),
                    kind: node.kind,
                    spoken_text: spoken_parts.join(" "),
                    alt_text_source: None,
                    start_ms,
                    end_ms,
                });
                cursor_ms = end_ms + NODE_PAUSE_MS;
            }
        }
    }

    ssml.push_str("</prosody></speak>");
    let ssml_blake3 = blake3_hex(ssml.as_bytes());
    let alt_text_coverage_pct = if figure_count == 0 {
        100.0
    } else {
        ((alt_text_covered_count as f64 / figure_count as f64) * 10_000.0).round() / 100.0
    };
    let wcag_ada_compliant = alt_text_coverage_pct >= 100.0 && !reading_nodes.is_empty();

    NarrationArtifact {
        ssml_tree: ssml,
        ssml_blake3,
        reading_nodes,
        table_row_narrations,
        total_duration_ms: cursor_ms,
        figure_count,
        alt_text_covered_count,
        alt_text_coverage_pct,
        wcag_ada_compliant,
        synthesized_alt_text_count,
    }
}

fn append_audit_transition(
    existing: &[AuditTransition],
    from_status: &str,
    to_status: &str,
    reason: &str,
) -> (Vec<AuditTransition>, String) {
    let mut transitions = existing.to_vec();
    let sequence = (transitions.len() as u32) + 1;
    let timestamp_ms = now_ms();
    let prev_checksum = transitions
        .last()
        .map(|t| t.audit_checksum.clone())
        .unwrap_or_default();
    let audit_checksum = blake3_hex(
        format!("{prev_checksum}|{sequence}|{from_status}|{to_status}|{reason}|{timestamp_ms}")
            .as_bytes(),
    );
    transitions.push(AuditTransition {
        sequence,
        from_status: from_status.to_string(),
        to_status: to_status.to_string(),
        reason: reason.to_string(),
        timestamp_ms,
        prev_checksum,
        audit_checksum: audit_checksum.clone(),
    });
    (transitions, audit_checksum)
}

fn count_wal_lines(path: &Path) -> usize {
    let Ok(file) = OpenOptions::new().read(true).open(path) else {
        return 0;
    };
    BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter(|line| !line.trim().is_empty())
        .count()
}

pub struct AccessibilityNarratorService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    ledger_count: RwLock<usize>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl AccessibilityNarratorService {
    pub fn new(
        wal_root: impl AsRef<Path>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let root = wal_root.as_ref();
        let repo_path = root.join(format!("{ENTITY_TABLE}.wal"));
        let ledger_path = root.join(format!("{ENTITY_TABLE}_usage.wal"));
        let repo = Arc::new(WalEntityRepository::open(&repo_path)?);
        let ledger = Arc::new(WalUsageLedger::open(&ledger_path, DEFAULT_LEDGER_QUOTA)?);
        let initial_count = count_wal_lines(&ledger_path);
        Ok(Self {
            repo,
            ledger,
            ledger_count: RwLock::new(initial_count),
            resilience,
            otel,
        })
    }

    pub fn execute(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: &str,
        req: AccessibilityNarratorRequest,
    ) -> Result<(AccessibilityNarratorResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "wcag_alt_text_synthesis".into(),
                "table_row_narration_compaction".into(),
                "r02_ssml_sync_tree_emit".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "nar-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let artifact = build_narration_artifact(
            &req.document_id,
            &req.target_locale,
            req.speech_rate_wpm,
            &req.nodes,
            degraded,
        );
        let status = if degraded {
            "degraded_basic_ssml".to_string()
        } else if artifact.wcag_ada_compliant {
            "narration_ready_wcag_compliant".to_string()
        } else {
            "alt_text_review_required".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("REQUESTED", "ALT_TEXT_VERIFIED", &req.target_locale);
        chain.push("ALT_TEXT_VERIFIED", &status, &artifact.ssml_blake3[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = AccessibilityNarratorResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            target_locale: req.target_locale,
            speech_rate_wpm: req.speech_rate_wpm,
            ssml_tree: artifact.ssml_tree,
            ssml_blake3: artifact.ssml_blake3,
            reading_nodes: artifact.reading_nodes,
            table_row_narrations: artifact.table_row_narrations,
            total_duration_ms: artifact.total_duration_ms,
            figure_count: artifact.figure_count,
            alt_text_covered_count: artifact.alt_text_covered_count,
            alt_text_coverage_pct: artifact.alt_text_coverage_pct,
            wcag_ada_compliant: artifact.wcag_ada_compliant,
            synthesized_alt_text_count: artifact.synthesized_alt_text_count,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
            audit_transitions: chain.transitions().to_vec(),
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
            if let Ok(mut count) = self.ledger_count.write() {
                *count += 1;
            }
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "prepare_accessibility_narration".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: AccessibilityNarratorResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<AccessibilityNarratorResponse, KernelError> {
        let record = self.repo.get_for_tenant(tenant_id, id).ok_or_else(|| {
            KernelError::NotFound(format!("accessibility narrator '{id}' not found"))
        })?;
        let mut out: AccessibilityNarratorResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<AccessibilityNarratorResponse>, KernelError> {
        let records = self.repo.list_for_tenant(tenant_id);
        let mut results = Vec::with_capacity(records.len());
        for rec in records {
            let mut out: AccessibilityNarratorResponse = serde_json::from_str(&rec.payload_json)?;
            out.version = rec.version;
            out.status = rec.status;
            out.audit_checksum = rec.audit_checksum;
            out.updated_at_ms = rec.updated_at_ms;
            results.push(out);
        }
        Ok(results)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: AccessibilityNarratorUpdateRequest,
    ) -> Result<AccessibilityNarratorResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        let prev_status = current.status.clone();

        if let Some(locale) = req.target_locale {
            validate_locale(&locale)?;
            current.target_locale = locale;
        }
        if let Some(wpm) = req.speech_rate_wpm {
            if !(MIN_SPEECH_RATE_WPM..=MAX_SPEECH_RATE_WPM).contains(&wpm) {
                return Err(KernelError::Validation(format!(
                    "speech_rate_wpm {wpm} must be in {MIN_SPEECH_RATE_WPM}..={MAX_SPEECH_RATE_WPM}"
                )));
            }
            current.speech_rate_wpm = wpm;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        if let Some(new_nodes) = req.nodes {
            validate_nodes(&new_nodes)?;
            let artifact = build_narration_artifact(
                &current.document_id,
                &current.target_locale,
                current.speech_rate_wpm,
                &new_nodes,
                degraded,
            );
            current.ssml_tree = artifact.ssml_tree;
            current.ssml_blake3 = artifact.ssml_blake3;
            current.reading_nodes = artifact.reading_nodes;
            current.table_row_narrations = artifact.table_row_narrations;
            current.total_duration_ms = artifact.total_duration_ms;
            current.figure_count = artifact.figure_count;
            current.alt_text_covered_count = artifact.alt_text_covered_count;
            current.alt_text_coverage_pct = artifact.alt_text_coverage_pct;
            current.wcag_ada_compliant = artifact.wcag_ada_compliant;
            current.synthesized_alt_text_count = artifact.synthesized_alt_text_count;
        } else {
            let rebuilt_nodes: Vec<DocumentNodeInput> = current
                .reading_nodes
                .iter()
                .map(|rn| DocumentNodeInput {
                    node_id: rn.node_id.clone(),
                    kind: if rn.kind == DocumentNodeKind::Table {
                        DocumentNodeKind::Paragraph
                    } else {
                        rn.kind
                    },
                    text: rn.spoken_text.clone(),
                    alt_text: if rn.kind == DocumentNodeKind::Figure {
                        Some(rn.spoken_text.clone())
                    } else {
                        None
                    },
                    heading_level: None,
                    table: None,
                })
                .collect();
            let artifact = build_narration_artifact(
                &current.document_id,
                &current.target_locale,
                current.speech_rate_wpm,
                &rebuilt_nodes,
                degraded,
            );
            current.ssml_tree = artifact.ssml_tree;
            current.ssml_blake3 = artifact.ssml_blake3;
        }

        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_basic_ssml".to_string()
        } else if current.wcag_ada_compliant {
            "narration_ready_wcag_compliant".to_string()
        } else {
            "alt_text_review_required".to_string()
        };
        current.actor_id = actor_id.to_string();

        let (transitions, checksum) = append_audit_transition(
            &current.audit_transitions,
            &prev_status,
            &current.status,
            &format!("updated_by:{actor_id}:{}", &current.ssml_blake3[..12]),
        );
        current.audit_transitions = transitions;
        current.audit_checksum = checksum;
        current.latency_ms = start.elapsed().as_millis() as u64;
        current.updated_at_ms = ts;

        let payload_json = serde_json::to_string(&current)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            current.status.clone(),
            payload_json,
            current.audit_checksum.clone(),
        )?;
        current.version = updated.version;
        current.updated_at_ms = updated.updated_at_ms;
        Ok(current)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<AccessibilityNarratorResponse, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let mut current = self.get(tenant_id, id)?;
        let prev_status = current.status.clone();
        let (transitions, checksum) = append_audit_transition(
            &current.audit_transitions,
            &prev_status,
            "deleted",
            &format!("deleted_by:{actor_id}"),
        );
        current.audit_transitions = transitions;
        current.audit_checksum = checksum;
        current.actor_id = actor_id.to_string();
        current.status = "deleted".to_string();
        current.updated_at_ms = ts;

        let deleted = self.repo.soft_delete(tenant_id, id)?;
        current.version = deleted.version;
        current.updated_at_ms = deleted.updated_at_ms;
        Ok(current)
    }

    pub fn stream_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let resp = self.get(tenant_id, id)?;
        let data = serde_json::to_value(&resp)?;
        let ev = CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            data,
        );
        Ok(vec![ev])
    }

    #[must_use]
    pub fn audit_chain_valid(&self, tenant_id: &str) -> bool {
        let records = self.repo.list_for_tenant(tenant_id);
        for rec in records {
            let Ok(resp) = serde_json::from_str::<AccessibilityNarratorResponse>(&rec.payload_json)
            else {
                return false;
            };
            if !verify_audit_chain(&resp.audit_transitions) {
                return false;
            }
        }
        true
    }

    #[must_use]
    pub fn usage_ledger_len(&self) -> usize {
        self.ledger_count.read().map(|g| *g).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service_at(
        path: &Path,
        rate_capacity: f64,
        refill_per_sec: f64,
    ) -> (
        AccessibilityNarratorService,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let resilience = Arc::new(TenantResilienceController::new(
            rate_capacity,
            refill_per_sec,
        ));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            AccessibilityNarratorService::new(path, Arc::clone(&resilience), Arc::clone(&otel))
                .unwrap();
        (svc, resilience, otel)
    }

    fn make_service() -> (
        tempfile::TempDir,
        AccessibilityNarratorService,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = tempdir().unwrap();
        let (svc, resilience, otel) = make_service_at(dir.path(), 100.0, 50.0);
        (dir, svc, resilience, otel)
    }

    fn sample_req() -> AccessibilityNarratorRequest {
        AccessibilityNarratorRequest {
            id: None,
            document_id: "annual-report-2026.pdf".into(),
            target_locale: "hi-IN".into(),
            speech_rate_wpm: 150,
            nodes: vec![
                DocumentNodeInput {
                    node_id: "h1".into(),
                    kind: DocumentNodeKind::Heading,
                    text: "Quarterly Revenue Summary".into(),
                    alt_text: None,
                    heading_level: Some(1),
                    table: None,
                },
                DocumentNodeInput {
                    node_id: "fig1".into(),
                    kind: DocumentNodeKind::Figure,
                    text: "Bar chart showing revenue growth".into(),
                    alt_text: None,
                    heading_level: None,
                    table: None,
                },
                DocumentNodeInput {
                    node_id: "tbl1".into(),
                    kind: DocumentNodeKind::Table,
                    text: String::new(),
                    alt_text: None,
                    heading_level: None,
                    table: Some(TableInput {
                        table_id: "rev-table".into(),
                        caption: Some("Regional Sales".into()),
                        headers: vec!["Region".into(), "Revenue".into()],
                        rows: vec![
                            vec!["North".into(), "$12M".into()],
                            vec!["South".into(), "$18M".into()],
                        ],
                    }),
                },
            ],
            dag: None,
            correlation_id: Some("corr-f71".into()),
        }
    }

    #[test]
    fn happy_path_ssml_alt_text_synthesis_and_concise_table_rows() {
        let (_dir, svc, _, _) = make_service();
        let (resp, replay) = svc
            .execute("tenant-a", "actor-1", "idem-happy", sample_req())
            .unwrap();
        assert!(!replay);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.target_locale, "hi-IN");
        assert!(resp.wcag_ada_compliant);
        assert_eq!(resp.figure_count, 1);
        assert_eq!(resp.alt_text_covered_count, 1);
        assert_eq!(resp.synthesized_alt_text_count, 1);
        assert!((resp.alt_text_coverage_pct - 100.0).abs() < f64::EPSILON);
        assert_eq!(resp.status, "narration_ready_wcag_compliant");
        assert!(resp.ssml_tree.contains("xml:lang=\"hi-IN\""));
        assert!(resp.ssml_tree.contains("<mark name=\"h1_start\"/>"));
        assert!(
            resp.ssml_tree
                .contains("R38 visual description for figure fig1")
        );
        assert_eq!(resp.table_row_narrations.len(), 2);
        assert_eq!(
            resp.table_row_narrations[0].narration_text,
            "Row 1: Region is North, Revenue is $12M."
        );
        assert_eq!(
            resp.table_row_narrations[1].narration_text,
            "Row 2: Region is South, Revenue is $18M."
        );
        assert!(resp.reading_nodes[0].end_ms > resp.reading_nodes[0].start_ms);
        assert!(resp.table_row_narrations[1].start_ms > resp.table_row_narrations[0].end_ms);
        assert_eq!(resp.ssml_blake3, blake3_hex(resp.ssml_tree.as_bytes()));
        assert!(svc.audit_chain_valid("tenant-a"));
        assert_eq!(svc.usage_ledger_len(), 1);

        let events = svc.stream_events("tenant-a", &resp.id).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, EVENT_TYPE);
        assert_eq!(events[0].source, ROUTE_SHORT);
    }

    #[test]
    fn idempotency_replay_and_payload_mismatch_conflict() {
        let (_dir, svc, _, _) = make_service();
        let (r1, rep1) = svc
            .execute("t1", "actor-1", "idem-dup", sample_req())
            .unwrap();
        let (r2, rep2) = svc
            .execute("t1", "actor-1", "idem-dup", sample_req())
            .unwrap();
        assert!(!rep1);
        assert!(rep2);
        assert_eq!(r1.id, r2.id);
        assert_eq!(svc.usage_ledger_len(), 1);

        let mut modified = sample_req();
        modified.target_locale = "fr-FR".into();
        let err = svc
            .execute("t1", "actor-1", "idem-dup", modified)
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn optimistic_locking_version_conflict_on_update() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc
            .execute("tenant-a", "actor-1", "idem-upd", sample_req())
            .unwrap();
        let updated = svc
            .update(
                "tenant-a",
                "actor-2",
                &created.id,
                AccessibilityNarratorUpdateRequest {
                    expected_version: 1,
                    target_locale: Some("de-DE".into()),
                    speech_rate_wpm: Some(180),
                    nodes: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.target_locale, "de-DE");
        assert_eq!(updated.speech_rate_wpm, 180);
        assert!(updated.ssml_tree.contains("xml:lang=\"de-DE\""));
        assert!(svc.audit_chain_valid("tenant-a"));

        let err = svc
            .update(
                "tenant-a",
                "actor-2",
                &created.id,
                AccessibilityNarratorUpdateRequest {
                    expected_version: 1,
                    target_locale: Some("es-ES".into()),
                    speech_rate_wpm: None,
                    nodes: None,
                },
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
        assert!(matches!(err, KernelError::VersionConflict { .. }));
    }

    #[test]
    fn soft_delete_is_non_resurrecting_and_returns_not_found() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc
            .execute("t-del", "actor-1", "idem-del", sample_req())
            .unwrap();
        let deleted = svc.delete("t-del", "actor-1", &created.id).unwrap();
        assert_eq!(deleted.status, "deleted");
        assert_eq!(deleted.version, 2);

        let get_err = svc.get("t-del", &created.id).unwrap_err();
        assert_eq!(get_err.status_code(), 404);
        assert!(matches!(get_err, KernelError::NotFound(_)));

        let replay_err = svc
            .execute("t-del", "actor-1", "idem-del", sample_req())
            .unwrap_err();
        assert_eq!(replay_err.status_code(), 404);
        assert_eq!(svc.usage_ledger_len(), 1);
    }

    #[test]
    fn cross_tenant_isolation_blocks_get_list_update_delete_and_stream() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc
            .execute("tenant-alpha", "actor-a", "idem-iso", sample_req())
            .unwrap();

        assert!(matches!(
            svc.get("tenant-beta", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("tenant-beta").unwrap().is_empty());
        assert!(matches!(
            svc.update(
                "tenant-beta",
                "actor-b",
                &created.id,
                AccessibilityNarratorUpdateRequest {
                    expected_version: 1,
                    target_locale: Some("ja-JP".into()),
                    speech_rate_wpm: None,
                    nodes: None,
                },
            ),
            Err(KernelError::NotFound(_))
        ));
        assert!(matches!(
            svc.delete("tenant-beta", "actor-b", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(matches!(
            svc.stream_events("tenant-beta", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(svc.list("tenant-alpha").unwrap().len(), 1);
    }

    #[test]
    fn kahn_dag_cycle_rejection_returns_400() {
        let (_dir, svc, _, _) = make_service();
        let mut req = sample_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "alt_text".into(),
                    stage: "r38".into(),
                },
                DagNode {
                    id: "ssml_emit".into(),
                    stage: "r02".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "alt_text".into(),
                    to: "ssml_emit".into(),
                },
                DagEdge {
                    from: "ssml_emit".into(),
                    to: "alt_text".into(),
                },
            ],
        });
        let err = svc.execute("t1", "actor-1", "idem-cyc", req).unwrap_err();
        assert_eq!(err.status_code(), 400);
        assert!(matches!(err, KernelError::Validation(_)));
    }

    #[test]
    fn rate_limit_circuit_breaker_and_degraded_mode() {
        let dir = tempdir().unwrap();
        let (svc, resilience, _) = make_service_at(dir.path(), 2.0, 0.0);

        resilience.set_tenant_degraded("t-deg", true);
        let (deg_resp, _) = svc
            .execute("t-deg", "actor-1", "idem-deg-1", sample_req())
            .unwrap();
        assert!(deg_resp.degraded_mode);
        assert_eq!(deg_resp.status, "degraded_basic_ssml");
        assert!(deg_resp.wcag_ada_compliant);
        assert!(deg_resp.ssml_tree.contains("basic fallback"));

        let now = now_ms();
        for _ in 0..5 {
            resilience.record_pool_failure("t-cb", now);
        }
        let (cb_resp, _) = svc
            .execute("t-cb", "actor-1", "idem-cb-1", sample_req())
            .unwrap();
        assert!(cb_resp.degraded_mode);
        assert_eq!(cb_resp.status, "degraded_basic_ssml");

        // Second request for t-deg consumes remaining token; third hits 429.
        let mut req2 = sample_req();
        req2.document_id = "second-doc.pdf".into();
        let _ = svc.execute("t-deg", "actor-1", "idem-deg-2", req2).unwrap();
        let mut req3 = sample_req();
        req3.document_id = "third-doc.pdf".into();
        let rate_err = svc
            .execute("t-deg", "actor-1", "idem-deg-3", req3)
            .unwrap_err();
        assert_eq!(rate_err.status_code(), 429);
        assert!(matches!(rate_err, KernelError::RateLimited(_)));
    }

    #[test]
    fn wal_persistence_reloads_across_service_restart() {
        let dir = tempdir().unwrap();
        let created_id = {
            let (svc, _, _) = make_service_at(dir.path(), 100.0, 50.0);
            let (resp, _) = svc
                .execute("t-persist", "actor-1", "idem-wal", sample_req())
                .unwrap();
            assert_eq!(svc.usage_ledger_len(), 1);
            resp.id
        };

        let (reloaded, _, _) = make_service_at(dir.path(), 100.0, 50.0);
        let fetched = reloaded.get("t-persist", &created_id).unwrap();
        assert_eq!(fetched.id, created_id);
        assert_eq!(fetched.target_locale, "hi-IN");
        assert!(fetched.wcag_ada_compliant);
        assert!(reloaded.audit_chain_valid("t-persist"));
        assert_eq!(reloaded.usage_ledger_len(), 1);
    }

    #[test]
    fn rejects_invalid_inputs_and_preserves_provided_alt_text() {
        let (_dir, svc, _, _) = make_service();
        let mut bad_locale = sample_req();
        bad_locale.target_locale = "x".into();
        assert!(matches!(
            svc.execute("t1", "a", "i1", bad_locale),
            Err(KernelError::Validation(_))
        ));

        let mut bad_doc = sample_req();
        bad_doc.document_id = "../secret.pdf".into();
        assert!(matches!(
            svc.execute("t1", "a", "i2", bad_doc),
            Err(KernelError::Validation(_))
        ));

        let mut missing_table = sample_req();
        missing_table.nodes[2].table = None;
        assert!(matches!(
            svc.execute("t1", "a", "i3", missing_table),
            Err(KernelError::Validation(_))
        ));

        let mut with_alt = sample_req();
        with_alt.nodes[1].alt_text = Some("Annual revenue bar chart rising 24 percent".into());
        let (resp, _) = svc.execute("t1", "a", "i4", with_alt).unwrap();
        assert_eq!(resp.synthesized_alt_text_count, 0);
        assert_eq!(resp.alt_text_covered_count, 1);
        assert_eq!(
            resp.reading_nodes[1].alt_text_source.as_deref(),
            Some("provided")
        );
    }
}

//! Feature `R34-F60`: Native Office, Email, HTML & Archive Unpacker (`ocr/office-archive-unpacker`).
//!
//! Caller-supplied text metadata only. The separate native_unpack.py entry
//! point parses actual bytes with measured caps; this service cannot attest that work.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F60";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/office-archive-unpacker";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/native-office-email-html-archive-unpacker";
pub const EVENT_TYPE: &str = "com.signet.r34.native_office_email_html_archive_unpacker.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_office_unpacks_f60";
pub const NATIVE_DOCX_SLA_MS: u64 = 150;
pub const MAX_ARCHIVE_DEPTH: u8 = 4;
pub const MAX_COMPRESSION_RATIO: f64 = 50.0;
pub const MAX_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
pub const ALLOWED_FORMATS: &[&str] = &[
    "docx", "pptx", "xlsx", "eml", "msg", "html", "zip", "tar", "odt", "rtf",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedAsset {
    pub asset_name: String,
    pub mime_type: String,
    #[serde(default)]
    pub alt_text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficeArchiveUnpackRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub filename: String,
    pub source_format: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    #[serde(default)]
    pub archive_nesting_depth: u8,
    #[serde(default)]
    pub contains_macros: bool,
    #[serde(default = "default_true")]
    pub strip_macros: bool,
    #[serde(default)]
    pub raw_sections: Vec<String>,
    #[serde(default)]
    pub embedded_assets: Vec<EmbeddedAsset>,
    #[serde(default)]
    pub parse_duration_ms: u64,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficeArchiveUnpackUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub raw_sections: Option<Vec<String>>,
    #[serde(default)]
    pub parse_duration_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficeArchiveUnpackResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub filename: String,
    pub source_format: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub compression_ratio: f64,
    pub archive_nesting_depth: u8,
    pub macros_detected: bool,
    pub macros_stripped: bool,
    pub zip_bomb_safe: bool,
    pub unified_markdown: String,
    pub markdown_blake3: String,
    pub embedded_alt_text_count: usize,
    pub parse_duration_ms: u64,
    pub docx_sla_met: bool,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

fn sanitize_filename(name: &str) -> Result<(), KernelError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.starts_with('/')
        || trimmed.contains(':')
        || trimmed.contains('/')
        || trimmed.len() > 512
        || trimmed.chars().any(char::is_control)
        || trimmed.contains('\\')
    {
        return Err(KernelError::Validation(
            "filename must be a non-empty safe relative name without path traversal".into(),
        ));
    }
    Ok(())
}

fn validate_sections(sections: &[String], assets: &[EmbeddedAsset]) -> Result<(), KernelError> {
    if sections.len() > 512
        || assets.len() > 512
        || sections.iter().map(String::len).sum::<usize>() > 2 * 1024 * 1024
    {
        return Err(KernelError::Validation(
            "section or asset limits exceeded".into(),
        ));
    }
    for a in assets {
        sanitize_filename(&a.asset_name)?;
        if a.alt_text.as_ref().is_some_and(|t| t.len() > 1024) || a.mime_type.len() > 128 {
            return Err(KernelError::Validation(
                "asset metadata limit exceeded".into(),
            ));
        }
    }
    Ok(())
}

pub fn validate_request(req: &OfficeArchiveUnpackRequest) -> Result<f64, KernelError> {
    sanitize_filename(&req.filename)?;
    validate_sections(&req.raw_sections, &req.embedded_assets)?;
    let fmt = req.source_format.to_ascii_lowercase();
    if !ALLOWED_FORMATS.contains(&fmt.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported source_format: {}",
            req.source_format
        )));
    }
    if req.compressed_bytes == 0 || req.uncompressed_bytes == 0 {
        return Err(KernelError::Validation(
            "compressed_bytes and uncompressed_bytes must be > 0".into(),
        ));
    }
    if req.uncompressed_bytes > MAX_UNCOMPRESSED_BYTES {
        return Err(KernelError::Validation(
            "uncompressed_bytes exceeds sandbox size limit (zip-bomb protection)".into(),
        ));
    }
    if req.archive_nesting_depth > MAX_ARCHIVE_DEPTH {
        return Err(KernelError::Validation(
            "archive_nesting_depth exceeds maximum sandbox depth of 4".into(),
        ));
    }
    let ratio = (req.uncompressed_bytes as f64) / (req.compressed_bytes as f64);
    if ratio > MAX_COMPRESSION_RATIO {
        return Err(KernelError::Validation(format!(
            "compression ratio {ratio:.2} exceeds zip-bomb threshold of {MAX_COMPRESSION_RATIO}"
        )));
    }
    if req.contains_macros && !req.strip_macros {
        return Err(KernelError::Validation(
            "strip_macros must be true when document contains executable macros".into(),
        ));
    }
    Ok((ratio * 100.0).round() / 100.0)
}

fn literal_block(text: &str) -> String {
    text.replace('\r', "\n")
        .split('\n')
        .map(|line| {
            let clean: String = line
                .chars()
                .map(|c| {
                    if c.is_control() && c != '\t' {
                        '\u{fffd}'
                    } else {
                        c
                    }
                })
                .collect();
            format!("    {clean}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn build_unified_markdown(
    filename: &str,
    sections: &[String],
    assets: &[EmbeddedAsset],
) -> (String, usize) {
    let mut md = format!("# Metadata document\n\n{}\n\n", literal_block(filename));
    for (idx, sec) in sections.iter().enumerate() {
        if !sec.trim().is_empty() {
            md.push_str(&format!(
                "## Section {}\n\n{}\n\n",
                idx + 1,
                literal_block(sec)
            ));
        }
    }
    let mut alt_count = 0;
    for asset in assets {
        let alt = asset
            .alt_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if alt.is_some() {
            alt_count += 1;
        }
        let line = format!(
            "Asset (not exported): {} ; supplied alt: {}",
            asset.asset_name,
            alt.unwrap_or("not provided")
        );
        md.push_str(&format!("{}\n\n", literal_block(&line)));
    }
    (md.trim_end().to_string(), alt_count)
}

fn project_metadata(out: &mut OfficeArchiveUnpackResponse, status: &str) {
    // Historical Markdown may contain active markup; do not expose it as safe Markdown.
    if !status.starts_with("metadata_") {
        out.unified_markdown = if out.unified_markdown.len() > 2 * 1024 * 1024 {
            "Historical content exceeds safe projection limit".into()
        } else {
            literal_block(&out.unified_markdown)
        };
        out.markdown_blake3 = blake3_hex(out.unified_markdown.as_bytes());
        out.embedded_alt_text_count = 0;
    }
    out.macros_stripped = false;
    out.zip_bomb_safe = false;
    out.parse_duration_ms = 0;
    out.docx_sla_met = false;
    out.status = if out.degraded_mode {
        "metadata_degraded"
    } else {
        "metadata_only"
    }
    .into();
}

pub struct OfficeArchiveUnpackerService {
    repo: Arc<WalEntityRepository>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl OfficeArchiveUnpackerService {
    pub fn new(
        repo: Arc<WalEntityRepository>,
        _ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Self {
        Self {
            repo,
            resilience,
            otel,
        }
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: OfficeArchiveUnpackRequest,
    ) -> Result<(OfficeArchiveUnpackResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let compression_ratio = validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "caller_metadata_only".into(),
                "literal_markdown_no_asset_export".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let key = req
            .id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&request_digest);
        let id = format!(
            "f60-{}",
            blake3_hex(&serde_json::to_vec(&(tenant_id, key, idempotency_key))?)
        );

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = if degraded {
            "metadata_degraded".to_string()
        } else {
            "metadata_only".to_string()
        };

        let (unified_markdown, embedded_alt_text_count) =
            build_unified_markdown(&req.filename, &req.raw_sections, &req.embedded_assets);
        if unified_markdown.len() > 2 * 1024 * 1024 {
            return Err(KernelError::Validation(
                "rendered Markdown exceeds output limit".into(),
            ));
        }
        let markdown_blake3 = blake3_hex(unified_markdown.as_bytes());
        let fmt_lower = req.source_format.to_ascii_lowercase();
        let docx_sla_met = false;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("METADATA_VALIDATED", &status, &fmt_lower);
        chain.push(&status, "MARKDOWN_EMITTED", &markdown_blake3[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = OfficeArchiveUnpackResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            filename: req.filename,
            source_format: fmt_lower,
            compressed_bytes: req.compressed_bytes,
            uncompressed_bytes: req.uncompressed_bytes,
            compression_ratio,
            archive_nesting_depth: req.archive_nesting_depth,
            macros_detected: req.contains_macros,
            macros_stripped: false,
            zip_bomb_safe: false,
            unified_markdown,
            markdown_blake3,
            embedded_alt_text_count,
            parse_duration_ms: 0,
            docx_sla_met,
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

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "metadata_markdown".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: OfficeArchiveUnpackResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        project_metadata(&mut out, &record.status);
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<OfficeArchiveUnpackResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("unpack record {id} not found")))?;
        let mut out: OfficeArchiveUnpackResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        project_metadata(&mut out, &record.status);
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<OfficeArchiveUnpackResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: OfficeArchiveUnpackResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                project_metadata(&mut out, &rec.status);
                out.audit_checksum = rec.audit_checksum;
                out.updated_at_ms = rec.updated_at_ms;
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: OfficeArchiveUnpackUpdateRequest,
    ) -> Result<OfficeArchiveUnpackResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(secs) = req.raw_sections {
            validate_sections(&secs, &[])?;
            current.embedded_alt_text_count = 0;
            let (md, _) = build_unified_markdown(&current.filename, &secs, &[]);
            if md.len() > 2 * 1024 * 1024 {
                return Err(KernelError::Validation(
                    "rendered Markdown exceeds output limit".into(),
                ));
            }
            current.markdown_blake3 = blake3_hex(md.as_bytes());
            current.unified_markdown = md;
        }
        current.parse_duration_ms = 0;
        current.docx_sla_met = false;

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "metadata_degraded".to_string()
        } else {
            "metadata_only".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "markdown_refreshed");
        current.audit_checksum = chain.head().to_string();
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
        Ok(current)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<bool, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        self.repo.soft_delete(tenant_id, id)?;
        Ok(true)
    }

    #[must_use]
    pub fn build_cloudevent(&self, resp: &OfficeArchiveUnpackResponse) -> CloudEventEnvelope {
        CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            serde_json::json!({"metadata_only":true,"format":resp.source_format,"asset_exported":false}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service() -> (
        tempfile::TempDir,
        OfficeArchiveUnpackerService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f60.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = OfficeArchiveUnpackerService::new(
            repo,
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            otel,
        );
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> OfficeArchiveUnpackRequest {
        OfficeArchiveUnpackRequest {
            id: None,
            filename: "q4-board-deck.docx".into(),
            source_format: "docx".into(),
            compressed_bytes: 120_000,
            uncompressed_bytes: 480_000,
            archive_nesting_depth: 1,
            contains_macros: true,
            strip_macros: true,
            raw_sections: vec![
                "Executive Summary: ARR grew 42% YoY.".into(),
                "Pipeline Coverage: 3.4x Q4 quota.".into(),
            ],
            embedded_assets: vec![EmbeddedAsset {
                asset_name: "arr-chart.png".into(),
                mime_type: "image/png".into(),
                alt_text: Some("Bar chart showing 42% ARR growth".into()),
            }],
            parse_duration_ms: 82,
            dag: None,
            correlation_id: Some("corr-f60".into()),
        }
    }

    #[test]
    fn caller_metadata_does_not_certify_native_unpacking() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert!(!resp.docx_sla_met);
        assert!(!resp.macros_stripped);
        assert!(!resp.zip_bomb_safe);
        assert_eq!(resp.embedded_alt_text_count, 1);
        assert!(resp.unified_markdown.contains("    q4-board-deck.docx"));
        assert!(
            resp.unified_markdown
                .contains("Bar chart showing 42% ARR growth")
        );
        assert_eq!(resp.markdown_blake3.len(), 64);
        assert_eq!(ledger.tenant_total_units("t1"), 0);
    }

    #[test]
    fn rejects_zip_bomb_ratio_excess_depth_path_traversal_and_unstripped_macros() {
        let (_dir, svc, _, _) = make_service();

        let mut zip_bomb = valid_req();
        zip_bomb.compressed_bytes = 1_000;
        zip_bomb.uncompressed_bytes = 200_000; // 200x > 50x
        assert!(matches!(
            svc.create("t1", "i-zb", zip_bomb),
            Err(KernelError::Validation(_))
        ));

        let mut deep = valid_req();
        deep.archive_nesting_depth = 5;
        assert!(matches!(
            svc.create("t1", "i-deep", deep),
            Err(KernelError::Validation(_))
        ));

        let mut trav = valid_req();
        trav.filename = "../../etc/passwd".into();
        assert!(matches!(
            svc.create("t1", "i-trav", trav),
            Err(KernelError::Validation(_))
        ));

        let mut macro_unsafe = valid_req();
        macro_unsafe.contains_macros = true;
        macro_unsafe.strip_macros = false;
        assert!(matches!(
            svc.create("t1", "i-mac", macro_unsafe),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (a, r1) = svc.create("t1", "idem-x", valid_req()).unwrap();
        let (b, r2) = svc.create("t1", "idem-x", valid_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(a.id, b.id);
        assert_eq!(ledger.tenant_total_units("t1"), 0);

        let mut mod_req = valid_req();
        mod_req.parse_duration_ms = 99;
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (t1_rec, _) = svc.create("t1", "i-t1", valid_req()).unwrap();
        let (t2_rec, _) = svc.create("t2", "i-t2", valid_req()).unwrap();
        assert_ne!(t1_rec.id, t2_rec.id);
        assert!(matches!(
            svc.get("t2", &t1_rec.id),
            Err(KernelError::NotFound(_))
        ));

        let upd = svc
            .update(
                "t1",
                &t1_rec.id,
                OfficeArchiveUnpackUpdateRequest {
                    expected_version: 1,
                    raw_sections: Some(vec!["Updated Section".into()]),
                    parse_duration_ms: Some(110),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert_eq!(upd.embedded_alt_text_count, 0);

        let stale = svc.update(
            "t1",
            &t1_rec.id,
            OfficeArchiveUnpackUpdateRequest {
                expected_version: 1,
                raw_sections: None,
                parse_duration_ms: Some(120),
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn degraded_mode_falls_back_to_plain_text() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "metadata_degraded");
    }

    #[test]
    fn untrusted_markdown_is_literal_and_empty_alt_not_fabricated() {
        let (md, n) = build_unified_markdown(
            "x.docx",
            &["<script>\n![inject](https://example.invalid)\n```".into()],
            &[EmbeddedAsset {
                asset_name: "x.png".into(),
                mime_type: "image/png".into(),
                alt_text: None,
            }],
        );
        assert_eq!(n, 0);
        assert!(md.contains("    <script>"));
        assert!(md.contains("    ![inject]"));
        assert!(!md.contains("embedded://"));
        assert!(!md.contains("R38 auto-generated"));
        let mut req = valid_req();
        req.embedded_assets[0].asset_name = "../secret.png".into();
        assert!(validate_request(&req).is_err());
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "sandbox".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "unpack".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "a".into(),
                    to: "b".into(),
                },
                DagEdge {
                    from: "b".into(),
                    to: "a".into(),
                },
            ],
        });
        assert!(matches!(
            svc.create("t1", "i-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn soft_delete_and_cloudevent() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", valid_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 0);
    }
}

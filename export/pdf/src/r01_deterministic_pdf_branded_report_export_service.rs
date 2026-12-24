//! Deterministic PDF/A-2b manifest serialization, HTML sanitization, and WAL CRUD service for `R34-F24`.

use crate::r01_deterministic_pdf_branded_report_export_schema::{
    DETERMINISTIC_CREATED_AT, EVENT_TYPE, ExportPdfRequest, ExportPdfResponse,
    ExportPdfUpdateRequest, FEATURE_ID, PDF_A2B_STANDARD, PDF_RENDER_SLA_P95_MS, PdfA2bManifest,
    ROUTE_SHORT, ReportSection, validate_brand_hex, validate_request, validate_sections,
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

fn strip_script_blocks(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].len() >= 7 && bytes[i..i + 7].eq_ignore_ascii_case(b"<script") {
            let mut j = i + 7;
            let mut found_close = false;
            while j + 9 <= bytes.len() {
                if bytes[j..j + 9].eq_ignore_ascii_case(b"</script>") {
                    i = j + 9;
                    found_close = true;
                    break;
                }
                j += 1;
            }
            if !found_close {
                while i < bytes.len() && bytes[i] != b'>' {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

fn strip_ascii_token_ci(input: &str, token: &[u8]) -> String {
    let bytes = input.as_bytes();
    let tlen = token.len();
    if tlen == 0 || bytes.len() < tlen {
        return input.to_string();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + tlen <= bytes.len() && bytes[i..i + tlen].eq_ignore_ascii_case(token) {
            i += tlen;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Sanitizes report text by stripping script blocks and dangerous URI/event handlers,
/// then HTML-escaping remaining angle brackets, quotes, and ampersands.
#[must_use]
pub fn sanitize_report_html(input: &str) -> String {
    let mut cleaned = strip_script_blocks(input);
    cleaned = strip_ascii_token_ci(&cleaned, b"<script");
    cleaned = strip_ascii_token_ci(&cleaned, b"javascript:");
    cleaned = strip_ascii_token_ci(&cleaned, b"onerror=");
    cleaned = strip_ascii_token_ci(&cleaned, b"onload=");

    let mut escaped = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Renders a deterministic canonical PDF/A-2b HTML + AST manifest with a BLAKE3 checksum.
///
/// Uses fixed creation metadata (`DETERMINISTIC_CREATED_AT`) and uppercase `#RRGGBB`
/// normalization so identical inputs always produce bit-identical output and checksums.
#[must_use]
pub fn render_deterministic_pdf_a2b_manifest(
    title: &str,
    brand_hex: &str,
    sections: &[ReportSection],
) -> PdfA2bManifest {
    let producer = "tera-rrj-export-pdf/0.1.0";
    let canonical_brand = brand_hex.trim().to_ascii_uppercase();
    let safe_title = sanitize_report_html(title.trim());

    let mut safe_sections_html = String::new();
    let mut ast_sections = Vec::with_capacity(sections.len());
    for (idx, section) in sections.iter().enumerate() {
        let safe_heading = sanitize_report_html(section.heading.trim());
        let safe_body = sanitize_report_html(section.body.trim());
        safe_sections_html.push_str(&format!(
            "<section data-index=\"{idx}\"><h2>{safe_heading}</h2><p>{safe_body}</p></section>"
        ));
        ast_sections.push(serde_json::json!({
            "index": idx,
            "heading": safe_heading,
            "body": safe_body,
        }));
    }

    let canonical_html = format!(
        "<!DOCTYPE html><html lang=\"en\" data-standard=\"{PDF_A2B_STANDARD}\" \
         data-producer=\"{producer}\" data-created=\"{DETERMINISTIC_CREATED_AT}\">\
         <head><meta charset=\"utf-8\"><title>{safe_title}</title>\
         <style>:root{{--brand:{canonical_brand};}}</style></head>\
         <body><h1>{safe_title}</h1>{safe_sections_html}</body></html>"
    );

    let ast_json = serde_json::json!({
        "standard": PDF_A2B_STANDARD,
        "producer": producer,
        "created_at_utc": DETERMINISTIC_CREATED_AT,
        "title": safe_title,
        "brand_hex": canonical_brand,
        "section_count": sections.len(),
        "sections": ast_sections,
    })
    .to_string();

    let artifact_checksum = blake3_hex(
        format!("{PDF_A2B_STANDARD}\n{DETERMINISTIC_CREATED_AT}\n{ast_json}\n{canonical_html}")
            .as_bytes(),
    );

    PdfA2bManifest {
        standard: PDF_A2B_STANDARD.to_string(),
        title: safe_title,
        brand_hex: canonical_brand,
        producer: producer.to_string(),
        created_at_utc: DETERMINISTIC_CREATED_AT.to_string(),
        section_count: sections.len(),
        canonical_html,
        ast_json,
        artifact_checksum,
    }
}

pub struct ExportPdfService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl ExportPdfService {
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

    pub fn create_or_replay(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: ExportPdfRequest,
    ) -> Result<(ExportPdfResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "sanitize_html".into(),
                "build_pdf_a2b_ast".into(),
                "checksum_manifest".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f24-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let manifest =
            render_deterministic_pdf_a2b_manifest(&req.title, &req.brand_hex, &req.sections);
        let status = if degraded {
            "degraded_pdf_queued".to_string()
        } else {
            "completed".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "RENDERED", &manifest.artifact_checksum);
        chain.push("RENDERED", &status, "pdf_a2b_manifest_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = ExportPdfResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            template_id: req.template_id.trim().to_string(),
            title: manifest.title.clone(),
            brand_hex: manifest.brand_hex.clone(),
            artifact_checksum: manifest.artifact_checksum.clone(),
            manifest,
            sla_p95_ms: PDF_RENDER_SLA_P95_MS,
            sla_met: latency_ms < PDF_RENDER_SLA_P95_MS,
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
            action: if replayed {
                "create_replay".to_string()
            } else {
                "create".to_string()
            },
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: ExportPdfResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<ExportPdfResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("Export PDF job '{id}' not found")))?;
        Self::to_response(rec)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<ExportPdfResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| Self::to_response(rec).ok())
            .collect()
    }

    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        req: ExportPdfUpdateRequest,
    ) -> Result<ExportPdfResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let existing = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("Export PDF job '{id}' not found")))?;
        let mut resp: ExportPdfResponse = serde_json::from_str(&existing.payload_json)?;

        let next_title = match req.title {
            Some(t) => {
                let trimmed = t.trim().to_string();
                if trimmed.is_empty() || trimmed.len() > 256 {
                    return Err(KernelError::Validation(
                        "title must be non-empty and at most 256 chars".into(),
                    ));
                }
                trimmed
            }
            None => resp.title.clone(),
        };

        let next_brand = match req.brand_hex {
            Some(b) => {
                validate_brand_hex(&b)?;
                b.trim().to_ascii_uppercase()
            }
            None => resp.brand_hex.clone(),
        };

        let next_sections = match req.sections {
            Some(s) => {
                validate_sections(&s)?;
                s
            }
            None => {
                let parsed: serde_json::Value = serde_json::from_str(&resp.manifest.ast_json)?;
                parsed
                    .get("sections")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|item| {
                                Some(ReportSection {
                                    heading: item.get("heading")?.as_str()?.to_string(),
                                    body: item.get("body")?.as_str()?.to_string(),
                                })
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            }
        };

        let manifest =
            render_deterministic_pdf_a2b_manifest(&next_title, &next_brand, &next_sections);
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let next_status = if degraded {
            "degraded_pdf_queued".to_string()
        } else {
            "completed".to_string()
        };

        let latency_ms = start.elapsed().as_millis() as u64;
        resp.title = manifest.title.clone();
        resp.brand_hex = manifest.brand_hex.clone();
        resp.artifact_checksum = manifest.artifact_checksum.clone();
        resp.manifest = manifest;
        resp.sla_met = latency_ms < PDF_RENDER_SLA_P95_MS;
        resp.degraded_mode = degraded;
        resp.latency_ms = latency_ms;
        resp.status = next_status.clone();
        resp.updated_at_ms = ts;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &existing.idempotency_key);
        chain.push(&existing.status, &next_status, "pdf_a2b_manifest_updated");
        resp.audit_checksum = chain.head().to_string();
        let next_payload = serde_json::to_string(&resp)?;

        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            next_status,
            next_payload,
            chain.head().to_string(),
        )?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f24-upd-{}", updated.id),
            action: "update".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        Self::to_response(updated)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        self.repo.soft_delete(tenant_id, id)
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

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let resp = self.get(tenant_id, id)?;
        Ok(vec![
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &resp.id,
                tenant_id,
                &format!("corr-f24-sse-1-{}", resp.id),
                &resp.audit_checksum,
                resp.degraded_mode,
                serde_json::json!({
                    "phase": "html_sanitized",
                    "id": resp.id,
                    "standard": resp.manifest.standard,
                    "section_count": resp.manifest.section_count,
                }),
            ),
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &resp.id,
                tenant_id,
                &format!("corr-f24-sse-2-{}", resp.id),
                &resp.audit_checksum,
                resp.degraded_mode,
                serde_json::json!({
                    "phase": "pdf_a2b_manifest_verified",
                    "id": resp.id,
                    "artifact_checksum": resp.artifact_checksum,
                    "status": resp.status,
                    "version": resp.version,
                }),
            ),
        ])
    }

    fn to_response(rec: FeatureStateRecord) -> Result<ExportPdfResponse, KernelError> {
        let mut out: ExportPdfResponse = serde_json::from_str(&rec.payload_json)?;
        out.version = rec.version;
        out.status = rec.status;
        out.audit_checksum = rec.audit_checksum;
        out.updated_at_ms = rec.updated_at_ms;
        Ok(out)
    }
}

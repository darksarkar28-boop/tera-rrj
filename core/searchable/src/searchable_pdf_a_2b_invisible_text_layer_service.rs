//! Production service for Feature `R34-F05` (Searchable PDF/A-2b Invisible Text Layer).
//!
//! Generates ISO 19005-2 (`PDF/A-2b`) invisible text operator streams (`3 Tr`),
//! PDF/A-2b XMP metadata packets (`pdfaid:part=2`, `pdfaid:conformance=B`),
//! cryptographic SHA-256 content digests, and HMAC-SHA256 integrity signatures
//! using an injected runtime signing secret.

use crate::searchable_pdf_a_2b_invisible_text_layer_schema::{
    EVENT_TYPE, FEATURE_ID, InvisibleTextSpan, PDFA_CONFORMANCE, ROUTE_SHORT, SearchablePdfRequest,
    SearchablePdfResponse, SearchablePdfUpdateRequest,
};
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, Ses2ErrorEnvelope, TenantResilienceController, WalEntityRepository,
    WalUsageLedger, blake3_hex, compile_bounded_dag, hmac_sha256_hex, now_ms, sha256_hex,
    verify_hmac_sha256_hex,
};

const MIN_SIGNING_SECRET_BYTES: usize = 16;

/// Escapes a string for safe inclusion inside a PDF literal string `(...)`.
#[must_use]
pub fn escape_pdf_literal_string(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '(' => escaped.push_str("\\("),
            ')' => escaped.push_str("\\)"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() => {}
            c => escaped.push(c),
        }
    }
    escaped
}

/// Escapes text for safe inclusion in XML text nodes.
#[must_use]
pub fn escape_xml_text(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            c if c.is_control() => {}
            c => escaped.push(c),
        }
    }
    escaped
}

/// Generates a deterministic PDF invisible text layer operator stream (`3 Tr`).
#[must_use]
pub fn generate_pdf_invisible_text_stream(spans: &[InvisibleTextSpan]) -> String {
    let mut ordered: Vec<&InvisibleTextSpan> = spans.iter().collect();
    ordered.sort_by(|a, b| {
        a.page
            .cmp(&b.page)
            .then_with(|| b.y.total_cmp(&a.y))
            .then_with(|| a.x.total_cmp(&b.x))
    });

    let mut out = String::new();
    let mut current_page: Option<u32> = None;
    for span in ordered {
        if current_page != Some(span.page) {
            if !out.is_empty() {
                out.push('\n');
            }
            let _ = writeln!(out, "% Page {}", span.page);
            current_page = Some(span.page);
        } else {
            out.push('\n');
        }
        let escaped = escape_pdf_literal_string(&span.text);
        let _ = write!(
            out,
            "BT /F1 {:.2} Tf 3 Tr 1 0 0 1 {:.2} {:.2} Tm ({escaped}) Tj ET",
            span.font_size, span.x, span.y
        );
    }
    out
}

/// Generates a PDF/A-2b compliant XMP metadata packet (`pdfaid:part=2`, `pdfaid:conformance=B`).
#[must_use]
pub fn generate_pdfa_2b_xmp_xml(document_id: &str, title: &str, embed_srgb_icc: bool) -> String {
    let safe_id = escape_xml_text(document_id);
    let safe_title = escape_xml_text(title);
    let color_profile = if embed_srgb_icc {
        "sRGB IEC61966-2.1"
    } else {
        "UNBOUNDED"
    };

    format!(
        "<?xpacket begin=\"\u{feff}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\n\
  <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\n\
    <rdf:Description rdf:about=\"urn:tera-rrj:doc:{safe_id}\"\n\
      xmlns:pdfaid=\"http://www.aiim.org/pdfa/ns/id/\"\n\
      xmlns:dc=\"http://purl.org/dc/elements/1.1/\"\n\
      xmlns:pdf=\"http://ns.adobe.com/pdf/1.3/\"\n\
      xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\">\n\
      <pdfaid:part>2</pdfaid:part>\n\
      <pdfaid:conformance>B</pdfaid:conformance>\n\
      <dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">{safe_title}</rdf:li></rdf:Alt></dc:title>\n\
      <pdf:Producer>tera-rrj-searchable ({FEATURE_ID})</pdf:Producer>\n\
      <xmp:CreatorTool>tera-rrj {PDFA_CONFORMANCE} [{color_profile}]</xmp:CreatorTool>\n\
    </rdf:Description>\n\
  </rdf:RDF>\n\
</x:xmpmeta>\n\
<?xpacket end=\"w\"?>"
    )
}

fn compute_content_sha256(pdf_stream: &str, xmp_xml: &str) -> String {
    let mut payload = Vec::with_capacity(pdf_stream.len() + xmp_xml.len() + 6);
    payload.extend_from_slice(pdf_stream.as_bytes());
    payload.extend_from_slice(b"\n---\n");
    payload.extend_from_slice(xmp_xml.as_bytes());
    sha256_hex(&payload)
}

fn compute_integrity_mac_input(
    tenant_id: &str,
    record_id: &str,
    pdfa_conformance: &str,
    content_sha256: &str,
) -> String {
    format!("{FEATURE_ID}|{tenant_id}|{record_id}|{pdfa_conformance}|{content_sha256}")
}

/// Production service for Feature `R34-F05` backed by WAL persistence, usage ledger,
/// per-tenant resilience controller, OTel telemetry buffer, and injected HMAC secret.
pub struct SearchablePdfService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
    signing_secret: Vec<u8>,
}

impl SearchablePdfService {
    /// Creates a new service instance after validating the injected signing secret.
    pub fn new(
        repo: Arc<WalEntityRepository>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
        signing_secret: Vec<u8>,
    ) -> Result<Self, KernelError> {
        if signing_secret.len() < MIN_SIGNING_SECRET_BYTES {
            return Err(KernelError::Validation(format!(
                "signing_secret must be at least {MIN_SIGNING_SECRET_BYTES} bytes"
            )));
        }
        Ok(Self {
            repo,
            ledger,
            resilience,
            otel,
            signing_secret,
        })
    }

    /// Creates an idempotent searchable PDF/A-2b invisible text layer record.
    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: SearchablePdfRequest,
    ) -> Result<SearchablePdfResponse, KernelError> {
        let started = Instant::now();
        validate_tenant_and_key(tenant_id, idempotency_key)?;
        req.validate()?;

        let ts_ms = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts_ms)?;

        if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?;
        }

        let correlation_id = req.correlation_id.clone().unwrap_or_else(|| {
            format!(
                "cor-{}",
                &blake3_hex(
                    format!("{FEATURE_ID}:{tenant_id}:{idempotency_key}:{ts_ms}").as_bytes()
                )[..16]
            )
        });

        let simulate_degraded = req.simulate_pool_degraded.unwrap_or(false);
        if simulate_degraded {
            self.resilience.record_pool_failure(tenant_id, ts_ms);
        }
        let degraded_fallback_used = simulate_degraded
            || self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts_ms);

        let record_id = format!(
            "f05-{}",
            &blake3_hex(format!("{FEATURE_ID}:{tenant_id}:{idempotency_key}").as_bytes())[..16]
        );
        let request_fingerprint = sha256_hex(&serde_json::to_vec(&req)?);

        let pdf_text_operator_stream = generate_pdf_invisible_text_stream(&req.spans);
        let xmp_metadata_xml =
            generate_pdfa_2b_xmp_xml(&req.document_id, &req.title, req.embed_srgb_icc);
        let content_sha256 = compute_content_sha256(&pdf_text_operator_stream, &xmp_metadata_xml);
        let mac_input =
            compute_integrity_mac_input(tenant_id, &record_id, PDFA_CONFORMANCE, &content_sha256);
        let integrity_hmac_sha256 = hmac_sha256_hex(&self.signing_secret, mac_input.as_bytes());
        let signature_verified = verify_hmac_sha256_hex(
            &self.signing_secret,
            mac_input.as_bytes(),
            &integrity_hmac_sha256,
        );

        let final_status = if degraded_fallback_used {
            "completed_degraded"
        } else {
            "completed"
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &record_id, idempotency_key);
        chain.push(
            "pending",
            "validating",
            "validated PDF/A-2b sRGB OutputIntent boundary and spans",
        );
        chain.push(
            "validating",
            "rendering",
            "generated PDF 3 Tr invisible text operator stream and XMP packet",
        );
        chain.push(
            "rendering",
            final_status,
            if degraded_fallback_used {
                "completed via fast deterministic degraded fallback"
            } else {
                "completed primary PDF/A-2b pipeline with HMAC-SHA256 seal"
            },
        );

        let error_envelope = if degraded_fallback_used {
            Some(Ses2ErrorEnvelope {
                code: "OWN02_DEGRADED_FALLBACK".to_string(),
                message:
                    "worker pool degraded; completed via deterministic local PDF/A-2b fallback"
                        .to_string(),
                retryable: true,
                degraded_fallback_used: true,
                correlation_id: correlation_id.clone(),
            })
        } else {
            None
        };

        let latency_ms = started.elapsed().as_millis() as u64;
        let response = SearchablePdfResponse {
            id: record_id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            idempotent_replay: false,
            version: 1,
            status: final_status.to_string(),
            pdfa_conformance: PDFA_CONFORMANCE.to_string(),
            pdf_text_operator_stream,
            xmp_metadata_xml,
            content_sha256,
            integrity_hmac_sha256,
            signature_verified,
            degraded_fallback_used,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            latency_ms,
            correlation_id: correlation_id.clone(),
            error_envelope,
        };

        let record = FeatureStateRecord {
            id: record_id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint,
            status: final_status.to_string(),
            payload_json: serde_json::to_string(&response)?,
            audit_checksum: chain.head().to_string(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts_ms,
            updated_at_ms: ts_ms,
        };

        let (stored, is_replay) = self.repo.create_idempotent(record)?;
        if is_replay {
            let mut replayed: SearchablePdfResponse = serde_json::from_str(&stored.payload_json)?;
            replayed.idempotent_replay = true;
            replayed.version = stored.version;
            replayed.status = stored.status;
            replayed.audit_checksum = stored.audit_checksum;
            replayed.signature_verified = self.verify_record_signature(&replayed);
            replayed.latency_ms = started.elapsed().as_millis() as u64;
            self.record_otel(
                tenant_id,
                &replayed.correlation_id,
                "create_replay",
                replayed.latency_ms,
                replayed.degraded_fallback_used,
            );
            return Ok(replayed);
        }

        let units = (req.spans.len() as u64).max(1);
        self.ledger
            .record_usage(tenant_id, FEATURE_ID, &record_id, units)?;

        self.record_otel(
            tenant_id,
            &correlation_id,
            "create",
            latency_ms,
            degraded_fallback_used,
        );
        Ok(response)
    }

    /// Retrieves a single active record scoped strictly to `tenant_id`.
    pub fn get(&self, tenant_id: &str, id: &str) -> Result<SearchablePdfResponse, KernelError> {
        let started = Instant::now();
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("searchable PDF '{id}' not found")))?;
        let mut resp: SearchablePdfResponse = serde_json::from_str(&rec.payload_json)?;
        resp.version = rec.version;
        resp.status = rec.status;
        resp.audit_checksum = rec.audit_checksum;
        resp.signature_verified = self.verify_record_signature(&resp);
        resp.latency_ms = started.elapsed().as_millis() as u64;
        self.record_otel(
            tenant_id,
            &resp.correlation_id,
            "get",
            resp.latency_ms,
            resp.degraded_fallback_used,
        );
        Ok(resp)
    }

    /// Lists all active records scoped strictly to `tenant_id`.
    pub fn list(&self, tenant_id: &str) -> Result<Vec<SearchablePdfResponse>, KernelError> {
        let started = Instant::now();
        let records = self.repo.list_for_tenant(tenant_id);
        let mut out = Vec::with_capacity(records.len());
        for rec in records {
            let mut resp: SearchablePdfResponse = serde_json::from_str(&rec.payload_json)?;
            resp.version = rec.version;
            resp.status = rec.status;
            resp.audit_checksum = rec.audit_checksum;
            resp.signature_verified = self.verify_record_signature(&resp);
            out.push(resp);
        }
        self.record_otel(
            tenant_id,
            "list",
            "list",
            started.elapsed().as_millis() as u64,
            false,
        );
        Ok(out)
    }

    /// Updates an existing searchable PDF/A-2b record using optimistic concurrency (`expected_version -> 409`).
    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: SearchablePdfUpdateRequest,
    ) -> Result<SearchablePdfResponse, KernelError> {
        let started = Instant::now();
        req.validate()?;
        let ts_ms = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts_ms)?;

        let existing_rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("searchable PDF '{id}' not found")))?;
        if existing_rec.version != req.expected_version {
            return Err(KernelError::VersionConflict {
                expected: req.expected_version,
                actual: existing_rec.version,
            });
        }

        let mut prev_resp: SearchablePdfResponse =
            serde_json::from_str(&existing_rec.payload_json)?;
        let pdf_text_operator_stream = generate_pdf_invisible_text_stream(&req.spans);
        let xmp_metadata_xml = generate_pdfa_2b_xmp_xml(id, &req.title, req.embed_srgb_icc);
        let content_sha256 = compute_content_sha256(&pdf_text_operator_stream, &xmp_metadata_xml);
        let mac_input =
            compute_integrity_mac_input(tenant_id, id, PDFA_CONFORMANCE, &content_sha256);
        let integrity_hmac_sha256 = hmac_sha256_hex(&self.signing_secret, mac_input.as_bytes());
        let signature_verified = verify_hmac_sha256_hex(
            &self.signing_secret,
            mac_input.as_bytes(),
            &integrity_hmac_sha256,
        );

        let next_seq = prev_resp
            .transitions
            .last()
            .map_or(1, |t| t.sequence.saturating_add(1));
        let prev_checksum = prev_resp.transitions.last().map_or_else(
            || existing_rec.audit_checksum.clone(),
            |t| t.audit_checksum.clone(),
        );
        let new_status = "updated";
        let reason = "updated PDF/A-2b invisible text spans and re-sealed HMAC-SHA256";
        let audit_checksum = blake3_hex(
            format!(
                "{prev_checksum}|{next_seq}|{}|{new_status}|{reason}|{ts_ms}",
                prev_resp.status
            )
            .as_bytes(),
        );
        prev_resp.transitions.push(AuditTransition {
            sequence: next_seq,
            from_status: prev_resp.status.clone(),
            to_status: new_status.to_string(),
            reason: reason.to_string(),
            timestamp_ms: ts_ms,
            prev_checksum,
            audit_checksum: audit_checksum.clone(),
        });

        let latency_ms = started.elapsed().as_millis() as u64;
        let updated_resp = SearchablePdfResponse {
            id: prev_resp.id,
            tenant_id: prev_resp.tenant_id,
            idempotency_key: prev_resp.idempotency_key,
            idempotent_replay: false,
            version: existing_rec.version + 1,
            status: new_status.to_string(),
            pdfa_conformance: PDFA_CONFORMANCE.to_string(),
            pdf_text_operator_stream,
            xmp_metadata_xml,
            content_sha256,
            integrity_hmac_sha256,
            signature_verified,
            degraded_fallback_used: false,
            audit_checksum: audit_checksum.clone(),
            transitions: prev_resp.transitions,
            latency_ms,
            correlation_id: prev_resp.correlation_id,
            error_envelope: None,
        };

        let persisted = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            new_status.to_string(),
            serde_json::to_string(&updated_resp)?,
            audit_checksum,
        )?;

        let mut final_resp = updated_resp;
        final_resp.version = persisted.version;
        self.record_otel(
            tenant_id,
            &final_resp.correlation_id,
            "update",
            final_resp.latency_ms,
            false,
        );
        Ok(final_resp)
    }

    /// Soft-deletes a record without refunding the immutable usage ledger.
    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        let started = Instant::now();
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        self.record_otel(
            tenant_id,
            id,
            "delete",
            started.elapsed().as_millis() as u64,
            false,
        );
        Ok(deleted)
    }

    /// Emits CloudEvents 1.0 SSE envelopes corresponding to the record's audit transitions.
    #[must_use]
    pub fn build_sse_events(&self, response: &SearchablePdfResponse) -> Vec<CloudEventEnvelope> {
        response
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_SHORT,
                    &response.id,
                    &response.tenant_id,
                    &response.correlation_id,
                    &t.audit_checksum,
                    response.degraded_fallback_used,
                    serde_json::json!({
                        "feature_id": FEATURE_ID,
                        "sequence": t.sequence,
                        "from_status": t.from_status,
                        "to_status": t.to_status,
                        "reason": t.reason,
                        "pdfa_conformance": response.pdfa_conformance,
                        "content_sha256": response.content_sha256,
                        "signature_verified": response.signature_verified,
                    }),
                )
            })
            .collect()
    }

    /// Verifies both the SHA-256 content digest and constant-time HMAC-SHA256 integrity seal.
    #[must_use]
    pub fn verify_record_signature(&self, response: &SearchablePdfResponse) -> bool {
        let recomputed_sha = compute_content_sha256(
            &response.pdf_text_operator_stream,
            &response.xmp_metadata_xml,
        );
        if recomputed_sha != response.content_sha256 {
            return false;
        }
        let mac_input = compute_integrity_mac_input(
            &response.tenant_id,
            &response.id,
            &response.pdfa_conformance,
            &response.content_sha256,
        );
        verify_hmac_sha256_hex(
            &self.signing_secret,
            mac_input.as_bytes(),
            &response.integrity_hmac_sha256,
        )
    }

    /// Returns total immutable usage units consumed by `tenant_id`.
    #[must_use]
    pub fn tenant_usage_units(&self, tenant_id: &str) -> u64 {
        self.ledger.tenant_total_units(tenant_id)
    }

    /// Returns a snapshot of bounded OTel telemetry events.
    #[must_use]
    pub fn otel_snapshot(&self) -> Vec<OtelEvent> {
        self.otel.snapshot()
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

fn validate_tenant_and_key(tenant_id: &str, idempotency_key: &str) -> Result<(), KernelError> {
    if tenant_id.trim().is_empty()
        || tenant_id.len() > 128
        || tenant_id.chars().any(char::is_control)
    {
        return Err(KernelError::Validation(
            "tenant_id must be 1..=128 non-control characters".into(),
        ));
    }
    if idempotency_key.trim().is_empty()
        || idempotency_key.len() > 128
        || idempotency_key.chars().any(char::is_control)
    {
        return Err(KernelError::Validation(
            "idempotency_key must be 1..=128 non-control characters".into(),
        ));
    }
    Ok(())
}

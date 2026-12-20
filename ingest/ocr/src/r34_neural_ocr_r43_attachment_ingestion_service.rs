//! Confidence-routed neural OCR cascade and WAL CRUD service for `R34-F30`.

use crate::r34_neural_ocr_r43_attachment_ingestion_schema::{
    EVENT_TYPE, FEATURE_ID, IngestOcrRequest, IngestOcrResponse, IngestOcrUpdateRequest,
    NeuralOcrEngine, PAGE_SLA_P95_MS, ROUTE_SHORT, validate_request,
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

/// Deterministic confidence-routed neural OCR engine selection.
#[must_use]
pub fn select_neural_ocr_engine(
    baseline_confidence: f64,
    contains_complex_script: bool,
    degraded: bool,
) -> NeuralOcrEngine {
    if degraded {
        return NeuralOcrEngine::Tesseract;
    }
    if contains_complex_script || baseline_confidence < 0.72 {
        NeuralOcrEngine::Surya
    } else if baseline_confidence < 0.90 {
        NeuralOcrEngine::PaddleOcr
    } else {
        NeuralOcrEngine::Tesseract
    }
}

pub struct IngestOcrService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl IngestOcrService {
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
        req: IngestOcrRequest,
    ) -> Result<(IngestOcrResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "attachment_mime_and_blake3_verify".into(),
                "confidence_neural_ocr_route".into(),
                "wal_extraction_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f30-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let selected_engine = select_neural_ocr_engine(
            req.baseline_confidence,
            req.contains_complex_script,
            degraded,
        );
        let sla_met = req.page_latency_ms <= PAGE_SLA_P95_MS;
        let status = if degraded {
            "degraded_tesseract_fallback".to_string()
        } else {
            "extracted".to_string()
        };

        let content_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{}",
                tenant_id, req.attachment_name, req.mime_type, req.content_preview
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INGESTED", "ROUTED", "neural_ocr_engine_selected");
        chain.push("ROUTED", &status, "extraction_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = IngestOcrResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            attachment_name: req.attachment_name,
            mime_type: req.mime_type,
            size_bytes: req.size_bytes,
            page_count: req.page_count,
            baseline_confidence: req.baseline_confidence,
            contains_complex_script: req.contains_complex_script,
            selected_engine,
            page_latency_ms: req.page_latency_ms,
            sla_met,
            content_blake3,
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

        let mut out: IngestOcrResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<IngestOcrResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("ocr job {id} not found")))?;
        let mut out: IngestOcrResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<IngestOcrResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: IngestOcrResponse = serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                out.status = rec.status;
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
        req: IngestOcrUpdateRequest,
    ) -> Result<IngestOcrResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(conf) = req.baseline_confidence {
            if !conf.is_finite() || !(0.0..=1.0).contains(&conf) {
                return Err(KernelError::Validation(
                    "baseline_confidence must be within 0.0..=1.0".into(),
                ));
            }
            current.baseline_confidence = conf;
        }
        if let Some(complex) = req.contains_complex_script {
            current.contains_complex_script = complex;
        }
        if let Some(lat) = req.page_latency_ms {
            current.page_latency_ms = lat;
            current.sla_met = lat <= PAGE_SLA_P95_MS;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.selected_engine = select_neural_ocr_engine(
            current.baseline_confidence,
            current.contains_complex_script,
            degraded,
        );
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_tesseract_fallback".to_string()
        } else {
            "extracted".to_string()
        };

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("EXTRACTED", &current.status, "ocr_engine_rerouted");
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
                    "stage": "ingested",
                    "attachment_name": item.attachment_name,
                    "content_blake3": item.content_blake3,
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
                    "stage": "extracted",
                    "selected_engine": item.selected_engine,
                    "sla_met": item.sla_met,
                }),
            ),
        ])
    }
}

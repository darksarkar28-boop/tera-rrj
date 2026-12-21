//! Zero-Knowledge E2EE Sensitive Vault Mode CRUD service, fail-closed degraded mode,
//! BLAKE3 audit chaining, and CloudEvents 1.0 SSE emitter for Feature `R34-F18`.

use crate::r08_zero_knowledge_e2ee_sensitive_vault_mode_schema::{
    E2eeVaultError, E2eeVaultRecord, E2eeVaultRequest, E2eeVaultResponse, E2eeVaultUpdateRequest,
    EVENT_TYPE, FEATURE_ID, ROUTE_SHORT, compute_ciphertext_envelope_digest,
    validate_rebac_relation, validate_request, verify_aad_blake3_ct,
};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, DagSpec, FeatureStateRecord, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms,
};

fn append_chained_transition(
    transitions: &mut Vec<AuditTransition>,
    prev_head: &str,
    from_status: &str,
    to_status: &str,
    reason: &str,
    timestamp_ms: u64,
) -> String {
    let sequence = (transitions.len() as u32) + 1;
    let audit_checksum = blake3_hex(
        format!("{prev_head}|{sequence}|{from_status}|{to_status}|{reason}|{timestamp_ms}")
            .as_bytes(),
    );
    transitions.push(AuditTransition {
        sequence,
        from_status: from_status.to_string(),
        to_status: to_status.to_string(),
        reason: reason.to_string(),
        timestamp_ms,
        prev_checksum: prev_head.to_string(),
        audit_checksum: audit_checksum.clone(),
    });
    audit_checksum
}

/// Persistent Zero-Knowledge E2EE vault service backed by WAL storage,
/// immutable usage ledger, per-tenant resilience controller, and OTel audit buffer.
pub struct E2eeVaultService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl E2eeVaultService {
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

    /// Creates a zero-knowledge E2EE vault envelope with idempotency deduplication,
    /// Kahn DAG cycle validation, per-tenant rate limiting, immutable usage accounting,
    /// and BLAKE3 audit chaining.
    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: E2eeVaultRequest,
    ) -> Result<(E2eeVaultResponse, bool), E2eeVaultError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if !req.dag.is_empty() || !req.dag_edges.is_empty() {
            let spec = DagSpec {
                nodes: req.dag.clone(),
                edges: req.dag_edges.clone(),
            };
            compile_bounded_dag(&spec)?.execution_order
        } else {
            vec![
                "zk_envelope_validate".into(),
                "aad_ct_verify".into(),
                "rebac_authorize".into(),
                "wal_ciphertext_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("e2ee-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = if degraded {
            "DEGRADED_SEALED"
        } else {
            "ACTIVE"
        };

        let ciphertext_blake3 = compute_ciphertext_envelope_digest(
            &req.vault_id,
            &req.cipher_suite,
            &req.key_wrap_alg,
            &req.client_ciphertext_hex,
            &req.nonce_hex,
            &req.aad_blake3_hex,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "VERIFIED", "zk_envelope_and_aad_validated");
        chain.push("VERIFIED", status, "ciphertext_persisted_zero_knowledge");

        let vault_record = E2eeVaultRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            vault_id: req.vault_id.trim().to_string(),
            cipher_suite: req.cipher_suite.trim().to_string(),
            key_wrap_alg: req.key_wrap_alg.trim().to_string(),
            key_epoch: 1,
            client_ciphertext_hex: req.client_ciphertext_hex.trim().to_ascii_lowercase(),
            nonce_hex: req.nonce_hex.trim().to_ascii_lowercase(),
            aad_blake3_hex: req.aad_blake3_hex.trim().to_ascii_lowercase(),
            ciphertext_blake3,
            zero_knowledge_enforced: true,
            rebac_relation: req.rebac_relation.trim().to_string(),
            revoked: false,
            status: status.to_string(),
            degraded_mode: degraded,
            execution_plan,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            version: 1,
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&vault_record)?;
        let (record, replay) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: request_digest,
            status: status.to_string(),
            payload_json,
            audit_checksum: chain.head().to_string(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        })?;

        if !replay {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, 1)?;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "create".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: E2eeVaultRecord = serde_json::from_str(&record.payload_json)?;
        if out.revoked {
            return Err(E2eeVaultError::NotFound(format!(
                "E2EE vault '{}' not found",
                record.id
            )));
        }
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((E2eeVaultResponse::from(out), replay))
    }

    /// Reads an active ciphertext vault envelope scoped strictly to `tenant_id`.
    ///
    /// In per-tenant degraded mode, verified ciphertext reads remain allowed and
    /// return `degraded_mode: true`.
    pub fn get(&self, tenant_id: &str, id: &str) -> Result<E2eeVaultResponse, E2eeVaultError> {
        let vault = self.load_record(tenant_id, id)?;
        if vault.revoked {
            return Err(E2eeVaultError::NotFound(format!(
                "E2EE vault '{id}' not found"
            )));
        }
        Ok(vault.into())
    }

    // Audit callers can read transition metadata without reopening the ciphertext path.
    fn load_record(&self, tenant_id: &str, id: &str) -> Result<E2eeVaultRecord, E2eeVaultError> {
        let ts = now_ms();
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| E2eeVaultError::NotFound(format!("E2EE vault '{id}' not found")))?;
        let mut vault: E2eeVaultRecord = serde_json::from_str(&rec.payload_json)?;
        vault.version = rec.version;
        vault.status = rec.status;
        vault.audit_checksum = rec.audit_checksum;
        vault.updated_at_ms = rec.updated_at_ms;
        if self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts)
        {
            vault.degraded_mode = true;
        }
        Ok(vault)
    }

    /// Reads a ciphertext vault envelope and verifies its AAD BLAKE3 digest in constant time
    /// using `subtle::ConstantTimeEq`.
    pub fn get_verified(
        &self,
        tenant_id: &str,
        id: &str,
        expected_aad_blake3_hex: &str,
    ) -> Result<E2eeVaultResponse, E2eeVaultError> {
        let resp = self.get(tenant_id, id)?;
        if !verify_aad_blake3_ct(&resp.aad_blake3_hex, expected_aad_blake3_hex) {
            return Err(E2eeVaultError::Validation(
                "AAD BLAKE3 digest mismatch during constant-time verification".into(),
            ));
        }
        Ok(resp)
    }

    /// Lists all active (non-deleted) vault envelopes belonging strictly to `tenant_id`.
    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<E2eeVaultResponse> {
        let ts = now_ms();
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut vault: E2eeVaultRecord = serde_json::from_str(&rec.payload_json).ok()?;
                if vault.revoked {
                    return None;
                }
                vault.version = rec.version;
                vault.status = rec.status;
                vault.audit_checksum = rec.audit_checksum;
                vault.updated_at_ms = rec.updated_at_ms;
                if degraded {
                    vault.degraded_mode = true;
                }
                Some(E2eeVaultResponse::from(vault))
            })
            .collect()
    }

    /// Updates a vault envelope with optimistic locking (`expected_version -> 409`),
    /// key-epoch rotation, ReBAC relation updates, or revocation.
    ///
    /// In per-tenant fail-closed degraded mode, uncached key rotation (`key_epoch` increment)
    /// is denied.
    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: E2eeVaultUpdateRequest,
    ) -> Result<E2eeVaultResponse, E2eeVaultError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let existing_rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| E2eeVaultError::NotFound(format!("E2EE vault '{id}' not found")))?;
        let existing: E2eeVaultRecord = serde_json::from_str(&existing_rec.payload_json)?;
        if existing.revoked {
            return Err(E2eeVaultError::NotFound(format!(
                "E2EE vault '{id}' not found"
            )));
        }

        if req.key_epoch < existing.key_epoch {
            return Err(E2eeVaultError::Validation(format!(
                "key_epoch {} cannot roll back below current epoch {}",
                req.key_epoch, existing.key_epoch
            )));
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let rotating_key = req.key_epoch > existing.key_epoch;
        if degraded && rotating_key {
            return Err(E2eeVaultError::RateLimited(format!(
                "tenant '{tenant_id}' is in fail-closed degraded mode; uncached key rotation denied"
            )));
        }

        let new_rebac_relation = if let Some(ref rel) = req.rebac_relation {
            validate_rebac_relation(rel)?;
            rel.trim().to_string()
        } else {
            existing.rebac_relation.clone()
        };

        let revoked = req.revoke_vault.unwrap_or(existing.revoked);
        let new_status = if revoked {
            "REVOKED"
        } else if rotating_key {
            "KEY_ROTATED"
        } else {
            "ACTIVE"
        };
        let reason = if revoked {
            "vault_revoked"
        } else if rotating_key {
            "key_epoch_rotated"
        } else {
            "vault_policy_updated"
        };

        let mut transitions = existing.transitions.clone();
        let new_head = append_chained_transition(
            &mut transitions,
            &existing_rec.audit_checksum,
            &existing_rec.status,
            new_status,
            reason,
            ts,
        );

        let updated = E2eeVaultRecord {
            id: existing.id,
            tenant_id: existing.tenant_id,
            vault_id: existing.vault_id,
            cipher_suite: existing.cipher_suite,
            key_wrap_alg: existing.key_wrap_alg,
            key_epoch: req.key_epoch,
            client_ciphertext_hex: if revoked {
                String::new()
            } else {
                existing.client_ciphertext_hex
            },
            nonce_hex: if revoked {
                String::new()
            } else {
                existing.nonce_hex
            },
            aad_blake3_hex: if revoked {
                String::new()
            } else {
                existing.aad_blake3_hex
            },
            ciphertext_blake3: existing.ciphertext_blake3,
            zero_knowledge_enforced: true,
            rebac_relation: new_rebac_relation,
            revoked,
            status: new_status.to_string(),
            degraded_mode: degraded,
            execution_plan: existing.execution_plan,
            audit_checksum: new_head.clone(),
            transitions,
            version: existing_rec.version + 1,
            created_at_ms: existing.created_at_ms,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&updated)?;
        let saved = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            new_status.to_string(),
            payload_json,
            new_head,
        )?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: id.to_string(),
            action: "update".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: E2eeVaultRecord = serde_json::from_str(&saved.payload_json)?;
        out.version = saved.version;
        out.status = saved.status;
        out.audit_checksum = saved.audit_checksum;
        out.updated_at_ms = saved.updated_at_ms;
        Ok(E2eeVaultResponse::from(out))
    }

    /// Non-resurrecting soft-delete that leaves the immutable usage ledger untouched.
    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, E2eeVaultError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let mut deleted = self.repo.soft_delete(tenant_id, id)?;
        // This is response redaction, not deletion from historical WAL frames.
        deleted.payload_json.clear();

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: id.to_string(),
            action: "soft_delete".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded,
            timestamp_ms: ts,
        });

        Ok(deleted)
    }

    /// Emits CloudEvents 1.0 SSE events for all recorded vault audit transitions.
    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, E2eeVaultError> {
        let resp = self.load_record(tenant_id, id)?;
        Ok(resp
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_SHORT,
                    &resp.id,
                    &resp.tenant_id,
                    &resp.id,
                    &resp.audit_checksum,
                    resp.degraded_mode,
                    serde_json::json!({
                        "feature_id": FEATURE_ID,
                        "vault_id": resp.vault_id,
                        "cipher_suite": resp.cipher_suite,
                        "key_wrap_alg": resp.key_wrap_alg,
                        "key_epoch": resp.key_epoch,
                        "ciphertext_blake3": resp.ciphertext_blake3,
                        "zero_knowledge_enforced": resp.zero_knowledge_enforced,
                        "rebac_relation": resp.rebac_relation,
                        "revoked": resp.revoked,
                        "from_status": t.from_status,
                        "to_status": t.to_status,
                        "reason": t.reason,
                    }),
                )
            })
            .collect())
    }
}

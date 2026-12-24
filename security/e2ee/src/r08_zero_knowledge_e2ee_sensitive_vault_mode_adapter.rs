//! WAL-backed adapter and comprehensive unit test suite for Feature `R34-F18`
//! (R08 Zero-Knowledge E2EE Sensitive Vault Mode).

use crate::r08_zero_knowledge_e2ee_sensitive_vault_mode_schema::{
    E2eeVaultError, E2eeVaultRequest, E2eeVaultResponse, E2eeVaultUpdateRequest, ENTITY_TABLE,
};
use crate::r08_zero_knowledge_e2ee_sensitive_vault_mode_service::E2eeVaultService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, OtelRingBuffer, TenantResilienceController,
    WalEntityRepository, WalUsageLedger,
};

pub struct E2eeVaultAdapter {
    pub service: E2eeVaultService,
}

impl E2eeVaultAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, E2eeVaultError> {
        let repo = Arc::new(WalEntityRepository::open(
            data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal")),
        )?);
        Ok(Self {
            service: E2eeVaultService::new(repo, ledger, resilience, otel),
        })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: E2eeVaultRequest,
    ) -> Result<(E2eeVaultResponse, bool), E2eeVaultError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<E2eeVaultResponse, E2eeVaultError> {
        self.service.get(tenant_id, id)
    }

    pub fn get_verified(
        &self,
        tenant_id: &str,
        id: &str,
        expected_aad_blake3_hex: &str,
    ) -> Result<E2eeVaultResponse, E2eeVaultError> {
        self.service
            .get_verified(tenant_id, id, expected_aad_blake3_hex)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<E2eeVaultResponse> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: E2eeVaultUpdateRequest,
    ) -> Result<E2eeVaultResponse, E2eeVaultError> {
        self.service.update(tenant_id, id, req)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, E2eeVaultError> {
        self.service.soft_delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, E2eeVaultError> {
        self.service.build_sse_events(tenant_id, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r08_zero_knowledge_e2ee_sensitive_vault_mode_schema::{
        EVENT_TYPE, FEATURE_ID, compute_ciphertext_envelope_digest, verify_aad_blake3_ct,
    };
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY, verify_audit_chain};

    struct TestHarness {
        dir: tempfile::TempDir,
        adapter: E2eeVaultAdapter,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    }

    fn make_harness(rate_cap: f64) -> TestHarness {
        let dir = tempdir().expect("tempdir");
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage.wal"), 100).expect("ledger"));
        let resilience = Arc::new(TenantResilienceController::new(rate_cap, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter = E2eeVaultAdapter::open(
            dir.path(),
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        )
        .expect("adapter");
        TestHarness {
            dir,
            adapter,
            ledger,
            resilience,
            otel,
        }
    }

    fn sample_aad_hex() -> String {
        hex::encode(blake3::hash(b"tenant-alpha:vault-sensitive-01:aad").as_bytes())
    }

    fn valid_request(id: Option<&str>) -> E2eeVaultRequest {
        E2eeVaultRequest {
            id: id.map(str::to_string),
            vault_id: "vault-sensitive-01".into(),
            cipher_suite: "AES-256-GCM".into(),
            key_wrap_alg: "X25519-HKDF-SHA256".into(),
            client_ciphertext_hex:
                "a1b2c3d4e5f60718293a4b5c6d7e8f90aabbccddeeff00112233445566778899".into(),
            nonce_hex: "00112233445566778899aabb".into(),
            aad_blake3_hex: sample_aad_hex(),
            zero_knowledge_enforced: true,
            rebac_relation: "vault_owner".into(),
            dag: Vec::new(),
            dag_edges: Vec::new(),
            correlation_id: Some("corr-zk-001".into()),
        }
    }

    #[test]
    fn creates_zero_knowledge_e2ee_vault_with_blake3_digest_and_ct_aad_verify() {
        let h = make_harness(50.0);
        let req = valid_request(Some("e2ee-vault-1"));
        let expected_digest = compute_ciphertext_envelope_digest(
            &req.vault_id,
            &req.cipher_suite,
            &req.key_wrap_alg,
            &req.client_ciphertext_hex,
            &req.nonce_hex,
            &req.aad_blake3_hex,
        );

        let (created, replay) = h
            .adapter
            .create("tenant-alpha", "idem-zk-1", req.clone())
            .expect("create");
        assert!(!replay);
        assert!(created.zero_knowledge_enforced);
        assert_eq!(created.ciphertext_blake3, expected_digest);
        assert_eq!(created.key_epoch, 1);
        assert_eq!(created.version, 1);
        assert!(verify_audit_chain(&created.transitions));
        assert!(verify_aad_blake3_ct(
            &created.aad_blake3_hex,
            &req.aad_blake3_hex
        ));

        let verified = h
            .adapter
            .get_verified("tenant-alpha", "e2ee-vault-1", &req.aad_blake3_hex)
            .expect("verified read");
        assert_eq!(verified.ciphertext_blake3, expected_digest);

        let tampered_aad = hex::encode(blake3::hash(b"tampered-aad").as_bytes());
        let err = h
            .adapter
            .get_verified("tenant-alpha", "e2ee-vault-1", &tampered_aad)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn rejects_non_zero_knowledge_weak_cipher_bad_key_wrap_and_invalid_nonce_with_400() {
        let h = make_harness(50.0);

        let mut no_zk = valid_request(None);
        no_zk.zero_knowledge_enforced = false;
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "bad-zk", no_zk)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut weak_cipher = valid_request(None);
        weak_cipher.cipher_suite = "AES-128-ECB".into();
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "bad-cipher", weak_cipher)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_wrap = valid_request(None);
        bad_wrap.key_wrap_alg = "PLAINTEXT-WRAP".into();
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "bad-wrap", bad_wrap)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_nonce = valid_request(None);
        bad_nonce.nonce_hex = "0011223344556677".into();
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "bad-nonce", bad_nonce)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut short_ct = valid_request(None);
        short_ct.client_ciphertext_hex = "deadbeef".into();
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "bad-ct", short_ct)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_aad = valid_request(None);
        bad_aad.aad_blake3_hex = "abcd".into();
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "bad-aad", bad_aad)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn rejects_cyclic_dag_with_400_and_compiles_valid_dag() {
        let h = make_harness(50.0);

        let mut cyclic = valid_request(Some("e2ee-cyc"));
        cyclic.dag = vec![
            DagNode {
                id: "wrap".into(),
                stage: "key_wrap".into(),
            },
            DagNode {
                id: "seal".into(),
                stage: "aead_seal".into(),
            },
        ];
        cyclic.dag_edges = vec![
            DagEdge {
                from: "wrap".into(),
                to: "seal".into(),
            },
            DagEdge {
                from: "seal".into(),
                to: "wrap".into(),
            },
        ];
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "idem-cyc", cyclic)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut acyclic = valid_request(Some("e2ee-dag-ok"));
        acyclic.cipher_suite = "XCHACHA20-POLY1305".into();
        acyclic.key_wrap_alg = "RSA-OAEP-SHA256".into();
        acyclic.nonce_hex = "00112233445566778899aabbccddeeff0011223344556677".into();
        acyclic.dag = vec![
            DagNode {
                id: "n2_seal".into(),
                stage: "seal".into(),
            },
            DagNode {
                id: "n1_aad".into(),
                stage: "aad".into(),
            },
        ];
        acyclic.dag_edges = vec![DagEdge {
            from: "n1_aad".into(),
            to: "n2_seal".into(),
        }];
        let (created, _) = h
            .adapter
            .create("tenant-alpha", "idem-dag-ok", acyclic)
            .expect("valid dag");
        assert_eq!(created.execution_plan, vec!["n1_aad", "n2_seal"]);
    }

    #[test]
    fn enforces_idempotency_replay_and_409_payload_mismatch() {
        let h = make_harness(50.0);
        let req = valid_request(Some("e2ee-idem-1"));

        let (first, replay1) = h
            .adapter
            .create("tenant-alpha", "idem-key-shared", req.clone())
            .expect("first create");
        assert!(!replay1);
        assert_eq!(h.ledger.tenant_total_units("tenant-alpha"), 1);

        let (second, replay2) = h
            .adapter
            .create("tenant-alpha", "idem-key-shared", req.clone())
            .expect("replay");
        assert!(replay2);
        assert_eq!(first.id, second.id);
        assert_eq!(h.ledger.tenant_total_units("tenant-alpha"), 1);

        let mut mismatched = req;
        mismatched.rebac_relation = "vault_reader".into();
        let err = h
            .adapter
            .create("tenant-alpha", "idem-key-shared", mismatched)
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
    }

    #[test]
    fn enforces_optimistic_locking_409_and_key_epoch_rotation_update() {
        let h = make_harness(50.0);
        let req = valid_request(Some("e2ee-rot-1"));
        h.adapter
            .create("tenant-alpha", "idem-rot-1", req)
            .expect("create");

        let conflict = h
            .adapter
            .update(
                "tenant-alpha",
                "e2ee-rot-1",
                E2eeVaultUpdateRequest {
                    expected_version: 99,
                    key_epoch: 2,
                    rebac_relation: Some("vault_reader".into()),
                    revoke_vault: None,
                },
            )
            .unwrap_err();
        assert_eq!(conflict.status_code(), 409);

        let rotated = h
            .adapter
            .update(
                "tenant-alpha",
                "e2ee-rot-1",
                E2eeVaultUpdateRequest {
                    expected_version: 1,
                    key_epoch: 2,
                    rebac_relation: Some("vault_reader".into()),
                    revoke_vault: Some(false),
                },
            )
            .expect("rotate");
        assert_eq!(rotated.version, 2);
        assert_eq!(rotated.key_epoch, 2);
        assert_eq!(rotated.rebac_relation, "vault_reader");
        assert_eq!(rotated.status, "KEY_ROTATED");
        assert!(verify_audit_chain(&rotated.transitions));

        let revoked = h
            .adapter
            .update(
                "tenant-alpha",
                "e2ee-rot-1",
                E2eeVaultUpdateRequest {
                    expected_version: 2,
                    key_epoch: 2,
                    rebac_relation: None,
                    revoke_vault: Some(true),
                },
            )
            .expect("revoke");
        assert_eq!(revoked.version, 3);
        assert!(revoked.revoked);
        assert_eq!(revoked.status, "REVOKED");
        assert!(verify_audit_chain(&revoked.transitions));
    }

    #[test]
    fn revocation_blocks_ciphertext_and_cannot_be_undone_after_wal_reopen() {
        let h = make_harness(50.0);
        let req = valid_request(Some("e2ee-revoke"));
        h.adapter
            .create("tenant-alpha", "idem-revoke", req.clone())
            .expect("create");
        let revoke = E2eeVaultUpdateRequest {
            expected_version: 1,
            key_epoch: 1,
            rebac_relation: None,
            revoke_vault: Some(true),
        };
        let revoked = h
            .adapter
            .update("tenant-alpha", "e2ee-revoke", revoke)
            .expect("revoke");
        assert!(revoked.client_ciphertext_hex.is_empty());
        assert!(revoked.nonce_hex.is_empty());
        assert!(revoked.aad_blake3_hex.is_empty());

        let reloaded = E2eeVaultAdapter::open(
            h.dir.path(),
            Arc::clone(&h.ledger),
            Arc::clone(&h.resilience),
            Arc::clone(&h.otel),
        )
        .expect("reopen");
        assert_eq!(
            reloaded
                .get("tenant-alpha", "e2ee-revoke")
                .unwrap_err()
                .status_code(),
            404
        );
        assert_eq!(
            reloaded
                .get_verified("tenant-alpha", "e2ee-revoke", &req.aad_blake3_hex)
                .unwrap_err()
                .status_code(),
            404
        );
        assert!(reloaded.list("tenant-alpha").is_empty());
        assert_eq!(
            reloaded
                .create("tenant-alpha", "idem-revoke", req)
                .unwrap_err()
                .status_code(),
            404
        );
        let unrevocation = E2eeVaultUpdateRequest {
            expected_version: 2,
            key_epoch: 1,
            rebac_relation: None,
            revoke_vault: Some(false),
        };
        assert_eq!(
            reloaded
                .update("tenant-alpha", "e2ee-revoke", unrevocation)
                .unwrap_err()
                .status_code(),
            404
        );
        let audit = reloaded
            .build_sse_events("tenant-alpha", "e2ee-revoke")
            .expect("audit");
        assert_eq!(audit.last().unwrap().data["to_status"], "REVOKED");
        assert!(
            audit
                .iter()
                .all(|event| event.data.get("client_ciphertext_hex").is_none())
        );
        assert!(
            reloaded
                .build_sse_events("tenant-beta", "e2ee-revoke")
                .is_err()
        );
        assert_eq!(h.ledger.tenant_total_units("tenant-alpha"), 1);
    }

    #[test]
    fn enforces_per_tenant_fail_closed_degraded_mode_and_429_rate_limit() {
        let h = make_harness(2.0);
        let req_a = valid_request(Some("e2ee-deg-a"));
        let req_b = valid_request(Some("e2ee-deg-b"));
        let aad = req_a.aad_blake3_hex.clone();

        h.adapter
            .create("tenant-alpha", "idem-deg-a", req_a)
            .expect("create a");
        h.adapter
            .create("tenant-beta", "idem-deg-b", req_b)
            .expect("create b");

        // Put only tenant-alpha into fail-closed degraded mode
        h.resilience.set_tenant_degraded("tenant-alpha", true);

        // Verified ciphertext reads remain allowed with degraded_mode = true
        let read_a = h
            .adapter
            .get_verified("tenant-alpha", "e2ee-deg-a", &aad)
            .expect("verified read during degraded");
        assert!(read_a.degraded_mode);

        // Uncached key rotation is denied fail-closed for tenant-alpha
        let rot_err = h
            .adapter
            .update(
                "tenant-alpha",
                "e2ee-deg-a",
                E2eeVaultUpdateRequest {
                    expected_version: 1,
                    key_epoch: 2,
                    rebac_relation: None,
                    revoke_vault: None,
                },
            )
            .unwrap_err();
        assert_eq!(rot_err.status_code(), 429);

        // tenant-beta is unaffected by tenant-alpha's degraded mode
        let rot_b = h
            .adapter
            .update(
                "tenant-beta",
                "e2ee-deg-b",
                E2eeVaultUpdateRequest {
                    expected_version: 1,
                    key_epoch: 2,
                    rebac_relation: None,
                    revoke_vault: None,
                },
            )
            .expect("tenant-beta rotation succeeds");
        assert!(!rot_b.degraded_mode);
        assert_eq!(rot_b.key_epoch, 2);

        // tenant-alpha has now consumed its 2-token bucket (create + update attempt) -> 429
        let rl_err = h
            .adapter
            .create("tenant-alpha", "idem-rl-overflow", valid_request(None))
            .unwrap_err();
        assert_eq!(rl_err.status_code(), 429);
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_keeps_usage_ledger_immutable() {
        let h = make_harness(50.0);
        let req = valid_request(Some("e2ee-del-1"));
        h.adapter
            .create("tenant-alpha", "idem-del-1", req.clone())
            .expect("create");
        assert_eq!(h.ledger.tenant_total_units("tenant-alpha"), 1);

        let deleted = h
            .adapter
            .soft_delete("tenant-alpha", "e2ee-del-1")
            .expect("soft delete");
        assert!(deleted.deleted_at_ms.is_some());
        assert!(deleted.payload_json.is_empty());
        assert_eq!(h.ledger.tenant_total_units("tenant-alpha"), 1);
        assert_eq!(
            h.adapter
                .get("tenant-alpha", "e2ee-del-1")
                .unwrap_err()
                .status_code(),
            404
        );
        assert!(h.adapter.list("tenant-alpha").is_empty());

        // Reload adapter from WAL and verify tombstone prevents resurrection
        let reloaded = E2eeVaultAdapter::open(
            h.dir.path(),
            Arc::clone(&h.ledger),
            Arc::clone(&h.resilience),
            Arc::clone(&h.otel),
        )
        .expect("reload");
        assert!(reloaded.get("tenant-alpha", "e2ee-del-1").is_err());
        let res_err = reloaded
            .create("tenant-alpha", "idem-del-1", req)
            .unwrap_err();
        assert!(res_err.status_code() == 404 || res_err.status_code() == 409);
    }

    #[test]
    fn emits_cloudevents_v1_sse_and_records_otel_audit_events() {
        let h = make_harness(50.0);
        let req = valid_request(Some("e2ee-sse-1"));
        h.adapter
            .create("tenant-alpha", "idem-sse-1", req)
            .expect("create");
        h.adapter
            .update(
                "tenant-alpha",
                "e2ee-sse-1",
                E2eeVaultUpdateRequest {
                    expected_version: 1,
                    key_epoch: 2,
                    rebac_relation: Some("vault_auditor".into()),
                    revoke_vault: None,
                },
            )
            .expect("update");

        let events = h
            .adapter
            .build_sse_events("tenant-alpha", "e2ee-sse-1")
            .expect("sse");
        assert_eq!(events.len(), 3);
        for evt in &events {
            assert_eq!(evt.specversion, "1.0");
            assert_eq!(evt.event_type, EVENT_TYPE);
            assert_eq!(evt.tenant_id, "tenant-alpha");
            assert_eq!(evt.data["feature_id"], FEATURE_ID);
            assert_eq!(evt.data["zero_knowledge_enforced"], true);
        }

        let otel_events = h.otel.snapshot();
        assert_eq!(otel_events.len(), 2);
        assert_eq!(otel_events[0].feature_id, FEATURE_ID);
        assert_eq!(otel_events[0].action, "create");
        assert_eq!(otel_events[1].action, "update");
    }

    #[test]
    fn enforces_cross_tenant_isolation() {
        let h = make_harness(50.0);
        let req = valid_request(Some("e2ee-iso-1"));
        h.adapter
            .create("tenant-alpha", "idem-iso-1", req)
            .expect("create");

        assert_eq!(
            h.adapter
                .get("tenant-beta", "e2ee-iso-1")
                .unwrap_err()
                .status_code(),
            404
        );
        assert!(h.adapter.list("tenant-beta").is_empty());
        assert_eq!(
            h.adapter
                .soft_delete("tenant-beta", "e2ee-iso-1")
                .unwrap_err()
                .status_code(),
            404
        );
    }
}

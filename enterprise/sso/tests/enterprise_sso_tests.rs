use std::collections::BTreeMap;
use tempfile::tempdir;
use tera_rrj_enterprise_sso::{
    ENTITY_TABLE, EVENT_TYPE, EnterpriseSsoAdapter, FEATURE_ID, ROUTE_ALIAS, ROUTE_SHORT,
    SsoScimConfigRequest, SsoScimConfigUpdateRequest, sign_sso_assertion, verify_sso_assertion,
};
use tera_rrj_kernel::KernelError;

fn test_secret() -> Vec<u8> {
    b"super-secret-sso-signing-key-32b!!".to_vec()
}

fn sample_request(id: Option<&str>) -> SsoScimConfigRequest {
    let mut scim_group_mappings = BTreeMap::new();
    scim_group_mappings.insert("okta-ocr-readers".to_string(), "ocr:read".to_string());
    scim_group_mappings.insert("okta-ocr-writers".to_string(), "ocr:write".to_string());
    scim_group_mappings.insert("okta-admins".to_string(), "admin".to_string());
    SsoScimConfigRequest {
        id: id.map(str::to_string),
        protocol: "saml2".to_string(),
        issuer_url: "https://idp.example.com/saml2/metadata".to_string(),
        idp_entity_id: "urn:example:idp:okta".to_string(),
        scim_group_mappings,
        scim_members_count: 42,
        assertion_subject: Some("alice@example.com".to_string()),
        assertion_ttl_secs: Some(600),
        dag: None,
        correlation_id: Some("corr-f27-test".to_string()),
    }
}

#[test]
fn create_and_hmac_sha256_assertion_sign_and_verify() {
    let dir = tempdir().expect("tempdir");
    let secret = test_secret();
    let adapter = EnterpriseSsoAdapter::open(dir.path(), secret.clone()).expect("open adapter");

    let (resp, replayed) = adapter
        .create_or_replay("tenant-alpha", "idem-1", sample_request(Some("sso-1")))
        .expect("create");
    assert!(!replayed);
    assert_eq!(resp.feature_id, FEATURE_ID);
    assert_eq!(ROUTE_SHORT, "/api/v2/tera_rrj/sso");
    assert_eq!(
        ROUTE_ALIAS,
        "/api/v2/tera_rrj/sso-saml-oidc-scim-immutable-audit-log"
    );
    assert_eq!(
        EVENT_TYPE,
        "com.signet.r34.sso_saml_oidc_scim_immutable_audit_log.v1"
    );
    assert_eq!(ENTITY_TABLE, "tera_rrj_enterprise_scim_sync_f27");
    assert_eq!(resp.version, 1);
    assert_eq!(resp.protocol, "saml2");
    assert_eq!(resp.scim_members_count, 42);
    assert_eq!(adapter.usage_units("tenant-alpha"), 1);

    let now = resp.assertion_expires_at_epoch_secs - 10;
    let claims = adapter
        .verify_assertion(&resp.sso_assertion, "tenant-alpha", now)
        .expect("verify assertion");
    assert_eq!(claims.tenant_id, "tenant-alpha");
    assert_eq!(claims.subject, "alice@example.com");

    let events = adapter
        .build_sse_events("tenant-alpha", "sso-1")
        .expect("sse events");
    assert_eq!(events.len(), 2);
}

#[test]
fn short_signing_secret_fails_closed() {
    let dir = tempdir().expect("tempdir");
    let short_secret = b"too-short-secret".to_vec();
    let err = EnterpriseSsoAdapter::open(dir.path(), short_secret.clone());
    assert!(matches!(err, Err(KernelError::Validation(_))));

    let sign_err = sign_sso_assertion(
        &short_secret,
        "tenant-a",
        "https://idp.example.com",
        "user-1",
        300,
        1_000,
    );
    assert!(matches!(sign_err, Err(KernelError::Validation(_))));

    let verify_err = verify_sso_assertion(&short_secret, "sso1.aa.bb", "tenant-a", 1_000);
    assert!(matches!(verify_err, Err(KernelError::Validation(_))));
}

#[test]
fn non_https_and_ssrf_issuer_urls_are_rejected() {
    let dir = tempdir().expect("tempdir");
    let adapter = EnterpriseSsoAdapter::open(dir.path(), test_secret()).expect("open adapter");

    let blocked_issuers = [
        "http://idp.example.com/oidc",
        "https://127.0.0.1/oidc",
        "https://localhost:8443/oidc",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/idp",
        "https://[::1]/idp",
        "https://user:pass@idp.example.com/oidc",
        "https://metadata.google.internal/computeMetadata/v1",
    ];
    for (idx, issuer) in blocked_issuers.iter().enumerate() {
        let mut req = sample_request(Some(&format!("bad-issuer-{idx}")));
        req.issuer_url = (*issuer).to_string();
        let err = adapter.create_or_replay("tenant-a", &format!("idem-bad-{idx}"), req);
        assert!(
            matches!(err, Err(KernelError::Validation(_))),
            "expected rejection for issuer {issuer}"
        );
    }

    let mut bad_role = sample_request(Some("bad-role"));
    bad_role
        .scim_group_mappings
        .insert("grp".to_string(), "super-root-unknown".to_string());
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "idem-bad-role", bad_role),
        Err(KernelError::Validation(_))
    ));
}

#[test]
fn cross_tenant_expired_and_tampered_assertions_are_rejected() {
    let secret = test_secret();
    let token = sign_sso_assertion(
        &secret,
        "tenant-one",
        "https://idp.example.com",
        "bob@example.com",
        300,
        1_000,
    )
    .expect("sign");

    // Cross-tenant reuse rejected
    let cross_err = verify_sso_assertion(&secret, &token, "tenant-two", 1_100);
    assert!(matches!(cross_err, Err(KernelError::Validation(_))));

    // Expired token rejected
    let exp_err = verify_sso_assertion(&secret, &token, "tenant-one", 1_300);
    assert!(matches!(exp_err, Err(KernelError::Validation(_))));

    // Tampered signature rejected
    let mut tampered = token.clone();
    let last = tampered.pop().expect("non-empty token");
    tampered.push(if last == '0' { '1' } else { '0' });
    let sig_err = verify_sso_assertion(&secret, &tampered, "tenant-one", 1_100);
    assert!(matches!(sig_err, Err(KernelError::Validation(_))));

    // TTL bounds enforced
    assert!(matches!(
        sign_sso_assertion(
            &secret,
            "tenant-one",
            "https://idp.example.com",
            "bob",
            0,
            1_000
        ),
        Err(KernelError::Validation(_))
    ));
    assert!(matches!(
        sign_sso_assertion(
            &secret,
            "tenant-one",
            "https://idp.example.com",
            "bob",
            3_601,
            1_000
        ),
        Err(KernelError::Validation(_))
    ));
}

#[test]
fn idempotent_replay_and_conflict() {
    let dir = tempdir().expect("tempdir");
    let adapter = EnterpriseSsoAdapter::open(dir.path(), test_secret()).expect("open adapter");

    let req = sample_request(Some("sso-idem"));
    let (first, replayed_first) = adapter
        .create_or_replay("tenant-a", "same-key", req.clone())
        .expect("create");
    assert!(!replayed_first);

    let (second, replayed_second) = adapter
        .create_or_replay("tenant-a", "same-key", req)
        .expect("replay");
    assert!(replayed_second);
    assert_eq!(first.id, second.id);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let mut mutated = sample_request(Some("sso-idem"));
    mutated.scim_members_count = 99;
    let err = adapter.create_or_replay("tenant-a", "same-key", mutated);
    assert!(matches!(err, Err(KernelError::IdempotencyConflict(_))));
}

#[test]
fn tenant_isolation_blocks_cross_tenant_reads_and_lists() {
    let dir = tempdir().expect("tempdir");
    let adapter = EnterpriseSsoAdapter::open(dir.path(), test_secret()).expect("open adapter");

    adapter
        .create_or_replay("tenant-a", "idem-a", sample_request(Some("iso-1")))
        .expect("create tenant-a");

    assert!(adapter.get("tenant-a", "iso-1").is_ok());
    assert!(matches!(
        adapter.get("tenant-b", "iso-1"),
        Err(KernelError::NotFound(_))
    ));
    assert_eq!(adapter.list("tenant-a").len(), 1);
    assert!(adapter.list("tenant-b").is_empty());
}

#[test]
fn optimistic_locking_rejects_stale_version() {
    let dir = tempdir().expect("tempdir");
    let adapter = EnterpriseSsoAdapter::open(dir.path(), test_secret()).expect("open adapter");

    adapter
        .create_or_replay("tenant-a", "idem-upd", sample_request(Some("upd-1")))
        .expect("create");

    let updated = adapter
        .update_optimistic(
            "tenant-a",
            "upd-1",
            SsoScimConfigUpdateRequest {
                expected_version: 1,
                protocol: Some("oidc".to_string()),
                issuer_url: None,
                idp_entity_id: None,
                scim_group_mappings: None,
                scim_members_count: Some(50),
                assertion_ttl_secs: Some(1_200),
            },
        )
        .expect("update v1->v2");
    assert_eq!(updated.version, 2);
    assert_eq!(updated.protocol, "oidc");
    assert_eq!(updated.scim_members_count, 50);

    let stale = adapter.update_optimistic(
        "tenant-a",
        "upd-1",
        SsoScimConfigUpdateRequest {
            expected_version: 1,
            protocol: None,
            issuer_url: None,
            idp_entity_id: None,
            scim_group_mappings: None,
            scim_members_count: Some(60),
            assertion_ttl_secs: None,
        },
    );
    assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
}

#[test]
fn soft_delete_prevents_resurrection() {
    let dir = tempdir().expect("tempdir");
    let adapter = EnterpriseSsoAdapter::open(dir.path(), test_secret()).expect("open adapter");

    let req = sample_request(Some("del-1"));
    adapter
        .create_or_replay("tenant-a", "idem-del", req.clone())
        .expect("create");

    let deleted = adapter.soft_delete("tenant-a", "del-1").expect("delete");
    assert!(deleted.deleted_at_ms.is_some());
    assert!(matches!(
        adapter.get("tenant-a", "del-1"),
        Err(KernelError::NotFound(_))
    ));
    assert!(adapter.list("tenant-a").is_empty());

    let resurrect = adapter.create_or_replay("tenant-a", "idem-del-2", req);
    assert!(resurrect.is_err());
}

#[test]
fn wal_persistence_survives_adapter_restart() {
    let dir = tempdir().expect("tempdir");
    let secret = test_secret();

    let created = {
        let adapter = EnterpriseSsoAdapter::open(dir.path(), secret.clone()).expect("open 1");
        let (resp, _) = adapter
            .create_or_replay("tenant-p", "idem-p", sample_request(Some("wal-1")))
            .expect("create");
        adapter.set_tenant_degraded("tenant-p", true);
        let (degraded_resp, _) = adapter
            .create_or_replay("tenant-p", "idem-p2", sample_request(Some("wal-2")))
            .expect("create degraded");
        assert!(degraded_resp.degraded_mode);
        assert_eq!(degraded_resp.status, "degraded_local_rbac_cache");
        resp
    };

    let reopened = EnterpriseSsoAdapter::open(dir.path(), secret).expect("open 2");
    let fetched = reopened
        .get("tenant-p", "wal-1")
        .expect("get after restart");
    assert_eq!(fetched.id, created.id);
    assert_eq!(fetched.audit_checksum, created.audit_checksum);
    assert_eq!(fetched.scim_members_count, 42);
    assert_eq!(reopened.usage_units("tenant-p"), 2);
}

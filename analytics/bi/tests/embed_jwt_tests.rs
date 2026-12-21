use std::{fs, process::Command, sync::OnceLock};

use jsonwebtoken::{Algorithm, EncodingKey, Header, decode_header, get_current_timestamp};
use serde_json::json;
use tempfile::TempDir;
use tera_rrj_bi::embed_jwt::{EmbedJwtProfile, EmbedJwtSigner, EmbedJwtVerifier};
use tera_rrj_bi::{BiAnalyticsAdapter, ReportScheduleRequest, ReportScheduleUpdateRequest};
use tera_rrj_kernel::KernelError;

fn keys() -> &'static (Vec<u8>, Vec<u8>) {
    static KEYS: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let dir = TempDir::new().unwrap();
        let private = dir.path().join("test.key");
        let out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
            ])
            .arg(&private)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "failed to generate disposable test key"
        );
        let public = Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&private)
            .arg("-pubout")
            .output()
            .unwrap();
        assert!(
            public.status.success(),
            "failed to derive disposable public key"
        );
        (fs::read(private).unwrap(), public.stdout)
    })
}

fn req(id: &str) -> ReportScheduleRequest {
    ReportScheduleRequest {
        id: Some(id.into()),
        dashboard_id: "executive".into(),
        allowed_widgets: vec!["revenue".into(), "churn".into()],
        cron_schedule: "0 6 * * 1".into(),
        render_p95_ms: 120,
        embed_ttl_secs: 300,
        dag: None,
        correlation_id: None,
    }
}

fn profile() -> EmbedJwtProfile {
    EmbedJwtProfile::new("analytics-1", "https://issuer.example.test", "r37-embed").unwrap()
}

#[test]
fn signed_widget_grant_is_bound_to_subject_tenant_schedule_and_current_version() {
    let dir = TempDir::new().unwrap();
    let store = BiAnalyticsAdapter::open(dir.path()).unwrap();
    store
        .create_or_replay("alpha", "schedule-a", req("alpha-one"))
        .unwrap();
    store
        .create_or_replay("alpha", "schedule-other", req("alpha-other"))
        .unwrap();
    store
        .create_or_replay("beta", "schedule-b", req("beta-one"))
        .unwrap();
    let signer = EmbedJwtSigner::from_rsa_pem(profile(), &keys().0).unwrap();
    let verifier = EmbedJwtVerifier::from_rsa_pem(profile(), &keys().1).unwrap();
    let grant = store
        .service
        .issue_embed_grant(
            &signer,
            "alpha",
            "actor-a",
            "alpha-one",
            &["revenue".into()],
        )
        .unwrap();
    assert_eq!(decode_header(&grant.token).unwrap().alg, Algorithm::RS256);
    assert!(grant.expires_at_epoch_secs > get_current_timestamp());
    store
        .service
        .verify_embed_widget(
            &verifier,
            &grant.token,
            "alpha",
            "actor-a",
            "alpha-one",
            "revenue",
        )
        .unwrap();
    for (tenant, subject, schedule, widget) in [
        ("alpha", "actor-b", "alpha-one", "revenue"),
        ("beta", "actor-a", "beta-one", "revenue"),
        ("alpha", "actor-a", "alpha-other", "revenue"),
        ("alpha", "actor-a", "alpha-one", "churn"),
    ] {
        assert!(
            store
                .service
                .verify_embed_widget(&verifier, &grant.token, tenant, subject, schedule, widget)
                .is_err()
        );
    }
    assert!(
        store
            .service
            .issue_embed_grant(
                &signer,
                "alpha",
                "actor-a",
                "alpha-one",
                &["invented".into()]
            )
            .is_err()
    );
    let wal = fs::read_to_string(dir.path().join("tera_rrj_report_schedules_f23.wal")).unwrap();
    assert!(!wal.contains(&grant.token) && !wal.contains("embed_token"));
    store
        .update_optimistic(
            "alpha",
            "alpha-one",
            ReportScheduleUpdateRequest {
                expected_version: 1,
                allowed_widgets: None,
                cron_schedule: Some("0 7 * * 1".into()),
                render_p95_ms: None,
                embed_ttl_secs: None,
            },
        )
        .unwrap();
    assert!(
        store
            .service
            .verify_embed_widget(
                &verifier,
                &grant.token,
                "alpha",
                "actor-a",
                "alpha-one",
                "revenue"
            )
            .is_err()
    );
    let current = store
        .service
        .issue_embed_grant(
            &signer,
            "alpha",
            "actor-a",
            "alpha-one",
            &["revenue".into()],
        )
        .unwrap();
    assert!(
        store
            .service
            .verify_embed_widget(
                &verifier,
                &current.token,
                "alpha",
                "actor-a",
                "alpha-one",
                "revenue"
            )
            .is_ok()
    );
    store.soft_delete("alpha", "alpha-one").unwrap();
    assert!(
        store
            .service
            .verify_embed_widget(
                &verifier,
                &current.token,
                "alpha",
                "actor-a",
                "alpha-one",
                "revenue"
            )
            .is_err()
    );
}

#[test]
fn identical_external_schedule_ids_are_isolated_and_same_tenant_duplicates_rejected() {
    let dir = TempDir::new().unwrap();
    let store = BiAnalyticsAdapter::open(dir.path()).unwrap();
    store
        .create_or_replay("alpha", "operation", req("shared"))
        .unwrap();
    store
        .create_or_replay("beta", "operation", req("shared"))
        .unwrap();
    assert_eq!(store.get("alpha", "shared").unwrap().tenant_id, "alpha");
    assert_eq!(store.get("beta", "shared").unwrap().tenant_id, "beta");
    assert!(matches!(
        store.create_or_replay("alpha", "other", req("shared")),
        Err(KernelError::IdempotencyConflict(_))
    ));
    let signer = EmbedJwtSigner::from_rsa_pem(profile(), &keys().0).unwrap();
    let verifier = EmbedJwtVerifier::from_rsa_pem(profile(), &keys().1).unwrap();
    let grant = store
        .service
        .issue_embed_grant(&signer, "alpha", "actor-a", "shared", &["revenue".into()])
        .unwrap();
    assert!(
        store
            .service
            .verify_embed_widget(
                &verifier,
                &grant.token,
                "beta",
                "actor-a",
                "shared",
                "revenue"
            )
            .is_err()
    );
}

#[test]
fn expired_or_wrong_audience_grants_and_degraded_status_fail_closed() {
    let dir = TempDir::new().unwrap();
    let store = BiAnalyticsAdapter::open(dir.path()).unwrap();
    store
        .create_or_replay("alpha", "schedule-a", req("alpha-one"))
        .unwrap();
    let verifier = EmbedJwtVerifier::from_rsa_pem(profile(), &keys().1).unwrap();
    let signer = EmbedJwtSigner::from_rsa_pem(profile(), &keys().0).unwrap();
    let now = get_current_timestamp();
    let mut header = Header::new(Algorithm::RS256);
    header.typ = Some("tera-rrj-r37-embed+jwt".into());
    header.kid = Some("analytics-1".into());
    let test_key = EncodingKey::from_rsa_pem(&keys().0).unwrap();
    let signed_fixture =
        |aud: &str, issued: u64, expires: u64| {
            jsonwebtoken::encode(
        &header, &json!({
            "iss":"https://issuer.example.test","aud":aud,"sub":"actor-a","tenant":"alpha",
            "dashboard":"executive","schedule":"alpha-one","version":1,"widgets":["revenue"],
            "iat":issued,"nbf":issued,"exp":expires,
        }), &test_key).unwrap()
        };
    for fixture in [
        signed_fixture("r37-embed", now - 10, now - 1),
        signed_fixture("another-service", now, now + 300),
        signed_fixture("r37-embed", now + 60, now + 100),
    ] {
        assert!(
            store
                .service
                .verify_embed_widget(
                    &verifier,
                    &fixture,
                    "alpha",
                    "actor-a",
                    "alpha-one",
                    "revenue"
                )
                .is_err()
        );
    }
    assert!(EmbedJwtSigner::from_rsa_pem(profile(), b"not-pem").is_err());
    assert!(EmbedJwtVerifier::from_rsa_pem(profile(), b"not-pem").is_err());
    let grant = store
        .service
        .issue_embed_grant(
            &signer,
            "alpha",
            "actor-a",
            "alpha-one",
            &["revenue".into()],
        )
        .unwrap();
    store.set_tenant_degraded("alpha", true);
    assert!(matches!(
        store.service.issue_embed_grant(
            &signer,
            "alpha",
            "actor-a",
            "alpha-one",
            &["revenue".into()]
        ),
        Err(KernelError::RateLimited(_))
    ));
    assert!(matches!(
        store.service.verify_embed_widget(
            &verifier,
            &grant.token,
            "alpha",
            "actor-a",
            "alpha-one",
            "revenue"
        ),
        Err(KernelError::RateLimited(_))
    ));
}

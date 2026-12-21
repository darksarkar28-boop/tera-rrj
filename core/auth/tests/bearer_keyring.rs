use std::{fs, io::Write, path::Path, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use tera_rrj_auth::{
    AuthGuard, BearerConfig, FileBearerKeyring, IncomingAuthHeaders, PersistentFileAuthStore,
    RequiredRole, SignedTokenClaims, ValidatedEnvConfig, sign_bearer_token,
};

fn key(id: &str, byte: u8, until: Option<u64>) -> Value {
    json!({"id": id, "secret_b64url": URL_SAFE_NO_PAD.encode([byte; 32]), "verify_until_ms": until})
}

fn publish(path: &Path, contents: &Value) {
    let mut staged = tempfile::NamedTempFile::new_in(path.parent().unwrap()).unwrap();
    write!(staged, "{contents}").unwrap();
    staged.persist(path).unwrap();
}

fn claims(exp_ms: u64) -> SignedTokenClaims {
    SignedTokenClaims {
        sub: "actor".into(),
        tenant_id: "tenant".into(),
        roles: vec!["viewer".into()],
        exp_ms,
    }
}

#[test]
fn atomic_rotation_preserves_old_tokens_only_until_retirement() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    publish(
        &path,
        &json!({"active_key_id":"old","keys":[key("old",1,None)]}),
    );
    let issuer = FileBearerKeyring::open(&path).unwrap();
    let first = issuer.sign_at(&claims(200), 100).unwrap();
    assert!(first.starts_with("v2.old."));
    publish(
        &path,
        &json!({"active_key_id":"new","keys":[key("old",1,Some(150)),key("new",2,None)]}),
    );
    assert!(issuer.verify(&first, 149).is_ok());
    assert!(issuer.verify(&first, 150).is_err());
    let second = issuer.sign_at(&claims(200), 151).unwrap();
    assert!(second.starts_with("v2.new."));
    assert_eq!(issuer.verify(&second, 152).unwrap().tenant_id, "tenant");
    assert!(issuer.verify(&second, 200).is_err());
    assert!(issuer.sign_at(&claims(2_000_000), 100).is_err());
}

#[test]
fn guard_reloads_and_legacy_tokens_require_an_explicit_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let legacy_secret = ValidatedEnvConfig::from_secret(&[7; 32]).unwrap();
    let legacy = sign_bearer_token(&claims(200), &legacy_secret).unwrap();
    let keys = vec![key("new", 8, None), key("old", 7, Some(160))];
    publish(&path, &json!({"active_key_id":"new","keys":keys}));
    let reader = FileBearerKeyring::open(&path).unwrap();
    let store = Arc::new(PersistentFileAuthStore::open(dir.path().join("auth.json")).unwrap());
    let guard = AuthGuard::with_bearer_config(store, BearerConfig::Reloading(reader.clone()));
    let legacy_header = IncomingAuthHeaders {
        authorization: Some(format!("Bearer {legacy}")),
        ..Default::default()
    };
    assert!(
        guard
            .authorize(&legacy_header, None, RequiredRole::Read, 100)
            .is_err()
    );
    publish(
        &path,
        &json!({"active_key_id":"new","keys":keys,"legacy":{"key_id":"old","verify_until_ms":140}}),
    );
    assert!(
        guard
            .authorize(&legacy_header, Some("tenant"), RequiredRole::Read, 139)
            .is_ok()
    );
    assert!(
        guard
            .authorize(&legacy_header, None, RequiredRole::Read, 140)
            .is_err()
    );
    let fresh = reader.sign_at(&claims(200), 140).unwrap();
    let fresh_header = IncomingAuthHeaders {
        authorization: Some(format!("Bearer {fresh}")),
        ..Default::default()
    };
    assert!(
        guard
            .authorize(&fresh_header, Some("tenant"), RequiredRole::Read, 141)
            .is_ok()
    );
    fs::remove_file(&path).unwrap();
    assert!(
        guard
            .authorize(&fresh_header, None, RequiredRole::Read, 142)
            .is_err()
    );
}

#[test]
fn invalid_update_does_not_keep_using_a_cached_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    publish(
        &path,
        &json!({"active_key_id":"one","keys":[key("one",12,None)]}),
    );
    let ring = FileBearerKeyring::open(&path).unwrap();
    let token = ring.sign_at(&claims(200), 100).unwrap();
    publish(
        &path,
        &json!({"active_key_id":"one","keys":[key("one",12,None),key("one",13,None)]}),
    );
    assert!(ring.verify(&token, 101).is_err());
    assert!(ring.sign_at(&claims(200), 101).is_err());
    assert!(FileBearerKeyring::open(&path).is_err());
}

#[cfg(unix)]
#[test]
fn world_readable_secret_file_is_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    publish(
        &path,
        &json!({"active_key_id":"one","keys":[key("one",12,None)]}),
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(FileBearerKeyring::open(&path).is_err());
}

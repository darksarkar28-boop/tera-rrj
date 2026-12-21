//! Schema, zero-knowledge envelope validation, and constant-time AAD verification
//! for Feature `R34-F18` (R08 Zero-Knowledge E2EE Sensitive Vault Mode).

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tera_rrj_kernel::{AuditTransition, DagEdge, DagNode, KernelError};

pub const FEATURE_ID: &str = "R34-F18";
pub const ENTITY_TABLE: &str = "tera_rrj_security_audit_ledger_f18";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/e2ee";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r08-zero-knowledge-e2ee-sensitive-vault-mode";
pub const EVENT_TYPE: &str = "com.signet.r34.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";

pub const ALLOWED_CIPHER_SUITES: &[&str] = &["AES-256-GCM", "XCHACHA20-POLY1305"];
pub const ALLOWED_KEY_WRAP_ALGS: &[&str] = &["X25519-HKDF-SHA256", "RSA-OAEP-SHA256"];
pub const ALLOWED_REBAC_RELATIONS: &[&str] = &["vault_reader", "vault_owner", "vault_auditor"];

/// Unified error type for `R34-F18` mapped deterministically to HTTP status codes.
pub type E2eeVaultError = KernelError;

/// Client-submitted Zero-Knowledge E2EE vault envelope request.
///
/// The server never accepts or stores plaintext payloads or raw private keys;
/// only client-encrypted ciphertext, nonce, and BLAKE3 AAD digest are processed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeVaultRequest {
    pub id: Option<String>,
    pub vault_id: String,
    pub cipher_suite: String,
    pub key_wrap_alg: String,
    pub client_ciphertext_hex: String,
    pub nonce_hex: String,
    pub aad_blake3_hex: String,
    pub zero_knowledge_enforced: bool,
    pub rebac_relation: String,
    #[serde(default)]
    pub dag: Vec<DagNode>,
    #[serde(default)]
    pub dag_edges: Vec<DagEdge>,
    pub correlation_id: Option<String>,
}

/// Optimistically locked update request for key-epoch rotation, ReBAC relation updates,
/// or vault revocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeVaultUpdateRequest {
    pub expected_version: u64,
    pub key_epoch: u32,
    pub rebac_relation: Option<String>,
    pub revoke_vault: Option<bool>,
}

/// Persisted zero-knowledge E2EE vault record stored inside the WAL repository.
///
/// Never stores plaintext or raw private key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eeVaultRecord {
    pub id: String,
    pub tenant_id: String,
    pub vault_id: String,
    pub cipher_suite: String,
    pub key_wrap_alg: String,
    pub key_epoch: u32,
    pub client_ciphertext_hex: String,
    pub nonce_hex: String,
    pub aad_blake3_hex: String,
    pub ciphertext_blake3: String,
    pub zero_knowledge_enforced: bool,
    pub rebac_relation: String,
    pub revoked: bool,
    pub status: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// API response representing a verified zero-knowledge E2EE vault envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eeVaultResponse {
    pub id: String,
    pub tenant_id: String,
    pub vault_id: String,
    pub cipher_suite: String,
    pub key_wrap_alg: String,
    pub key_epoch: u32,
    pub client_ciphertext_hex: String,
    pub nonce_hex: String,
    pub aad_blake3_hex: String,
    pub ciphertext_blake3: String,
    pub zero_knowledge_enforced: bool,
    pub rebac_relation: String,
    pub revoked: bool,
    pub status: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl From<E2eeVaultRecord> for E2eeVaultResponse {
    fn from(mut rec: E2eeVaultRecord) -> Self {
        if rec.revoked {
            rec.client_ciphertext_hex.clear();
            rec.nonce_hex.clear();
            rec.aad_blake3_hex.clear();
        }
        Self {
            id: rec.id,
            tenant_id: rec.tenant_id,
            vault_id: rec.vault_id,
            cipher_suite: rec.cipher_suite,
            key_wrap_alg: rec.key_wrap_alg,
            key_epoch: rec.key_epoch,
            client_ciphertext_hex: rec.client_ciphertext_hex,
            nonce_hex: rec.nonce_hex,
            aad_blake3_hex: rec.aad_blake3_hex,
            ciphertext_blake3: rec.ciphertext_blake3,
            zero_knowledge_enforced: rec.zero_knowledge_enforced,
            rebac_relation: rec.rebac_relation,
            revoked: rec.revoked,
            status: rec.status,
            degraded_mode: rec.degraded_mode,
            execution_plan: rec.execution_plan,
            audit_checksum: rec.audit_checksum,
            transitions: rec.transitions,
            version: rec.version,
            created_at_ms: rec.created_at_ms,
            updated_at_ms: rec.updated_at_ms,
        }
    }
}

/// Constant-time verification of a 64-character (32-byte) BLAKE3 AAD digest
/// using `subtle::ConstantTimeEq`.
#[must_use]
pub fn verify_aad_blake3_ct(expected_hex: &str, provided_hex: &str) -> bool {
    let Ok(expected_bytes) = hex::decode(expected_hex.trim()) else {
        return false;
    };
    let Ok(provided_bytes) = hex::decode(provided_hex.trim()) else {
        return false;
    };
    if expected_bytes.len() != 32 || provided_bytes.len() != 32 {
        return false;
    }
    bool::from(expected_bytes.as_slice().ct_eq(provided_bytes.as_slice()))
}

/// Computes a deterministic BLAKE3 digest over the encrypted vault envelope
/// without ever inspecting plaintext.
#[must_use]
pub fn compute_ciphertext_envelope_digest(
    vault_id: &str,
    cipher_suite: &str,
    key_wrap_alg: &str,
    client_ciphertext_hex: &str,
    nonce_hex: &str,
    aad_blake3_hex: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tera-rrj:r34-f18:zk-e2ee:v1|");
    hasher.update(vault_id.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(cipher_suite.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(key_wrap_alg.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(client_ciphertext_hex.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(nonce_hex.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(aad_blake3_hex.trim().to_ascii_lowercase().as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

/// Validates that a ReBAC relation is on the vault allowlist.
pub fn validate_rebac_relation(relation: &str) -> Result<(), E2eeVaultError> {
    if !ALLOWED_REBAC_RELATIONS.contains(&relation.trim()) {
        return Err(E2eeVaultError::Validation(format!(
            "unsupported rebac_relation '{relation}'; allowed: {}",
            ALLOWED_REBAC_RELATIONS.join(", ")
        )));
    }
    Ok(())
}

/// Strictly validates a zero-knowledge E2EE vault request, returning `400` on any violation.
pub fn validate_request(req: &E2eeVaultRequest) -> Result<(), E2eeVaultError> {
    let vault_id = req.vault_id.trim();
    if vault_id.is_empty() || vault_id.contains("..") || vault_id.chars().any(char::is_control) {
        return Err(E2eeVaultError::Validation(
            "vault_id must be non-empty and must not contain path traversal or control characters"
                .into(),
        ));
    }

    if !req.zero_knowledge_enforced {
        return Err(E2eeVaultError::Validation(
            "zero_knowledge_enforced must be true; server never accepts plaintext or raw private keys"
                .into(),
        ));
    }

    if !ALLOWED_CIPHER_SUITES.contains(&req.cipher_suite.trim()) {
        return Err(E2eeVaultError::Validation(format!(
            "unsupported cipher_suite '{}'; allowed: {}",
            req.cipher_suite,
            ALLOWED_CIPHER_SUITES.join(", ")
        )));
    }

    if !ALLOWED_KEY_WRAP_ALGS.contains(&req.key_wrap_alg.trim()) {
        return Err(E2eeVaultError::Validation(format!(
            "unsupported key_wrap_alg '{}'; allowed: {}",
            req.key_wrap_alg,
            ALLOWED_KEY_WRAP_ALGS.join(", ")
        )));
    }

    let ciphertext = req.client_ciphertext_hex.trim();
    if ciphertext.len() < 32 || hex::decode(ciphertext).is_err() {
        return Err(E2eeVaultError::Validation(
            "client_ciphertext_hex must be non-empty even-length valid hex of at least 32 characters"
                .into(),
        ));
    }

    let nonce = req.nonce_hex.trim();
    if (nonce.len() != 24 && nonce.len() != 48) || hex::decode(nonce).is_err() {
        return Err(E2eeVaultError::Validation(
            "nonce_hex must be valid hex of length 24 (96-bit) or 48 (192-bit) characters".into(),
        ));
    }

    let aad = req.aad_blake3_hex.trim();
    if aad.len() != 64 || hex::decode(aad).is_err() {
        return Err(E2eeVaultError::Validation(
            "aad_blake3_hex must be a valid 64-character lowercase/uppercase hex BLAKE3 digest"
                .into(),
        ));
    }

    validate_rebac_relation(&req.rebac_relation)?;

    Ok(())
}

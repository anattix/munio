//! Reference `munio-crypto` verifier adapter for all seven `munio-policy` cryptographic
//! verification ports.
//!
//! [`PolicyCryptoVerifier`] bridges [`AutoCorrectAuthorizationVerifier`],
//! [`OwnershipLedgerVerifier`], [`DesiredScopeVerifier`], [`DeletionReceiptVerifier`],
//! [`DistributionRightsVerifier`], [`LegalHoldSnapshotVerifier`], and
//! [`RetentionProvenanceVerifier`] onto [`verify_cosignature_envelope_with_policy`] with strict
//! per-role domain separation, canonical MCJ-1 subject tagging, and explicit per-authority grant
//! authorization (never accepting an arbitrary key from a global trusted-key pool).

use std::collections::BTreeMap;

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::{self, JsonValue};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, SignatureDomain, SignatureSuite,
    VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, ComponentSignature, TrustedComponentKey,
    verify_cosignature_envelope_with_policy,
};

use crate::compiler::{AutoCorrectAuthorization, AutoCorrectAuthorizationVerifier};
use crate::compliance::{
    DistributionMode, DistributionRightsRecord, DistributionRightsVerifier, LegalHoldSnapshot,
    LegalHoldSnapshotVerifier, RetentionProvenanceSnapshot, RetentionProvenanceVerifier,
};
use crate::document::PolicyLifecycleMode;
use crate::error::PolicyError;
use crate::prune::{
    CompleteScopeDeclaration, DeletionConfirmation, DeletionReceiptVerifier, DesiredScopeVerifier,
    OwnershipLedgerSnapshot, OwnershipLedgerVerifier,
};

/// Maximum raw byte length of a single component signature (covers Ed25519 = 64 B,
/// ML-DSA-65 = 3,309 B, ML-DSA-87 = 4,627 B, SLH-DSA-SHA2-192s = 16,224 B, and
/// SLH-DSA-SHA2-256s = 29,792 B).
pub const MAX_COMPONENT_SIGNATURE_BYTES: usize = 32_768;

/// Sum of standard raw signature byte lengths for the largest admitted signature suite
/// (`cnsa2-mldsa87-slh256s-01`: ML-DSA-87 4,627 B + SLH-DSA-SHA2-256s 29,792 B = 34,419 B).
pub const MAX_ADMITTED_SUITE_RAW_SIGNATURE_BYTES: usize = 4_627 + 29_792;

/// Reserved byte budget for canonical MCJ-1 envelope headers, digests, and component metadata.
pub const MAX_DETACHED_ENVELOPE_METADATA_BYTES: usize = 8_192;

/// Maximum byte length of a single component `algorithm` identifier.
pub const MAX_COMPONENT_ALGORITHM_BYTES: usize = 64;

/// Maximum byte length of a single component `key_id` identifier.
pub const MAX_COMPONENT_KEY_ID_BYTES: usize = 256;

/// Maximum encoded byte length admitted for a detached co-signature envelope.
///
/// Sized above `2 * MAX_ADMITTED_SUITE_RAW_SIGNATURE_BYTES + MAX_DETACHED_ENVELOPE_METADATA_BYTES`
/// so every admitted signature suite (including hex-encoded `cnsa2-mldsa87-slh256s-01`) fits with
/// explicit headroom while bounding allocation and parser work fail-closed.
pub const MAX_DETACHED_ENVELOPE_BYTES: usize = 131_072;

/// Maximum number of co-signature components admitted in a detached co-signature envelope.
pub const MAX_COMPONENT_SIGNATURES: usize = 8;

const _: () = assert!(
    MAX_ADMITTED_SUITE_RAW_SIGNATURE_BYTES * 2 + MAX_DETACHED_ENVELOPE_METADATA_BYTES
        <= MAX_DETACHED_ENVELOPE_BYTES
);

/// Canonical MCJ-1 subject kind tag for signed [`AutoCorrectAuthorization`] records.
pub const AUTOCORRECT_AUTHORIZATION_SUBJECT_KIND: &str =
    "munio.policy.autocorrect-authorization.v1";

/// Canonical MCJ-1 subject kind tag for signed [`OwnershipLedgerSnapshot`] records.
pub const OWNERSHIP_LEDGER_SUBJECT_KIND: &str = "munio.policy.ownership-ledger.v1";

/// Canonical MCJ-1 subject kind tag for signed [`CompleteScopeDeclaration`] records.
pub const DESIRED_SCOPE_SUBJECT_KIND: &str = "munio.policy.desired-scope.v1";

/// Canonical MCJ-1 subject kind tag for signed [`DeletionConfirmation`] records.
pub const DELETION_CONFIRMATION_SUBJECT_KIND: &str = "munio.policy.deletion-confirmation.v1";

/// Canonical MCJ-1 subject kind tag for signed [`DistributionRightsRecord`] records.
pub const DISTRIBUTION_RIGHTS_SUBJECT_KIND: &str = "munio.policy.distribution-rights.v1";

/// Canonical MCJ-1 subject kind tag for signed [`LegalHoldSnapshot`] records.
pub const LEGAL_HOLD_SNAPSHOT_SUBJECT_KIND: &str = "munio.policy.legal-hold-snapshot.v1";

/// Canonical MCJ-1 subject kind tag for signed [`RetentionProvenanceSnapshot`] records.
pub const RETENTION_PROVENANCE_SUBJECT_KIND: &str = "munio.policy.retention-provenance.v1";

/// Cryptographic policy context forwarded to [`verify_cosignature_envelope_with_policy`].
#[derive(Debug, Clone, Copy)]
pub struct PolicyCryptoContext<'a> {
    /// Active Munio cryptographic profile.
    pub profile: CryptoProfile,
    /// Required co-signature suite under `profile`.
    pub expected_suite: SignatureSuite,
    /// Active profile epoch (`0` for hybrid genesis without explicit selection record).
    pub profile_epoch: u64,
    /// Optional verified cryptographic profile selection witness.
    pub selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified cryptographic profile exception witness (for reduced suites).
    pub exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Optional observed assurance label asserted by the caller.
    pub observed_assurance_label: Option<AssuranceLabel>,
}

impl PolicyCryptoContext<'static> {
    /// Construct the default hybrid defense-in-depth genesis policy context
    /// (`mns3-ed25519-mldsa65-slh192s-01`, `profile_epoch = 0`).
    #[must_use]
    pub const fn hybrid_genesis() -> Self {
        Self {
            profile: CryptoProfile::HybridDefenseInDepth,
            expected_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            profile_epoch: 0,
            selection: None,
            exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
        }
    }
}

/// Explicit per-authority grant authorizing `principal_id` to sign [`AutoCorrectAuthorization`]
/// records for `(tenant_id, scope_id)` up to `max_mode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoCorrectAuthorityGrant {
    /// Authorized owning tenant identifier.
    pub tenant_id: TenantId,
    /// Authorized governance principal identifier.
    pub principal_id: PrincipalId,
    /// Authorized scope identifier.
    pub scope_id: String,
    /// Maximum lifecycle mode this principal is permitted to authorize for `(tenant_id, scope_id)`.
    pub max_mode: PolicyLifecycleMode,
    /// Ordered trusted component keys bound strictly to this grant.
    pub trusted_keys: Vec<TrustedComponentKey>,
}

/// Explicit per-authority grant authorizing `signer` to attest [`OwnershipLedgerSnapshot`]
/// records for `(tenant_id, target_scope_id, scope_family)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipLedgerAuthorityGrant {
    /// Authorized owning tenant identifier.
    pub tenant_id: TenantId,
    /// Authorized target leaf scope identifier.
    pub target_scope_id: String,
    /// Authorized scope / resource family identifier.
    pub scope_family: String,
    /// Authorized canonical signer identifier.
    pub signer: String,
    /// Ordered trusted component keys bound strictly to this grant.
    pub trusted_keys: Vec<TrustedComponentKey>,
}

/// Explicit per-authority grant authorizing `signer` to attest [`CompleteScopeDeclaration`]
/// records for `(tenant_id, target_scope_id, scope_family, owner)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredScopeAuthorityGrant {
    /// Authorized owning tenant identifier.
    pub tenant_id: TenantId,
    /// Authorized target leaf scope identifier.
    pub target_scope_id: String,
    /// Authorized scope / resource family identifier.
    pub scope_family: String,
    /// Authorized policy owner identifier.
    pub owner: String,
    /// Authorized canonical signer identifier.
    pub signer: String,
    /// Ordered trusted component keys bound strictly to this grant.
    pub trusted_keys: Vec<TrustedComponentKey>,
}

/// Explicit per-authority grant authorizing `signer` to attest [`DeletionConfirmation`] receipts
/// for `(tenant_id, target_scope_id, scope_family, owner)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionReceiptAuthorityGrant {
    /// Authorized owning tenant identifier.
    pub tenant_id: TenantId,
    /// Authorized target leaf scope identifier.
    pub target_scope_id: String,
    /// Authorized scope / resource family identifier.
    pub scope_family: String,
    /// Authorized policy owner identifier.
    pub owner: String,
    /// Authorized canonical executor signer identifier.
    pub signer: String,
    /// Ordered trusted component keys bound strictly to this grant.
    pub trusted_keys: Vec<TrustedComponentKey>,
}

/// Explicit per-authority grant authorizing `reviewed_by` to approve [`DistributionRightsRecord`]
/// artifacts for `(tenant_id, pack_id, framework_version, distribution_mode)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributionRightsAuthorityGrant {
    /// Authorized tenant scope (`None` strictly matches shared built-in catalog rights records;
    /// `Some(tid)` strictly matches customer-supplied rights records for tenant `tid`).
    pub tenant_id: Option<TenantId>,
    /// Authorized compliance pack identifier.
    pub pack_id: String,
    /// Authorized catalog framework version.
    pub framework_version: String,
    /// Authorized distribution mode.
    pub distribution_mode: DistributionMode,
    /// Authorized reviewing principal identifier.
    pub reviewed_by: PrincipalId,
    /// Ordered trusted component keys bound strictly to this grant.
    pub trusted_keys: Vec<TrustedComponentKey>,
}

/// Explicit per-authority grant authorizing `attested_by` to attest complete
/// [`LegalHoldSnapshot`] artifacts for `(tenant_id, subject_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalHoldSnapshotAuthorityGrant {
    /// Authorized owning tenant identifier.
    pub tenant_id: TenantId,
    /// Authorized canonical dataset or subject identifier.
    pub subject_id: String,
    /// Authorized attesting governance principal identifier.
    pub attested_by: PrincipalId,
    /// Ordered trusted component keys bound strictly to this grant.
    pub trusted_keys: Vec<TrustedComponentKey>,
}

/// Explicit per-authority grant authorizing `attested_by` to attest
/// [`RetentionProvenanceSnapshot`] records for `(tenant_id, subject_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionProvenanceAuthorityGrant {
    /// Authorized owning tenant identifier.
    pub tenant_id: TenantId,
    /// Authorized canonical dataset or subject identifier.
    pub subject_id: String,
    /// Authorized attesting governance principal identifier.
    pub attested_by: PrincipalId,
    /// Ordered trusted component keys bound strictly to this grant.
    pub trusted_keys: Vec<TrustedComponentKey>,
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn decode_hex_lower(raw: &str, max_decoded_bytes: usize) -> Option<Vec<u8>> {
    let raw_bytes = raw.as_bytes();
    if raw_bytes.is_empty() || !raw_bytes.len().is_multiple_of(2) {
        return None;
    }
    let decoded_len = raw_bytes.len() / 2;
    if decoded_len > max_decoded_bytes {
        return None;
    }
    let mut out = Vec::with_capacity(decoded_len);
    let (pairs, _remainder) = raw_bytes.as_chunks::<2>();
    for &[hi_byte, lo_byte] in pairs {
        let hi = decode_hex_nibble(hi_byte)?;
        let lo = decode_hex_nibble(lo_byte)?;
        out.push(hi * 16 + lo);
    }
    Some(out)
}

/// Encode a [`CoSignatureEnvelope`] into canonical detached MCJ-1 wire bytes (excluding
/// `canonical_subject`, which the verifier reconstructs deterministically from the signed record).
///
/// # Errors
///
/// Returns [`PolicyError::InvalidDocument`], [`PolicyError::BoundExceeded`], or
/// [`PolicyError::Mcj1`] if component counts, fields, or encoded byte size violate bounds.
pub fn encode_detached_cosignature_envelope(
    envelope: &CoSignatureEnvelope,
) -> Result<Vec<u8>, PolicyError> {
    if envelope.components.is_empty() {
        return Err(PolicyError::InvalidDocument(
            "detached co-signature envelope requires at least one component signature".to_owned(),
        ));
    }
    if envelope.components.len() > MAX_COMPONENT_SIGNATURES {
        return Err(PolicyError::BoundExceeded {
            collection: "cosignature_components",
            max: MAX_COMPONENT_SIGNATURES,
            found: envelope.components.len(),
        });
    }
    let mut components_json = Vec::with_capacity(envelope.components.len());
    for comp in &envelope.components {
        if comp.algorithm.is_empty() || comp.key_id.is_empty() || comp.signature.is_empty() {
            return Err(PolicyError::InvalidDocument(
                "detached co-signature component requires non-empty algorithm, key_id, and signature"
                    .to_owned(),
            ));
        }
        if comp.algorithm.len() > MAX_COMPONENT_ALGORITHM_BYTES {
            return Err(PolicyError::BoundExceeded {
                collection: "cosignature_component_algorithm",
                max: MAX_COMPONENT_ALGORITHM_BYTES,
                found: comp.algorithm.len(),
            });
        }
        if comp.key_id.len() > MAX_COMPONENT_KEY_ID_BYTES {
            return Err(PolicyError::BoundExceeded {
                collection: "cosignature_component_key_id",
                max: MAX_COMPONENT_KEY_ID_BYTES,
                found: comp.key_id.len(),
            });
        }
        if comp.signature.len() > MAX_COMPONENT_SIGNATURE_BYTES {
            return Err(PolicyError::BoundExceeded {
                collection: "cosignature_component_bytes",
                max: MAX_COMPONENT_SIGNATURE_BYTES,
                found: comp.signature.len(),
            });
        }
        let mut comp_obj = BTreeMap::new();
        comp_obj.insert(
            "algorithm".to_owned(),
            JsonValue::String(comp.algorithm.clone()),
        );
        comp_obj.insert("key_id".to_owned(), JsonValue::String(comp.key_id.clone()));
        comp_obj.insert(
            "signature_hex".to_owned(),
            JsonValue::String(encode_hex_lower(&comp.signature)),
        );
        components_json.push(JsonValue::Object(comp_obj));
    }
    let mut root = BTreeMap::new();
    root.insert(
        "domain".to_owned(),
        JsonValue::String(envelope.domain.as_str().to_owned()),
    );
    root.insert(
        "suite".to_owned(),
        JsonValue::String(envelope.suite.as_str().to_owned()),
    );
    root.insert(
        "subject_sha256".to_owned(),
        JsonValue::String(envelope.subject_sha256.to_hex()),
    );
    root.insert(
        "subject_sha512".to_owned(),
        JsonValue::String(envelope.subject_sha512.to_hex()),
    );
    root.insert("components".to_owned(), JsonValue::Array(components_json));

    let canonical = JsonValue::Object(root)
        .to_canonical_string()
        .map_err(PolicyError::Mcj1)?;
    if canonical.len() > MAX_DETACHED_ENVELOPE_BYTES {
        return Err(PolicyError::BoundExceeded {
            collection: "detached_cosignature_envelope_bytes",
            max: MAX_DETACHED_ENVELOPE_BYTES,
            found: canonical.len(),
        });
    }
    Ok(canonical.into_bytes())
}

fn require_string_field<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, PolicyError> {
    match obj.get(key) {
        Some(JsonValue::String(s)) if !s.is_empty() => Ok(s.as_str()),
        _ => Err(PolicyError::InvalidDocument(format!(
            "detached co-signature envelope missing non-empty string field `{key}`"
        ))),
    }
}

/// Decode canonical detached MCJ-1 co-signature bytes and attach the verifier-reconstructed
/// `canonical_subject` bytes to form a [`CoSignatureEnvelope`].
///
/// Rejects non-canonical JSON encodings, unknown or missing fields, uppercase or malformed hex,
/// and oversized envelopes fail-closed.
///
/// # Errors
///
/// Returns [`PolicyError::InvalidDocument`], [`PolicyError::BoundExceeded`], or
/// [`PolicyError::Mcj1`] on any structural, canonicality, or size violation.
pub fn decode_detached_cosignature_envelope(
    bytes: &[u8],
    canonical_subject: Vec<u8>,
) -> Result<CoSignatureEnvelope, PolicyError> {
    if bytes.is_empty() {
        return Err(PolicyError::InvalidDocument(
            "detached co-signature envelope is empty".to_owned(),
        ));
    }
    if bytes.len() > MAX_DETACHED_ENVELOPE_BYTES {
        return Err(PolicyError::BoundExceeded {
            collection: "detached_cosignature_envelope_bytes",
            max: MAX_DETACHED_ENVELOPE_BYTES,
            found: bytes.len(),
        });
    }
    let raw = std::str::from_utf8(bytes).map_err(|_| {
        PolicyError::InvalidDocument("detached co-signature envelope is not valid UTF-8".to_owned())
    })?;
    let parsed = mcj1::parse(raw).map_err(PolicyError::Mcj1)?;
    let recanon = parsed.to_canonical_string().map_err(PolicyError::Mcj1)?;
    if recanon != raw {
        return Err(PolicyError::InvalidDocument(
            "detached co-signature envelope is not in canonical MCJ-1 form".to_owned(),
        ));
    }
    let JsonValue::Object(root) = parsed else {
        return Err(PolicyError::InvalidDocument(
            "detached co-signature envelope root must be a JSON object".to_owned(),
        ));
    };
    if root.len() != 5 {
        return Err(PolicyError::InvalidDocument(
            "detached co-signature envelope must contain exactly five closed fields".to_owned(),
        ));
    }
    let domain =
        SignatureDomain::parse(require_string_field(&root, "domain")?).ok_or_else(|| {
            PolicyError::InvalidDocument("unknown signature domain in detached envelope".to_owned())
        })?;
    let suite = SignatureSuite::parse(require_string_field(&root, "suite")?).ok_or_else(|| {
        PolicyError::InvalidDocument("unknown signature suite in detached envelope".to_owned())
    })?;
    let subject_sha256 = Sha256Digest::from_hex(require_string_field(&root, "subject_sha256")?)
        .map_err(|_| {
            PolicyError::InvalidDocument("invalid subject_sha256 in detached envelope".to_owned())
        })?;
    let subject_sha512 = Sha512Digest::from_hex(require_string_field(&root, "subject_sha512")?)
        .map_err(|_| {
            PolicyError::InvalidDocument("invalid subject_sha512 in detached envelope".to_owned())
        })?;
    let Some(JsonValue::Array(raw_components)) = root.get("components") else {
        return Err(PolicyError::InvalidDocument(
            "detached co-signature envelope missing components array".to_owned(),
        ));
    };
    if raw_components.is_empty() {
        return Err(PolicyError::InvalidDocument(
            "detached co-signature envelope requires at least one component signature".to_owned(),
        ));
    }
    if raw_components.len() > MAX_COMPONENT_SIGNATURES {
        return Err(PolicyError::BoundExceeded {
            collection: "cosignature_components",
            max: MAX_COMPONENT_SIGNATURES,
            found: raw_components.len(),
        });
    }
    let mut components = Vec::with_capacity(raw_components.len());
    for entry in raw_components {
        let JsonValue::Object(comp_obj) = entry else {
            return Err(PolicyError::InvalidDocument(
                "detached co-signature component entry must be a JSON object".to_owned(),
            ));
        };
        if comp_obj.len() != 3 {
            return Err(PolicyError::InvalidDocument(
                "detached co-signature component entry must contain exactly three fields"
                    .to_owned(),
            ));
        }
        let algorithm = require_string_field(comp_obj, "algorithm")?.to_owned();
        if algorithm.len() > MAX_COMPONENT_ALGORITHM_BYTES {
            return Err(PolicyError::BoundExceeded {
                collection: "cosignature_component_algorithm",
                max: MAX_COMPONENT_ALGORITHM_BYTES,
                found: algorithm.len(),
            });
        }
        let key_id = require_string_field(comp_obj, "key_id")?.to_owned();
        if key_id.len() > MAX_COMPONENT_KEY_ID_BYTES {
            return Err(PolicyError::BoundExceeded {
                collection: "cosignature_component_key_id",
                max: MAX_COMPONENT_KEY_ID_BYTES,
                found: key_id.len(),
            });
        }
        let sig_hex = require_string_field(comp_obj, "signature_hex")?;
        let signature =
            decode_hex_lower(sig_hex, MAX_COMPONENT_SIGNATURE_BYTES).ok_or_else(|| {
                PolicyError::InvalidDocument(
                    "invalid lowercase hexadecimal signature in detached envelope".to_owned(),
                )
            })?;
        components.push(ComponentSignature {
            algorithm,
            key_id,
            signature,
        });
    }

    Ok(CoSignatureEnvelope {
        domain,
        suite,
        subject_sha256,
        subject_sha512,
        canonical_subject,
        components,
    })
}

/// Build the canonical role-tagged MCJ-1 subject bytes signed for an [`AutoCorrectAuthorization`].
///
/// # Errors
///
/// Returns [`PolicyError::Mcj1`] if canonicalization fails.
pub fn autocorrect_authorization_subject(
    authorization: &AutoCorrectAuthorization,
    payload_digest: &Sha256Digest,
) -> Result<Vec<u8>, PolicyError> {
    let mut root = BTreeMap::new();
    root.insert(
        "kind".to_owned(),
        JsonValue::String(AUTOCORRECT_AUTHORIZATION_SUBJECT_KIND.to_owned()),
    );
    root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(authorization.tenant_id.as_str().to_owned()),
    );
    root.insert(
        "authorization_id".to_owned(),
        JsonValue::String(authorization.authorization_id.clone()),
    );
    root.insert(
        "authorized_by".to_owned(),
        JsonValue::String(authorization.authorized_by.as_str().to_owned()),
    );
    root.insert(
        "scope_id".to_owned(),
        JsonValue::String(authorization.scope_id.clone()),
    );
    root.insert(
        "scope_tree_digest".to_owned(),
        JsonValue::String(authorization.scope_tree_digest.to_hex()),
    );
    root.insert(
        "approved_assignments_digest".to_owned(),
        JsonValue::String(authorization.approved_assignments_digest.to_hex()),
    );
    root.insert(
        "max_mode".to_owned(),
        JsonValue::String(authorization.max_mode.as_str().to_owned()),
    );
    root.insert(
        "issued_at_unix".to_owned(),
        JsonValue::String(authorization.issued_at_unix.to_string()),
    );
    root.insert(
        "expires_at_unix".to_owned(),
        JsonValue::String(authorization.expires_at_unix.to_string()),
    );
    root.insert(
        "allow_skip_restrictive_unknown_predicates".to_owned(),
        JsonValue::Bool(authorization.allow_skip_restrictive_unknown_predicates),
    );
    root.insert(
        "payload_digest".to_owned(),
        JsonValue::String(payload_digest.to_hex()),
    );
    JsonValue::Object(root)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(PolicyError::Mcj1)
}

/// Build the canonical role-tagged MCJ-1 subject bytes signed for an [`OwnershipLedgerSnapshot`].
///
/// # Errors
///
/// Returns [`PolicyError::Mcj1`] if canonicalization fails.
pub fn ownership_ledger_subject(
    ledger: &OwnershipLedgerSnapshot,
    canonical_payload_digest: &Sha256Digest,
) -> Result<Vec<u8>, PolicyError> {
    let mut root = BTreeMap::new();
    root.insert(
        "kind".to_owned(),
        JsonValue::String(OWNERSHIP_LEDGER_SUBJECT_KIND.to_owned()),
    );
    root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(ledger.tenant_id.as_str().to_owned()),
    );
    root.insert(
        "target_scope_id".to_owned(),
        JsonValue::String(ledger.target_scope_id.clone()),
    );
    root.insert(
        "scope_family".to_owned(),
        JsonValue::String(ledger.scope_family.clone()),
    );
    root.insert(
        "epoch".to_owned(),
        JsonValue::String(ledger.epoch.to_string()),
    );
    root.insert(
        "signer".to_owned(),
        JsonValue::String(ledger.signer.clone()),
    );
    root.insert(
        "payload_digest".to_owned(),
        JsonValue::String(canonical_payload_digest.to_hex()),
    );
    JsonValue::Object(root)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(PolicyError::Mcj1)
}

/// Build the canonical role-tagged MCJ-1 subject bytes signed for a [`CompleteScopeDeclaration`].
///
/// # Errors
///
/// Returns [`PolicyError::Mcj1`] if canonicalization fails.
pub fn desired_scope_subject(
    desired: &CompleteScopeDeclaration,
    canonical_digest: &Sha256Digest,
) -> Result<Vec<u8>, PolicyError> {
    let mut root = BTreeMap::new();
    root.insert(
        "kind".to_owned(),
        JsonValue::String(DESIRED_SCOPE_SUBJECT_KIND.to_owned()),
    );
    root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(desired.tenant_id.as_str().to_owned()),
    );
    root.insert(
        "target_scope_id".to_owned(),
        JsonValue::String(desired.target_scope_id.clone()),
    );
    root.insert(
        "scope_family".to_owned(),
        JsonValue::String(desired.scope_family.clone()),
    );
    root.insert("owner".to_owned(), JsonValue::String(desired.owner.clone()));
    root.insert(
        "signer".to_owned(),
        JsonValue::String(desired.signer.clone()),
    );
    root.insert(
        "desired_generation".to_owned(),
        JsonValue::String(desired.desired_generation.to_string()),
    );
    root.insert(
        "payload_digest".to_owned(),
        JsonValue::String(canonical_digest.to_hex()),
    );
    JsonValue::Object(root)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(PolicyError::Mcj1)
}

/// Build the canonical role-tagged MCJ-1 subject bytes signed for a [`DeletionConfirmation`].
///
/// # Errors
///
/// Returns [`PolicyError::Mcj1`] if canonicalization fails.
pub fn deletion_confirmation_subject(
    confirmation: &DeletionConfirmation,
    canonical_payload_digest: &Sha256Digest,
) -> Result<Vec<u8>, PolicyError> {
    let mut root = BTreeMap::new();
    root.insert(
        "kind".to_owned(),
        JsonValue::String(DELETION_CONFIRMATION_SUBJECT_KIND.to_owned()),
    );
    root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(confirmation.tenant_id.as_str().to_owned()),
    );
    root.insert(
        "target_scope_id".to_owned(),
        JsonValue::String(confirmation.target_scope_id.clone()),
    );
    root.insert(
        "scope_family".to_owned(),
        JsonValue::String(confirmation.scope_family.clone()),
    );
    root.insert(
        "owner".to_owned(),
        JsonValue::String(confirmation.owner.clone()),
    );
    root.insert(
        "object_id".to_owned(),
        JsonValue::String(confirmation.object_id.clone()),
    );
    root.insert(
        "desired_generation".to_owned(),
        JsonValue::String(confirmation.desired_generation.to_string()),
    );
    root.insert(
        "desired_state_digest".to_owned(),
        JsonValue::String(confirmation.desired_state_digest.to_hex()),
    );
    root.insert(
        "apply_token_digest".to_owned(),
        JsonValue::String(confirmation.apply_token_digest.to_hex()),
    );
    root.insert(
        "signer".to_owned(),
        JsonValue::String(confirmation.signer.clone()),
    );
    root.insert(
        "payload_digest".to_owned(),
        JsonValue::String(canonical_payload_digest.to_hex()),
    );
    JsonValue::Object(root)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(PolicyError::Mcj1)
}

/// Build the canonical role-tagged MCJ-1 subject bytes signed for a [`DistributionRightsRecord`].
///
/// # Errors
///
/// Returns [`PolicyError::Mcj1`] if canonicalization fails.
pub fn distribution_rights_subject(
    record: &DistributionRightsRecord,
    payload_digest: &Sha256Digest,
) -> Result<Vec<u8>, PolicyError> {
    let mut root = BTreeMap::new();
    root.insert(
        "kind".to_owned(),
        JsonValue::String(DISTRIBUTION_RIGHTS_SUBJECT_KIND.to_owned()),
    );
    root.insert(
        "tenant_id".to_owned(),
        match &record.tenant_id {
            Some(tid) => JsonValue::String(tid.as_str().to_owned()),
            None => JsonValue::Null,
        },
    );
    root.insert(
        "record_id".to_owned(),
        JsonValue::String(record.record_id.clone()),
    );
    root.insert(
        "pack_id".to_owned(),
        JsonValue::String(record.pack_id.clone()),
    );
    root.insert(
        "framework_version".to_owned(),
        JsonValue::String(record.framework_version.clone()),
    );
    root.insert(
        "distribution_mode".to_owned(),
        JsonValue::String(record.distribution_mode.as_str().to_owned()),
    );
    root.insert(
        "reviewed_by".to_owned(),
        JsonValue::String(record.reviewed_by.as_str().to_owned()),
    );
    root.insert(
        "payload_digest".to_owned(),
        JsonValue::String(payload_digest.to_hex()),
    );
    JsonValue::Object(root)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(PolicyError::Mcj1)
}

/// Build the canonical role-tagged MCJ-1 subject bytes signed for a [`LegalHoldSnapshot`].
///
/// # Errors
///
/// Returns [`PolicyError::Mcj1`] if canonicalization fails.
pub fn legal_hold_snapshot_subject(
    snapshot: &LegalHoldSnapshot,
    payload_digest: &Sha256Digest,
) -> Result<Vec<u8>, PolicyError> {
    let mut root = BTreeMap::new();
    root.insert(
        "kind".to_owned(),
        JsonValue::String(LEGAL_HOLD_SNAPSHOT_SUBJECT_KIND.to_owned()),
    );
    root.insert(
        "snapshot_id".to_owned(),
        JsonValue::String(snapshot.snapshot_id.clone()),
    );
    root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(snapshot.tenant_id.as_str().to_owned()),
    );
    root.insert(
        "subject_id".to_owned(),
        JsonValue::String(snapshot.subject_id.clone()),
    );
    root.insert(
        "generation".to_owned(),
        JsonValue::String(snapshot.generation.to_string()),
    );
    root.insert(
        "attested_by".to_owned(),
        JsonValue::String(snapshot.attested_by.as_str().to_owned()),
    );
    root.insert(
        "attested_at_epoch_seconds".to_owned(),
        JsonValue::String(snapshot.attested_at_epoch_seconds.to_string()),
    );
    root.insert(
        "expires_at_epoch_seconds".to_owned(),
        JsonValue::String(snapshot.expires_at_epoch_seconds.to_string()),
    );
    root.insert(
        "payload_digest".to_owned(),
        JsonValue::String(payload_digest.to_hex()),
    );
    JsonValue::Object(root)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(PolicyError::Mcj1)
}

/// Build the canonical role-tagged MCJ-1 subject bytes signed for a
/// [`RetentionProvenanceSnapshot`].
///
/// # Errors
///
/// Returns [`PolicyError::Mcj1`] if canonicalization fails.
pub fn retention_provenance_subject(
    snapshot: &RetentionProvenanceSnapshot,
    payload_digest: &Sha256Digest,
) -> Result<Vec<u8>, PolicyError> {
    let mut root = BTreeMap::new();
    root.insert(
        "kind".to_owned(),
        JsonValue::String(RETENTION_PROVENANCE_SUBJECT_KIND.to_owned()),
    );
    root.insert(
        "snapshot_id".to_owned(),
        JsonValue::String(snapshot.snapshot_id.clone()),
    );
    root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(snapshot.tenant_id.as_str().to_owned()),
    );
    root.insert(
        "subject_id".to_owned(),
        JsonValue::String(snapshot.subject_id.clone()),
    );
    root.insert(
        "generation".to_owned(),
        JsonValue::String(snapshot.generation.to_string()),
    );
    root.insert(
        "record_created_at_epoch_seconds".to_owned(),
        JsonValue::String(snapshot.record_created_at_epoch_seconds.to_string()),
    );
    root.insert(
        "attested_at_epoch_seconds".to_owned(),
        JsonValue::String(snapshot.attested_at_epoch_seconds.to_string()),
    );
    root.insert(
        "expires_at_epoch_seconds".to_owned(),
        JsonValue::String(snapshot.expires_at_epoch_seconds.to_string()),
    );
    root.insert(
        "attested_by".to_owned(),
        JsonValue::String(snapshot.attested_by.as_str().to_owned()),
    );
    root.insert(
        "payload_digest".to_owned(),
        JsonValue::String(payload_digest.to_hex()),
    );
    JsonValue::Object(root)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(PolicyError::Mcj1)
}

/// Reference `munio-crypto` verifier implementing all seven `munio-policy` cryptographic
/// verification ports with strict role separation and per-authority authorization grants.
pub struct PolicyCryptoVerifier<'a> {
    context: PolicyCryptoContext<'a>,
    signature_verifier: &'a dyn SignatureVerifier,
    autocorrect_grants: Vec<AutoCorrectAuthorityGrant>,
    ownership_ledger_grants: Vec<OwnershipLedgerAuthorityGrant>,
    desired_scope_grants: Vec<DesiredScopeAuthorityGrant>,
    deletion_receipt_grants: Vec<DeletionReceiptAuthorityGrant>,
    distribution_rights_grants: Vec<DistributionRightsAuthorityGrant>,
    legal_hold_snapshot_grants: Vec<LegalHoldSnapshotAuthorityGrant>,
    retention_provenance_grants: Vec<RetentionProvenanceAuthorityGrant>,
}

impl<'a> PolicyCryptoVerifier<'a> {
    /// Create a new fail-closed verifier with zero initial authority grants.
    #[must_use]
    pub fn new(
        context: PolicyCryptoContext<'a>,
        signature_verifier: &'a dyn SignatureVerifier,
    ) -> Self {
        Self {
            context,
            signature_verifier,
            autocorrect_grants: Vec::new(),
            ownership_ledger_grants: Vec::new(),
            desired_scope_grants: Vec::new(),
            deletion_receipt_grants: Vec::new(),
            distribution_rights_grants: Vec::new(),
            legal_hold_snapshot_grants: Vec::new(),
            retention_provenance_grants: Vec::new(),
        }
    }

    /// Register an explicit [`AutoCorrectAuthorityGrant`].
    #[must_use]
    pub fn with_autocorrect_grant(mut self, grant: AutoCorrectAuthorityGrant) -> Self {
        self.autocorrect_grants.push(grant);
        self
    }

    /// Register an explicit [`OwnershipLedgerAuthorityGrant`].
    #[must_use]
    pub fn with_ownership_ledger_grant(mut self, grant: OwnershipLedgerAuthorityGrant) -> Self {
        self.ownership_ledger_grants.push(grant);
        self
    }

    /// Register an explicit [`DesiredScopeAuthorityGrant`].
    #[must_use]
    pub fn with_desired_scope_grant(mut self, grant: DesiredScopeAuthorityGrant) -> Self {
        self.desired_scope_grants.push(grant);
        self
    }

    /// Register an explicit [`DeletionReceiptAuthorityGrant`].
    #[must_use]
    pub fn with_deletion_receipt_grant(mut self, grant: DeletionReceiptAuthorityGrant) -> Self {
        self.deletion_receipt_grants.push(grant);
        self
    }

    /// Register an explicit [`DistributionRightsAuthorityGrant`].
    #[must_use]
    pub fn with_distribution_rights_grant(
        mut self,
        grant: DistributionRightsAuthorityGrant,
    ) -> Self {
        self.distribution_rights_grants.push(grant);
        self
    }

    /// Register an explicit [`LegalHoldSnapshotAuthorityGrant`].
    #[must_use]
    pub fn with_legal_hold_snapshot_grant(
        mut self,
        grant: LegalHoldSnapshotAuthorityGrant,
    ) -> Self {
        self.legal_hold_snapshot_grants.push(grant);
        self
    }

    /// Register an explicit [`RetentionProvenanceAuthorityGrant`].
    #[must_use]
    pub fn with_retention_provenance_grant(
        mut self,
        grant: RetentionProvenanceAuthorityGrant,
    ) -> Self {
        self.retention_provenance_grants.push(grant);
        self
    }

    fn verify_against_key_sets<'k, I>(
        &self,
        expected_domain: SignatureDomain,
        signature_bytes: &[u8],
        canonical_subject: Vec<u8>,
        matching_key_sets: I,
    ) -> Result<(), String>
    where
        I: Iterator<Item = &'k [TrustedComponentKey]>,
    {
        let key_sets: Vec<&'k [TrustedComponentKey]> = matching_key_sets.collect();
        if key_sets.is_empty() {
            return Err("no matching authority grant authorizes this signer and scope".to_owned());
        }
        let envelope = decode_detached_cosignature_envelope(signature_bytes, canonical_subject)
            .map_err(|err| format!("invalid detached co-signature envelope: {err}"))?;
        let mut last_err = String::new();
        for keys in key_sets {
            match verify_cosignature_envelope_with_policy(
                &envelope,
                self.context.profile,
                expected_domain,
                self.context.expected_suite,
                self.context.profile_epoch,
                self.context.selection,
                self.context.exception,
                self.context.expected_trust_root,
                self.context.observed_assurance_label,
                keys,
                self.signature_verifier,
            ) {
                Ok(_) => return Ok(()),
                Err(err) => {
                    last_err = err.to_string();
                }
            }
        }
        Err(format!("co-signature verification failed: {last_err}"))
    }
}

impl AutoCorrectAuthorizationVerifier for PolicyCryptoVerifier<'_> {
    fn verify_authorization(
        &self,
        authorization: &AutoCorrectAuthorization,
        payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError> {
        let computed_digest = authorization.canonical_payload_digest()?;
        if &computed_digest != payload_digest {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        }
        let subject = autocorrect_authorization_subject(authorization, &computed_digest)?;
        let matching_keys = self
            .autocorrect_grants
            .iter()
            .filter(|grant| {
                grant.tenant_id == authorization.tenant_id
                    && grant.principal_id == authorization.authorized_by
                    && grant.scope_id == authorization.scope_id
                    && authorization.max_mode.within_ceiling(grant.max_mode)
            })
            .map(|grant| grant.trusted_keys.as_slice());
        self.verify_against_key_sets(
            SignatureDomain::PolicyAutoCorrectAuthorization,
            &authorization.signature_bytes,
            subject,
            matching_keys,
        )
        .map_err(|_| PolicyError::AutoCorrectNotAuthorized)
    }
}

impl OwnershipLedgerVerifier for PolicyCryptoVerifier<'_> {
    fn verify_ledger(
        &self,
        ledger: &OwnershipLedgerSnapshot,
        canonical_payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError> {
        let computed_digest = ledger.canonical_payload_digest()?;
        if &computed_digest != canonical_payload_digest {
            return Err(PolicyError::PrunePreconditionUncertain(
                "ownership ledger canonical payload digest mismatch".to_owned(),
            ));
        }
        let subject = ownership_ledger_subject(ledger, &computed_digest)?;
        let matching_keys = self
            .ownership_ledger_grants
            .iter()
            .filter(|grant| {
                grant.tenant_id == ledger.tenant_id
                    && grant.target_scope_id == ledger.target_scope_id
                    && grant.scope_family == ledger.scope_family
                    && grant.signer == ledger.signer
            })
            .map(|grant| grant.trusted_keys.as_slice());
        self.verify_against_key_sets(
            SignatureDomain::PolicyOwnershipLedger,
            &ledger.signature_bytes,
            subject,
            matching_keys,
        )
        .map_err(PolicyError::PrunePreconditionUncertain)
    }
}

impl DesiredScopeVerifier for PolicyCryptoVerifier<'_> {
    fn verify_desired_scope(
        &self,
        desired: &CompleteScopeDeclaration,
        canonical_digest: &Sha256Digest,
        signature_bytes: &[u8],
    ) -> Result<(), PolicyError> {
        let computed_digest = desired.canonical_digest()?;
        if &computed_digest != canonical_digest {
            return Err(PolicyError::PrunePreconditionUncertain(
                "desired scope canonical digest mismatch".to_owned(),
            ));
        }
        let subject = desired_scope_subject(desired, &computed_digest)?;
        let matching_keys = self
            .desired_scope_grants
            .iter()
            .filter(|grant| {
                grant.tenant_id == desired.tenant_id
                    && grant.target_scope_id == desired.target_scope_id
                    && grant.scope_family == desired.scope_family
                    && grant.owner == desired.owner
                    && grant.signer == desired.signer
            })
            .map(|grant| grant.trusted_keys.as_slice());
        self.verify_against_key_sets(
            SignatureDomain::PolicyDesiredScope,
            signature_bytes,
            subject,
            matching_keys,
        )
        .map_err(PolicyError::PrunePreconditionUncertain)
    }
}

impl DeletionReceiptVerifier for PolicyCryptoVerifier<'_> {
    fn verify_deletion_confirmation(
        &self,
        confirmation: &DeletionConfirmation,
        canonical_payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError> {
        let computed_digest = confirmation.canonical_payload_digest()?;
        if &computed_digest != canonical_payload_digest {
            return Err(PolicyError::PruneApplyConflict(
                "deletion confirmation canonical payload digest mismatch".to_owned(),
            ));
        }
        let subject = deletion_confirmation_subject(confirmation, &computed_digest)?;
        let matching_keys = self
            .deletion_receipt_grants
            .iter()
            .filter(|grant| {
                grant.tenant_id == confirmation.tenant_id
                    && grant.target_scope_id == confirmation.target_scope_id
                    && grant.scope_family == confirmation.scope_family
                    && grant.owner == confirmation.owner
                    && grant.signer == confirmation.signer
            })
            .map(|grant| grant.trusted_keys.as_slice());
        self.verify_against_key_sets(
            SignatureDomain::PolicyDeletionConfirmation,
            &confirmation.signature_bytes,
            subject,
            matching_keys,
        )
        .map_err(PolicyError::PruneApplyConflict)
    }
}

impl DistributionRightsVerifier for PolicyCryptoVerifier<'_> {
    fn verify_rights_signature(
        &self,
        record: &DistributionRightsRecord,
        payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError> {
        let computed_digest = record.canonical_payload_digest()?;
        if &computed_digest != payload_digest {
            return Err(PolicyError::ComplianceAdmissionDenied(
                "distribution rights canonical payload digest mismatch".to_owned(),
            ));
        }
        let subject = distribution_rights_subject(record, &computed_digest)?;
        let matching_keys = self
            .distribution_rights_grants
            .iter()
            .filter(|grant| {
                grant.tenant_id == record.tenant_id
                    && grant.pack_id == record.pack_id
                    && grant.framework_version == record.framework_version
                    && grant.distribution_mode == record.distribution_mode
                    && grant.reviewed_by == record.reviewed_by
            })
            .map(|grant| grant.trusted_keys.as_slice());
        self.verify_against_key_sets(
            SignatureDomain::PolicyDistributionRights,
            &record.signature_bytes,
            subject,
            matching_keys,
        )
        .map_err(PolicyError::ComplianceAdmissionDenied)
    }
}

impl LegalHoldSnapshotVerifier for PolicyCryptoVerifier<'_> {
    fn verify_legal_hold_snapshot(
        &self,
        snapshot: &LegalHoldSnapshot,
        payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError> {
        let computed_digest = snapshot.canonical_payload_digest()?;
        if &computed_digest != payload_digest {
            return Err(PolicyError::ComplianceAdmissionDenied(
                "legal hold snapshot canonical payload digest mismatch".to_owned(),
            ));
        }
        let subject = legal_hold_snapshot_subject(snapshot, &computed_digest)?;
        let matching_keys = self
            .legal_hold_snapshot_grants
            .iter()
            .filter(|grant| {
                grant.tenant_id == snapshot.tenant_id
                    && grant.subject_id == snapshot.subject_id
                    && grant.attested_by == snapshot.attested_by
            })
            .map(|grant| grant.trusted_keys.as_slice());
        self.verify_against_key_sets(
            SignatureDomain::PolicyLegalHoldSnapshot,
            &snapshot.signature_bytes,
            subject,
            matching_keys,
        )
        .map_err(PolicyError::ComplianceAdmissionDenied)
    }
}

impl RetentionProvenanceVerifier for PolicyCryptoVerifier<'_> {
    fn verify_retention_provenance(
        &self,
        snapshot: &RetentionProvenanceSnapshot,
        payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError> {
        let computed_digest = snapshot.canonical_payload_digest()?;
        if &computed_digest != payload_digest {
            return Err(PolicyError::ComplianceAdmissionDenied(
                "retention provenance canonical payload digest mismatch".to_owned(),
            ));
        }
        let subject = retention_provenance_subject(snapshot, &computed_digest)?;
        let matching_keys = self
            .retention_provenance_grants
            .iter()
            .filter(|grant| {
                grant.tenant_id == snapshot.tenant_id
                    && grant.subject_id == snapshot.subject_id
                    && grant.attested_by == snapshot.attested_by
            })
            .map(|grant| grant.trusted_keys.as_slice());
        self.verify_against_key_sets(
            SignatureDomain::PolicyRetentionProvenance,
            &snapshot.signature_bytes,
            subject,
            matching_keys,
        )
        .map_err(PolicyError::ComplianceAdmissionDenied)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use munio_crypto::digest::{DigestError, try_sha256, try_sha512};
    use munio_crypto::verify::{encode_signature_preimage, signature_context};

    use crate::compiler::{
        ApprovedPolicyRevision, InMemoryAutoCorrectRevocationRegistry,
        VerifiedAutoCorrectAuthorization,
    };
    use crate::compliance::{
        DistributionRightsRevocationChecker, LegalHold, PackControlContent, RetentionObligation,
        admit_compliance_pack_with_revocation, compute_pack_control_manifest_digest,
        verify_legal_hold_snapshot, verify_retention_provenance,
    };
    use crate::document::UnassignBehavior;

    struct TestAllowAllRevocationChecker;

    impl DistributionRightsRevocationChecker for TestAllowAllRevocationChecker {
        fn verify_not_revoked(
            &self,
            _rights_record_id: &str,
            _pack_id: &str,
            _tenant_id: Option<&TenantId>,
            _reviewed_by: &PrincipalId,
            _now_epoch_seconds: u64,
        ) -> Result<(), PolicyError> {
            Ok(())
        }
    }
    use crate::prune::{
        DesiredScopeFreshnessAnchor, DurableFreshnessAuthority, LedgerFreshnessConstraint,
        OwnershipLedgerRecord, VerifiedOwnershipLedger, VerifiedScopeDeclaration,
    };

    struct TestBootstrapAuthority;

    impl DurableFreshnessAuthority for TestBootstrapAuthority {
        fn authority_id(&self) -> &str {
            "test-adapter-durable-authority"
        }

        fn authorize_ledger_bootstrap(
            &self,
            _tenant_id: &TenantId,
            _target_scope_id: &str,
            _scope_family: &str,
            _anchor: &LedgerFreshnessConstraint,
        ) -> Result<(), PolicyError> {
            Ok(())
        }

        fn authorize_desired_bootstrap(
            &self,
            _tenant_id: &TenantId,
            _target_scope_id: &str,
            _scope_family: &str,
            _owner: &str,
            _anchor: &DesiredScopeFreshnessAnchor,
        ) -> Result<(), PolicyError> {
            Ok(())
        }
    }

    use super::*;

    struct DeterministicVerifier;

    impl DeterministicVerifier {
        fn compute_sig(
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Result<Vec<u8>, DigestError> {
            let mut buf = Vec::new();
            buf.extend_from_slice(algorithm.as_bytes());
            buf.push(0);
            buf.extend_from_slice(public_key);
            buf.push(0);
            if let Some(ctx) = context {
                buf.push(1);
                buf.extend_from_slice(ctx);
            } else {
                buf.push(0);
            }
            buf.push(0);
            buf.extend_from_slice(message);
            Ok(try_sha512(&buf)?.as_bytes().to_vec())
        }
    }

    impl SignatureVerifier for DeterministicVerifier {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            Self::compute_sig(algorithm, public_key, message, context)
                .is_ok_and(|expected| expected == signature)
        }
    }

    fn tenant_a() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("0196f800-0000-7000-8000-0000000000a1")?)
    }

    fn tenant_b() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("0196f800-0000-7000-8000-0000000000b2")?)
    }

    fn principal(raw: &str) -> Result<PrincipalId, Box<dyn std::error::Error>> {
        Ok(PrincipalId::parse(raw)?)
    }

    fn make_mns3_keys(seed: &str) -> Vec<TrustedComponentKey> {
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| TrustedComponentKey {
                algorithm: alg.to_owned(),
                key_id: format!("{seed}-k{idx}"),
                public_key: format!("pk:{seed}:{alg}").into_bytes(),
            })
            .collect()
    }

    fn sign_detached(
        domain: SignatureDomain,
        suite: SignatureSuite,
        canonical_subject: Vec<u8>,
        keys: &[TrustedComponentKey],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let subject_sha256 = try_sha256(&canonical_subject)?;
        let subject_sha512 = try_sha512(&canonical_subject)?;
        let mut components = Vec::with_capacity(keys.len());
        for key in keys {
            let preimage =
                encode_signature_preimage(domain, suite, &key.algorithm, &canonical_subject)?;
            let ctx = signature_context(domain, &key.algorithm)?;
            let sig = DeterministicVerifier::compute_sig(
                &key.algorithm,
                &key.public_key,
                &preimage,
                ctx,
            )?;
            components.push(ComponentSignature {
                algorithm: key.algorithm.clone(),
                key_id: key.key_id.clone(),
                signature: sig,
            });
        }
        let env = CoSignatureEnvelope {
            domain,
            suite,
            subject_sha256,
            subject_sha512,
            canonical_subject,
            components,
        };
        Ok(encode_detached_cosignature_envelope(&env)?)
    }

    #[test]
    fn detached_envelope_codec_roundtrip_and_strict_rejections()
    -> Result<(), Box<dyn std::error::Error>> {
        let keys = make_mns3_keys("codec");
        let subject = b"{\"kind\":\"test\"}".to_vec();
        let encoded = sign_detached(
            SignatureDomain::Delivery,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            subject.clone(),
            &keys,
        )?;
        let decoded = decode_detached_cosignature_envelope(&encoded, subject.clone())?;
        assert_eq!(decoded.domain, SignatureDomain::Delivery);
        assert_eq!(decoded.suite, SignatureSuite::Mns3Ed25519MlDsa65Slh192s);
        assert_eq!(decoded.subject_sha256, try_sha256(&subject)?);
        assert_eq!(decoded.subject_sha512, try_sha512(&subject)?);
        assert_eq!(decoded.canonical_subject, subject);
        assert_eq!(decoded.components.len(), 3);

        // Verify lowercase hex encoding/decoding covers all hex nibbles (0..=9, a..=f).
        let sample_bytes: Vec<u8> = (0u8..=255u8).collect();
        let hex = encode_hex_lower(&sample_bytes);
        assert_eq!(decode_hex_lower(&hex, 256), Some(sample_bytes));
        assert_eq!(decode_hex_lower("", 256), None);
        assert_eq!(decode_hex_lower("abc", 256), None);
        assert_eq!(decode_hex_lower("0A", 256), None);
        assert_eq!(decode_hex_lower("0g", 256), None);
        assert_eq!(decode_hex_lower("0011", 1), None);

        // Exact boundary acceptance: MAX_COMPONENT_SIGNATURES components and
        // MAX_DETACHED_ENVELOPE_BYTES exact encoded length roundtrip cleanly.
        let mut max_comp = decoded.clone();
        max_comp.components = vec![decoded.components[0].clone(); MAX_COMPONENT_SIGNATURES];
        let max_comp_bytes = encode_detached_cosignature_envelope(&max_comp)?;
        let max_comp_decoded =
            decode_detached_cosignature_envelope(&max_comp_bytes, subject.clone())?;
        assert_eq!(max_comp_decoded.components.len(), MAX_COMPONENT_SIGNATURES);

        let mut exact_env = decoded.clone();
        exact_env.components = vec![
            ComponentSignature {
                algorithm: "ml-dsa-87".to_owned(),
                key_id: "k0".to_owned(),
                signature: vec![0xaa; 32_768],
            },
            ComponentSignature {
                algorithm: "slh-dsa-sha2-256s".to_owned(),
                key_id: "k1".to_owned(),
                signature: vec![0xbb; 32_500],
            },
        ];
        let base_len = encode_detached_cosignature_envelope(&exact_env)?.len();
        assert!(base_len < MAX_DETACHED_ENVELOPE_BYTES);
        let remaining = MAX_DETACHED_ENVELOPE_BYTES - base_len;
        let extra_sig_bytes = remaining / 2;
        exact_env.components[1]
            .signature
            .resize(32_500 + extra_sig_bytes, 0xbb);
        if remaining % 2 == 1 {
            exact_env.components[1].key_id.push('x');
        }
        let exact_bytes = encode_detached_cosignature_envelope(&exact_env)?;
        assert_eq!(exact_bytes.len(), MAX_DETACHED_ENVELOPE_BYTES);
        let exact_decoded = decode_detached_cosignature_envelope(&exact_bytes, subject.clone())?;
        assert_eq!(exact_decoded.components.len(), 2);

        // Exact boundary acceptance and over-limit rejection for algorithm and key_id metadata.
        let mut max_meta = decoded.clone();
        max_meta.components[0].algorithm = "a".repeat(MAX_COMPONENT_ALGORITHM_BYTES);
        max_meta.components[0].key_id = "k".repeat(MAX_COMPONENT_KEY_ID_BYTES);
        let max_meta_bytes = encode_detached_cosignature_envelope(&max_meta)?;
        let max_meta_decoded =
            decode_detached_cosignature_envelope(&max_meta_bytes, subject.clone())?;
        assert_eq!(
            max_meta_decoded.components[0].algorithm.len(),
            MAX_COMPONENT_ALGORITHM_BYTES
        );
        assert_eq!(
            max_meta_decoded.components[0].key_id.len(),
            MAX_COMPONENT_KEY_ID_BYTES
        );

        let mut over_alg = decoded.clone();
        over_alg.components[0].algorithm = "a".repeat(MAX_COMPONENT_ALGORITHM_BYTES + 1);
        assert!(matches!(
            encode_detached_cosignature_envelope(&over_alg),
            Err(PolicyError::BoundExceeded {
                collection: "cosignature_component_algorithm",
                ..
            })
        ));
        let mut over_kid = decoded.clone();
        over_kid.components[0].key_id = "k".repeat(MAX_COMPONENT_KEY_ID_BYTES + 1);
        assert!(matches!(
            encode_detached_cosignature_envelope(&over_kid),
            Err(PolicyError::BoundExceeded {
                collection: "cosignature_component_key_id",
                ..
            })
        ));

        // Encode rejections: empty components, too many components, empty fields, oversized sig,
        // oversized encoded envelope.
        let mut empty_comp = decoded.clone();
        empty_comp.components.clear();
        assert!(matches!(
            encode_detached_cosignature_envelope(&empty_comp),
            Err(PolicyError::InvalidDocument(_))
        ));

        let mut too_many = decoded.clone();
        too_many.components = vec![decoded.components[0].clone(); MAX_COMPONENT_SIGNATURES + 1];
        assert!(matches!(
            encode_detached_cosignature_envelope(&too_many),
            Err(PolicyError::BoundExceeded {
                collection: "cosignature_components",
                ..
            })
        ));

        let mut empty_alg = decoded.clone();
        empty_alg.components[0].algorithm.clear();
        assert!(matches!(
            encode_detached_cosignature_envelope(&empty_alg),
            Err(PolicyError::InvalidDocument(_))
        ));

        let mut empty_kid = decoded.clone();
        empty_kid.components[0].key_id.clear();
        assert!(matches!(
            encode_detached_cosignature_envelope(&empty_kid),
            Err(PolicyError::InvalidDocument(_))
        ));

        let mut empty_sig = decoded.clone();
        empty_sig.components[0].signature.clear();
        assert!(matches!(
            encode_detached_cosignature_envelope(&empty_sig),
            Err(PolicyError::InvalidDocument(_))
        ));

        let mut oversized_sig = decoded.clone();
        oversized_sig.components[0].signature = vec![0xaa; MAX_COMPONENT_SIGNATURE_BYTES + 1];
        assert!(matches!(
            encode_detached_cosignature_envelope(&oversized_sig),
            Err(PolicyError::BoundExceeded {
                collection: "cosignature_component_bytes",
                ..
            })
        ));

        let mut oversized_env = decoded.clone();
        oversized_env.components = vec![
            ComponentSignature {
                algorithm: "ed25519".to_owned(),
                key_id: "k".to_owned(),
                signature: vec![0xab; MAX_COMPONENT_SIGNATURE_BYTES],
            },
            ComponentSignature {
                algorithm: "ml-dsa-65".to_owned(),
                key_id: "k2".to_owned(),
                signature: vec![0xcd; MAX_COMPONENT_SIGNATURE_BYTES],
            },
        ];
        assert!(matches!(
            encode_detached_cosignature_envelope(&oversized_env),
            Err(PolicyError::BoundExceeded {
                collection: "detached_cosignature_envelope_bytes",
                ..
            })
        ));

        // Decode rejections: empty, oversized, invalid UTF-8, non-canonical JSON, non-object root,
        // wrong field count, unknown domain/suite, bad digests, bad components.
        assert!(matches!(
            decode_detached_cosignature_envelope(&[], subject.clone()),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            decode_detached_cosignature_envelope(
                &vec![b' '; MAX_DETACHED_ENVELOPE_BYTES + 1],
                subject.clone()
            ),
            Err(PolicyError::BoundExceeded {
                collection: "detached_cosignature_envelope_bytes",
                ..
            })
        ));
        assert!(matches!(
            decode_detached_cosignature_envelope(&[0xff, 0xfe], subject.clone()),
            Err(PolicyError::InvalidDocument(_))
        ));
        let mut spaced = encoded.clone();
        spaced.push(b' ');
        assert!(matches!(
            decode_detached_cosignature_envelope(&spaced, subject.clone()),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            decode_detached_cosignature_envelope(b"[]", subject.clone()),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            decode_detached_cosignature_envelope(b"{\"a\":\"b\"}", subject.clone()),
            Err(PolicyError::InvalidDocument(_))
        ));

        let raw_str = std::str::from_utf8(&encoded)?;
        let bad_domain = raw_str.replace("\"delivery\"", "\"unknown-domain\"");
        assert!(matches!(
            decode_detached_cosignature_envelope(bad_domain.as_bytes(), subject.clone()),
            Err(PolicyError::InvalidDocument(_))
        ));
        let bad_suite = raw_str.replace("\"mns3-ed25519-mldsa65-slh192s-01\"", "\"unknown-suite\"");
        assert!(matches!(
            decode_detached_cosignature_envelope(bad_suite.as_bytes(), subject.clone()),
            Err(PolicyError::InvalidDocument(_))
        ));
        let bad_sha256 = raw_str.replace(&decoded.subject_sha256.to_hex(), "not-hex");
        assert!(matches!(
            decode_detached_cosignature_envelope(bad_sha256.as_bytes(), subject.clone()),
            Err(PolicyError::InvalidDocument(_))
        ));
        let bad_sha512 = raw_str.replace(&decoded.subject_sha512.to_hex(), "not-hex");
        assert!(matches!(
            decode_detached_cosignature_envelope(bad_sha512.as_bytes(), subject.clone()),
            Err(PolicyError::InvalidDocument(_))
        ));

        let build_raw = |components: JsonValue| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let mut m = BTreeMap::new();
            m.insert("components".to_owned(), components);
            m.insert(
                "domain".to_owned(),
                JsonValue::String("delivery".to_owned()),
            );
            m.insert(
                "subject_sha256".to_owned(),
                JsonValue::String(decoded.subject_sha256.to_hex()),
            );
            m.insert(
                "subject_sha512".to_owned(),
                JsonValue::String(decoded.subject_sha512.to_hex()),
            );
            m.insert(
                "suite".to_owned(),
                JsonValue::String("mns3-ed25519-mldsa65-slh192s-01".to_owned()),
            );
            Ok(JsonValue::Object(m).to_canonical_string()?.into_bytes())
        };

        assert!(matches!(
            decode_detached_cosignature_envelope(&build_raw(JsonValue::Null)?, subject.clone()),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            decode_detached_cosignature_envelope(
                &build_raw(JsonValue::Array(Vec::new()))?,
                subject.clone()
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            decode_detached_cosignature_envelope(
                &build_raw(JsonValue::Array(vec![
                    JsonValue::Null;
                    MAX_COMPONENT_SIGNATURES + 1
                ]))?,
                subject.clone()
            ),
            Err(PolicyError::BoundExceeded {
                collection: "cosignature_components",
                ..
            })
        ));
        assert!(matches!(
            decode_detached_cosignature_envelope(
                &build_raw(JsonValue::Array(vec![JsonValue::Null]))?,
                subject.clone()
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        let mut two_field = BTreeMap::new();
        two_field.insert(
            "algorithm".to_owned(),
            JsonValue::String("ed25519".to_owned()),
        );
        two_field.insert("key_id".to_owned(), JsonValue::String("k0".to_owned()));
        assert!(matches!(
            decode_detached_cosignature_envelope(
                &build_raw(JsonValue::Array(vec![JsonValue::Object(two_field)]))?,
                subject.clone()
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        let mut bad_hex_comp = BTreeMap::new();
        bad_hex_comp.insert(
            "algorithm".to_owned(),
            JsonValue::String("ed25519".to_owned()),
        );
        bad_hex_comp.insert("key_id".to_owned(), JsonValue::String("k0".to_owned()));
        bad_hex_comp.insert(
            "signature_hex".to_owned(),
            JsonValue::String("ZZZZ".to_owned()),
        );
        assert!(matches!(
            decode_detached_cosignature_envelope(
                &build_raw(JsonValue::Array(vec![JsonValue::Object(bad_hex_comp)]))?,
                subject.clone()
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        let mut empty_str_field = BTreeMap::new();
        empty_str_field.insert("algorithm".to_owned(), JsonValue::String(String::new()));
        empty_str_field.insert("key_id".to_owned(), JsonValue::String("k0".to_owned()));
        empty_str_field.insert(
            "signature_hex".to_owned(),
            JsonValue::String("aa".to_owned()),
        );
        assert!(matches!(
            decode_detached_cosignature_envelope(
                &build_raw(JsonValue::Array(vec![JsonValue::Object(empty_str_field)]))?,
                subject.clone()
            ),
            Err(PolicyError::InvalidDocument(_))
        ));

        let mut over_alg_comp = BTreeMap::new();
        over_alg_comp.insert(
            "algorithm".to_owned(),
            JsonValue::String("a".repeat(MAX_COMPONENT_ALGORITHM_BYTES + 1)),
        );
        over_alg_comp.insert("key_id".to_owned(), JsonValue::String("k0".to_owned()));
        over_alg_comp.insert(
            "signature_hex".to_owned(),
            JsonValue::String("aa".to_owned()),
        );
        assert!(matches!(
            decode_detached_cosignature_envelope(
                &build_raw(JsonValue::Array(vec![JsonValue::Object(over_alg_comp)]))?,
                subject.clone()
            ),
            Err(PolicyError::BoundExceeded {
                collection: "cosignature_component_algorithm",
                ..
            })
        ));

        let mut over_kid_comp = BTreeMap::new();
        over_kid_comp.insert(
            "algorithm".to_owned(),
            JsonValue::String("ed25519".to_owned()),
        );
        over_kid_comp.insert(
            "key_id".to_owned(),
            JsonValue::String("k".repeat(MAX_COMPONENT_KEY_ID_BYTES + 1)),
        );
        over_kid_comp.insert(
            "signature_hex".to_owned(),
            JsonValue::String("aa".to_owned()),
        );
        assert!(matches!(
            decode_detached_cosignature_envelope(
                &build_raw(JsonValue::Array(vec![JsonValue::Object(over_kid_comp)]))?,
                subject
            ),
            Err(PolicyError::BoundExceeded {
                collection: "cosignature_component_key_id",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn policy_crypto_verifier_enforces_all_seven_ports_and_scope_isolation()
    -> Result<(), Box<dyn std::error::Error>> {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let auth_principal = principal("sec-approver-1")?;
        let other_principal = principal("sec-approver-2")?;
        let reviewer_builtin = principal("legal-builtin")?;
        let reviewer_customer = principal("legal-tenant-a")?;
        let hold_attester = principal("legal-hold-gov")?;
        let retention_attester = principal("retention-gov")?;

        let k_auth = make_mns3_keys("auth");
        let k_ledger = make_mns3_keys("ledger");
        let k_desired = make_mns3_keys("desired");
        let k_deletion = make_mns3_keys("deletion");
        let k_rights_builtin = make_mns3_keys("rights-builtin");
        let k_rights_customer = make_mns3_keys("rights-customer");
        let k_legal_hold = make_mns3_keys("legal-hold");
        let k_retention = make_mns3_keys("retention-prov");
        let k_rogue = make_mns3_keys("rogue");

        let det = DeterministicVerifier;
        let verifier = PolicyCryptoVerifier::new(PolicyCryptoContext::hybrid_genesis(), &det)
            .with_autocorrect_grant(AutoCorrectAuthorityGrant {
                tenant_id: ta.clone(),
                principal_id: auth_principal.clone(),
                scope_id: "org-prod".to_owned(),
                max_mode: PolicyLifecycleMode::AutoCorrect,
                trusted_keys: k_auth.clone(),
            })
            .with_autocorrect_grant(AutoCorrectAuthorityGrant {
                tenant_id: ta.clone(),
                principal_id: other_principal.clone(),
                scope_id: "org-prod".to_owned(),
                max_mode: PolicyLifecycleMode::AuditStage,
                trusted_keys: k_rogue.clone(),
            })
            .with_ownership_ledger_grant(OwnershipLedgerAuthorityGrant {
                tenant_id: ta.clone(),
                target_scope_id: "dev-01".to_owned(),
                scope_family: "linux.sysctl.dropin".to_owned(),
                signer: "ledger-signer-01".to_owned(),
                trusted_keys: k_ledger.clone(),
            })
            .with_desired_scope_grant(DesiredScopeAuthorityGrant {
                tenant_id: ta.clone(),
                target_scope_id: "dev-01".to_owned(),
                scope_family: "linux.sysctl.dropin".to_owned(),
                owner: "policy-net".to_owned(),
                signer: "desired-signer-01".to_owned(),
                trusted_keys: k_desired.clone(),
            })
            .with_deletion_receipt_grant(DeletionReceiptAuthorityGrant {
                tenant_id: ta.clone(),
                target_scope_id: "dev-01".to_owned(),
                scope_family: "linux.sysctl.dropin".to_owned(),
                owner: "policy-net".to_owned(),
                signer: "agent-exec-01".to_owned(),
                trusted_keys: k_deletion.clone(),
            })
            .with_distribution_rights_grant(DistributionRightsAuthorityGrant {
                tenant_id: None,
                pack_id: "hds-referentiel".to_owned(),
                framework_version: "2.0".to_owned(),
                distribution_mode: DistributionMode::BuiltInReferenceMapping,
                reviewed_by: reviewer_builtin.clone(),
                trusted_keys: k_rights_builtin.clone(),
            })
            .with_distribution_rights_grant(DistributionRightsAuthorityGrant {
                tenant_id: Some(ta.clone()),
                pack_id: "cis-benchmarks".to_owned(),
                framework_version: "8.0".to_owned(),
                distribution_mode: DistributionMode::CustomerSuppliedAdapter,
                reviewed_by: reviewer_customer.clone(),
                trusted_keys: k_rights_customer.clone(),
            })
            .with_legal_hold_snapshot_grant(LegalHoldSnapshotAuthorityGrant {
                tenant_id: ta.clone(),
                subject_id: "dataset-audit-2026".to_owned(),
                attested_by: hold_attester.clone(),
                trusted_keys: k_legal_hold.clone(),
            })
            .with_retention_provenance_grant(RetentionProvenanceAuthorityGrant {
                tenant_id: ta.clone(),
                subject_id: "dataset-audit-2026".to_owned(),
                attested_by: retention_attester.clone(),
                trusted_keys: k_retention.clone(),
            });

        // 1. AutoCorrectAuthorizationVerifier: valid grant succeeds; wrong tenant, principal,
        //    scope, exceeding max_mode, untrusted key, and cross-role signature fail closed.
        let mut approved = BTreeSet::new();
        approved.insert(ApprovedPolicyRevision {
            policy_id: "pol-1".to_owned(),
            revision: 1,
            content_digest: try_sha256(b"pol-1-v1")?,
        });
        let mut auth = AutoCorrectAuthorization {
            authorization_id: "ac-01".to_owned(),
            tenant_id: ta.clone(),
            authorized_by: auth_principal,
            scope_id: "org-prod".to_owned(),
            scope_tree_digest: try_sha256(b"scope-tree-prod")?,
            approved_assignments_digest: try_sha256(b"assignments-prod")?,
            max_mode: PolicyLifecycleMode::AutoCorrect,
            issued_at_unix: 1_899_900_000,
            expires_at_unix: 1_900_200_000,
            allow_skip_restrictive_unknown_predicates: false,
            approved_revisions: approved,
            signature_bytes: Vec::new(),
        };
        let auth_digest = auth.canonical_payload_digest()?;
        auth.signature_bytes = sign_detached(
            SignatureDomain::PolicyAutoCorrectAuthorization,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            autocorrect_authorization_subject(&auth, &auth_digest)?,
            &k_auth,
        )?;
        let ac_revocations = InMemoryAutoCorrectRevocationRegistry::new();
        assert!(
            VerifiedAutoCorrectAuthorization::verify(
                &auth,
                1_900_000_000,
                &verifier,
                &ac_revocations,
            )
            .is_ok()
        );

        // Exceeding grant max_mode (other_principal only has AuditStage) fails closed.
        let mut over_mode = auth.clone();
        over_mode.authorized_by = other_principal.clone();
        let over_mode_digest = over_mode.canonical_payload_digest()?;
        over_mode.signature_bytes = sign_detached(
            SignatureDomain::PolicyAutoCorrectAuthorization,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            autocorrect_authorization_subject(&over_mode, &over_mode_digest)?,
            &k_rogue,
        )?;
        assert_eq!(
            verifier.verify_authorization(&over_mode, &over_mode_digest),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        // Same principal at AuditStage succeeds.
        let mut in_mode = over_mode;
        in_mode.max_mode = PolicyLifecycleMode::AuditStage;
        let in_mode_digest = in_mode.canonical_payload_digest()?;
        in_mode.signature_bytes = sign_detached(
            SignatureDomain::PolicyAutoCorrectAuthorization,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            autocorrect_authorization_subject(&in_mode, &in_mode_digest)?,
            &k_rogue,
        )?;
        assert!(
            verifier
                .verify_authorization(&in_mode, &in_mode_digest)
                .is_ok()
        );

        // Wrong tenant, wrong scope, wrong principal, wrong key, wrong domain all fail closed
        // even when validly signed by the grant's trusted keys for the mutated record.
        let mut wrong_tenant_auth = auth.clone();
        wrong_tenant_auth.tenant_id = tb.clone();
        let wrong_tenant_digest = wrong_tenant_auth.canonical_payload_digest()?;
        wrong_tenant_auth.signature_bytes = sign_detached(
            SignatureDomain::PolicyAutoCorrectAuthorization,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            autocorrect_authorization_subject(&wrong_tenant_auth, &wrong_tenant_digest)?,
            &k_auth,
        )?;
        assert_eq!(
            verifier.verify_authorization(&wrong_tenant_auth, &wrong_tenant_digest),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        let mut wrong_scope_auth = auth.clone();
        wrong_scope_auth.scope_id = "org-other".to_owned();
        let wrong_scope_digest = wrong_scope_auth.canonical_payload_digest()?;
        wrong_scope_auth.signature_bytes = sign_detached(
            SignatureDomain::PolicyAutoCorrectAuthorization,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            autocorrect_authorization_subject(&wrong_scope_auth, &wrong_scope_digest)?,
            &k_auth,
        )?;
        assert_eq!(
            verifier.verify_authorization(&wrong_scope_auth, &wrong_scope_digest),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        let mut wrong_key_auth = auth.clone();
        wrong_key_auth.signature_bytes = sign_detached(
            SignatureDomain::PolicyAutoCorrectAuthorization,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            autocorrect_authorization_subject(&wrong_key_auth, &auth_digest)?,
            &k_ledger,
        )?;
        assert_eq!(
            verifier.verify_authorization(&wrong_key_auth, &auth_digest),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        let mut wrong_domain_auth = auth.clone();
        wrong_domain_auth.signature_bytes = sign_detached(
            SignatureDomain::TenantAuthorization,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            autocorrect_authorization_subject(&wrong_domain_auth, &auth_digest)?,
            &k_auth,
        )?;
        assert_eq!(
            verifier.verify_authorization(&wrong_domain_auth, &auth_digest),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        // 2. OwnershipLedgerVerifier: valid succeeds; wrong tenant, scope, family, signer, key fail.
        let mut records = BTreeMap::new();
        records.insert(
            "99-munio.conf".to_owned(),
            OwnershipLedgerRecord {
                object_id: "99-munio.conf".to_owned(),
                tenant_id: ta.clone(),
                owner: "policy-net".to_owned(),
                policy_id: "pol-1".to_owned(),
                policy_revision: 1,
                policy_content_digest: try_sha256(b"pol-1-v1")?,
                recorded_epoch: 1,
                recorded_host_revision: 1,
                expected_digest: try_sha256(b"val-1")?,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            },
        );
        let mut ledger = OwnershipLedgerSnapshot {
            tenant_id: ta.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 1,
            ancestor_generations: BTreeMap::new(),
            signer: "ledger-signer-01".to_owned(),
            records,
            signature_bytes: Vec::new(),
        };
        let ledger_digest = ledger.canonical_payload_digest()?;
        ledger.signature_bytes = sign_detached(
            SignatureDomain::PolicyOwnershipLedger,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            ownership_ledger_subject(&ledger, &ledger_digest)?,
            &k_ledger,
        )?;
        let mut anchor_store = crate::prune::InMemoryLedgerAnchorStore::new(TestBootstrapAuthority);
        anchor_store.register_snapshot_anchor(&ledger, &verifier)?;
        assert!(
            VerifiedOwnershipLedger::verify_against_store(&ledger, &anchor_store, &verifier)
                .is_ok()
        );

        let ledger_mutations: [&dyn Fn(&mut OwnershipLedgerSnapshot); 4] = [
            &|l: &mut OwnershipLedgerSnapshot| {
                l.tenant_id = tb.clone();
                for rec in l.records.values_mut() {
                    rec.tenant_id = tb.clone();
                }
            },
            &|l: &mut OwnershipLedgerSnapshot| l.target_scope_id = "dev-02".to_owned(),
            &|l: &mut OwnershipLedgerSnapshot| l.scope_family = "linux.pam.stack".to_owned(),
            &|l: &mut OwnershipLedgerSnapshot| l.signer = "other-signer".to_owned(),
        ];
        for mutate in ledger_mutations {
            let mut bad = ledger.clone();
            mutate(&mut bad);
            let bad_digest = bad.canonical_payload_digest()?;
            bad.signature_bytes = sign_detached(
                SignatureDomain::PolicyOwnershipLedger,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                ownership_ledger_subject(&bad, &bad_digest)?,
                &k_ledger,
            )?;
            assert!(matches!(
                verifier.verify_ledger(&bad, &bad_digest),
                Err(PolicyError::PrunePreconditionUncertain(_))
            ));
        }
        let mut bad_sig_ledger = ledger.clone();
        bad_sig_ledger.signature_bytes = b"corrupt".to_vec();
        assert!(matches!(
            verifier.verify_ledger(&bad_sig_ledger, &ledger_digest),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // 3. DesiredScopeVerifier: valid succeeds; wrong tenant, scope, family, owner, signer, key fail.
        let desired = CompleteScopeDeclaration {
            tenant_id: ta.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "policy-net".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-1".to_owned(),
            policy_revision: 1,
            policy_content_digest: try_sha256(b"pol-1-v1")?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };
        let desired_digest = desired.canonical_digest()?;
        let desired_sig = sign_detached(
            SignatureDomain::PolicyDesiredScope,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            desired_scope_subject(&desired, &desired_digest)?,
            &k_desired,
        )?;
        assert!(VerifiedScopeDeclaration::verify(desired.clone(), &desired_sig, &verifier).is_ok());

        let desired_mutations: [&dyn Fn(&mut CompleteScopeDeclaration); 5] = [
            &|d: &mut CompleteScopeDeclaration| d.tenant_id = tb.clone(),
            &|d: &mut CompleteScopeDeclaration| d.target_scope_id = "dev-02".to_owned(),
            &|d: &mut CompleteScopeDeclaration| d.scope_family = "linux.pam.stack".to_owned(),
            &|d: &mut CompleteScopeDeclaration| d.owner = "other-owner".to_owned(),
            &|d: &mut CompleteScopeDeclaration| d.signer = "other-signer".to_owned(),
        ];
        for mutate in desired_mutations {
            let mut bad = desired.clone();
            mutate(&mut bad);
            let bad_digest = bad.canonical_digest()?;
            let bad_sig = sign_detached(
                SignatureDomain::PolicyDesiredScope,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                desired_scope_subject(&bad, &bad_digest)?,
                &k_desired,
            )?;
            assert!(matches!(
                verifier.verify_desired_scope(&bad, &bad_digest, &bad_sig),
                Err(PolicyError::PrunePreconditionUncertain(_))
            ));
        }

        // 4. DeletionReceiptVerifier: valid succeeds; cross-role replay from ledger signer fails;
        //    wrong tenant, scope, family, owner, signer fail.
        let mut confirmation = DeletionConfirmation {
            tenant_id: ta.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            object_id: "99-munio.conf".to_owned(),
            owner: "policy-net".to_owned(),
            policy_id: "pol-1".to_owned(),
            policy_revision: 1,
            policy_content_digest: try_sha256(b"pol-1-v1")?,
            desired_generation: 1,
            desired_state_digest: desired_digest,
            apply_token_digest: try_sha256(b"apply-token-01")?,
            recorded_epoch: 1,
            ledger_epoch: 1,
            ledger_digest,
            deleted_digest: try_sha256(b"val-1")?,
            deleted_revision: 1,
            signer: "agent-exec-01".to_owned(),
            signature_bytes: Vec::new(),
        };
        let conf_digest = confirmation.canonical_payload_digest()?;
        confirmation.signature_bytes = sign_detached(
            SignatureDomain::PolicyDeletionConfirmation,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            deletion_confirmation_subject(&confirmation, &conf_digest)?,
            &k_deletion,
        )?;
        assert!(
            verifier
                .verify_deletion_confirmation(&confirmation, &conf_digest)
                .is_ok()
        );

        let deletion_mutations: [&dyn Fn(&mut DeletionConfirmation); 5] = [
            &|c: &mut DeletionConfirmation| c.tenant_id = tb.clone(),
            &|c: &mut DeletionConfirmation| c.target_scope_id = "dev-02".to_owned(),
            &|c: &mut DeletionConfirmation| c.scope_family = "linux.pam.stack".to_owned(),
            &|c: &mut DeletionConfirmation| c.owner = "other-owner".to_owned(),
            &|c: &mut DeletionConfirmation| c.signer = "other-agent".to_owned(),
        ];
        for mutate in deletion_mutations {
            let mut bad = confirmation.clone();
            mutate(&mut bad);
            let bad_digest = bad.canonical_payload_digest()?;
            bad.signature_bytes = sign_detached(
                SignatureDomain::PolicyDeletionConfirmation,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                deletion_confirmation_subject(&bad, &bad_digest)?,
                &k_deletion,
            )?;
            assert!(matches!(
                verifier.verify_deletion_confirmation(&bad, &bad_digest),
                Err(PolicyError::PruneApplyConflict(_))
            ));
        }
        // Replay of ledger signature envelope into deletion confirmation fails closed.
        let mut replayed_del = confirmation.clone();
        replayed_del.signature_bytes = ledger.signature_bytes;
        assert!(matches!(
            verifier.verify_deletion_confirmation(&replayed_del, &conf_digest),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // 5. DistributionRightsVerifier: built-in (`None` tenant) and customer (`Some(ta)`) both
        //    succeed with exact grants; wrong tenant, pack_id, version, mode, reviewer fail closed.
        let hds_controls = [PackControlContent {
            control_id: "HDS-2.0-ENC-01",
            verbatim_third_party_prose: None,
        }];
        let mut builtin_rights = DistributionRightsRecord {
            record_id: "rights-hds-01".to_owned(),
            tenant_id: None,
            pack_id: "hds-referentiel".to_owned(),
            framework_version: "2.0".to_owned(),
            distribution_mode: DistributionMode::BuiltInReferenceMapping,
            license_basis: "ID-only technical reference mapping".to_owned(),
            reviewed_by: reviewer_builtin,
            issued_at_epoch_seconds: 1_790_000_000,
            expires_at_epoch_seconds: Some(1_810_000_000),
            third_party_prose_redistributable: false,
            control_manifest_digest: compute_pack_control_manifest_digest(
                "hds-referentiel",
                "2.0",
                &hds_controls,
            )?,
            signature_bytes: Vec::new(),
        };
        let builtin_digest = builtin_rights.canonical_payload_digest()?;
        builtin_rights.signature_bytes = sign_detached(
            SignatureDomain::PolicyDistributionRights,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            distribution_rights_subject(&builtin_rights, &builtin_digest)?,
            &k_rights_builtin,
        )?;
        let revocation_checker = TestAllowAllRevocationChecker;
        assert!(
            admit_compliance_pack_with_revocation(
                "hds-referentiel",
                Some(&builtin_rights),
                &verifier,
                &revocation_checker,
                1_795_000_000,
                &hds_controls,
            )
            .is_ok()
        );

        let cis_controls = [PackControlContent {
            control_id: "CIS-1.1.1",
            verbatim_third_party_prose: None,
        }];
        let mut customer_rights = DistributionRightsRecord {
            record_id: "rights-cis-ta".to_owned(),
            tenant_id: Some(ta.clone()),
            pack_id: "cis-benchmarks".to_owned(),
            framework_version: "8.0".to_owned(),
            distribution_mode: DistributionMode::CustomerSuppliedAdapter,
            license_basis: "Customer CIS SecureSuite entitlement".to_owned(),
            reviewed_by: reviewer_customer,
            issued_at_epoch_seconds: 1_790_000_000,
            expires_at_epoch_seconds: Some(1_810_000_000),
            third_party_prose_redistributable: false,
            control_manifest_digest: compute_pack_control_manifest_digest(
                "cis-benchmarks",
                "8.0",
                &cis_controls,
            )?,
            signature_bytes: Vec::new(),
        };
        let cust_digest = customer_rights.canonical_payload_digest()?;
        customer_rights.signature_bytes = sign_detached(
            SignatureDomain::PolicyDistributionRights,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            distribution_rights_subject(&customer_rights, &cust_digest)?,
            &k_rights_customer,
        )?;
        assert!(
            admit_compliance_pack_with_revocation(
                "cis-benchmarks",
                Some(&customer_rights),
                &verifier,
                &revocation_checker,
                1_795_000_000,
                &cis_controls,
            )
            .is_ok()
        );

        let rights_mutations: [&dyn Fn(&mut DistributionRightsRecord); 6] = [
            &|r: &mut DistributionRightsRecord| r.tenant_id = Some(tb.clone()),
            &|r: &mut DistributionRightsRecord| r.tenant_id = None,
            &|r: &mut DistributionRightsRecord| r.pack_id = "cis-windows-11".to_owned(),
            &|r: &mut DistributionRightsRecord| r.framework_version = "2.0.0".to_owned(),
            &|r: &mut DistributionRightsRecord| {
                r.distribution_mode = DistributionMode::BuiltInAuthoritative;
            },
            &|r: &mut DistributionRightsRecord| r.reviewed_by = other_principal.clone(),
        ];
        for mutate in rights_mutations {
            let mut bad = customer_rights.clone();
            mutate(&mut bad);
            let bad_digest = bad.canonical_payload_digest()?;
            bad.signature_bytes = sign_detached(
                SignatureDomain::PolicyDistributionRights,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                distribution_rights_subject(&bad, &bad_digest)?,
                &k_rights_customer,
            )?;
            assert!(matches!(
                verifier.verify_rights_signature(&bad, &bad_digest),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }

        // 6. LegalHoldSnapshotVerifier: valid grant succeeds; wrong tenant, subject, attester,
        //    wrong key, and cross-domain replay fail closed.
        let mut hold_snapshot = LegalHoldSnapshot {
            snapshot_id: "lh-all7-01".to_owned(),
            tenant_id: ta.clone(),
            subject_id: "dataset-audit-2026".to_owned(),
            generation: 1,
            holds: vec![LegalHold {
                hold_id: "hold-all7-01".to_owned(),
                tenant_id: ta.clone(),
                subject_id: "dataset-audit-2026".to_owned(),
                issued_by: hold_attester.clone(),
                active: true,
            }],
            attested_by: hold_attester.clone(),
            attested_at_epoch_seconds: 1_795_000_000,
            expires_at_epoch_seconds: 1_795_003_600,
            signature_bytes: Vec::new(),
        };
        let hold_digest = hold_snapshot.canonical_payload_digest()?;
        hold_snapshot.signature_bytes = sign_detached(
            SignatureDomain::PolicyLegalHoldSnapshot,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            legal_hold_snapshot_subject(&hold_snapshot, &hold_digest)?,
            &k_legal_hold,
        )?;
        assert!(verify_legal_hold_snapshot(&hold_snapshot, &verifier, 1_795_000_000).is_ok());
        let hold_mutations: [&dyn Fn(&mut LegalHoldSnapshot); 3] = [
            &|s: &mut LegalHoldSnapshot| {
                s.tenant_id = tb.clone();
                for h in &mut s.holds {
                    h.tenant_id = tb.clone();
                }
            },
            &|s: &mut LegalHoldSnapshot| {
                s.subject_id = "dataset-other".to_owned();
                for h in &mut s.holds {
                    h.subject_id = "dataset-other".to_owned();
                }
            },
            &|s: &mut LegalHoldSnapshot| s.attested_by = other_principal.clone(),
        ];
        for mutate in hold_mutations {
            let mut bad = hold_snapshot.clone();
            mutate(&mut bad);
            let bad_digest = bad.canonical_payload_digest()?;
            bad.signature_bytes = sign_detached(
                SignatureDomain::PolicyLegalHoldSnapshot,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                legal_hold_snapshot_subject(&bad, &bad_digest)?,
                &k_legal_hold,
            )?;
            assert!(matches!(
                verifier.verify_legal_hold_snapshot(&bad, &bad_digest),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }
        let mut wrong_key_hold = hold_snapshot.clone();
        wrong_key_hold.signature_bytes = sign_detached(
            SignatureDomain::PolicyLegalHoldSnapshot,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            legal_hold_snapshot_subject(&wrong_key_hold, &hold_digest)?,
            &k_retention,
        )?;
        assert!(matches!(
            verifier.verify_legal_hold_snapshot(&wrong_key_hold, &hold_digest),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mut wrong_domain_hold = hold_snapshot.clone();
        wrong_domain_hold.signature_bytes = sign_detached(
            SignatureDomain::PolicyRetentionProvenance,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            legal_hold_snapshot_subject(&wrong_domain_hold, &hold_digest)?,
            &k_legal_hold,
        )?;
        assert!(matches!(
            verifier.verify_legal_hold_snapshot(&wrong_domain_hold, &hold_digest),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // 7. RetentionProvenanceVerifier: valid grant succeeds; wrong tenant, subject, attester,
        //    wrong key, and cross-domain replay fail closed.
        let mut ret_snapshot = RetentionProvenanceSnapshot {
            snapshot_id: "rp-all7-01".to_owned(),
            tenant_id: ta,
            subject_id: "dataset-audit-2026".to_owned(),
            generation: 1,
            record_created_at_epoch_seconds: 1_780_000_000,
            obligations: vec![RetentionObligation {
                obligation_id: "hds.audit".to_owned(),
                framework: "HDS".to_owned(),
                min_retention_days: 1095,
                audit_immutable: true,
            }],
            attested_by: retention_attester,
            attested_at_epoch_seconds: 1_795_000_000,
            expires_at_epoch_seconds: 1_795_003_600,
            signature_bytes: Vec::new(),
        };
        let ret_digest = ret_snapshot.canonical_payload_digest()?;
        ret_snapshot.signature_bytes = sign_detached(
            SignatureDomain::PolicyRetentionProvenance,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            retention_provenance_subject(&ret_snapshot, &ret_digest)?,
            &k_retention,
        )?;
        assert!(verify_retention_provenance(&ret_snapshot, &verifier, 1_795_000_000).is_ok());
        let ret_mutations: [&dyn Fn(&mut RetentionProvenanceSnapshot); 3] = [
            &|s: &mut RetentionProvenanceSnapshot| s.tenant_id = tb.clone(),
            &|s: &mut RetentionProvenanceSnapshot| s.subject_id = "dataset-other".to_owned(),
            &|s: &mut RetentionProvenanceSnapshot| s.attested_by = other_principal.clone(),
        ];
        for mutate in ret_mutations {
            let mut bad = ret_snapshot.clone();
            mutate(&mut bad);
            let bad_digest = bad.canonical_payload_digest()?;
            bad.signature_bytes = sign_detached(
                SignatureDomain::PolicyRetentionProvenance,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                retention_provenance_subject(&bad, &bad_digest)?,
                &k_retention,
            )?;
            assert!(matches!(
                verifier.verify_retention_provenance(&bad, &bad_digest),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }
        let mut wrong_key_ret = ret_snapshot.clone();
        wrong_key_ret.signature_bytes = sign_detached(
            SignatureDomain::PolicyRetentionProvenance,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            retention_provenance_subject(&wrong_key_ret, &ret_digest)?,
            &k_legal_hold,
        )?;
        assert!(matches!(
            verifier.verify_retention_provenance(&wrong_key_ret, &ret_digest),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mut wrong_domain_ret = ret_snapshot;
        wrong_domain_ret.signature_bytes = sign_detached(
            SignatureDomain::PolicyLegalHoldSnapshot,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            retention_provenance_subject(&wrong_domain_ret, &ret_digest)?,
            &k_retention,
        )?;
        assert!(matches!(
            verifier.verify_retention_provenance(&wrong_domain_ret, &ret_digest),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Key-rotation / multi-grant fallback: when two matching grants exist, the second valid
        // key set still verifies after the first key set fails.
        let mut rotated_verifier =
            PolicyCryptoVerifier::new(PolicyCryptoContext::hybrid_genesis(), &det)
                .with_desired_scope_grant(DesiredScopeAuthorityGrant {
                    tenant_id: desired.tenant_id.clone(),
                    target_scope_id: desired.target_scope_id.clone(),
                    scope_family: desired.scope_family.clone(),
                    owner: desired.owner.clone(),
                    signer: desired.signer.clone(),
                    trusted_keys: k_rogue,
                })
                .with_desired_scope_grant(DesiredScopeAuthorityGrant {
                    tenant_id: desired.tenant_id.clone(),
                    target_scope_id: desired.target_scope_id.clone(),
                    scope_family: desired.scope_family.clone(),
                    owner: desired.owner.clone(),
                    signer: desired.signer.clone(),
                    trusted_keys: k_desired,
                });
        assert!(
            rotated_verifier
                .verify_desired_scope(&desired, &desired_digest, &desired_sig)
                .is_ok()
        );
        // Removing the second grant makes the first grant fail closed.
        rotated_verifier.desired_scope_grants.pop();
        assert!(matches!(
            rotated_verifier.verify_desired_scope(&desired, &desired_digest, &desired_sig),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        Ok(())
    }

    fn standard_raw_signature_len(algorithm: &str) -> Result<usize, Box<dyn std::error::Error>> {
        match algorithm {
            "ed25519" => Ok(64),
            "ml-dsa-65" => Ok(3_309),
            "ml-dsa-87" => Ok(4_627),
            "slh-dsa-sha2-192s" => Ok(16_224),
            "slh-dsa-sha2-256s" => Ok(29_792),
            other => Err(format!("unexpected component algorithm `{other}`").into()),
        }
    }

    struct StandardSizedDeterministicVerifier;

    impl StandardSizedDeterministicVerifier {
        fn compute_sig(
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let target_len = standard_raw_signature_len(algorithm)?;
            let seed = DeterministicVerifier::compute_sig(algorithm, public_key, message, context)?;
            let mut out = vec![0x5c; target_len];
            let copy_len = seed.len().min(target_len);
            out[..copy_len].copy_from_slice(&seed[..copy_len]);
            Ok(out)
        }
    }

    impl SignatureVerifier for StandardSizedDeterministicVerifier {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            Self::compute_sig(algorithm, public_key, message, context)
                .is_ok_and(|expected| expected == signature)
        }
    }

    fn make_suite_keys(suite: SignatureSuite, seed: &str) -> Vec<TrustedComponentKey> {
        suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| TrustedComponentKey {
                algorithm: alg.to_owned(),
                key_id: format!("{seed}-k{idx}"),
                public_key: format!("pk:{seed}:{alg}").into_bytes(),
            })
            .collect()
    }

    fn sign_standard_sized_envelope(
        domain: SignatureDomain,
        suite: SignatureSuite,
        canonical_subject: Vec<u8>,
        keys: &[TrustedComponentKey],
    ) -> Result<CoSignatureEnvelope, Box<dyn std::error::Error>> {
        let subject_sha256 = try_sha256(&canonical_subject)?;
        let subject_sha512 = try_sha512(&canonical_subject)?;
        let mut components = Vec::with_capacity(keys.len());
        for key in keys {
            let preimage =
                encode_signature_preimage(domain, suite, &key.algorithm, &canonical_subject)?;
            let ctx = signature_context(domain, &key.algorithm)?;
            let sig = StandardSizedDeterministicVerifier::compute_sig(
                &key.algorithm,
                &key.public_key,
                &preimage,
                ctx,
            )?;
            components.push(ComponentSignature {
                algorithm: key.algorithm.clone(),
                key_id: key.key_id.clone(),
                signature: sig,
            });
        }
        Ok(CoSignatureEnvelope {
            domain,
            suite,
            subject_sha256,
            subject_sha512,
            canonical_subject,
            components,
        })
    }

    #[test]
    fn detached_envelope_admits_all_standard_signature_suites_including_cnsa2_slh256s()
    -> Result<(), Box<dyn std::error::Error>> {
        let subject = b"{\"kind\":\"suite-sizing-check\"}".to_vec();
        for suite in SignatureSuite::ALL {
            let keys = make_suite_keys(suite, "sizing");
            let env = sign_standard_sized_envelope(
                SignatureDomain::PolicyOwnershipLedger,
                suite,
                subject.clone(),
                &keys,
            )?;
            let encoded = encode_detached_cosignature_envelope(&env)?;
            assert!(
                encoded.len() <= MAX_DETACHED_ENVELOPE_BYTES,
                "suite {} encoded to {} bytes > {}",
                suite.as_str(),
                encoded.len(),
                MAX_DETACHED_ENVELOPE_BYTES
            );
            let decoded = decode_detached_cosignature_envelope(&encoded, subject.clone())?;
            assert_eq!(decoded, env);
        }

        // 1. Direct envelope roundtrip and verification under CNSA 2.0 `cnsa2-mldsa87-slh256s-01`
        //    with full standard signature sizes (ML-DSA-87 4,627 B + SLH-DSA-SHA2-256s 29,792 B =>
        //    > 68 KiB hex, exceeding the prior 65,536-byte limit) across all 5 dedicated policy
        //    signature domains.
        let sized_verifier = StandardSizedDeterministicVerifier;
        let cnsa_suite = SignatureSuite::Cnsa2MlDsa87Slh256s;
        let cnsa_keys = make_suite_keys(cnsa_suite, "cnsa-policy");
        for domain in [
            SignatureDomain::PolicyAutoCorrectAuthorization,
            SignatureDomain::PolicyOwnershipLedger,
            SignatureDomain::PolicyDesiredScope,
            SignatureDomain::PolicyDeletionConfirmation,
            SignatureDomain::PolicyDistributionRights,
        ] {
            let subject = format!("cnsa2-domain-subject:{}", domain.as_str()).into_bytes();
            let env =
                sign_standard_sized_envelope(domain, cnsa_suite, subject.clone(), &cnsa_keys)?;
            let encoded = encode_detached_cosignature_envelope(&env)?;
            assert!(
                encoded.len() > 65_536 && encoded.len() <= MAX_DETACHED_ENVELOPE_BYTES,
                "CNSA 2.0 hash-hedged envelope for {} encoded to {} bytes",
                domain.as_str(),
                encoded.len()
            );
            let decoded = decode_detached_cosignature_envelope(&encoded, subject)?;
            assert_eq!(decoded, env);
            assert_eq!(decoded.components.len(), cnsa_keys.len());
            for (comp, key) in decoded.components.iter().zip(cnsa_keys.iter()) {
                assert_eq!(comp.key_id, key.key_id);
                assert_eq!(comp.algorithm, key.algorithm);
                let preimage = encode_signature_preimage(
                    domain,
                    cnsa_suite,
                    &comp.algorithm,
                    &decoded.canonical_subject,
                )?;
                let ctx = signature_context(domain, &comp.algorithm)?;
                assert!(sized_verifier.verify_component(
                    &comp.algorithm,
                    &key.public_key,
                    &preimage,
                    ctx,
                    &comp.signature,
                ));
            }
        }

        // 2. End-to-end `PolicyCryptoVerifier` verification across all 5 policy ports using full
        //    standard-sized `mns3-ed25519-mldsa65-slh192s-01` signatures (64 + 3,309 + 16,224 B).
        let ta = tenant_a()?;
        let mns3_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let mns3_keys = make_suite_keys(mns3_suite, "mns3-sized-policy");
        let principal_id = principal("0196f800-0000-7000-8000-00000000c001")?;
        let verifier =
            PolicyCryptoVerifier::new(PolicyCryptoContext::hybrid_genesis(), &sized_verifier)
                .with_autocorrect_grant(AutoCorrectAuthorityGrant {
                    tenant_id: ta.clone(),
                    principal_id: principal_id.clone(),
                    scope_id: "org-cnsa".to_owned(),
                    max_mode: PolicyLifecycleMode::AutoCorrect,
                    trusted_keys: mns3_keys.clone(),
                })
                .with_ownership_ledger_grant(OwnershipLedgerAuthorityGrant {
                    tenant_id: ta.clone(),
                    target_scope_id: "dev-cnsa".to_owned(),
                    scope_family: "linux.sysctl.dropin".to_owned(),
                    signer: "cnsa-ledger-01".to_owned(),
                    trusted_keys: mns3_keys.clone(),
                })
                .with_desired_scope_grant(DesiredScopeAuthorityGrant {
                    tenant_id: ta.clone(),
                    target_scope_id: "dev-cnsa".to_owned(),
                    scope_family: "linux.sysctl.dropin".to_owned(),
                    owner: "policy-cnsa".to_owned(),
                    signer: "cnsa-desired-01".to_owned(),
                    trusted_keys: mns3_keys.clone(),
                })
                .with_deletion_receipt_grant(DeletionReceiptAuthorityGrant {
                    tenant_id: ta.clone(),
                    target_scope_id: "dev-cnsa".to_owned(),
                    scope_family: "linux.sysctl.dropin".to_owned(),
                    owner: "policy-cnsa".to_owned(),
                    signer: "cnsa-agent-01".to_owned(),
                    trusted_keys: mns3_keys.clone(),
                })
                .with_distribution_rights_grant(DistributionRightsAuthorityGrant {
                    tenant_id: None,
                    pack_id: "hds-referentiel".to_owned(),
                    framework_version: "2.0".to_owned(),
                    distribution_mode: DistributionMode::BuiltInReferenceMapping,
                    reviewed_by: principal_id.clone(),
                    trusted_keys: mns3_keys.clone(),
                });

        let mut approved = BTreeSet::new();
        approved.insert(ApprovedPolicyRevision {
            policy_id: "pol-cnsa".to_owned(),
            revision: 1,
            content_digest: try_sha256(b"pol-cnsa-v1")?,
        });
        let mut auth = AutoCorrectAuthorization {
            authorization_id: "ac-cnsa".to_owned(),
            tenant_id: ta.clone(),
            authorized_by: principal_id.clone(),
            scope_id: "org-cnsa".to_owned(),
            scope_tree_digest: try_sha256(b"scope-tree-cnsa")?,
            approved_assignments_digest: try_sha256(b"assignments-cnsa")?,
            max_mode: PolicyLifecycleMode::AutoCorrect,
            issued_at_unix: 1_999_900_000,
            expires_at_unix: 2_000_000_000,
            allow_skip_restrictive_unknown_predicates: false,
            approved_revisions: approved,
            signature_bytes: Vec::new(),
        };
        let auth_digest = auth.canonical_payload_digest()?;
        let auth_env = sign_standard_sized_envelope(
            SignatureDomain::PolicyAutoCorrectAuthorization,
            mns3_suite,
            autocorrect_authorization_subject(&auth, &auth_digest)?,
            &mns3_keys,
        )?;
        auth.signature_bytes = encode_detached_cosignature_envelope(&auth_env)?;
        assert!(auth.signature_bytes.len() > 39_000);
        verifier.verify_authorization(&auth, &auth_digest)?;

        let mut ledger = OwnershipLedgerSnapshot {
            tenant_id: ta.clone(),
            target_scope_id: "dev-cnsa".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 1,
            ancestor_generations: BTreeMap::new(),
            signer: "cnsa-ledger-01".to_owned(),
            records: BTreeMap::new(),
            signature_bytes: Vec::new(),
        };
        let ledger_digest = ledger.canonical_payload_digest()?;
        let ledger_env = sign_standard_sized_envelope(
            SignatureDomain::PolicyOwnershipLedger,
            mns3_suite,
            ownership_ledger_subject(&ledger, &ledger_digest)?,
            &mns3_keys,
        )?;
        ledger.signature_bytes = encode_detached_cosignature_envelope(&ledger_env)?;
        assert!(ledger.signature_bytes.len() > 39_000);
        verifier.verify_ledger(&ledger, &ledger_digest)?;

        let desired = CompleteScopeDeclaration {
            tenant_id: ta.clone(),
            target_scope_id: "dev-cnsa".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "policy-cnsa".to_owned(),
            signer: "cnsa-desired-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-cnsa".to_owned(),
            policy_revision: 1,
            policy_content_digest: try_sha256(b"pol-cnsa-v1")?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };
        let desired_digest = desired.canonical_digest()?;
        let desired_env = sign_standard_sized_envelope(
            SignatureDomain::PolicyDesiredScope,
            mns3_suite,
            desired_scope_subject(&desired, &desired_digest)?,
            &mns3_keys,
        )?;
        let desired_sig = encode_detached_cosignature_envelope(&desired_env)?;
        assert!(desired_sig.len() > 39_000);
        verifier.verify_desired_scope(&desired, &desired_digest, &desired_sig)?;

        let mut confirmation = DeletionConfirmation {
            tenant_id: ta.clone(),
            target_scope_id: "dev-cnsa".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            object_id: "99-cnsa.conf".to_owned(),
            owner: "policy-cnsa".to_owned(),
            policy_id: "pol-cnsa".to_owned(),
            policy_revision: 1,
            policy_content_digest: try_sha256(b"pol-cnsa-v1")?,
            desired_generation: 1,
            desired_state_digest: desired_digest,
            apply_token_digest: try_sha256(b"apply-token-cnsa")?,
            recorded_epoch: 1,
            ledger_epoch: 1,
            ledger_digest,
            deleted_digest: try_sha256(b"val-cnsa")?,
            deleted_revision: 1,
            signer: "cnsa-agent-01".to_owned(),
            signature_bytes: Vec::new(),
        };
        let conf_digest = confirmation.canonical_payload_digest()?;
        let conf_env = sign_standard_sized_envelope(
            SignatureDomain::PolicyDeletionConfirmation,
            mns3_suite,
            deletion_confirmation_subject(&confirmation, &conf_digest)?,
            &mns3_keys,
        )?;
        confirmation.signature_bytes = encode_detached_cosignature_envelope(&conf_env)?;
        assert!(confirmation.signature_bytes.len() > 39_000);
        verifier.verify_deletion_confirmation(&confirmation, &conf_digest)?;

        let hds_controls = [PackControlContent {
            control_id: "HDS-2.0-ENC-01",
            verbatim_third_party_prose: None,
        }];
        let mut rights = DistributionRightsRecord {
            record_id: "rights-cnsa-01".to_owned(),
            tenant_id: None,
            pack_id: "hds-referentiel".to_owned(),
            framework_version: "2.0".to_owned(),
            distribution_mode: DistributionMode::BuiltInReferenceMapping,
            license_basis: "ID-only technical reference mapping".to_owned(),
            reviewed_by: principal_id,
            issued_at_epoch_seconds: 1_790_000_000,
            expires_at_epoch_seconds: Some(1_810_000_000),
            third_party_prose_redistributable: false,
            control_manifest_digest: compute_pack_control_manifest_digest(
                "hds-referentiel",
                "2.0",
                &hds_controls,
            )?,
            signature_bytes: Vec::new(),
        };
        let rights_digest = rights.canonical_payload_digest()?;
        let rights_env = sign_standard_sized_envelope(
            SignatureDomain::PolicyDistributionRights,
            mns3_suite,
            distribution_rights_subject(&rights, &rights_digest)?,
            &mns3_keys,
        )?;
        rights.signature_bytes = encode_detached_cosignature_envelope(&rights_env)?;
        assert!(rights.signature_bytes.len() > 39_000);
        verifier.verify_rights_signature(&rights, &rights_digest)?;
        Ok(())
    }

    #[test]
    fn dedicated_policy_domains_reject_broad_domains_and_same_key_cross_port_replay()
    -> Result<(), Box<dyn std::error::Error>> {
        let ta = tenant_a()?;
        let shared_principal = principal("0196f800-0000-7000-8000-00000000d001")?;
        let shared_keys = make_mns3_keys("shared-key-isolation");
        let det = DeterministicVerifier;

        // Grant the EXACT SAME key material to all 5 policy roles so cryptographic domain
        // separation alone must prevent broad-domain or cross-port substitution.
        let verifier = PolicyCryptoVerifier::new(PolicyCryptoContext::hybrid_genesis(), &det)
            .with_autocorrect_grant(AutoCorrectAuthorityGrant {
                tenant_id: ta.clone(),
                principal_id: shared_principal.clone(),
                scope_id: "org-iso".to_owned(),
                max_mode: PolicyLifecycleMode::AutoCorrect,
                trusted_keys: shared_keys.clone(),
            })
            .with_ownership_ledger_grant(OwnershipLedgerAuthorityGrant {
                tenant_id: ta.clone(),
                target_scope_id: "dev-iso".to_owned(),
                scope_family: "linux.sysctl.dropin".to_owned(),
                signer: "shared-signer".to_owned(),
                trusted_keys: shared_keys.clone(),
            })
            .with_desired_scope_grant(DesiredScopeAuthorityGrant {
                tenant_id: ta.clone(),
                target_scope_id: "dev-iso".to_owned(),
                scope_family: "linux.sysctl.dropin".to_owned(),
                owner: "policy-iso".to_owned(),
                signer: "shared-signer".to_owned(),
                trusted_keys: shared_keys.clone(),
            })
            .with_deletion_receipt_grant(DeletionReceiptAuthorityGrant {
                tenant_id: ta.clone(),
                target_scope_id: "dev-iso".to_owned(),
                scope_family: "linux.sysctl.dropin".to_owned(),
                owner: "policy-iso".to_owned(),
                signer: "shared-signer".to_owned(),
                trusted_keys: shared_keys.clone(),
            })
            .with_distribution_rights_grant(DistributionRightsAuthorityGrant {
                tenant_id: None,
                pack_id: "hds-referentiel".to_owned(),
                framework_version: "2.0".to_owned(),
                distribution_mode: DistributionMode::BuiltInReferenceMapping,
                reviewed_by: shared_principal.clone(),
                trusted_keys: shared_keys.clone(),
            })
            .with_legal_hold_snapshot_grant(LegalHoldSnapshotAuthorityGrant {
                tenant_id: ta.clone(),
                subject_id: "dataset-iso".to_owned(),
                attested_by: shared_principal.clone(),
                trusted_keys: shared_keys.clone(),
            })
            .with_retention_provenance_grant(RetentionProvenanceAuthorityGrant {
                tenant_id: ta.clone(),
                subject_id: "dataset-iso".to_owned(),
                attested_by: shared_principal.clone(),
                trusted_keys: shared_keys.clone(),
            });

        // 1. AutoCorrect rejects broad TenantAuthorization and sibling policy domains.
        let mut approved = BTreeSet::new();
        approved.insert(ApprovedPolicyRevision {
            policy_id: "pol-iso".to_owned(),
            revision: 1,
            content_digest: try_sha256(b"pol-iso-v1")?,
        });
        let mut auth = AutoCorrectAuthorization {
            authorization_id: "ac-iso".to_owned(),
            tenant_id: ta.clone(),
            authorized_by: shared_principal.clone(),
            scope_id: "org-iso".to_owned(),
            scope_tree_digest: try_sha256(b"scope-tree-iso")?,
            approved_assignments_digest: try_sha256(b"assignments-iso")?,
            max_mode: PolicyLifecycleMode::AutoCorrect,
            issued_at_unix: 1_999_900_000,
            expires_at_unix: 2_000_000_000,
            allow_skip_restrictive_unknown_predicates: false,
            approved_revisions: approved,
            signature_bytes: Vec::new(),
        };
        let auth_digest = auth.canonical_payload_digest()?;
        for wrong_domain in [
            SignatureDomain::TenantAuthorization,
            SignatureDomain::PolicyOwnershipLedger,
            SignatureDomain::PolicyDesiredScope,
            SignatureDomain::PolicyDeletionConfirmation,
            SignatureDomain::PolicyDistributionRights,
        ] {
            auth.signature_bytes = sign_detached(
                wrong_domain,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                autocorrect_authorization_subject(&auth, &auth_digest)?,
                &shared_keys,
            )?;
            assert_eq!(
                verifier.verify_authorization(&auth, &auth_digest),
                Err(PolicyError::AutoCorrectNotAuthorized)
            );
        }

        // 2. OwnershipLedger rejects broad Evidence and sibling PolicyDeletionConfirmation.
        let mut ledger = OwnershipLedgerSnapshot {
            tenant_id: ta.clone(),
            target_scope_id: "dev-iso".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 1,
            ancestor_generations: BTreeMap::new(),
            signer: "shared-signer".to_owned(),
            records: BTreeMap::new(),
            signature_bytes: Vec::new(),
        };
        let ledger_digest = ledger.canonical_payload_digest()?;
        for wrong_domain in [
            SignatureDomain::Evidence,
            SignatureDomain::PolicyDeletionConfirmation,
            SignatureDomain::PolicyDesiredScope,
        ] {
            ledger.signature_bytes = sign_detached(
                wrong_domain,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                ownership_ledger_subject(&ledger, &ledger_digest)?,
                &shared_keys,
            )?;
            assert!(matches!(
                verifier.verify_ledger(&ledger, &ledger_digest),
                Err(PolicyError::PrunePreconditionUncertain(_))
            ));
        }

        // 3. DesiredScope rejects broad Delivery and sibling PolicyOwnershipLedger.
        let desired = CompleteScopeDeclaration {
            tenant_id: ta.clone(),
            target_scope_id: "dev-iso".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "policy-iso".to_owned(),
            signer: "shared-signer".to_owned(),
            desired_generation: 1,
            policy_id: "pol-iso".to_owned(),
            policy_revision: 1,
            policy_content_digest: try_sha256(b"pol-iso-v1")?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };
        let desired_digest = desired.canonical_digest()?;
        for wrong_domain in [
            SignatureDomain::Delivery,
            SignatureDomain::PolicyOwnershipLedger,
            SignatureDomain::PolicyDeletionConfirmation,
        ] {
            let sig = sign_detached(
                wrong_domain,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                desired_scope_subject(&desired, &desired_digest)?,
                &shared_keys,
            )?;
            assert!(matches!(
                verifier.verify_desired_scope(&desired, &desired_digest, &sig),
                Err(PolicyError::PrunePreconditionUncertain(_))
            ));
        }

        // 4. DeletionConfirmation rejects broad Evidence and sibling PolicyOwnershipLedger.
        let mut confirmation = DeletionConfirmation {
            tenant_id: ta.clone(),
            target_scope_id: "dev-iso".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            object_id: "99-iso.conf".to_owned(),
            owner: "policy-iso".to_owned(),
            policy_id: "pol-iso".to_owned(),
            policy_revision: 1,
            policy_content_digest: try_sha256(b"pol-iso-v1")?,
            desired_generation: 1,
            desired_state_digest: desired_digest,
            apply_token_digest: try_sha256(b"apply-token-iso")?,
            recorded_epoch: 1,
            ledger_epoch: 1,
            ledger_digest,
            deleted_digest: try_sha256(b"val-iso")?,
            deleted_revision: 1,
            signer: "shared-signer".to_owned(),
            signature_bytes: Vec::new(),
        };
        let conf_digest = confirmation.canonical_payload_digest()?;
        for wrong_domain in [
            SignatureDomain::Evidence,
            SignatureDomain::PolicyOwnershipLedger,
            SignatureDomain::PolicyDesiredScope,
        ] {
            confirmation.signature_bytes = sign_detached(
                wrong_domain,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                deletion_confirmation_subject(&confirmation, &conf_digest)?,
                &shared_keys,
            )?;
            assert!(matches!(
                verifier.verify_deletion_confirmation(&confirmation, &conf_digest),
                Err(PolicyError::PruneApplyConflict(_))
            ));
        }

        // 5. DistributionRights rejects broad TrustRootUpdate and sibling policy domains.
        let hds_controls = [PackControlContent {
            control_id: "HDS-2.0-ENC-01",
            verbatim_third_party_prose: None,
        }];
        let mut rights = DistributionRightsRecord {
            record_id: "rights-iso-01".to_owned(),
            tenant_id: None,
            pack_id: "hds-referentiel".to_owned(),
            framework_version: "2.0".to_owned(),
            distribution_mode: DistributionMode::BuiltInReferenceMapping,
            license_basis: "ID-only technical reference mapping".to_owned(),
            reviewed_by: shared_principal.clone(),
            issued_at_epoch_seconds: 1_790_000_000,
            expires_at_epoch_seconds: Some(1_810_000_000),
            third_party_prose_redistributable: false,
            control_manifest_digest: compute_pack_control_manifest_digest(
                "hds-referentiel",
                "2.0",
                &hds_controls,
            )?,
            signature_bytes: Vec::new(),
        };
        let rights_digest = rights.canonical_payload_digest()?;
        for wrong_domain in [
            SignatureDomain::TrustRootUpdate,
            SignatureDomain::PolicyAutoCorrectAuthorization,
            SignatureDomain::PolicyOwnershipLedger,
            SignatureDomain::PolicyLegalHoldSnapshot,
        ] {
            rights.signature_bytes = sign_detached(
                wrong_domain,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                distribution_rights_subject(&rights, &rights_digest)?,
                &shared_keys,
            )?;
            assert!(matches!(
                verifier.verify_rights_signature(&rights, &rights_digest),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }

        // 6. LegalHoldSnapshot rejects broad TrustRootUpdate and sibling policy domains.
        let mut snapshot = LegalHoldSnapshot {
            snapshot_id: "lh-snap-iso".to_owned(),
            tenant_id: ta.clone(),
            subject_id: "dataset-iso".to_owned(),
            generation: 1,
            attested_by: shared_principal.clone(),
            attested_at_epoch_seconds: 1_795_000_000,
            expires_at_epoch_seconds: 1_795_003_600,
            holds: Vec::new(),
            signature_bytes: Vec::new(),
        };
        let snap_digest = snapshot.canonical_payload_digest()?;
        for wrong_domain in [
            SignatureDomain::TrustRootUpdate,
            SignatureDomain::PolicyDistributionRights,
            SignatureDomain::PolicyAutoCorrectAuthorization,
            SignatureDomain::PolicyOwnershipLedger,
            SignatureDomain::PolicyRetentionProvenance,
        ] {
            snapshot.signature_bytes = sign_detached(
                wrong_domain,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                legal_hold_snapshot_subject(&snapshot, &snap_digest)?,
                &shared_keys,
            )?;
            assert!(matches!(
                verifier.verify_legal_hold_snapshot(&snapshot, &snap_digest),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }

        // 7. RetentionProvenance rejects broad TrustRootUpdate and sibling policy domains.
        let mut prov = RetentionProvenanceSnapshot {
            snapshot_id: "rp-snap-iso".to_owned(),
            tenant_id: ta,
            subject_id: "dataset-iso".to_owned(),
            generation: 1,
            attested_by: shared_principal,
            record_created_at_epoch_seconds: 1_700_000_000,
            attested_at_epoch_seconds: 1_795_000_000,
            expires_at_epoch_seconds: 1_795_003_600,
            obligations: vec![RetentionObligation {
                obligation_id: "ob-iso".to_owned(),
                framework: "GDPR".to_owned(),
                min_retention_days: 30,
                audit_immutable: false,
            }],
            signature_bytes: Vec::new(),
        };
        let prov_digest = prov.canonical_payload_digest()?;
        for wrong_domain in [
            SignatureDomain::TrustRootUpdate,
            SignatureDomain::PolicyLegalHoldSnapshot,
            SignatureDomain::PolicyDistributionRights,
            SignatureDomain::PolicyAutoCorrectAuthorization,
        ] {
            prov.signature_bytes = sign_detached(
                wrong_domain,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                retention_provenance_subject(&prov, &prov_digest)?,
                &shared_keys,
            )?;
            assert!(matches!(
                verifier.verify_retention_provenance(&prov, &prov_digest),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }
        prov.signature_bytes = sign_detached(
            SignatureDomain::PolicyRetentionProvenance,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            retention_provenance_subject(&prov, &prov_digest)?,
            &shared_keys,
        )?;
        assert!(verify_retention_provenance(&prov, &verifier, 1_795_000_100).is_ok());
        Ok(())
    }

    #[test]
    fn legal_hold_snapshot_verifier_enforces_grants_and_completeness()
    -> Result<(), Box<dyn std::error::Error>> {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let attester = principal("0196f800-0000-7000-8000-00000000e001")?;
        let other_attester = principal("0196f800-0000-7000-8000-00000000e002")?;
        let issuer = principal("0196f800-0000-7000-8000-00000000e003")?;
        let k_lh = make_mns3_keys("legal-hold-snap-key");
        let det = DeterministicVerifier;

        let verifier = PolicyCryptoVerifier::new(PolicyCryptoContext::hybrid_genesis(), &det)
            .with_legal_hold_snapshot_grant(LegalHoldSnapshotAuthorityGrant {
                tenant_id: ta.clone(),
                subject_id: "dataset-patient-01".to_owned(),
                attested_by: attester.clone(),
                trusted_keys: k_lh.clone(),
            });

        let hold = LegalHold {
            hold_id: "hold-litigation-01".to_owned(),
            tenant_id: ta.clone(),
            subject_id: "dataset-patient-01".to_owned(),
            issued_by: issuer,
            active: true,
        };
        let mut snapshot = LegalHoldSnapshot {
            snapshot_id: "lh-snap-01".to_owned(),
            tenant_id: ta.clone(),
            subject_id: "dataset-patient-01".to_owned(),
            generation: 1,
            attested_by: attester.clone(),
            attested_at_epoch_seconds: 1_795_000_000,
            expires_at_epoch_seconds: 1_795_003_600,
            holds: vec![hold],
            signature_bytes: Vec::new(),
        };
        let digest = snapshot.canonical_payload_digest()?;
        snapshot.signature_bytes = sign_detached(
            SignatureDomain::PolicyLegalHoldSnapshot,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            legal_hold_snapshot_subject(&snapshot, &digest)?,
            &k_lh,
        )?;
        let verified = verify_legal_hold_snapshot(&snapshot, &verifier, 1_795_000_100)?;
        assert_eq!(verified.holds().len(), 1);
        assert_eq!(verified.payload_digest(), digest);

        // Silent omission of the active hold invalidates the signature fail-closed.
        let mut omitted = snapshot.clone();
        omitted.holds.clear();
        assert!(matches!(
            verify_legal_hold_snapshot(&omitted, &verifier, 1_795_000_100),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Signed empty complete-set snapshot succeeds when legitimately attested.
        let mut empty_snap = LegalHoldSnapshot {
            snapshot_id: "lh-snap-empty".to_owned(),
            tenant_id: ta,
            subject_id: "dataset-patient-01".to_owned(),
            generation: 2,
            attested_by: attester,
            attested_at_epoch_seconds: 1_795_000_000,
            expires_at_epoch_seconds: 1_795_003_600,
            holds: Vec::new(),
            signature_bytes: Vec::new(),
        };
        let empty_digest = empty_snap.canonical_payload_digest()?;
        empty_snap.signature_bytes = sign_detached(
            SignatureDomain::PolicyLegalHoldSnapshot,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            legal_hold_snapshot_subject(&empty_snap, &empty_digest)?,
            &k_lh,
        )?;
        assert!(
            verify_legal_hold_snapshot(&empty_snap, &verifier, 1_795_000_100)?
                .holds()
                .is_empty()
        );

        // Wrong tenant, wrong subject, and wrong attester are rejected even when freshly signed
        // with the same key material.
        let mutations: [&dyn Fn(&mut LegalHoldSnapshot); 3] = [
            &|s: &mut LegalHoldSnapshot| s.tenant_id = tb.clone(),
            &|s: &mut LegalHoldSnapshot| s.subject_id = "dataset-other".to_owned(),
            &|s: &mut LegalHoldSnapshot| s.attested_by = other_attester.clone(),
        ];
        for mutate in mutations {
            let mut bad = empty_snap.clone();
            mutate(&mut bad);
            let bad_digest = bad.canonical_payload_digest()?;
            bad.signature_bytes = sign_detached(
                SignatureDomain::PolicyLegalHoldSnapshot,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                legal_hold_snapshot_subject(&bad, &bad_digest)?,
                &k_lh,
            )?;
            assert!(matches!(
                verifier.verify_legal_hold_snapshot(&bad, &bad_digest),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn all_six_verifiers_reject_mismatched_caller_supplied_digest()
    -> Result<(), Box<dyn std::error::Error>> {
        let ta = tenant_a()?;
        let p = principal("0196f800-0000-7000-8000-00000000f001")?;
        let keys = make_mns3_keys("digest-check-key");
        let det = DeterministicVerifier;
        let bogus_digest = try_sha256(b"unrelated-forged-payload-digest")?;

        let verifier = PolicyCryptoVerifier::new(PolicyCryptoContext::hybrid_genesis(), &det)
            .with_autocorrect_grant(AutoCorrectAuthorityGrant {
                tenant_id: ta.clone(),
                principal_id: p.clone(),
                scope_id: "org-dig".to_owned(),
                max_mode: PolicyLifecycleMode::AutoCorrect,
                trusted_keys: keys.clone(),
            })
            .with_ownership_ledger_grant(OwnershipLedgerAuthorityGrant {
                tenant_id: ta.clone(),
                target_scope_id: "dev-dig".to_owned(),
                scope_family: "linux.sysctl.dropin".to_owned(),
                signer: "signer-dig".to_owned(),
                trusted_keys: keys.clone(),
            })
            .with_desired_scope_grant(DesiredScopeAuthorityGrant {
                tenant_id: ta.clone(),
                target_scope_id: "dev-dig".to_owned(),
                scope_family: "linux.sysctl.dropin".to_owned(),
                owner: "owner-dig".to_owned(),
                signer: "signer-dig".to_owned(),
                trusted_keys: keys.clone(),
            })
            .with_deletion_receipt_grant(DeletionReceiptAuthorityGrant {
                tenant_id: ta.clone(),
                target_scope_id: "dev-dig".to_owned(),
                scope_family: "linux.sysctl.dropin".to_owned(),
                owner: "owner-dig".to_owned(),
                signer: "signer-dig".to_owned(),
                trusted_keys: keys.clone(),
            })
            .with_distribution_rights_grant(DistributionRightsAuthorityGrant {
                tenant_id: None,
                pack_id: "hds-referentiel".to_owned(),
                framework_version: "2.0".to_owned(),
                distribution_mode: DistributionMode::BuiltInReferenceMapping,
                reviewed_by: p.clone(),
                trusted_keys: keys.clone(),
            })
            .with_legal_hold_snapshot_grant(LegalHoldSnapshotAuthorityGrant {
                tenant_id: ta.clone(),
                subject_id: "dataset-dig".to_owned(),
                attested_by: p.clone(),
                trusted_keys: keys.clone(),
            })
            .with_retention_provenance_grant(RetentionProvenanceAuthorityGrant {
                tenant_id: ta.clone(),
                subject_id: "dataset-dig".to_owned(),
                attested_by: p.clone(),
                trusted_keys: keys.clone(),
            });

        // 1. AutoCorrectAuthorizationVerifier: even if signature matches bogus_digest, mismatch
        //    against authorization.canonical_payload_digest() fails closed.
        let mut approved = BTreeSet::new();
        approved.insert(ApprovedPolicyRevision {
            policy_id: "pol-dig".to_owned(),
            revision: 1,
            content_digest: try_sha256(b"pol-dig-v1")?,
        });
        let mut auth = AutoCorrectAuthorization {
            authorization_id: "ac-dig".to_owned(),
            tenant_id: ta.clone(),
            authorized_by: p.clone(),
            scope_id: "org-dig".to_owned(),
            scope_tree_digest: try_sha256(b"scope-tree-dig")?,
            approved_assignments_digest: try_sha256(b"assignments-dig")?,
            max_mode: PolicyLifecycleMode::AutoCorrect,
            issued_at_unix: 1_999_900_000,
            expires_at_unix: 2_000_000_000,
            allow_skip_restrictive_unknown_predicates: false,
            approved_revisions: approved,
            signature_bytes: Vec::new(),
        };
        auth.signature_bytes = sign_detached(
            SignatureDomain::PolicyAutoCorrectAuthorization,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            autocorrect_authorization_subject(&auth, &bogus_digest)?,
            &keys,
        )?;
        assert_eq!(
            verifier.verify_authorization(&auth, &bogus_digest),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        // 2. OwnershipLedgerVerifier
        let mut ledger = OwnershipLedgerSnapshot {
            tenant_id: ta.clone(),
            target_scope_id: "dev-dig".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 1,
            ancestor_generations: BTreeMap::new(),
            signer: "signer-dig".to_owned(),
            records: BTreeMap::new(),
            signature_bytes: Vec::new(),
        };
        ledger.signature_bytes = sign_detached(
            SignatureDomain::PolicyOwnershipLedger,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            ownership_ledger_subject(&ledger, &bogus_digest)?,
            &keys,
        )?;
        assert!(matches!(
            verifier.verify_ledger(&ledger, &bogus_digest),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // 3. DesiredScopeVerifier
        let desired = CompleteScopeDeclaration {
            tenant_id: ta.clone(),
            target_scope_id: "dev-dig".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "owner-dig".to_owned(),
            signer: "signer-dig".to_owned(),
            desired_generation: 1,
            policy_id: "pol-dig".to_owned(),
            policy_revision: 1,
            policy_content_digest: try_sha256(b"pol-dig-v1")?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };
        let desired_sig = sign_detached(
            SignatureDomain::PolicyDesiredScope,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            desired_scope_subject(&desired, &bogus_digest)?,
            &keys,
        )?;
        assert!(matches!(
            verifier.verify_desired_scope(&desired, &bogus_digest, &desired_sig),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // 4. DeletionReceiptVerifier
        let mut confirmation = DeletionConfirmation {
            tenant_id: ta.clone(),
            target_scope_id: "dev-dig".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            object_id: "99-dig.conf".to_owned(),
            owner: "owner-dig".to_owned(),
            policy_id: "pol-dig".to_owned(),
            policy_revision: 1,
            policy_content_digest: try_sha256(b"pol-dig-v1")?,
            desired_generation: 1,
            desired_state_digest: desired.canonical_digest()?,
            apply_token_digest: try_sha256(b"apply-token-dig")?,
            recorded_epoch: 1,
            ledger_epoch: 1,
            ledger_digest: ledger.canonical_payload_digest()?,
            deleted_digest: try_sha256(b"val-dig")?,
            deleted_revision: 1,
            signer: "signer-dig".to_owned(),
            signature_bytes: Vec::new(),
        };
        confirmation.signature_bytes = sign_detached(
            SignatureDomain::PolicyDeletionConfirmation,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            deletion_confirmation_subject(&confirmation, &bogus_digest)?,
            &keys,
        )?;
        assert!(matches!(
            verifier.verify_deletion_confirmation(&confirmation, &bogus_digest),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // 5. DistributionRightsVerifier
        let hds_controls = [PackControlContent {
            control_id: "HDS-2.0-ENC-01",
            verbatim_third_party_prose: None,
        }];
        let mut rights = DistributionRightsRecord {
            record_id: "rights-dig-01".to_owned(),
            tenant_id: None,
            pack_id: "hds-referentiel".to_owned(),
            framework_version: "2.0".to_owned(),
            distribution_mode: DistributionMode::BuiltInReferenceMapping,
            license_basis: "ID-only technical reference mapping".to_owned(),
            reviewed_by: p.clone(),
            issued_at_epoch_seconds: 1_790_000_000,
            expires_at_epoch_seconds: Some(1_810_000_000),
            third_party_prose_redistributable: false,
            control_manifest_digest: compute_pack_control_manifest_digest(
                "hds-referentiel",
                "2.0",
                &hds_controls,
            )?,
            signature_bytes: Vec::new(),
        };
        rights.signature_bytes = sign_detached(
            SignatureDomain::PolicyDistributionRights,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            distribution_rights_subject(&rights, &bogus_digest)?,
            &keys,
        )?;
        assert!(matches!(
            verifier.verify_rights_signature(&rights, &bogus_digest),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // 6. LegalHoldSnapshotVerifier
        let mut snapshot = LegalHoldSnapshot {
            snapshot_id: "lh-snap-dig".to_owned(),
            tenant_id: ta.clone(),
            subject_id: "dataset-dig".to_owned(),
            generation: 1,
            attested_by: p.clone(),
            attested_at_epoch_seconds: 1_795_000_000,
            expires_at_epoch_seconds: 1_795_003_600,
            holds: Vec::new(),
            signature_bytes: Vec::new(),
        };
        snapshot.signature_bytes = sign_detached(
            SignatureDomain::PolicyLegalHoldSnapshot,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            legal_hold_snapshot_subject(&snapshot, &bogus_digest)?,
            &keys,
        )?;
        assert!(matches!(
            verifier.verify_legal_hold_snapshot(&snapshot, &bogus_digest),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // 7. RetentionProvenanceVerifier
        let mut prov = RetentionProvenanceSnapshot {
            snapshot_id: "rp-snap-dig".to_owned(),
            tenant_id: ta,
            subject_id: "dataset-dig".to_owned(),
            generation: 1,
            attested_by: p,
            record_created_at_epoch_seconds: 1_700_000_000,
            attested_at_epoch_seconds: 1_795_000_000,
            expires_at_epoch_seconds: 1_795_003_600,
            obligations: vec![RetentionObligation {
                obligation_id: "ob-dig".to_owned(),
                framework: "GDPR".to_owned(),
                min_retention_days: 30,
                audit_immutable: false,
            }],
            signature_bytes: Vec::new(),
        };
        prov.signature_bytes = sign_detached(
            SignatureDomain::PolicyRetentionProvenance,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            retention_provenance_subject(&prov, &bogus_digest)?,
            &keys,
        )?;
        assert!(matches!(
            verifier.verify_retention_provenance(&prov, &bogus_digest),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn retention_provenance_grant_enforces_tenant_subject_and_attester_conjunction()
    -> Result<(), Box<dyn std::error::Error>> {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let p_ok = principal("svc:ret-ok")?;
        let p_other = principal("svc:ret-other")?;
        let keys = make_mns3_keys("ret-conj");
        let det = DeterministicVerifier;

        let verifier = PolicyCryptoVerifier::new(PolicyCryptoContext::hybrid_genesis(), &det)
            .with_retention_provenance_grant(RetentionProvenanceAuthorityGrant {
                tenant_id: ta.clone(),
                subject_id: "dataset-ok".to_owned(),
                attested_by: p_ok.clone(),
                trusted_keys: keys.clone(),
            });

        let sign_snapshot = |tenant_id: TenantId,
                             subject_id: &str,
                             attested_by: PrincipalId|
         -> Result<
            (RetentionProvenanceSnapshot, Sha256Digest),
            Box<dyn std::error::Error>,
        > {
            let mut snap = RetentionProvenanceSnapshot {
                snapshot_id: "rp-conj".to_owned(),
                tenant_id,
                subject_id: subject_id.to_owned(),
                generation: 1,
                attested_by,
                record_created_at_epoch_seconds: 1_700_000_000,
                attested_at_epoch_seconds: 1_795_000_000,
                expires_at_epoch_seconds: 1_795_003_600,
                obligations: vec![RetentionObligation {
                    obligation_id: "ob-1".to_owned(),
                    framework: "GDPR".to_owned(),
                    min_retention_days: 30,
                    audit_immutable: false,
                }],
                signature_bytes: Vec::new(),
            };
            let digest = snap.canonical_payload_digest()?;
            snap.signature_bytes = sign_detached(
                SignatureDomain::PolicyRetentionProvenance,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                retention_provenance_subject(&snap, &digest)?,
                &keys,
            )?;
            Ok((snap, digest))
        };

        let (ok_snap, ok_digest) = sign_snapshot(ta.clone(), "dataset-ok", p_ok.clone())?;
        verifier.verify_retention_provenance(&ok_snap, &ok_digest)?;

        let (wrong_tenant, wt_digest) = sign_snapshot(tb, "dataset-ok", p_ok.clone())?;
        assert!(matches!(
            verifier.verify_retention_provenance(&wrong_tenant, &wt_digest),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        let (wrong_subject, ws_digest) = sign_snapshot(ta.clone(), "dataset-other", p_ok)?;
        assert!(matches!(
            verifier.verify_retention_provenance(&wrong_subject, &ws_digest),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        let (wrong_attester, wa_digest) = sign_snapshot(ta, "dataset-ok", p_other)?;
        assert!(matches!(
            verifier.verify_retention_provenance(&wrong_attester, &wa_digest),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn authentic_policy_crypto_verifier_enforces_retention_expiry_cap_and_supersession_on_erasure_fence()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::compliance::{
            ErasureArbitrationContext, ErasureOutcome, InMemoryLegalHoldAuthority,
            InMemoryRetentionProvenanceAuthority, arbitrate_retention_and_erasure,
            verify_legal_hold_snapshot, verify_retention_provenance,
        };

        let ta = tenant_a()?;
        let attester = principal("svc:compliance-auth")?;
        let k_hold = make_mns3_keys("e2e-hold");
        let k_ret = make_mns3_keys("e2e-ret");
        let det = DeterministicVerifier;
        let verifier = PolicyCryptoVerifier::new(PolicyCryptoContext::hybrid_genesis(), &det)
            .with_legal_hold_snapshot_grant(LegalHoldSnapshotAuthorityGrant {
                tenant_id: ta.clone(),
                subject_id: "dataset-e2e".to_owned(),
                attested_by: attester.clone(),
                trusted_keys: k_hold.clone(),
            })
            .with_retention_provenance_grant(RetentionProvenanceAuthorityGrant {
                tenant_id: ta.clone(),
                subject_id: "dataset-e2e".to_owned(),
                attested_by: attester.clone(),
                trusted_keys: k_ret.clone(),
            });

        let now = 1_795_000_000_u64;
        let retention_expires = now + 90;
        let mut hold_snap = LegalHoldSnapshot {
            snapshot_id: "lh-e2e-01".to_owned(),
            tenant_id: ta.clone(),
            subject_id: "dataset-e2e".to_owned(),
            generation: 1,
            attested_by: attester.clone(),
            attested_at_epoch_seconds: now - 10,
            expires_at_epoch_seconds: now + 3_600,
            holds: Vec::new(),
            signature_bytes: Vec::new(),
        };
        let hold_digest = hold_snap.canonical_payload_digest()?;
        hold_snap.signature_bytes = sign_detached(
            SignatureDomain::PolicyLegalHoldSnapshot,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            legal_hold_snapshot_subject(&hold_snap, &hold_digest)?,
            &k_hold,
        )?;
        let verified_hold = verify_legal_hold_snapshot(&hold_snap, &verifier, now)?;
        let mut hold_authority = InMemoryLegalHoldAuthority::new();
        hold_authority.commit_verified_snapshot(&verified_hold)?;

        let mut ret_snap_1 = RetentionProvenanceSnapshot {
            snapshot_id: "rp-e2e-01".to_owned(),
            tenant_id: ta.clone(),
            subject_id: "dataset-e2e".to_owned(),
            generation: 1,
            attested_by: attester.clone(),
            record_created_at_epoch_seconds: now - 45 * 86_400,
            attested_at_epoch_seconds: now - 10,
            expires_at_epoch_seconds: retention_expires,
            obligations: vec![RetentionObligation {
                obligation_id: "gdpr.e2e".to_owned(),
                framework: "GDPR".to_owned(),
                min_retention_days: 30,
                audit_immutable: false,
            }],
            signature_bytes: Vec::new(),
        };
        let ret_digest_1 = ret_snap_1.canonical_payload_digest()?;
        ret_snap_1.signature_bytes = sign_detached(
            SignatureDomain::PolicyRetentionProvenance,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            retention_provenance_subject(&ret_snap_1, &ret_digest_1)?,
            &k_ret,
        )?;
        let verified_ret_1 = verify_retention_provenance(&ret_snap_1, &verifier, now)?;
        let mut ret_authority = InMemoryRetentionProvenanceAuthority::new();
        ret_authority.commit_verified_snapshot(&verified_ret_1)?;

        let ctx = ErasureArbitrationContext {
            tenant_id: ta.clone(),
            subject_id: "dataset-e2e".to_owned(),
            authorized_hold_issuers: BTreeSet::from([attester.clone()]),
        };
        let ErasureOutcome::PermittedErasure {
            execution_fence, ..
        } = arbitrate_retention_and_erasure(
            &ctx,
            &verified_ret_1,
            &ret_authority,
            &verified_hold,
            &hold_authority,
            now,
        )?
        else {
            return Err("expected PermittedErasure".into());
        };

        assert_eq!(
            execution_fence.valid_until_epoch_seconds(),
            retention_expires
        );
        execution_fence.verify_before_erasure(
            &hold_authority,
            &ret_authority,
            retention_expires - 1,
        )?;
        assert!(matches!(
            execution_fence.verify_before_erasure(
                &hold_authority,
                &ret_authority,
                retention_expires,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            execution_fence.verify_before_erasure(
                &hold_authority,
                &ret_authority,
                retention_expires + 1,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Supersede retention provenance to generation 2 under authentic PolicyCryptoVerifier.
        let mut ret_snap_2 = RetentionProvenanceSnapshot {
            snapshot_id: "rp-e2e-02".to_owned(),
            tenant_id: ta,
            subject_id: "dataset-e2e".to_owned(),
            generation: 2,
            attested_by: attester,
            record_created_at_epoch_seconds: now - 45 * 86_400,
            attested_at_epoch_seconds: now,
            expires_at_epoch_seconds: now + 3_600,
            obligations: vec![RetentionObligation {
                obligation_id: "hds.e2e".to_owned(),
                framework: "HDS".to_owned(),
                min_retention_days: 3650,
                audit_immutable: true,
            }],
            signature_bytes: Vec::new(),
        };
        let ret_digest_2 = ret_snap_2.canonical_payload_digest()?;
        ret_snap_2.signature_bytes = sign_detached(
            SignatureDomain::PolicyRetentionProvenance,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            retention_provenance_subject(&ret_snap_2, &ret_digest_2)?,
            &k_ret,
        )?;
        let verified_ret_2 = verify_retention_provenance(&ret_snap_2, &verifier, now)?;
        ret_authority.commit_verified_snapshot(&verified_ret_2)?;

        assert!(matches!(
            execution_fence.verify_before_erasure(&hold_authority, &ret_authority, now),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        Ok(())
    }
}

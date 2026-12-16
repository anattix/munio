//! Reference `munio-crypto` verifier adapter for all five `munio-policy` cryptographic
//! verification ports.
//!
//! [`PolicyCryptoVerifier`] bridges [`AutoCorrectAuthorizationVerifier`],
//! [`OwnershipLedgerVerifier`], [`DesiredScopeVerifier`], [`DeletionReceiptVerifier`], and
//! [`DistributionRightsVerifier`] onto [`verify_cosignature_envelope_with_policy`] with strict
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
use crate::compliance::{DistributionMode, DistributionRightsRecord, DistributionRightsVerifier};
use crate::document::PolicyLifecycleMode;
use crate::error::PolicyError;
use crate::prune::{
    CompleteScopeDeclaration, DeletionConfirmation, DeletionReceiptVerifier, DesiredScopeVerifier,
    OwnershipLedgerSnapshot, OwnershipLedgerVerifier,
};

/// Maximum encoded byte length admitted for a detached co-signature envelope.
pub const MAX_DETACHED_ENVELOPE_BYTES: usize = 65_536;

/// Maximum number of co-signature components admitted in a detached co-signature envelope.
pub const MAX_COMPONENT_SIGNATURES: usize = 8;

/// Maximum raw byte length of a single component signature (covers ML-DSA and SLH-DSA-256s).
pub const MAX_COMPONENT_SIGNATURE_BYTES: usize = 32_768;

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
        let key_id = require_string_field(comp_obj, "key_id")?.to_owned();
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
        "max_mode".to_owned(),
        JsonValue::String(authorization.max_mode.as_str().to_owned()),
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

/// Reference `munio-crypto` verifier implementing all five `munio-policy` cryptographic
/// verification ports with strict role separation and per-authority authorization grants.
pub struct PolicyCryptoVerifier<'a> {
    context: PolicyCryptoContext<'a>,
    signature_verifier: &'a dyn SignatureVerifier,
    autocorrect_grants: Vec<AutoCorrectAuthorityGrant>,
    ownership_ledger_grants: Vec<OwnershipLedgerAuthorityGrant>,
    desired_scope_grants: Vec<DesiredScopeAuthorityGrant>,
    deletion_receipt_grants: Vec<DeletionReceiptAuthorityGrant>,
    distribution_rights_grants: Vec<DistributionRightsAuthorityGrant>,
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
        let subject = autocorrect_authorization_subject(authorization, payload_digest)?;
        let matching_keys = self
            .autocorrect_grants
            .iter()
            .filter(|grant| {
                grant.tenant_id == authorization.tenant_id
                    && grant.principal_id == authorization.authorized_by
                    && grant.scope_id == authorization.scope_id
                    && authorization.max_mode <= grant.max_mode
            })
            .map(|grant| grant.trusted_keys.as_slice());
        self.verify_against_key_sets(
            SignatureDomain::TenantAuthorization,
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
        let subject = ownership_ledger_subject(ledger, canonical_payload_digest)?;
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
            SignatureDomain::Evidence,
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
        let subject = desired_scope_subject(desired, canonical_digest)?;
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
            SignatureDomain::Delivery,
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
        let subject = deletion_confirmation_subject(confirmation, canonical_payload_digest)?;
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
            SignatureDomain::Evidence,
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
        let subject = distribution_rights_subject(record, payload_digest)?;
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
            SignatureDomain::TrustRootUpdate,
            &record.signature_bytes,
            subject,
            matching_keys,
        )
        .map_err(PolicyError::ComplianceAdmissionDenied)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use munio_crypto::digest::{sha256, sha512};
    use munio_crypto::verify::{encode_signature_preimage, signature_context};

    use crate::compiler::{ApprovedPolicyRevision, VerifiedAutoCorrectAuthorization};
    use crate::compliance::{
        PackControlContent, admit_compliance_pack, compute_pack_control_manifest_digest,
    };
    use crate::prune::{OwnershipLedgerRecord, VerifiedOwnershipLedger, VerifiedScopeDeclaration};

    use super::*;

    struct DeterministicVerifier;

    impl DeterministicVerifier {
        fn compute_sig(
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Vec<u8> {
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
            sha512(&buf).as_bytes().to_vec()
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
            Self::compute_sig(algorithm, public_key, message, context) == signature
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
        let subject_sha256 = sha256(&canonical_subject);
        let subject_sha512 = sha512(&canonical_subject);
        let mut components = Vec::with_capacity(keys.len());
        for key in keys {
            let preimage =
                encode_signature_preimage(domain, suite, &key.algorithm, &canonical_subject)?;
            let ctx = signature_context(domain, &key.algorithm)?;
            let sig =
                DeterministicVerifier::compute_sig(&key.algorithm, &key.public_key, &preimage, ctx);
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
        assert_eq!(decoded.subject_sha256, sha256(&subject));
        assert_eq!(decoded.subject_sha512, sha512(&subject));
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
        exact_env.components = vec![ComponentSignature {
            algorithm: "ed25519".to_owned(),
            key_id: "k".to_owned(),
            signature: vec![0xaa; 32_000],
        }];
        let base_len = encode_detached_cosignature_envelope(&exact_env)?.len();
        assert!(base_len < MAX_DETACHED_ENVELOPE_BYTES);
        let pad_len = (MAX_DETACHED_ENVELOPE_BYTES - base_len) + 1;
        exact_env.components[0].key_id = "k".repeat(pad_len);
        let exact_bytes = encode_detached_cosignature_envelope(&exact_env)?;
        assert_eq!(exact_bytes.len(), MAX_DETACHED_ENVELOPE_BYTES);
        let exact_decoded = decode_detached_cosignature_envelope(&exact_bytes, subject.clone())?;
        assert_eq!(exact_decoded.components[0].key_id.len(), pad_len);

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
                subject
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        Ok(())
    }

    #[test]
    fn policy_crypto_verifier_enforces_all_five_ports_and_scope_isolation()
    -> Result<(), Box<dyn std::error::Error>> {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let auth_principal = principal("sec-approver-1")?;
        let other_principal = principal("sec-approver-2")?;
        let reviewer_builtin = principal("legal-builtin")?;
        let reviewer_customer = principal("legal-tenant-a")?;

        let k_auth = make_mns3_keys("auth");
        let k_ledger = make_mns3_keys("ledger");
        let k_desired = make_mns3_keys("desired");
        let k_deletion = make_mns3_keys("deletion");
        let k_rights_builtin = make_mns3_keys("rights-builtin");
        let k_rights_customer = make_mns3_keys("rights-customer");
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
            });

        // 1. AutoCorrectAuthorizationVerifier: valid grant succeeds; wrong tenant, principal,
        //    scope, exceeding max_mode, untrusted key, and cross-role signature fail closed.
        let mut approved = BTreeSet::new();
        approved.insert(ApprovedPolicyRevision {
            policy_id: "pol-1".to_owned(),
            revision: 1,
            content_digest: sha256(b"pol-1-v1"),
        });
        let mut auth = AutoCorrectAuthorization {
            authorization_id: "ac-01".to_owned(),
            tenant_id: ta.clone(),
            authorized_by: auth_principal,
            scope_id: "org-prod".to_owned(),
            max_mode: PolicyLifecycleMode::AutoCorrect,
            expires_at_unix: 2_000_000_000,
            approved_revisions: approved,
            signature_bytes: Vec::new(),
        };
        let auth_digest = auth.canonical_payload_digest()?;
        auth.signature_bytes = sign_detached(
            SignatureDomain::TenantAuthorization,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            autocorrect_authorization_subject(&auth, &auth_digest)?,
            &k_auth,
        )?;
        assert!(VerifiedAutoCorrectAuthorization::verify(&auth, 1_900_000_000, &verifier).is_ok());

        // Exceeding grant max_mode (other_principal only has AuditStage) fails closed.
        let mut over_mode = auth.clone();
        over_mode.authorized_by = other_principal.clone();
        let over_mode_digest = over_mode.canonical_payload_digest()?;
        over_mode.signature_bytes = sign_detached(
            SignatureDomain::TenantAuthorization,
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
            SignatureDomain::TenantAuthorization,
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
            SignatureDomain::TenantAuthorization,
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
            SignatureDomain::TenantAuthorization,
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
            SignatureDomain::TenantAuthorization,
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
            SignatureDomain::Delivery,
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
                policy_content_digest: sha256(b"pol-1-v1"),
                recorded_epoch: 1,
                recorded_host_revision: 1,
                expected_digest: sha256(b"val-1"),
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
            SignatureDomain::Evidence,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            ownership_ledger_subject(&ledger, &ledger_digest)?,
            &k_ledger,
        )?;
        let mut anchor_store = crate::prune::InMemoryLedgerAnchorStore::default();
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
                SignatureDomain::Evidence,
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
            policy_content_digest: sha256(b"pol-1-v1"),
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
        };
        let desired_digest = desired.canonical_digest()?;
        let desired_sig = sign_detached(
            SignatureDomain::Delivery,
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
                SignatureDomain::Delivery,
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
            policy_content_digest: sha256(b"pol-1-v1"),
            recorded_epoch: 1,
            ledger_epoch: 1,
            ledger_digest,
            deleted_digest: sha256(b"val-1"),
            deleted_revision: 1,
            signer: "agent-exec-01".to_owned(),
            signature_bytes: Vec::new(),
        };
        let conf_digest = confirmation.canonical_payload_digest()?;
        confirmation.signature_bytes = sign_detached(
            SignatureDomain::Evidence,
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
                SignatureDomain::Evidence,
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
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            distribution_rights_subject(&builtin_rights, &builtin_digest)?,
            &k_rights_builtin,
        )?;
        assert!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&builtin_rights),
                &verifier,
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
            tenant_id: Some(ta),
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
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            distribution_rights_subject(&customer_rights, &cust_digest)?,
            &k_rights_customer,
        )?;
        assert!(
            admit_compliance_pack(
                "cis-benchmarks",
                Some(&customer_rights),
                &verifier,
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
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                distribution_rights_subject(&bad, &bad_digest)?,
                &k_rights_customer,
            )?;
            assert!(matches!(
                verifier.verify_rights_signature(&bad, &bad_digest),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }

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
}

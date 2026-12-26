//! Immutable signed catalog snapshots, release channels, release-age gating,
//! exclusions/pins, applicability vs installability reporting, air-gapped bundle import,
//! decision-not-to-patch records, and patch SLA evaluation.

mod bundle;
mod channel;
mod decision;
mod eligibility;
mod snapshot;
mod waiver;

use munio_contracts::ids::{PrincipalId, TenantId};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, PolicyDecision, SignatureDomain,
    SignatureSuite, VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, TrustedComponentKey, verify_cosignature_envelope_with_policy,
};

use crate::error::PatchError;

pub use self::bundle::{
    CatalogMetadataProvider, ImportedOfflineCatalog, OfflineBundleImportContext,
    OfflineCatalogBundle, encode_offline_bundle_payload,
    evaluate_imported_offline_catalog_eligibility,
    evaluate_imported_offline_catalog_eligibility_with_archive,
    import_and_promote_offline_catalog_bundle,
    import_and_promote_offline_catalog_bundle_with_archive, import_offline_catalog_bundle,
    import_offline_catalog_bundle_with_archive, promote_imported_offline_catalog,
    promote_imported_offline_catalog_with_archive,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::channel::InMemoryDurableRevocationArchive;
pub use self::channel::{
    ChannelMonotonicAnchor, DurableRevocationArchive, EmergencyRevocationOutcome, ReleaseChannel,
    ReleaseChannelState, RevocationArchiveCheckpoint, RevocationArchiveSnapshot,
    RevocationCapacityStatus, cascade_content_digest_revocation, cascade_revocation,
    check_revocation_capacity_warnings, compute_revocation_archive_history_digest,
    compute_revocation_archive_state_digest, emergency_cascade_artifact_revocation,
    emergency_cascade_content_digest_revocation, promote_channel_pointer,
    promote_channel_pointer_with_archive, rotate_channel_revocation_epoch,
    rotate_channel_revocation_epoch_with_archive,
};
pub use self::decision::{
    DecisionNotToPatch, MAX_VERSION_CONTROL_RULE_TTL_SECS, VerifiedDecisionNotToPatch,
    VersionControlKind, VersionControlRule, encode_decision_not_to_patch_payload,
};
pub use self::eligibility::{
    ApplicabilityStatus, DependencyBlockKind, EndpointPatchProfile, InstallabilityStatus,
    PatchEligibilityContext, PatchEligibilityReport, PatchSlaEvaluationContext, PatchSlaPolicy,
    PatchSlaStatus, evaluate_patch_eligibility, evaluate_patch_eligibility_with_archive,
    evaluate_sla_status, evaluate_sla_status_for_snapshot,
    evaluate_sla_status_for_snapshot_with_archive,
};
pub use self::snapshot::{
    ArtifactEntry, CatalogSnapshot, MAX_APPLICABLE_OS_FAMILIES, MAX_ARTIFACT_DEPENDENCIES,
    MAX_ARTIFACT_NAME_BYTES, MAX_ARTIFACT_SUPERSEDES, MAX_ARTIFACT_VERSION_BYTES,
    MAX_CATALOG_ARTIFACTS, MAX_CATALOG_DEPENDENCY_EDGES, MAX_CATALOG_ID_BYTES,
    MAX_CATALOG_SNAPSHOT_TTL_SECS, MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS,
    MAX_CHANNEL_REVOKED_ARTIFACTS, MAX_CHANNEL_REVOKED_CONTENT_DIGESTS,
    MAX_DECISION_COMPENSATING_CONTROLS_BYTES, MAX_DECISION_JUSTIFICATION_BYTES,
    MAX_DECISION_NOT_TO_PATCH_TTL_SECS, MAX_DEPENDENCY_DEPTH,
    MAX_EMERGENCY_WAIVER_JUSTIFICATION_BYTES, MAX_EMERGENCY_WAIVER_TTL_SECS,
    MAX_METADATA_SOURCE_BYTES, MAX_OS_FAMILY_BYTES, MAX_PENDING_QUARANTINE_REVOCATIONS,
    MAX_VERSION_CONTROL_REASON_BYTES, REVOCATION_CAPACITY_WARNING_PERCENT, UpdateKind,
    UpdateSeverity, VerifiedCatalogSnapshot, compute_catalog_snapshot_digest,
    encode_catalog_snapshot_payload,
};
pub use self::waiver::{
    EmergencyAgeWaiver, ReleaseAgeGateInput, VerifiedEmergencyAgeWaiver,
    encode_emergency_waiver_payload, enforce_release_age_gate,
};

/// Explicit signer purpose allowlist separating cryptographic authorization across patch record
/// schemas so a key provisioned for one record type cannot verify another even within the same
/// [`SignatureDomain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignerPurpose {
    /// Signed immutable catalog snapshot metadata (`munio.patch.catalog-snapshot.v1`).
    CatalogSnapshot,
    /// Signed air-gapped offline catalog bundle (`munio.patch.offline-catalog-bundle.v1`).
    OfflineBundle,
    /// Dual-approver emergency release-age waiver (`munio.patch.emergency-age-waiver.v1`).
    EmergencyAgeWaiver,
    /// Owner-signed decision-not-to-patch record (`munio.patch.decision-not-to-patch.v1`).
    DecisionNotToPatch,
    /// Signed passing reversal-fixture attestation (`munio.patch.reversal-fixture.v1`).
    ReversalFixture,
    /// Signed endpoint pause/halt receipt (`munio.patch.pause-receipt.v1`).
    PauseReceipt,
    /// Signed campaign compliance evidence envelope (Evidence `0.2`, profile
    /// `compliance-assessment`).
    ComplianceEvidence,
}

/// Authorized cryptographic signer binding a `(TenantId, PrincipalId, SignerPurpose)` triple to
/// its pinned component keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizedSigner<'a> {
    /// Tenant scope within which `principal_id` is authorized to sign.
    pub tenant_id: &'a TenantId,
    /// Principal authorized to sign patch records for `tenant_id`.
    pub principal_id: &'a PrincipalId,
    /// Exact record purpose for which `principal_id` is authorized to sign.
    pub purpose: SignerPurpose,
    /// Ordered trusted component keys belonging exclusively to `(tenant_id, principal_id, purpose)`.
    pub trusted_keys: &'a [TrustedComponentKey],
}

/// Cryptographic policy context used to verify signed patch artifacts, decisions, waivers,
/// pause receipts, and compliance evidence.
pub struct PatchCryptoContext<'a> {
    /// Active cryptographic profile enforced for verification.
    pub profile: CryptoProfile,
    /// Expected composite signature suite.
    pub expected_suite: SignatureSuite,
    /// Active cryptographic profile epoch.
    pub profile_epoch: u64,
    /// Optional signed profile-selection governance witness.
    pub selection: Option<&'a VerifiedProfileSelection>,
    /// Optional signed reduced-suite profile-exception governance witness.
    pub exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Optional observed assurance label.
    pub observed_assurance_label: Option<AssuranceLabel>,
    /// Cryptographic component signature verifier.
    pub verifier: &'a dyn SignatureVerifier,
}

impl core::fmt::Debug for PatchCryptoContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PatchCryptoContext")
            .field("profile", &self.profile)
            .field("expected_suite", &self.expected_suite)
            .field("profile_epoch", &self.profile_epoch)
            .finish_non_exhaustive()
    }
}

pub(crate) fn lookup_authorized_signer<'a>(
    expected_tenant: &TenantId,
    signer_id: &PrincipalId,
    expected_purpose: SignerPurpose,
    authorized_signers: &'a [AuthorizedSigner<'a>],
) -> Result<&'a [TrustedComponentKey], PatchError> {
    let mut found: Option<&'a [TrustedComponentKey]> = None;
    for entry in authorized_signers {
        if entry.tenant_id == expected_tenant
            && entry.principal_id == signer_id
            && entry.purpose == expected_purpose
        {
            if found.is_some() || entry.trusted_keys.is_empty() {
                return Err(PatchError::UnauthorizedSigner);
            }
            found = Some(entry.trusted_keys);
        }
    }
    found.ok_or(PatchError::UnauthorizedSigner)
}

pub(crate) struct SignedPayloadVerification<'a> {
    pub(crate) expected_tenant: &'a TenantId,
    pub(crate) signer_id: &'a PrincipalId,
    pub(crate) expected_purpose: SignerPurpose,
    pub(crate) expected_payload: &'a [u8],
    pub(crate) expected_domain: SignatureDomain,
    pub(crate) envelope: &'a CoSignatureEnvelope,
    pub(crate) authorized_signers: &'a [AuthorizedSigner<'a>],
    pub(crate) crypto: &'a PatchCryptoContext<'a>,
}

pub(crate) fn verify_signed_payload(
    request: SignedPayloadVerification<'_>,
) -> Result<PolicyDecision, PatchError> {
    let trusted_keys = lookup_authorized_signer(
        request.expected_tenant,
        request.signer_id,
        request.expected_purpose,
        request.authorized_signers,
    )?;
    if request.envelope.canonical_subject != request.expected_payload {
        return Err(PatchError::UnverifiedCatalogSignature);
    }
    let decision = verify_cosignature_envelope_with_policy(
        request.envelope,
        request.crypto.profile,
        request.expected_domain,
        request.crypto.expected_suite,
        request.crypto.profile_epoch,
        request.crypto.selection,
        request.crypto.exception,
        request.crypto.expected_trust_root,
        request.crypto.observed_assurance_label,
        trusted_keys,
        request.crypto.verifier,
    )?;
    Ok(decision)
}

pub(super) fn is_valid_catalog_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_CATALOG_ID_BYTES
        && id.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b':' | b'/' | b'+' | b'@' | b'~')
        })
}

pub(super) fn is_valid_bounded_text(text: &str, max_bytes: usize) -> bool {
    !text.trim().is_empty() && text.len() <= max_bytes
}

/// Shared canonical label validator enforced identically on catalog artifact names/versions and
/// version-control rule names/versions so empty strings, over-length strings, leading/trailing
/// Unicode whitespace (`str::trim`), and Unicode control characters (`char::is_control`) are
/// rejected uniformly.
///
/// # Byte-Exact Identity Contract
///
/// Labels are compared **byte-exactly** (`str::eq`) across [`ArtifactEntry`] and
/// [`VersionControlRule`] matching without case folding, Unicode normalization, or interior
/// whitespace collapsing. Consequently, interior whitespace, case variants (for example
/// `"OpenSSL"` vs `"openssl"`), and non-control Unicode format characters (such as zero-width
/// code points) remain accepted if trimmed and within `max_bytes`, and remain distinct identities
/// during rule evaluation. Catalog producers and rule authors must emit the exact canonical UTF-8
/// label spelling expected for matching.
pub(super) fn is_valid_canonical_label(text: &str, max_bytes: usize) -> bool {
    !text.is_empty()
        && text.len() <= max_bytes
        && text.trim() == text
        && !text.chars().any(char::is_control)
}

pub(super) fn is_valid_os_family(os_family: &str) -> bool {
    !os_family.is_empty()
        && os_family.len() <= MAX_OS_FAMILY_BYTES
        && os_family.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

#[cfg(test)]
pub(crate) mod test_crypto {
    use munio_crypto::digest::{DigestError, try_sha256, try_sha512};
    use munio_crypto::registry::{CryptoProfile, SignatureDomain, SignatureSuite};
    use munio_crypto::roles::SignatureVerifier;
    use munio_crypto::verify::{
        CoSignatureEnvelope, ComponentSignature, TrustedComponentKey, encode_signature_preimage,
        signature_context,
    };

    use super::PatchCryptoContext;

    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct DeterministicPatchVerifier;

    impl DeterministicPatchVerifier {
        pub(crate) fn sign_component(
            algorithm: &str,
            public_key: &[u8],
            preimage: &[u8],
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
            buf.extend_from_slice(preimage);
            Ok(try_sha512(&buf)?.as_bytes().to_vec())
        }
    }

    impl SignatureVerifier for DeterministicPatchVerifier {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            Self::sign_component(algorithm, public_key, message, context)
                .is_ok_and(|expected| expected == signature)
        }
    }

    pub(crate) fn signer_keys(label: &str, seed: u8) -> Vec<TrustedComponentKey> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, alg)| TrustedComponentKey {
                algorithm: (*alg).to_owned(),
                key_id: format!("{label}-{alg}-k{idx}"),
                public_key: vec![seed.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32],
            })
            .collect()
    }

    pub(crate) fn sign_envelope(
        domain: SignatureDomain,
        payload: Vec<u8>,
        keys: &[TrustedComponentKey],
    ) -> Result<CoSignatureEnvelope, DigestError> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let mut components = Vec::with_capacity(keys.len());
        for key in keys {
            let preimage = encode_signature_preimage(domain, suite, &key.algorithm, &payload)
                .unwrap_or_default();
            let ctx = signature_context(domain, &key.algorithm).ok().flatten();
            let sig = DeterministicPatchVerifier::sign_component(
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
            subject_sha256: try_sha256(&payload)?,
            subject_sha512: try_sha512(&payload)?,
            canonical_subject: payload,
            components,
        })
    }

    pub(crate) fn test_crypto_context(
        verifier: &DeterministicPatchVerifier,
    ) -> PatchCryptoContext<'_> {
        PatchCryptoContext {
            profile: CryptoProfile::HybridDefenseInDepth,
            expected_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            profile_epoch: 0,
            selection: None,
            exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
            verifier,
        }
    }
}

#[cfg(test)]
mod tests;

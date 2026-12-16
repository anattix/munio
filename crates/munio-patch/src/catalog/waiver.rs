//! Dual-approver emergency release-age waivers and release-age gate enforcement.

use std::collections::BTreeMap;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::registry::{PolicyDecision, SignatureDomain};
use munio_crypto::verify::CoSignatureEnvelope;

use crate::error::PatchError;

use super::snapshot::{
    ArtifactEntry, MAX_EMERGENCY_WAIVER_JUSTIFICATION_BYTES, MAX_EMERGENCY_WAIVER_TTL_SECS,
};
use super::{
    AuthorizedSigner, PatchCryptoContext, SignedPayloadVerification, SignerPurpose,
    is_valid_bounded_text, is_valid_catalog_id, lookup_authorized_signer, verify_signed_payload,
};

/// Auditable, tenant-, channel-, snapshot-, and content-digest-scoped dual-approver emergency
/// waiver permitting an expedited artifact to bypass the release-age gate without bypassing
/// signature verification or revocation checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyAgeWaiver {
    /// Tenant owning the release channel and artifact.
    pub tenant_id: TenantId,
    /// Exact release channel identifier covered by this waiver.
    pub channel_id: String,
    /// Exact catalog snapshot identifier covered by this waiver.
    pub snapshot_id: String,
    /// SHA-256 digest of the catalog snapshot covered by this waiver.
    pub catalog_digest: Sha256Digest,
    /// Exact artifact ID covered by this waiver.
    pub artifact_id: String,
    /// Exact artifact content SHA-256 digest covered by this waiver.
    pub content_digest: Sha256Digest,
    /// First distinct approving principal.
    pub approver_a: PrincipalId,
    /// Second distinct approving principal.
    pub approver_b: PrincipalId,
    /// Non-empty justification referencing the active emergency advisory.
    pub justification: String,
    /// Inclusive UTC issuance timestamp in seconds (valid iff `issued_at_secs <= now_secs`).
    pub issued_at_secs: i64,
    /// Exclusive UTC expiration timestamp in seconds (valid iff `now_secs < expires_at_secs` and
    /// `expires_at_secs - issued_at_secs <= MAX_EMERGENCY_WAIVER_TTL_SECS`).
    pub expires_at_secs: i64,
}

fn validate_emergency_waiver_fields(waiver: &EmergencyAgeWaiver) -> Result<(), PatchError> {
    if !is_valid_catalog_id(&waiver.channel_id)
        || !is_valid_catalog_id(&waiver.snapshot_id)
        || !is_valid_catalog_id(&waiver.artifact_id)
        || !is_valid_bounded_text(
            &waiver.justification,
            MAX_EMERGENCY_WAIVER_JUSTIFICATION_BYTES,
        )
    {
        return Err(PatchError::InvalidEmergencyWaiver {
            reason: "required waiver fields must be valid canonical identifiers and bounded non-empty text",
        });
    }
    Ok(())
}

/// Encode the canonical MCJ-1 signing payload for an [`EmergencyAgeWaiver`].
///
/// Enforces canonical identifier checks and the [`MAX_EMERGENCY_WAIVER_JUSTIFICATION_BYTES`]
/// ceiling on `justification` before copying or encoding any input fields.
///
/// # Errors
///
/// Returns [`PatchError::InvalidEmergencyWaiver`] if required identifiers are invalid or
/// `justification` is empty or exceeds [`MAX_EMERGENCY_WAIVER_JUSTIFICATION_BYTES`], or
/// [`PatchError::Mcj1`] if canonicalization fails.
pub fn encode_emergency_waiver_payload(waiver: &EmergencyAgeWaiver) -> Result<Vec<u8>, PatchError> {
    validate_emergency_waiver_fields(waiver)?;
    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.emergency-age-waiver.v1")),
    );
    root.insert(
        String::from("tenant_id"),
        JsonValue::String(waiver.tenant_id.as_str().to_owned()),
    );
    root.insert(
        String::from("channel_id"),
        JsonValue::String(waiver.channel_id.clone()),
    );
    root.insert(
        String::from("snapshot_id"),
        JsonValue::String(waiver.snapshot_id.clone()),
    );
    root.insert(
        String::from("catalog_digest"),
        JsonValue::String(waiver.catalog_digest.to_hex()),
    );
    root.insert(
        String::from("artifact_id"),
        JsonValue::String(waiver.artifact_id.clone()),
    );
    root.insert(
        String::from("content_digest"),
        JsonValue::String(waiver.content_digest.to_hex()),
    );
    root.insert(
        String::from("approver_a"),
        JsonValue::String(waiver.approver_a.as_str().to_owned()),
    );
    root.insert(
        String::from("approver_b"),
        JsonValue::String(waiver.approver_b.as_str().to_owned()),
    );
    root.insert(
        String::from("justification"),
        JsonValue::String(waiver.justification.clone()),
    );
    root.insert(
        String::from("issued_at_secs"),
        JsonValue::String(waiver.issued_at_secs.to_string()),
    );
    root.insert(
        String::from("expires_at_secs"),
        JsonValue::String(waiver.expires_at_secs.to_string()),
    );
    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}

/// Cryptographically verified dual-approver emergency release-age waiver witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEmergencyAgeWaiver {
    waiver: EmergencyAgeWaiver,
    decision_a: PolicyDecision,
    decision_b: PolicyDecision,
}

impl VerifiedEmergencyAgeWaiver {
    /// Verify `waiver` under two distinct authorized approvers with disjoint key material in
    /// [`SignatureDomain::PatchEmergencyAgeWaiver`], enforcing a bounded policy lifetime
    /// (`expires_at_secs > issued_at_secs` and TTL `<= MAX_EMERGENCY_WAIVER_TTL_SECS`).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidEmergencyWaiver`], [`PatchError::UnauthorizedSigner`],
    /// [`PatchError::UnverifiedCatalogSignature`], or [`PatchError::CryptoPolicy`].
    pub fn verify(
        waiver: EmergencyAgeWaiver,
        envelope_a: &CoSignatureEnvelope,
        envelope_b: &CoSignatureEnvelope,
        authorized_approvers: &[AuthorizedSigner<'_>],
        crypto: &PatchCryptoContext<'_>,
    ) -> Result<Self, PatchError> {
        validate_emergency_waiver_fields(&waiver)?;
        if waiver.expires_at_secs <= waiver.issued_at_secs {
            return Err(PatchError::InvalidEmergencyWaiver {
                reason: "waiver expiration must be strictly after issuance",
            });
        }
        if waiver.expires_at_secs.abs_diff(waiver.issued_at_secs) > MAX_EMERGENCY_WAIVER_TTL_SECS {
            return Err(PatchError::InvalidEmergencyWaiver {
                reason: "waiver lifetime exceeds maximum allowed policy TTL",
            });
        }
        if waiver.approver_a == waiver.approver_b {
            return Err(PatchError::InvalidEmergencyWaiver {
                reason: "dual approvers must be distinct principals",
            });
        }

        let keys_a = lookup_authorized_signer(
            &waiver.tenant_id,
            &waiver.approver_a,
            SignerPurpose::EmergencyAgeWaiver,
            authorized_approvers,
        )?;
        let keys_b = lookup_authorized_signer(
            &waiver.tenant_id,
            &waiver.approver_b,
            SignerPurpose::EmergencyAgeWaiver,
            authorized_approvers,
        )?;
        for ka in keys_a {
            for kb in keys_b {
                if ka.key_id == kb.key_id || ka.public_key == kb.public_key {
                    return Err(PatchError::InvalidEmergencyWaiver {
                        reason: "dual approvers must not share cryptographic keys",
                    });
                }
            }
        }

        let payload = encode_emergency_waiver_payload(&waiver)?;
        let decision_a = verify_signed_payload(SignedPayloadVerification {
            expected_tenant: &waiver.tenant_id,
            signer_id: &waiver.approver_a,
            expected_purpose: SignerPurpose::EmergencyAgeWaiver,
            expected_payload: &payload,
            expected_domain: SignatureDomain::PatchEmergencyAgeWaiver,
            envelope: envelope_a,
            authorized_signers: authorized_approvers,
            crypto,
        })?;
        let decision_b = verify_signed_payload(SignedPayloadVerification {
            expected_tenant: &waiver.tenant_id,
            signer_id: &waiver.approver_b,
            expected_purpose: SignerPurpose::EmergencyAgeWaiver,
            expected_payload: &payload,
            expected_domain: SignatureDomain::PatchEmergencyAgeWaiver,
            envelope: envelope_b,
            authorized_signers: authorized_approvers,
            crypto,
        })?;

        Ok(Self {
            waiver,
            decision_a,
            decision_b,
        })
    }

    /// Validate that this verified waiver binds `(tenant_id, channel_id, snapshot_id,
    /// catalog_digest, artifact.artifact_id, artifact.content_digest)` and is active at
    /// `now_secs` (`issued_at_secs <= now_secs < expires_at_secs`).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::TenantMismatch`] or [`PatchError::InvalidEmergencyWaiver`].
    pub fn validate_for(
        &self,
        tenant_id: &TenantId,
        channel_id: &str,
        snapshot_id: &str,
        catalog_digest: &Sha256Digest,
        artifact: &ArtifactEntry,
        now_secs: i64,
    ) -> Result<(), PatchError> {
        if self.waiver.tenant_id != *tenant_id {
            return Err(PatchError::TenantMismatch);
        }
        if self.waiver.channel_id != channel_id {
            return Err(PatchError::InvalidEmergencyWaiver {
                reason: "waiver channel does not match target release channel",
            });
        }
        if self.waiver.snapshot_id != snapshot_id || self.waiver.catalog_digest != *catalog_digest {
            return Err(PatchError::InvalidEmergencyWaiver {
                reason: "waiver does not match target catalog snapshot",
            });
        }
        if self.waiver.artifact_id != artifact.artifact_id {
            return Err(PatchError::InvalidEmergencyWaiver {
                reason: "waiver artifact does not match target artifact",
            });
        }
        if self.waiver.content_digest != artifact.content_digest {
            return Err(PatchError::InvalidEmergencyWaiver {
                reason: "waiver content digest does not match target artifact payload",
            });
        }
        if now_secs < self.waiver.issued_at_secs {
            return Err(PatchError::InvalidEmergencyWaiver {
                reason: "waiver is not yet valid",
            });
        }
        if now_secs >= self.waiver.expires_at_secs {
            return Err(PatchError::InvalidEmergencyWaiver {
                reason: "waiver has expired",
            });
        }
        Ok(())
    }

    /// Borrow the verified underlying [`EmergencyAgeWaiver`].
    #[must_use]
    pub const fn waiver(&self) -> &EmergencyAgeWaiver {
        &self.waiver
    }

    /// Return the pair of cryptographic policy decisions for both approvers.
    #[must_use]
    pub const fn policy_decisions(&self) -> (PolicyDecision, PolicyDecision) {
        (self.decision_a, self.decision_b)
    }
}

/// Inputs evaluated by [`enforce_release_age_gate`].
#[derive(Debug, Clone, Copy)]
pub struct ReleaseAgeGateInput<'a> {
    /// Tenant owning the release channel and artifact.
    pub tenant_id: &'a TenantId,
    /// Target release channel identifier.
    pub channel_id: &'a str,
    /// Target catalog snapshot identifier.
    pub snapshot_id: &'a str,
    /// SHA-256 content digest of the catalog snapshot.
    pub catalog_digest: &'a Sha256Digest,
    /// Candidate artifact entry evaluated against the release-age gate.
    pub artifact: &'a ArtifactEntry,
    /// Channel-level minimum release age in seconds.
    pub channel_min_age_secs: u64,
    /// Current UTC timestamp in seconds.
    pub now_secs: i64,
    /// Optional verified dual-approver emergency waiver covering `artifact`.
    pub waiver: Option<&'a VerifiedEmergencyAgeWaiver>,
}

/// Enforce the mandatory release-age gate on an artifact at `input.now_secs`.
///
/// Effective minimum age is `max(channel_min_age_secs, artifact.release_age_policy_secs)`.
/// Future publication timestamps always fail closed even if a waiver is present.
///
/// # Errors
///
/// Returns [`PatchError::FuturePublicationTimestamp`] if `artifact.published_at_secs > now_secs`,
/// [`PatchError::TenantMismatch`] or [`PatchError::InvalidEmergencyWaiver`] if a presented waiver
/// does not bind `(tenant_id, channel_id, snapshot_id, catalog_digest, artifact)` or is outside
/// its validity window, or [`PatchError::ReleaseAgeNotMet`] if the artifact is younger than the
/// effective minimum age and no valid [`VerifiedEmergencyAgeWaiver`] applies.
pub fn enforce_release_age_gate(input: &ReleaseAgeGateInput<'_>) -> Result<(), PatchError> {
    if input.artifact.published_at_secs > input.now_secs {
        return Err(PatchError::FuturePublicationTimestamp {
            artifact_id: input.artifact.artifact_id.clone(),
        });
    }
    let observed_age_secs = input.now_secs.abs_diff(input.artifact.published_at_secs);
    let required_age_secs = input
        .channel_min_age_secs
        .max(input.artifact.release_age_policy_secs);
    if observed_age_secs >= required_age_secs {
        return Ok(());
    }
    if let Some(w) = input.waiver {
        w.validate_for(
            input.tenant_id,
            input.channel_id,
            input.snapshot_id,
            input.catalog_digest,
            input.artifact,
            input.now_secs,
        )?;
        return Ok(());
    }
    Err(PatchError::ReleaseAgeNotMet {
        artifact_id: input.artifact.artifact_id.clone(),
        observed_age_secs,
        required_age_secs,
    })
}

pub(super) fn index_verified_waivers<'a>(
    waivers: &'a [VerifiedEmergencyAgeWaiver],
    tenant_id: &TenantId,
    channel_id: &str,
    snapshot_id: &str,
    catalog_digest: &Sha256Digest,
    now_secs: i64,
) -> Result<BTreeMap<&'a str, &'a VerifiedEmergencyAgeWaiver>, PatchError> {
    let mut by_artifact = BTreeMap::new();
    for waiver in waivers {
        let inner = waiver.waiver();
        if inner.tenant_id != *tenant_id
            || inner.channel_id != channel_id
            || inner.snapshot_id != snapshot_id
            || inner.catalog_digest != *catalog_digest
            || now_secs < inner.issued_at_secs
            || now_secs >= inner.expires_at_secs
        {
            continue;
        }
        let artifact_id = inner.artifact_id.as_str();
        if by_artifact.insert(artifact_id, waiver).is_some() {
            return Err(PatchError::InvalidEmergencyWaiver {
                reason: "duplicate active emergency waiver for artifact",
            });
        }
    }
    Ok(by_artifact)
}

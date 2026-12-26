//! Version-control rules (exclusions, blocklists, pins) and signed decision-not-to-patch records.

use std::collections::BTreeMap;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::registry::{PolicyDecision, SignatureDomain};
use munio_crypto::verify::CoSignatureEnvelope;

use crate::error::PatchError;

use super::snapshot::{
    MAX_ARTIFACT_NAME_BYTES, MAX_ARTIFACT_VERSION_BYTES, MAX_DECISION_COMPENSATING_CONTROLS_BYTES,
    MAX_DECISION_JUSTIFICATION_BYTES, MAX_DECISION_NOT_TO_PATCH_TTL_SECS,
    MAX_VERSION_CONTROL_REASON_BYTES,
};
use super::{
    AuthorizedSigner, PatchCryptoContext, SignedPayloadVerification, SignerPurpose,
    is_valid_bounded_text, is_valid_canonical_label, is_valid_catalog_id, verify_signed_payload,
};

/// Kind of scoped version-control rule applied to a package name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionControlKind {
    /// Exclude package from automated patching until expiry.
    Exclusion,
    /// Block a specific artifact version from installation until expiry.
    Blocklist {
        /// Blocked version string matched **byte-exactly** against [`super::ArtifactEntry::version`].
        blocked_version: String,
    },
    /// Pin package to an exact approved version until expiry.
    Pin {
        /// Exact pinned version string matched **byte-exactly** against
        /// [`super::ArtifactEntry::version`].
        pinned_version: String,
    },
}

/// Maximum permitted forward validity horizon for a [`VersionControlRule`] (`365` days),
/// preventing effectively permanent exclusions or pins such as `expires_at_secs = i64::MAX`.
pub const MAX_VERSION_CONTROL_RULE_TTL_SECS: u64 = 365 * 86_400;

pub(super) const MAX_VERSION_CONTROL_RULE_TTL_SECS_I64: i64 = 31_536_000;

/// Owner-attributed, time-bounded exclusion, blocklist, or version-pin rule.
///
/// Control-plane admission enforces tenant ownership and principal authorization on `owner` before
/// persisting rules; domain evaluators enforce structural metadata validity and the
/// [`MAX_VERSION_CONTROL_RULE_TTL_SECS`] expiry horizon via [`Self::validate_at`].
///
/// Rule matching on `artifact_name` and version fields is **byte-exact** (`str::eq`): case
/// variants, interior whitespace, and non-control Unicode format characters are not normalized and
/// remain distinct identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionControlRule {
    /// Stable rule identifier.
    pub rule_id: String,
    /// Tenant owning this rule.
    pub tenant_id: TenantId,
    /// Package name matched **byte-exactly** against [`super::ArtifactEntry::name`].
    pub artifact_name: String,
    /// Exclusion, blocklist, or pin semantics.
    pub kind: VersionControlKind,
    /// Principal accountable for this exception.
    pub owner: PrincipalId,
    /// Non-empty business or technical justification.
    pub reason: String,
    /// Exclusive UTC expiration timestamp in seconds (rule is active iff `now_secs < expires_at_secs`).
    pub expires_at_secs: i64,
}

impl VersionControlRule {
    /// Validate rule metadata invariants.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if required identifiers, versions, or reason text are
    /// empty, untrimmed where canonical identifiers/names/versions are required, or exceed byte
    /// bounds.
    pub fn validate(&self) -> Result<(), PatchError> {
        if !is_valid_catalog_id(&self.rule_id)
            || !is_valid_canonical_label(&self.artifact_name, MAX_ARTIFACT_NAME_BYTES)
            || !is_valid_bounded_text(&self.reason, MAX_VERSION_CONTROL_REASON_BYTES)
        {
            return Err(PatchError::InvalidField {
                field: "version_control_rule",
            });
        }
        match &self.kind {
            VersionControlKind::Exclusion => Ok(()),
            VersionControlKind::Blocklist { blocked_version } => {
                if !is_valid_canonical_label(blocked_version, MAX_ARTIFACT_VERSION_BYTES) {
                    return Err(PatchError::InvalidField {
                        field: "blocked_version",
                    });
                }
                Ok(())
            }
            VersionControlKind::Pin { pinned_version } => {
                if !is_valid_canonical_label(pinned_version, MAX_ARTIFACT_VERSION_BYTES) {
                    return Err(PatchError::InvalidField {
                        field: "pinned_version",
                    });
                }
                Ok(())
            }
        }
    }

    /// Validate rule metadata invariants and enforce that an active rule's expiration does not
    /// exceed `now_secs + MAX_VERSION_CONTROL_RULE_TTL_SECS` (preventing effectively permanent
    /// exceptions such as `expires_at_secs = i64::MAX`).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if required strings are empty or if
    /// `expires_at_secs > now_secs` with a remaining lifetime exceeding
    /// [`MAX_VERSION_CONTROL_RULE_TTL_SECS`].
    pub fn validate_at(&self, now_secs: i64) -> Result<(), PatchError> {
        self.validate()?;
        if self.expires_at_secs.saturating_sub(now_secs) > MAX_VERSION_CONTROL_RULE_TTL_SECS_I64 {
            return Err(PatchError::InvalidField {
                field: "expires_at_secs",
            });
        }
        Ok(())
    }

    /// Return `true` when this rule is currently active at `now_secs`.
    #[must_use]
    pub const fn is_active(&self, now_secs: i64) -> bool {
        now_secs < self.expires_at_secs
    }
}

/// Owner-signed, expiring formal decision not to install a specific patch within a scope.
///
/// Must be cryptographically verified into a [`VerifiedDecisionNotToPatch`] before admission or
/// SLA waiver evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionNotToPatch {
    /// Stable record identifier.
    pub decision_id: String,
    /// Tenant owning the decision.
    pub tenant_id: TenantId,
    /// Exact artifact ID deferred by this decision.
    pub artifact_id: String,
    /// SHA-256 content digest of the exact artifact payload deferred by this decision.
    pub content_digest: Sha256Digest,
    /// Target scope (device, group, or site) covered by the decision.
    pub target_scope: String,
    /// Accountable risk owner.
    pub owner: PrincipalId,
    /// Risk acceptance justification.
    pub justification: String,
    /// Compensating controls in place while unpatched.
    pub compensating_controls: String,
    /// Inclusive UTC issuance timestamp in seconds (active iff `issued_at_secs <= now_secs`).
    pub issued_at_secs: i64,
    /// Exclusive UTC expiration timestamp in seconds (valid iff `expires_at_secs > issued_at_secs`
    /// and `expires_at_secs - issued_at_secs <= MAX_DECISION_NOT_TO_PATCH_TTL_SECS`).
    pub expires_at_secs: i64,
}

fn validate_decision_not_to_patch_fields(decision: &DecisionNotToPatch) -> Result<(), PatchError> {
    if !is_valid_catalog_id(&decision.decision_id)
        || !is_valid_catalog_id(&decision.artifact_id)
        || !is_valid_catalog_id(&decision.target_scope)
        || !is_valid_bounded_text(&decision.justification, MAX_DECISION_JUSTIFICATION_BYTES)
        || !is_valid_bounded_text(
            &decision.compensating_controls,
            MAX_DECISION_COMPENSATING_CONTROLS_BYTES,
        )
    {
        return Err(PatchError::InvalidDecisionNotToPatch {
            reason: "required decision fields must be valid canonical identifiers and bounded non-empty text",
        });
    }
    Ok(())
}

/// Encode the canonical MCJ-1 signing payload for a [`DecisionNotToPatch`].
///
/// Enforces canonical identifier checks and bounded narrative lengths
/// ([`MAX_DECISION_JUSTIFICATION_BYTES`] and [`MAX_DECISION_COMPENSATING_CONTROLS_BYTES`]) before
/// copying or encoding any input fields.
///
/// # Errors
///
/// Returns [`PatchError::InvalidDecisionNotToPatch`] if required identifiers are invalid or text
/// fields are empty or exceed their byte ceilings, or [`PatchError::Mcj1`] if canonicalization
/// fails.
pub fn encode_decision_not_to_patch_payload(
    decision: &DecisionNotToPatch,
) -> Result<Vec<u8>, PatchError> {
    validate_decision_not_to_patch_fields(decision)?;
    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.decision-not-to-patch.v1")),
    );
    root.insert(
        String::from("decision_id"),
        JsonValue::String(decision.decision_id.clone()),
    );
    root.insert(
        String::from("tenant_id"),
        JsonValue::String(decision.tenant_id.as_str().to_owned()),
    );
    root.insert(
        String::from("artifact_id"),
        JsonValue::String(decision.artifact_id.clone()),
    );
    root.insert(
        String::from("content_digest"),
        JsonValue::String(decision.content_digest.to_hex()),
    );
    root.insert(
        String::from("target_scope"),
        JsonValue::String(decision.target_scope.clone()),
    );
    root.insert(
        String::from("owner"),
        JsonValue::String(decision.owner.as_str().to_owned()),
    );
    root.insert(
        String::from("justification"),
        JsonValue::String(decision.justification.clone()),
    );
    root.insert(
        String::from("compensating_controls"),
        JsonValue::String(decision.compensating_controls.clone()),
    );
    root.insert(
        String::from("issued_at_secs"),
        JsonValue::String(decision.issued_at_secs.to_string()),
    );
    root.insert(
        String::from("expires_at_secs"),
        JsonValue::String(decision.expires_at_secs.to_string()),
    );
    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}

/// Cryptographically verified owner-signed [`DecisionNotToPatch`] witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDecisionNotToPatch {
    decision: DecisionNotToPatch,
    policy_decision: PolicyDecision,
}

impl VerifiedDecisionNotToPatch {
    /// Verify `decision` structurally and cryptographically under `decision.owner` in
    /// [`SignatureDomain::PatchDecisionNotToPatch`], enforcing a bounded policy lifetime
    /// (`expires_at_secs > issued_at_secs` and TTL `<= MAX_DECISION_NOT_TO_PATCH_TTL_SECS`).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidDecisionNotToPatch`], [`PatchError::UnauthorizedSigner`],
    /// [`PatchError::UnverifiedCatalogSignature`], or [`PatchError::CryptoPolicy`].
    pub fn verify(
        decision: DecisionNotToPatch,
        envelope: &CoSignatureEnvelope,
        authorized_owners: &[AuthorizedSigner<'_>],
        crypto: &PatchCryptoContext<'_>,
    ) -> Result<Self, PatchError> {
        Self::verify_with_max_ttl(
            decision,
            envelope,
            authorized_owners,
            crypto,
            MAX_DECISION_NOT_TO_PATCH_TTL_SECS,
        )
    }

    /// Verify `decision` with an explicit policy lifetime ceiling `max_ttl_secs`, which must lie
    /// within the inclusive range `1..=MAX_DECISION_NOT_TO_PATCH_TTL_SECS`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidDecisionNotToPatch`] if `max_ttl_secs` is `0` or exceeds
    /// [`MAX_DECISION_NOT_TO_PATCH_TTL_SECS`], if any decision field is invalid, or if the
    /// decision expiration is not strictly after issuance or exceeds `max_ttl_secs`; returns
    /// [`PatchError::UnauthorizedSigner`], [`PatchError::UnverifiedCatalogSignature`], or
    /// [`PatchError::CryptoPolicy`] if signature verification fails.
    pub fn verify_with_max_ttl(
        decision: DecisionNotToPatch,
        envelope: &CoSignatureEnvelope,
        authorized_owners: &[AuthorizedSigner<'_>],
        crypto: &PatchCryptoContext<'_>,
        max_ttl_secs: u64,
    ) -> Result<Self, PatchError> {
        validate_decision_not_to_patch_fields(&decision)?;
        if max_ttl_secs == 0 || max_ttl_secs > MAX_DECISION_NOT_TO_PATCH_TTL_SECS {
            return Err(PatchError::InvalidDecisionNotToPatch {
                reason: "decision max TTL policy must be within 1..=MAX_DECISION_NOT_TO_PATCH_TTL_SECS",
            });
        }
        if decision.expires_at_secs <= decision.issued_at_secs {
            return Err(PatchError::InvalidDecisionNotToPatch {
                reason: "decision expiration must be strictly after issuance",
            });
        }
        if decision.expires_at_secs.abs_diff(decision.issued_at_secs) > max_ttl_secs {
            return Err(PatchError::InvalidDecisionNotToPatch {
                reason: "decision lifetime exceeds maximum allowed policy TTL",
            });
        }
        let payload = encode_decision_not_to_patch_payload(&decision)?;
        let policy_decision = verify_signed_payload(SignedPayloadVerification {
            expected_tenant: &decision.tenant_id,
            signer_id: &decision.owner,
            expected_purpose: SignerPurpose::DecisionNotToPatch,
            expected_payload: &payload,
            expected_domain: SignatureDomain::PatchDecisionNotToPatch,
            envelope,
            authorized_signers: authorized_owners,
            crypto,
        })?;
        Ok(Self {
            decision,
            policy_decision,
        })
    }

    /// Borrow the verified underlying [`DecisionNotToPatch`].
    #[must_use]
    pub const fn decision(&self) -> &DecisionNotToPatch {
        &self.decision
    }

    /// Cryptographic policy decision produced during verification.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }

    /// Return `true` iff this verified decision is active at `now_secs`
    /// (`issued_at_secs <= now_secs < expires_at_secs`).
    #[must_use]
    pub const fn is_active(&self, now_secs: i64) -> bool {
        now_secs >= self.decision.issued_at_secs && now_secs < self.decision.expires_at_secs
    }

    /// Validate that this verified decision is active at `now_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidDecisionNotToPatch`] if `now_secs < issued_at_secs` or
    /// `now_secs >= expires_at_secs`.
    pub fn validate_active(&self, now_secs: i64) -> Result<(), PatchError> {
        if now_secs < self.decision.issued_at_secs {
            return Err(PatchError::InvalidDecisionNotToPatch {
                reason: "decision-not-to-patch record is not yet active",
            });
        }
        if now_secs >= self.decision.expires_at_secs {
            return Err(PatchError::InvalidDecisionNotToPatch {
                reason: "decision-not-to-patch record has expired",
            });
        }
        Ok(())
    }
}

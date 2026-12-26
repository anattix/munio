//! Four-class recovery taxonomy and cryptographically verified reversal-fixture validation.
//!
//! Rollback capabilities are always qualified by one of four closed recovery classes
//! (`tested_reversal`, `compensation`, `restore`, `irreversible`) paired with a mechanism
//! guarantee (`atomic-image`, `package-best-effort`, `uninstall-windowed`,
//! `availability-only`, `none`). Claiming `tested_reversal` requires a cryptographically
//! verified [`VerifiedReversalFixture`] witness bound to the exact tenant, mechanism, support
//! profile, and fixture digest. The `fixture_digest` field is cryptographically authenticated
//! inside the signed witness payload; matching it against an organization's pre-approved
//! fixture registry or allowlist is enforced by the caller. Every `uninstall-windowed` plan
//! regardless of recovery class must declare a plan-level exclusive UTC expiration
//! (`uninstall_window_expires_at_secs`). Reclassifying a recovery plan or losing a time-bounded
//! reversal window requires authoring a new plan.

use core::fmt;
use std::collections::BTreeMap;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::registry::{PolicyDecision, SignatureDomain};
use munio_crypto::verify::CoSignatureEnvelope;

use crate::catalog::{
    AuthorizedSigner, PatchCryptoContext, SignedPayloadVerification, SignerPurpose,
    verify_signed_payload,
};
use crate::error::PatchError;

/// Closed four-class recovery taxonomy governing every patch and update plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryClass {
    /// Automated reversal verified by a signed reversal fixture for the exact mechanism and
    /// support profile.
    TestedReversal,
    /// Forward corrective action (for example applying a known-good compensating update).
    Compensation,
    /// Point-in-time snapshot, image, or backup restore outside the package manager.
    Restore,
    /// Irreversible mutation (such as firmware or microcode updates) with no automated reversal.
    Irreversible,
}

impl RecoveryClass {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TestedReversal => "tested_reversal",
            Self::Compensation => "compensation",
            Self::Restore => "restore",
            Self::Irreversible => "irreversible",
        }
    }

    /// Parse a canonical lowercase recovery class label.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tested_reversal" => Some(Self::TestedReversal),
            "compensation" => Some(Self::Compensation),
            "restore" => Some(Self::Restore),
            "irreversible" => Some(Self::Irreversible),
            _ => None,
        }
    }
}

impl fmt::Display for RecoveryClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed set of underlying rollback or recovery mechanism guarantees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MechanismGuarantee {
    /// Atomic A/B image or ostree/snapshot switch.
    AtomicImage,
    /// Package-manager downgrade or removal on a best-effort basis.
    PackageBestEffort,
    /// OS-native uninstall available only inside a bounded rollback window.
    UninstallWindowed,
    /// Service availability preserved via failover or cluster drain rather than binary reversal.
    AvailabilityOnly,
    /// No automated rollback mechanism exists.
    None,
}

impl MechanismGuarantee {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AtomicImage => "atomic-image",
            Self::PackageBestEffort => "package-best-effort",
            Self::UninstallWindowed => "uninstall-windowed",
            Self::AvailabilityOnly => "availability-only",
            Self::None => "none",
        }
    }

    /// Parse a canonical lowercase mechanism guarantee label.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "atomic-image" => Some(Self::AtomicImage),
            "package-best-effort" => Some(Self::PackageBestEffort),
            "uninstall-windowed" => Some(Self::UninstallWindowed),
            "availability-only" => Some(Self::AvailabilityOnly),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

impl fmt::Display for MechanismGuarantee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Maximum allowed age of a passing [`ReversalFixtureAttestation`] in seconds (90 days).
pub const MAX_REVERSAL_FIXTURE_AGE_SECS: u64 = 90 * 86_400;

/// Maximum permitted forward horizon for an [`MechanismGuarantee::UninstallWindowed`] expiration
/// timestamp relative to evaluation time (`now_secs`) in seconds (90 days).
pub const MAX_UNINSTALL_WINDOW_SECS: u64 = 90 * 86_400;

/// Maximum byte length permitted for [`ReversalFixtureAttestation::fixture_id`].
pub const MAX_REVERSAL_FIXTURE_ID_BYTES: usize = 128;

/// Maximum byte length permitted for [`ReversalFixtureAttestation::support_profile_id`] and
/// [`RecoveryPlan::support_profile_id`].
pub const MAX_SUPPORT_PROFILE_ID_BYTES: usize = 128;

/// Maximum byte length permitted for [`RecoveryPlan::operator_instructions`].
pub const MAX_RECOVERY_OPERATOR_INSTRUCTIONS_BYTES: usize = 4_096;

fn is_valid_recovery_id(raw: &str, max_bytes: usize) -> bool {
    !raw.is_empty()
        && raw.len() <= max_bytes
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b':' | b'/' | b'+' | b'@' | b'~')
        })
}

/// Signed passing reversal-fixture attestation payload required before a plan may claim
/// [`RecoveryClass::TestedReversal`].
///
/// Trust is never represented by a caller-asserted boolean: callers must cryptographically verify
/// an attestation into a [`VerifiedReversalFixture`] witness before attaching it to a
/// [`RecoveryPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReversalFixtureAttestation {
    /// Tenant owning the reversal fixture attestation.
    pub tenant_id: TenantId,
    /// Stable identifier of the executed reversal fixture.
    pub fixture_id: String,
    /// SHA-256 digest of the reversal fixture specification and recorded passing result signed by
    /// `signer_id`.
    ///
    /// [`RecoveryPlan::validate`] binds the verified witness to tenant, `content_digest`,
    /// `mechanism`, `support_profile_id`, and freshness; callers that also require a specific
    /// pre-approved fixture specification digest should compare
    /// `verified.attestation().fixture_digest` against their expected fixture registry digest.
    pub fixture_digest: Sha256Digest,
    /// SHA-256 content digest of the exact campaign/artifact payload whose reversal was verified.
    pub content_digest: Sha256Digest,
    /// Exact mechanism exercised by the fixture (must be a concrete reversal mechanism — not
    /// [`MechanismGuarantee::None`] or [`MechanismGuarantee::AvailabilityOnly`]).
    pub mechanism: MechanismGuarantee,
    /// Exact support profile identifier verified by the fixture.
    pub support_profile_id: String,
    /// Authorized principal that attested the passing reversal fixture run.
    pub signer_id: PrincipalId,
    /// UTC timestamp in seconds when the reversal fixture passed verification.
    pub verified_at_secs: i64,
}

/// Encode the canonical MCJ-1 signing payload for a [`ReversalFixtureAttestation`].
///
/// Enforces whitespace-canonical, bounded identifier validation on `fixture_id`
/// (`<= MAX_REVERSAL_FIXTURE_ID_BYTES`) and `support_profile_id`
/// (`<= MAX_SUPPORT_PROFILE_ID_BYTES`) before copying or encoding any input fields.
///
/// # Errors
///
/// Returns [`PatchError::InvalidRecoveryPlan`] if `fixture_id` or `support_profile_id` is empty,
/// has leading/trailing whitespace, contains control characters, or exceeds its byte ceiling, or
/// [`PatchError::Mcj1`] if canonicalization fails.
pub fn encode_reversal_fixture_payload(
    attestation: &ReversalFixtureAttestation,
) -> Result<Vec<u8>, PatchError> {
    if !is_valid_recovery_id(&attestation.fixture_id, MAX_REVERSAL_FIXTURE_ID_BYTES) {
        return Err(PatchError::InvalidRecoveryPlan {
            reason: "reversal fixture_id must be a bounded canonical identifier without leading/trailing whitespace or control characters",
        });
    }
    if !is_valid_recovery_id(
        &attestation.support_profile_id,
        MAX_SUPPORT_PROFILE_ID_BYTES,
    ) {
        return Err(PatchError::InvalidRecoveryPlan {
            reason: "reversal fixture support_profile_id must be a bounded canonical identifier without leading/trailing whitespace or control characters",
        });
    }
    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.reversal-fixture.v1")),
    );
    root.insert(
        String::from("tenant_id"),
        JsonValue::String(attestation.tenant_id.as_str().to_owned()),
    );
    root.insert(
        String::from("fixture_id"),
        JsonValue::String(attestation.fixture_id.clone()),
    );
    root.insert(
        String::from("fixture_digest"),
        JsonValue::String(attestation.fixture_digest.to_hex()),
    );
    root.insert(
        String::from("content_digest"),
        JsonValue::String(attestation.content_digest.to_hex()),
    );
    root.insert(
        String::from("mechanism"),
        JsonValue::String(String::from(attestation.mechanism.as_str())),
    );
    root.insert(
        String::from("support_profile_id"),
        JsonValue::String(attestation.support_profile_id.clone()),
    );
    root.insert(
        String::from("signer_id"),
        JsonValue::String(attestation.signer_id.as_str().to_owned()),
    );
    root.insert(
        String::from("verified_at_secs"),
        JsonValue::String(attestation.verified_at_secs.to_string()),
    );
    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}

/// Cryptographically verified passing reversal-fixture witness.
///
/// Constructed exclusively via [`VerifiedReversalFixture::verify`] after structural validation,
/// authorized-signer verification, and strict policy-bound co-signature verification in
/// [`SignatureDomain::PatchReversalFixture`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReversalFixture {
    attestation: ReversalFixtureAttestation,
    policy_decision: PolicyDecision,
}

impl VerifiedReversalFixture {
    /// Verify `attestation` structurally and cryptographically under `attestation.signer_id` in
    /// [`SignatureDomain::PatchReversalFixture`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidRecoveryPlan`], [`PatchError::UnauthorizedSigner`],
    /// [`PatchError::UnverifiedCatalogSignature`], or [`PatchError::CryptoPolicy`].
    pub fn verify(
        attestation: ReversalFixtureAttestation,
        envelope: &CoSignatureEnvelope,
        authorized_signers: &[AuthorizedSigner<'_>],
        crypto: &PatchCryptoContext<'_>,
    ) -> Result<Self, PatchError> {
        if !is_valid_recovery_id(&attestation.fixture_id, MAX_REVERSAL_FIXTURE_ID_BYTES) {
            return Err(PatchError::InvalidRecoveryPlan {
                reason: "reversal fixture_id must be a bounded canonical identifier without leading/trailing whitespace or control characters",
            });
        }
        if !is_valid_recovery_id(
            &attestation.support_profile_id,
            MAX_SUPPORT_PROFILE_ID_BYTES,
        ) {
            return Err(PatchError::InvalidRecoveryPlan {
                reason: "reversal fixture support_profile_id must be a bounded canonical identifier without leading/trailing whitespace or control characters",
            });
        }
        if matches!(
            attestation.mechanism,
            MechanismGuarantee::None | MechanismGuarantee::AvailabilityOnly
        ) {
            return Err(PatchError::InvalidRecoveryPlan {
                reason: "reversal fixture must attest a concrete reversal mechanism (not none or availability-only)",
            });
        }
        let payload = encode_reversal_fixture_payload(&attestation)?;
        let policy_decision = verify_signed_payload(SignedPayloadVerification {
            expected_tenant: &attestation.tenant_id,
            signer_id: &attestation.signer_id,
            expected_purpose: SignerPurpose::ReversalFixture,
            expected_payload: &payload,
            expected_domain: SignatureDomain::PatchReversalFixture,
            envelope,
            authorized_signers,
            crypto,
        })?;
        Ok(Self {
            attestation,
            policy_decision,
        })
    }

    /// Borrow the verified underlying [`ReversalFixtureAttestation`].
    #[must_use]
    pub const fn attestation(&self) -> &ReversalFixtureAttestation {
        &self.attestation
    }

    /// Cryptographic policy decision produced during verification.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }
}

/// Complete class-qualified recovery declaration attached to a patch campaign revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPlan {
    /// Declared recovery class.
    pub class: RecoveryClass,
    /// Underlying mechanism guarantee.
    pub mechanism: MechanismGuarantee,
    /// Support profile identifier for which this recovery plan is validated.
    pub support_profile_id: String,
    /// Cryptographically verified reversal fixture witness required when
    /// `class == RecoveryClass::TestedReversal` (and disallowed for other classes).
    pub reversal_fixture: Option<VerifiedReversalFixture>,
    /// Optional stricter freshness ceiling in seconds (`1..=MAX_REVERSAL_FIXTURE_AGE_SECS`) for
    /// `TestedReversal` fixture attestations; defaults to [`MAX_REVERSAL_FIXTURE_AGE_SECS`] when
    /// `None` and disallowed for other recovery classes.
    pub max_fixture_age_secs: Option<u64>,
    /// Exclusive UTC expiration timestamp in seconds (`valid iff now_secs < expires` and
    /// `expires - now_secs <= MAX_UNINSTALL_WINDOW_SECS`) required for every
    /// [`MechanismGuarantee::UninstallWindowed`] plan across all recovery classes, and disallowed
    /// for non-windowed mechanisms.
    pub uninstall_window_expires_at_secs: Option<i64>,
    /// Operator-facing recovery runbook or instructions.
    pub operator_instructions: String,
}

impl RecoveryPlan {
    /// Validate recovery taxonomy, tenant binding, campaign content-digest binding, cryptographic
    /// fixture matching (tenant, `content_digest`, `mechanism`, `support_profile_id`) and
    /// freshness, and uninstall-window invariants at `now_secs`.
    ///
    /// Note that `ReversalFixtureAttestation::fixture_digest` is authenticated inside the signed
    /// witness for auditability, whereas matching against an organization's pre-approved fixture
    /// allowlist is caller-enforced by comparing `attestation().fixture_digest` directly. Failover
    /// or cluster-drain recovery ([`MechanismGuarantee::AvailabilityOnly`]) does not perform binary
    /// reversal and therefore belongs under [`RecoveryClass::Compensation`] or
    /// [`RecoveryClass::Restore`], never [`RecoveryClass::TestedReversal`].
    ///
    /// # Errors
    ///
    /// - Returns [`PatchError::TenantMismatch`] if a verified reversal fixture belongs to a
    ///   different tenant than `expected_tenant`.
    /// - Returns [`PatchError::InvalidRecoveryPlan`] if support profile or instructions are empty,
    ///   if `UninstallWindowed` omits, has expired, or exceeds [`MAX_UNINSTALL_WINDOW_SECS`] on
    ///   `uninstall_window_expires_at_secs` (under any recovery class), if a non-windowed plan sets
    ///   `uninstall_window_expires_at_secs`, if `TestedReversal` lacks a matching fresh
    ///   [`VerifiedReversalFixture`] bound to `expected_content_digest` or declares
    ///   [`MechanismGuarantee::None`] or [`MechanismGuarantee::AvailabilityOnly`], if
    ///   `Compensation`/`Restore` declares `None` or attaches a reversal fixture / fixture age, or
    ///   if `Irreversible` declares a mechanism other than `None` or attaches a reversal fixture.
    pub fn validate(
        &self,
        expected_tenant: &TenantId,
        expected_content_digest: &Sha256Digest,
        now_secs: i64,
    ) -> Result<(), PatchError> {
        if !is_valid_recovery_id(&self.support_profile_id, MAX_SUPPORT_PROFILE_ID_BYTES) {
            return Err(PatchError::InvalidRecoveryPlan {
                reason: "support_profile_id must be a bounded canonical identifier without leading/trailing whitespace or control characters",
            });
        }
        if self.operator_instructions.trim().is_empty()
            || self.operator_instructions.len() > MAX_RECOVERY_OPERATOR_INSTRUCTIONS_BYTES
        {
            return Err(PatchError::InvalidRecoveryPlan {
                reason: "operator_instructions must be non-empty and within MAX_RECOVERY_OPERATOR_INSTRUCTIONS_BYTES",
            });
        }

        if self.mechanism == MechanismGuarantee::UninstallWindowed {
            let Some(expires) = self.uninstall_window_expires_at_secs else {
                return Err(PatchError::InvalidRecoveryPlan {
                    reason: "uninstall-windowed recovery plan must declare uninstall_window_expires_at_secs",
                });
            };
            if now_secs >= expires {
                return Err(PatchError::InvalidRecoveryPlan {
                    reason: "uninstall recovery window has expired",
                });
            }
            if now_secs.abs_diff(expires) > MAX_UNINSTALL_WINDOW_SECS {
                return Err(PatchError::InvalidRecoveryPlan {
                    reason: "uninstall recovery window exceeds maximum permitted horizon",
                });
            }
        } else if self.uninstall_window_expires_at_secs.is_some() {
            return Err(PatchError::InvalidRecoveryPlan {
                reason: "uninstall_window_expires_at_secs is only valid for uninstall-windowed plans",
            });
        }

        match self.class {
            RecoveryClass::TestedReversal => {
                if matches!(
                    self.mechanism,
                    MechanismGuarantee::None | MechanismGuarantee::AvailabilityOnly
                ) {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "tested_reversal requires a concrete reversal mechanism (not none or availability-only)",
                    });
                }
                let max_age_secs = self
                    .max_fixture_age_secs
                    .unwrap_or(MAX_REVERSAL_FIXTURE_AGE_SECS);
                if max_age_secs == 0 || max_age_secs > MAX_REVERSAL_FIXTURE_AGE_SECS {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "max_fixture_age_secs must be within 1..=MAX_REVERSAL_FIXTURE_AGE_SECS",
                    });
                }
                let Some(verified) = self.reversal_fixture.as_ref() else {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "tested_reversal requires a verified reversal fixture witness",
                    });
                };
                let att = verified.attestation();
                if att.tenant_id != *expected_tenant {
                    return Err(PatchError::TenantMismatch);
                }
                if att.content_digest != *expected_content_digest {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "reversal fixture content_digest does not match campaign content",
                    });
                }
                if att.mechanism != self.mechanism {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "reversal fixture mechanism does not match recovery plan",
                    });
                }
                if att.support_profile_id != self.support_profile_id {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "reversal fixture support_profile_id does not match recovery plan",
                    });
                }
                if att.verified_at_secs > now_secs {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "reversal fixture verification timestamp is in the future",
                    });
                }
                if now_secs.abs_diff(att.verified_at_secs) > max_age_secs {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "reversal fixture attestation has exceeded maximum freshness age",
                    });
                }
            }
            RecoveryClass::Compensation | RecoveryClass::Restore => {
                if self.mechanism == MechanismGuarantee::None {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "compensation and restore plans must declare a recovery mechanism",
                    });
                }
                if self.reversal_fixture.is_some() {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "reversal fixture witness is only valid for tested_reversal plans",
                    });
                }
                if self.max_fixture_age_secs.is_some() {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "max_fixture_age_secs is only valid for tested_reversal plans",
                    });
                }
            }
            RecoveryClass::Irreversible => {
                if self.mechanism != MechanismGuarantee::None {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "irreversible plans must declare mechanism none",
                    });
                }
                if self.reversal_fixture.is_some() {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "irreversible plans must not attach a reversal fixture",
                    });
                }
                if self.max_fixture_age_secs.is_some() {
                    return Err(PatchError::InvalidRecoveryPlan {
                        reason: "max_fixture_age_secs is only valid for tested_reversal plans",
                    });
                }
            }
        }

        Ok(())
    }

    /// Return a class-qualified label combining recovery class and mechanism guarantee.
    #[must_use]
    pub fn class_qualified_label(&self) -> String {
        format!("{} ({})", self.class.as_str(), self.mechanism.as_str())
    }

    /// Return the latest inclusive UTC completion timestamp (seconds) permitted by this
    /// validated recovery plan's expiration and fixture-freshness bounds, or `None` when the plan
    /// has no upper temporal bound.
    pub(crate) fn max_valid_completion_secs(&self) -> Option<i64> {
        let mut upper: Option<i64> = None;
        if self.mechanism == MechanismGuarantee::UninstallWindowed
            && let Some(expires) = self.uninstall_window_expires_at_secs
        {
            upper = Some(expires.saturating_sub(1));
        }
        if self.class == RecoveryClass::TestedReversal
            && let Some(verified) = self.reversal_fixture.as_ref()
        {
            let max_age_i64 = i64::try_from(
                self.max_fixture_age_secs
                    .unwrap_or(MAX_REVERSAL_FIXTURE_AGE_SECS),
            )
            .unwrap_or(i64::MAX);
            let bound = verified
                .attestation()
                .verified_at_secs
                .saturating_add(max_age_i64);
            upper = Some(upper.map_or(bound, |prev| prev.min(bound)));
        }
        upper
    }
}

/// Verify that a candidate recovery plan has not silently reclassified the recovery class,
/// weakened its mechanism, altered its reversal fixture witness, or lost a time-bounded
/// uninstall window compared to `previous`.
///
/// Any reclassification, witness substitution, or expired uninstall window requires authoring a
/// brand-new plan rather than mutating an active revision in place.
///
/// # Errors
///
/// Returns [`PatchError::RecoveryReclassificationRequiresNewPlan`] if the recovery class,
/// mechanism, support profile, `max_fixture_age_secs`, `uninstall_window_expires_at_secs`,
/// `operator_instructions`, or verified reversal fixture witness changed, or if a previously valid
/// uninstall window has expired (`now_secs >= expires`).
/// Returns [`PatchError::TenantMismatch`] or [`PatchError::InvalidRecoveryPlan`] if `current` is
/// invalid for `expected_tenant` at `now_secs`.
pub fn ensure_unchanged_recovery(
    expected_tenant: &TenantId,
    expected_content_digest: &Sha256Digest,
    previous: &RecoveryPlan,
    current: &RecoveryPlan,
    now_secs: i64,
) -> Result<(), PatchError> {
    if previous.class != current.class
        || previous.mechanism != current.mechanism
        || previous.support_profile_id != current.support_profile_id
        || previous.max_fixture_age_secs != current.max_fixture_age_secs
        || previous.uninstall_window_expires_at_secs != current.uninstall_window_expires_at_secs
        || previous.operator_instructions != current.operator_instructions
    {
        return Err(PatchError::RecoveryReclassificationRequiresNewPlan);
    }

    if let Some(prev_expires) = previous.uninstall_window_expires_at_secs
        && now_secs >= prev_expires
    {
        return Err(PatchError::RecoveryReclassificationRequiresNewPlan);
    }

    if previous
        .reversal_fixture
        .as_ref()
        .map(VerifiedReversalFixture::attestation)
        != current
            .reversal_fixture
            .as_ref()
            .map(VerifiedReversalFixture::attestation)
    {
        return Err(PatchError::RecoveryReclassificationRequiresNewPlan);
    }

    current.validate(expected_tenant, expected_content_digest, now_secs)
}

#[cfg(test)]
mod tests {
    use munio_crypto::registry::SignatureDomain;

    use super::*;
    use crate::catalog::test_crypto::{
        DeterministicPatchVerifier, sign_envelope, signer_keys, test_crypto_context,
    };

    fn tenant(seed: u8) -> TenantId {
        TenantId::from_bytes([seed; 16])
    }

    fn principal(raw: &str) -> Result<PrincipalId, PatchError> {
        PrincipalId::parse(raw).map_err(|_| PatchError::InvalidField { field: "principal" })
    }

    fn content_digest(seed: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([seed; 32])
    }

    fn make_verified_fixture(
        tenant_id: TenantId,
        fixture_id: &str,
        fixture_digest: Sha256Digest,
        content_digest: Sha256Digest,
        mechanism: MechanismGuarantee,
        support_profile_id: &str,
        verified_at_secs: i64,
    ) -> Result<VerifiedReversalFixture, PatchError> {
        let signer = principal("usr_reversal_qa_01")?;
        let keys = signer_keys("qa-fixture", 0x51);
        let verifier = DeterministicPatchVerifier;
        let crypto = test_crypto_context(&verifier);
        let auth = [AuthorizedSigner {
            tenant_id: &tenant_id,
            principal_id: &signer,
            purpose: SignerPurpose::ReversalFixture,
            trusted_keys: &keys,
        }];
        let att = ReversalFixtureAttestation {
            tenant_id: tenant_id.clone(),
            fixture_id: fixture_id.to_owned(),
            fixture_digest,
            content_digest,
            mechanism,
            support_profile_id: support_profile_id.to_owned(),
            signer_id: signer.clone(),
            verified_at_secs,
        };
        let payload = encode_reversal_fixture_payload(&att)?;
        let env = sign_envelope(SignatureDomain::PatchReversalFixture, payload, &keys)?;
        VerifiedReversalFixture::verify(att, &env, &auth, &crypto)
    }

    fn valid_tested_reversal(window_expires: Option<i64>) -> Result<RecoveryPlan, PatchError> {
        let t = tenant(0x10);
        let mechanism = if window_expires.is_some() {
            MechanismGuarantee::UninstallWindowed
        } else {
            MechanismGuarantee::AtomicImage
        };
        let fixture = make_verified_fixture(
            t,
            "rev-fix-001",
            Sha256Digest::from_bytes([0x42; 32]),
            content_digest(0x77),
            mechanism,
            "linux-systemd-x86_64",
            500,
        )?;
        Ok(RecoveryPlan {
            class: RecoveryClass::TestedReversal,
            mechanism,
            support_profile_id: String::from("linux-systemd-x86_64"),
            reversal_fixture: Some(fixture),
            max_fixture_age_secs: None,
            uninstall_window_expires_at_secs: window_expires,
            operator_instructions: String::from("Switch back to previous atomic deployment."),
        })
    }

    #[test]
    fn enum_wire_roundtrip() {
        for (class, wire) in [
            (RecoveryClass::TestedReversal, "tested_reversal"),
            (RecoveryClass::Compensation, "compensation"),
            (RecoveryClass::Restore, "restore"),
            (RecoveryClass::Irreversible, "irreversible"),
        ] {
            assert_eq!(class.as_str(), wire);
            assert_eq!(format!("{class}"), wire);
            assert_eq!(RecoveryClass::parse(wire), Some(class));
        }
        assert_eq!(RecoveryClass::parse("rollback"), None);

        for (mech, wire) in [
            (MechanismGuarantee::AtomicImage, "atomic-image"),
            (MechanismGuarantee::PackageBestEffort, "package-best-effort"),
            (MechanismGuarantee::UninstallWindowed, "uninstall-windowed"),
            (MechanismGuarantee::AvailabilityOnly, "availability-only"),
            (MechanismGuarantee::None, "none"),
        ] {
            assert_eq!(mech.as_str(), wire);
            assert_eq!(format!("{mech}"), wire);
            assert_eq!(MechanismGuarantee::parse(wire), Some(mech));
        }
        assert_eq!(MechanismGuarantee::parse("best-effort"), None);
    }

    #[test]
    fn verified_reversal_fixture_rejects_invalid_fields_and_forged_signatures()
    -> Result<(), PatchError> {
        let t = tenant(0x10);
        let other_t = tenant(0x20);
        let signer = principal("usr_reversal_qa_01")?;
        let other = principal("usr_rogue_01")?;
        let keys = signer_keys("qa-fixture", 0x51);
        let verifier = DeterministicPatchVerifier;
        let crypto = test_crypto_context(&verifier);
        let auth = [AuthorizedSigner {
            tenant_id: &t,
            principal_id: &signer,
            purpose: SignerPurpose::ReversalFixture,
            trusted_keys: &keys,
        }];

        let base = ReversalFixtureAttestation {
            tenant_id: t.clone(),
            fixture_id: String::from("rev-fix-001"),
            fixture_digest: Sha256Digest::from_bytes([0x42; 32]),
            content_digest: content_digest(0x77),
            mechanism: MechanismGuarantee::AtomicImage,
            support_profile_id: String::from("linux-systemd-x86_64"),
            signer_id: signer.clone(),
            verified_at_secs: 500,
        };
        let payload = encode_reversal_fixture_payload(&base)?;
        let env = sign_envelope(
            SignatureDomain::PatchReversalFixture,
            payload.clone(),
            &keys,
        )?;

        let verified = VerifiedReversalFixture::verify(base.clone(), &env, &auth, &crypto)?;
        assert_eq!(verified.attestation(), &base);
        assert_eq!(
            verified.policy_decision().suite,
            munio_crypto::registry::SuiteId::Mns3Ed25519MlDsa65Slh192s
        );

        // Cross-domain envelopes (including generic Evidence and PatchPauseReceipt) must be
        // rejected even when signed by the same authorized reversal-fixture key over identical bytes.
        for wrong_domain in [
            SignatureDomain::Evidence,
            SignatureDomain::PatchPauseReceipt,
            SignatureDomain::PatchCatalogSnapshot,
        ] {
            let wrong_domain_env = sign_envelope(wrong_domain, payload.clone(), &keys)?;
            assert!(matches!(
                VerifiedReversalFixture::verify(base.clone(), &wrong_domain_env, &auth, &crypto),
                Err(PatchError::CryptoPolicy(_))
            ));
        }

        // Same principal authorized only for another tenant is rejected.
        let other_tenant_auth = [AuthorizedSigner {
            tenant_id: &other_t,
            principal_id: &signer,
            purpose: SignerPurpose::ReversalFixture,
            trusted_keys: &keys,
        }];
        assert_eq!(
            VerifiedReversalFixture::verify(base.clone(), &env, &other_tenant_auth, &crypto),
            Err(PatchError::UnauthorizedSigner)
        );

        // Same principal authorized only for a different signer purpose is rejected.
        let wrong_purpose_auth = [AuthorizedSigner {
            tenant_id: &t,
            principal_id: &signer,
            purpose: SignerPurpose::CatalogSnapshot,
            trusted_keys: &keys,
        }];
        assert_eq!(
            VerifiedReversalFixture::verify(base.clone(), &env, &wrong_purpose_auth, &crypto),
            Err(PatchError::UnauthorizedSigner)
        );

        // Empty fixture_id, empty support_profile_id, and MechanismGuarantee::None fail closed.
        let mut blank_id = base.clone();
        blank_id.fixture_id = String::from("  ");
        assert!(matches!(
            VerifiedReversalFixture::verify(blank_id, &env, &auth, &crypto),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let mut blank_prof = base.clone();
        blank_prof.support_profile_id = String::new();
        assert!(matches!(
            VerifiedReversalFixture::verify(blank_prof, &env, &auth, &crypto),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let mut none_mech = base.clone();
        none_mech.mechanism = MechanismGuarantee::None;
        assert!(matches!(
            VerifiedReversalFixture::verify(none_mech, &env, &auth, &crypto),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        // Unauthorized signer rejected.
        let mut rogue = base.clone();
        rogue.signer_id = other;
        assert_eq!(
            VerifiedReversalFixture::verify(rogue, &env, &auth, &crypto),
            Err(PatchError::UnauthorizedSigner)
        );

        // Tampered digest after signing rejected.
        let mut tampered = base.clone();
        tampered.fixture_digest = Sha256Digest::from_bytes([0x99; 32]);
        assert_eq!(
            VerifiedReversalFixture::verify(tampered, &env, &auth, &crypto),
            Err(PatchError::UnverifiedCatalogSignature)
        );

        // Wrong signature domain rejected.
        let wrong_domain_env = sign_envelope(SignatureDomain::ContentManifest, payload, &keys)?;
        assert!(matches!(
            VerifiedReversalFixture::verify(base, &wrong_domain_env, &auth, &crypto),
            Err(PatchError::CryptoPolicy(_))
        ));
        Ok(())
    }

    #[test]
    fn recovery_plan_validation_enforces_all_four_classes_and_window_bounds()
    -> Result<(), PatchError> {
        let t = tenant(0x10);
        let other_t = tenant(0x20);
        let cd = content_digest(0x77);
        let other_cd = content_digest(0x88);
        let atomic = valid_tested_reversal(None)?;
        assert_eq!(atomic.validate(&t, &cd, 1_000), Ok(()));
        assert_eq!(
            atomic.class_qualified_label(),
            "tested_reversal (atomic-image)"
        );

        // Cross-tenant fixture rejected.
        assert_eq!(
            atomic.validate(&other_t, &cd, 1_000),
            Err(PatchError::TenantMismatch)
        );

        // Mismatched content digest rejected (prevents replaying fixture from another payload).
        assert!(matches!(
            atomic.validate(&t, &other_cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        // Stale reversal fixture age rejected (default 90d cap and tighter plan-level cap).
        let max_age_i64 = i64::try_from(MAX_REVERSAL_FIXTURE_AGE_SECS).unwrap_or(i64::MAX);
        assert_eq!(atomic.validate(&t, &cd, 500 + max_age_i64), Ok(()));
        assert!(matches!(
            atomic.validate(&t, &cd, 500 + max_age_i64 + 1),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));
        let mut tight_age = atomic.clone();
        tight_age.max_fixture_age_secs = Some(600);
        assert_eq!(tight_age.validate(&t, &cd, 1_100), Ok(()));
        assert!(matches!(
            tight_age.validate(&t, &cd, 1_101),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));
        tight_age.max_fixture_age_secs = Some(0);
        assert!(matches!(
            tight_age.validate(&t, &cd, 600),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));
        tight_age.max_fixture_age_secs = Some(MAX_REVERSAL_FIXTURE_AGE_SECS + 1);
        assert!(matches!(
            tight_age.validate(&t, &cd, 600),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        // Future fixture verification timestamp rejected (now_secs < verified_at_secs == 500).
        assert_eq!(atomic.validate(&t, &cd, 500), Ok(()));
        assert!(matches!(
            atomic.validate(&t, &cd, 499),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        // UninstallWindowed uses exclusive expiration: valid at expires - 1, expired at expires.
        let windowed = valid_tested_reversal(Some(2_000))?;
        assert_eq!(windowed.validate(&t, &cd, 1_999), Ok(()));
        assert!(matches!(
            windowed.validate(&t, &cd, 2_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));
        assert!(matches!(
            windowed.validate(&t, &cd, 2_001),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        // Non-windowed plan setting uninstall_window_expires_at_secs fails closed.
        let mut stray_window = atomic.clone();
        stray_window.uninstall_window_expires_at_secs = Some(9_000);
        assert!(matches!(
            stray_window.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        // Missing profile or instructions.
        let mut no_prof = atomic.clone();
        no_prof.support_profile_id = String::from("   ");
        assert!(matches!(
            no_prof.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let mut no_instr = atomic.clone();
        no_instr.operator_instructions = String::new();
        assert!(matches!(
            no_instr.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        // TestedReversal rejections: mechanism none, missing fixture, mismatched mech/profile, missing window expiry.
        let mut bad_mech = atomic.clone();
        bad_mech.mechanism = MechanismGuarantee::None;
        assert!(matches!(
            bad_mech.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let mut no_proof = atomic.clone();
        no_proof.reversal_fixture = None;
        assert!(matches!(
            no_proof.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let mut mismatch_mech = atomic.clone();
        mismatch_mech.mechanism = MechanismGuarantee::PackageBestEffort;
        assert!(matches!(
            mismatch_mech.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let mut mismatch_prof = atomic.clone();
        mismatch_prof.support_profile_id = String::from("windows-x64");
        assert!(matches!(
            mismatch_prof.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let mut windowed_no_exp = valid_tested_reversal(Some(2_000))?;
        windowed_no_exp.uninstall_window_expires_at_secs = None;
        assert!(matches!(
            windowed_no_exp.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        // Compensation and Restore with UninstallWindowed MUST enforce missing and expired windows.
        for class in [RecoveryClass::Compensation, RecoveryClass::Restore] {
            let mut windowed_plan = RecoveryPlan {
                class,
                mechanism: MechanismGuarantee::UninstallWindowed,
                support_profile_id: String::from("windows-x64"),
                reversal_fixture: None,
                max_fixture_age_secs: None,
                uninstall_window_expires_at_secs: Some(2_000),
                operator_instructions: String::from("Uninstall within OS rollback window."),
            };
            assert_eq!(windowed_plan.validate(&t, &cd, 1_999), Ok(()));
            assert!(matches!(
                windowed_plan.validate(&t, &cd, 2_000),
                Err(PatchError::InvalidRecoveryPlan { .. })
            ));
            windowed_plan.uninstall_window_expires_at_secs = None;
            assert!(matches!(
                windowed_plan.validate(&t, &cd, 1_000),
                Err(PatchError::InvalidRecoveryPlan { .. })
            ));
        }

        // Compensation / Restore / Irreversible standard rules + stray fixture / age rejection.
        let comp = RecoveryPlan {
            class: RecoveryClass::Compensation,
            mechanism: MechanismGuarantee::PackageBestEffort,
            support_profile_id: String::from("windows-x64"),
            reversal_fixture: None,
            max_fixture_age_secs: None,
            uninstall_window_expires_at_secs: None,
            operator_instructions: String::from("Apply follow-up hotfix package."),
        };
        assert_eq!(comp.validate(&t, &cd, 1_000), Ok(()));

        let mut comp_none = comp.clone();
        comp_none.mechanism = MechanismGuarantee::None;
        assert!(matches!(
            comp_none.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let mut comp_with_fix = comp.clone();
        comp_with_fix.reversal_fixture = atomic.reversal_fixture.clone();
        assert!(matches!(
            comp_with_fix.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let mut comp_with_age = comp.clone();
        comp_with_age.max_fixture_age_secs = Some(300);
        assert!(matches!(
            comp_with_age.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let restore = RecoveryPlan {
            class: RecoveryClass::Restore,
            mechanism: MechanismGuarantee::AvailabilityOnly,
            support_profile_id: String::from("windows-x64"),
            reversal_fixture: None,
            max_fixture_age_secs: None,
            uninstall_window_expires_at_secs: None,
            operator_instructions: String::from("Fail over and restore VM snapshot."),
        };
        assert_eq!(restore.validate(&t, &cd, 1_000), Ok(()));

        let irrev = RecoveryPlan {
            class: RecoveryClass::Irreversible,
            mechanism: MechanismGuarantee::None,
            support_profile_id: String::from("linux-firmware-x86_64"),
            reversal_fixture: None,
            max_fixture_age_secs: None,
            uninstall_window_expires_at_secs: None,
            operator_instructions: String::from(
                "Firmware update cannot be downgraded; replace board on fault.",
            ),
        };
        assert_eq!(irrev.validate(&t, &cd, 1_000), Ok(()));

        let mut irrev_bad = irrev.clone();
        irrev_bad.mechanism = MechanismGuarantee::AtomicImage;
        assert!(matches!(
            irrev_bad.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let mut irrev_age = irrev.clone();
        irrev_age.max_fixture_age_secs = Some(300);
        assert!(matches!(
            irrev_age.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let mut irrev_fix = irrev;
        irrev_fix.reversal_fixture = atomic.reversal_fixture;
        assert!(matches!(
            irrev_fix.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));
        Ok(())
    }

    #[test]
    fn ensure_unchanged_recovery_rejects_reclassification_and_expired_window()
    -> Result<(), PatchError> {
        let t = tenant(0x10);
        let cd = content_digest(0x77);
        let prev = valid_tested_reversal(Some(5_000))?;
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &prev, &prev, 4_999),
            Ok(())
        );

        // Expired reversal window requires a new plan at exact expiry and beyond.
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &prev, &prev, 5_000),
            Err(PatchError::RecoveryReclassificationRequiresNewPlan)
        );
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &prev, &prev, 5_001),
            Err(PatchError::RecoveryReclassificationRequiresNewPlan)
        );

        // Compensation & Restore UninstallWindowed also reject expiration across start/completion.
        for class in [RecoveryClass::Compensation, RecoveryClass::Restore] {
            let windowed = RecoveryPlan {
                class,
                mechanism: MechanismGuarantee::UninstallWindowed,
                support_profile_id: String::from("windows-x64"),
                reversal_fixture: None,
                max_fixture_age_secs: None,
                uninstall_window_expires_at_secs: Some(5_000),
                operator_instructions: String::from("Rollback before uninstall window expires."),
            };
            assert_eq!(
                ensure_unchanged_recovery(&t, &cd, &windowed, &windowed, 4_999),
                Ok(())
            );
            assert_eq!(
                ensure_unchanged_recovery(&t, &cd, &windowed, &windowed, 5_000),
                Err(PatchError::RecoveryReclassificationRequiresNewPlan)
            );
        }

        // Silent reclassification to Compensation is refused.
        let mut reclassified = prev.clone();
        reclassified.class = RecoveryClass::Compensation;
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &prev, &reclassified, 4_000),
            Err(PatchError::RecoveryReclassificationRequiresNewPlan)
        );

        // Mechanism change is refused.
        let mut mech_changed = prev.clone();
        mech_changed.mechanism = MechanismGuarantee::PackageBestEffort;
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &prev, &mech_changed, 4_000),
            Err(PatchError::RecoveryReclassificationRequiresNewPlan)
        );

        // Support profile change is refused.
        let mut prof_changed = prev.clone();
        prof_changed.support_profile_id = String::from("macos-arm64");
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &prev, &prof_changed, 4_000),
            Err(PatchError::RecoveryReclassificationRequiresNewPlan)
        );

        // Altering max_fixture_age_secs in place is refused.
        let mut age_changed = prev.clone();
        age_changed.max_fixture_age_secs = Some(600);
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &prev, &age_changed, 4_000),
            Err(PatchError::RecoveryReclassificationRequiresNewPlan)
        );

        // Substituting fixture witness or extending uninstall_window_expires_at_secs in place is refused.
        let alt_fixture = make_verified_fixture(
            t.clone(),
            "rev-fix-002",
            Sha256Digest::from_bytes([0x99; 32]),
            cd,
            MechanismGuarantee::UninstallWindowed,
            "linux-systemd-x86_64",
            500,
        )?;
        let mut fixture_changed = prev.clone();
        fixture_changed.reversal_fixture = Some(alt_fixture);
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &prev, &fixture_changed, 4_000),
            Err(PatchError::RecoveryReclassificationRequiresNewPlan)
        );

        let mut window_extended = prev.clone();
        window_extended.uninstall_window_expires_at_secs = Some(9_000);
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &prev, &window_extended, 4_000),
            Err(PatchError::RecoveryReclassificationRequiresNewPlan)
        );

        // Altering operator_instructions in place is also refused.
        let mut instr_changed = prev.clone();
        instr_changed.operator_instructions =
            String::from("Run unapproved ad-hoc rollback command.");
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &prev, &instr_changed, 4_000),
            Err(PatchError::RecoveryReclassificationRequiresNewPlan)
        );

        // Removing or attaching a reversal fixture in place is also refused.
        let mut proof_removed = prev.clone();
        proof_removed.reversal_fixture = None;
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &prev, &proof_removed, 4_000),
            Err(PatchError::RecoveryReclassificationRequiresNewPlan)
        );

        let comp_without_proof = RecoveryPlan {
            class: RecoveryClass::Compensation,
            mechanism: MechanismGuarantee::PackageBestEffort,
            support_profile_id: String::from("windows-x64"),
            reversal_fixture: None,
            max_fixture_age_secs: None,
            uninstall_window_expires_at_secs: None,
            operator_instructions: String::from("Apply follow-up hotfix package."),
        };
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &comp_without_proof, &comp_without_proof, 4_000),
            Ok(())
        );
        let mut comp_with_proof = comp_without_proof.clone();
        comp_with_proof.reversal_fixture = prev.reversal_fixture;
        assert_eq!(MAX_REVERSAL_FIXTURE_AGE_SECS, 7_776_000);
        assert_eq!(MAX_UNINSTALL_WINDOW_SECS, 7_776_000);
        assert_eq!(
            ensure_unchanged_recovery(&t, &cd, &comp_without_proof, &comp_with_proof, 4_000),
            Err(PatchError::RecoveryReclassificationRequiresNewPlan)
        );
        Ok(())
    }

    #[test]
    fn uninstall_window_horizon_and_availability_only_reversal_rejected() -> Result<(), PatchError>
    {
        let t = tenant(0x10);
        let cd = content_digest(0x77);
        let max_horizon = i64::try_from(MAX_UNINSTALL_WINDOW_SECS)
            .map_err(|_| PatchError::InvalidField { field: "horizon" })?;
        let now = 10_000i64;

        // Exact MAX_UNINSTALL_WINDOW_SECS horizon is accepted for TestedReversal and Compensation.
        let tested_exact = valid_tested_reversal(Some(now + max_horizon))?;
        assert_eq!(tested_exact.validate(&t, &cd, now), Ok(()));

        let tested_over = valid_tested_reversal(Some(now + max_horizon + 1))?;
        assert!(matches!(
            tested_over.validate(&t, &cd, now),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let tested_i64_max = valid_tested_reversal(Some(i64::MAX))?;
        assert!(matches!(
            tested_i64_max.validate(&t, &cd, now),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let comp_window_exact = RecoveryPlan {
            class: RecoveryClass::Compensation,
            mechanism: MechanismGuarantee::UninstallWindowed,
            support_profile_id: String::from("windows-x64"),
            reversal_fixture: None,
            max_fixture_age_secs: None,
            uninstall_window_expires_at_secs: Some(-1_000 + max_horizon),
            operator_instructions: String::from("Uninstall within bounded horizon."),
        };
        assert_eq!(comp_window_exact.validate(&t, &cd, -1_000), Ok(()));
        let mut comp_window_over = comp_window_exact.clone();
        comp_window_over.uninstall_window_expires_at_secs = Some(-1_000 + max_horizon + 1);
        assert!(matches!(
            comp_window_over.validate(&t, &cd, -1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));
        let mut comp_window_extreme = comp_window_exact;
        comp_window_extreme.uninstall_window_expires_at_secs = Some(i64::MAX);
        assert!(matches!(
            comp_window_extreme.validate(&t, &cd, i64::MIN),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        // TestedReversal + AvailabilityOnly is rejected both at fixture verification and at
        // RecoveryPlan::validate, while Compensation/Restore + AvailabilityOnly remain valid.
        let avail_fixture_res = make_verified_fixture(
            t.clone(),
            "rev-avail-001",
            Sha256Digest::from_bytes([0x66; 32]),
            cd,
            MechanismGuarantee::AvailabilityOnly,
            "linux-systemd-x86_64",
            500,
        );
        assert!(matches!(
            avail_fixture_res,
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let tested_avail_plan = RecoveryPlan {
            class: RecoveryClass::TestedReversal,
            mechanism: MechanismGuarantee::AvailabilityOnly,
            support_profile_id: String::from("linux-systemd-x86_64"),
            reversal_fixture: None,
            max_fixture_age_secs: None,
            uninstall_window_expires_at_secs: None,
            operator_instructions: String::from("Drain node only."),
        };
        assert!(matches!(
            tested_avail_plan.validate(&t, &cd, now),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        let comp_avail_plan = RecoveryPlan {
            class: RecoveryClass::Compensation,
            mechanism: MechanismGuarantee::AvailabilityOnly,
            support_profile_id: String::from("linux-systemd-x86_64"),
            reversal_fixture: None,
            max_fixture_age_secs: None,
            uninstall_window_expires_at_secs: None,
            operator_instructions: String::from("Fail over traffic and deploy hotfix."),
        };
        assert_eq!(comp_avail_plan.validate(&t, &cd, now), Ok(()));
        Ok(())
    }

    #[test]
    fn recovery_text_and_identifier_bounds_and_canonical_whitespace_enforced()
    -> Result<(), PatchError> {
        let t = tenant(0x10);
        let cd = content_digest(0x77);
        let fd = Sha256Digest::from_bytes([0x55; 32]);
        let signer = PrincipalId::parse("svc:qa-reversal-runner")
            .map_err(|_| PatchError::InvalidField { field: "signer" })?;
        let keys = signer_keys("qa-reversal-runner", 0x99);
        let verifier = DeterministicPatchVerifier;
        let crypto = test_crypto_context(&verifier);
        let auth = [AuthorizedSigner {
            tenant_id: &t,
            principal_id: &signer,
            purpose: SignerPurpose::ReversalFixture,
            trusted_keys: &keys,
        }];
        let dummy_env = sign_envelope(SignatureDomain::PatchReversalFixture, Vec::new(), &keys)?;

        let exact_fixture_id = "f".repeat(MAX_REVERSAL_FIXTURE_ID_BYTES);
        let exact_profile_id = "p".repeat(MAX_SUPPORT_PROFILE_ID_BYTES);
        let exact_instr = "x".repeat(MAX_RECOVERY_OPERATOR_INSTRUCTIONS_BYTES);

        let verified_exact = make_verified_fixture(
            t.clone(),
            &exact_fixture_id,
            fd,
            cd,
            MechanismGuarantee::AtomicImage,
            &exact_profile_id,
            500,
        )?;
        let exact_plan = RecoveryPlan {
            class: RecoveryClass::TestedReversal,
            mechanism: MechanismGuarantee::AtomicImage,
            support_profile_id: exact_profile_id.clone(),
            reversal_fixture: Some(verified_exact),
            max_fixture_age_secs: None,
            uninstall_window_expires_at_secs: None,
            operator_instructions: exact_instr,
        };
        assert_eq!(exact_plan.validate(&t, &cd, 1_000), Ok(()));

        // N+1 operator_instructions rejected.
        let mut over_instr = exact_plan.clone();
        over_instr.operator_instructions = "x".repeat(MAX_RECOVERY_OPERATOR_INSTRUCTIONS_BYTES + 1);
        assert!(matches!(
            over_instr.validate(&t, &cd, 1_000),
            Err(PatchError::InvalidRecoveryPlan { .. })
        ));

        // N+1, leading/trailing whitespace, and control characters on support_profile_id rejected
        // on RecoveryPlan::validate.
        for bad_profile in [
            "p".repeat(MAX_SUPPORT_PROFILE_ID_BYTES + 1),
            String::from(" linux-ostree"),
            String::from("linux-ostree "),
            String::from("linux\nostree"),
        ] {
            let plan = RecoveryPlan {
                class: RecoveryClass::Compensation,
                mechanism: MechanismGuarantee::PackageBestEffort,
                support_profile_id: bad_profile,
                reversal_fixture: None,
                max_fixture_age_secs: None,
                uninstall_window_expires_at_secs: None,
                operator_instructions: String::from("Apply compensating fix."),
            };
            assert!(matches!(
                plan.validate(&t, &cd, 1_000),
                Err(PatchError::InvalidRecoveryPlan { .. })
            ));
        }

        // N+1, leading/trailing whitespace, and control characters on fixture_id and
        // support_profile_id rejected BEFORE copying/encoding in BOTH encode_reversal_fixture_payload
        // and VerifiedReversalFixture::verify.
        let zero_width_id = String::from_utf8(vec![b'r', b'e', b'v', 0xE2, 0x80, 0x8B, b'1'])
            .map_err(|_| PatchError::InvalidField {
                field: "fixture_id",
            })?;
        for bad_fixture_id in [
            "f".repeat(MAX_REVERSAL_FIXTURE_ID_BYTES + 1),
            String::from(" rev-001"),
            String::from("rev-001 "),
            String::from("rev 001"),
            String::from("rev\t001"),
            zero_width_id.clone(),
        ] {
            let att = ReversalFixtureAttestation {
                tenant_id: t.clone(),
                fixture_id: bad_fixture_id,
                fixture_digest: fd,
                content_digest: cd,
                mechanism: MechanismGuarantee::AtomicImage,
                support_profile_id: String::from("linux-ostree"),
                signer_id: signer.clone(),
                verified_at_secs: 500,
            };
            assert!(matches!(
                encode_reversal_fixture_payload(&att),
                Err(PatchError::InvalidRecoveryPlan { .. })
            ));
            assert!(matches!(
                VerifiedReversalFixture::verify(att, &dummy_env, &auth, &crypto),
                Err(PatchError::InvalidRecoveryPlan { .. })
            ));
        }

        for bad_profile in [
            "p".repeat(MAX_SUPPORT_PROFILE_ID_BYTES + 1),
            String::from(" linux-ostree"),
            String::from("linux-ostree "),
            String::from("linux ostree"),
            String::from("linux\rostre"),
            zero_width_id,
        ] {
            let att = ReversalFixtureAttestation {
                tenant_id: t.clone(),
                fixture_id: String::from("rev-001"),
                fixture_digest: fd,
                content_digest: cd,
                mechanism: MechanismGuarantee::AtomicImage,
                support_profile_id: bad_profile,
                signer_id: signer.clone(),
                verified_at_secs: 500,
            };
            assert!(matches!(
                encode_reversal_fixture_payload(&att),
                Err(PatchError::InvalidRecoveryPlan { .. })
            ));
            assert!(matches!(
                VerifiedReversalFixture::verify(att, &dummy_env, &auth, &crypto),
                Err(PatchError::InvalidRecoveryPlan { .. })
            ));
        }

        Ok(())
    }
}

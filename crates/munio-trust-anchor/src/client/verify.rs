//! Anchor cryptographic policy, epoch key sets, and signature/replay verifier.

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{
    AnchorAckRecord, AnchoredFloorSnapshot, AnchoredReplayOrigin, AssertedAnchorCheckpoint,
    AssertedReconcileAnchorRead, AssertedRestoreAnchorRead, FloorCheckpoint,
};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, SignatureDomain, SignatureSuite,
    VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, TrustedComponentKey, verify_cosignature_envelope_with_policy,
};
use munio_kernel::trust::{
    AnchorRead, AnchoredCheckpoint, AssertedReplayChain, FloorReceiptObservation, FloorVector,
    ReconcileOutcome, RestoreAnchorRead, RestoreDecision, RestoredFloorObservation, reconcile,
    restore_admission,
};

#[cfg(doc)]
use super::coordinator::{AnchorFirstCoordinator, LocalFloorIntentStore};
use super::coordinator::{AnchoredHeadBounds, LiveRestoreQuery, RestoreAdmissionInput};
#[cfg(doc)]
use super::nonce::AnchorChallengeIssuer;
#[cfg(doc)]
use super::transport_client::VerifiedFreshnessAnchorClient;
use super::transport_client::{AnchorPinScope, SigningEpochFloorScope, SigningEpochFloorStore};
use super::{AnchorTransport, AnchorTransportError};
use super::{DEFAULT_MAX_CLIENT_REPLAY_ENTRIES, MAX_REPLAY_ENTRIES_CEILING, RestoreReplayEvidence};
use crate::codec::{
    decode_ack_subject, decode_checkpoint_subject, decode_fresh_head_subject,
    decode_rollover_subject,
};
use crate::error::TrustAnchorError;
#[cfg(doc)]
use crate::model::AnchoredFloorRecord;
use crate::model::{
    AnchorHeadPayload, AnchorId, AnchorNonce, GENESIS_PREV_DIGEST, IssuedAnchorChallenge,
    SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead, SignedRolloverMarker,
};

/// Expected checkpoint trust-root and signing-role coordinate enforced during anchor verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointTrustBinding {
    /// Expected non-zero trust-root identifier carried by anchored checkpoints, acknowledgements,
    /// anchored fresh heads, and rollover markers.
    pub trust_root_id: u64,
    /// Expected non-zero signing-role identifier carried by anchored checkpoints,
    /// acknowledgements, anchored fresh heads, and rollover markers.
    pub role_id: u64,
}

/// Policy governing checkpoint `(trust_root_id, role_id)` validation across acknowledgements,
/// anchored fresh heads, rollover markers, and replay chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointTrustPolicy {
    /// Require every verified record, acknowledgement, anchored fresh head, and rollover marker to
    /// match the exact pinned non-zero `(trust_root_id, role_id)` coordinate.
    Pinned(CheckpointTrustBinding),
    /// Allow any non-zero `(trust_root_id, role_id)` coordinate while still enforcing that every
    /// entry across a tenant log or replay chain shares one constant `(trust_root_id, role_id)`
    /// coordinate.
    ///
    /// Intended for multi-tenant authority-internal tail verification and cross-tenant offline
    /// inspection; client verifiers bound to a known tenant trust root SHOULD prefer
    /// [`Self::Pinned`].
    ConsistentChainOnly,
}

/// Policy governing admissible `key_set_epoch` values carried by anchored checkpoints, anchored
/// fresh heads, and rollover markers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySetEpochPolicy {
    /// Require `key_set_epoch` to equal the exact expected epoch.
    Exact(u64),
    /// Require `key_set_epoch` to fall within the inclusive `[min_epoch, max_epoch]` range.
    ///
    /// Inverted ranges (`min_epoch > max_epoch`) fail closed.
    Range {
        /// Minimum admissible key-set epoch (inclusive).
        min_epoch: u64,
        /// Maximum admissible key-set epoch (inclusive).
        max_epoch: u64,
    },
}

/// Explicit cryptographic policy inputs evaluated fail-closed before every anchor
/// co-signature verification.
#[derive(Debug, Clone, Copy)]
pub struct AnchorCryptoPolicy<'a> {
    /// Active cryptographic profile (`hybrid-defense-in-depth` or `cnsa-2.0`).
    pub profile: CryptoProfile,
    /// Expected composite signature suite admitted by `profile`.
    pub suite: SignatureSuite,
    /// Active cryptographic profile-selection epoch (`0` for genesis) evaluated when verifying
    /// anchor co-signature envelopes.
    ///
    /// This cryptographic policy epoch is independent of the tenant trust-floor
    /// [`FloorVector::profile_epoch`] counter carried inside [`AnchoredFloorRecord`]: a tenant
    /// floor vector may advance its profile floor without changing the anchor envelope's
    /// cryptographic policy epoch, and vice versa.
    pub profile_epoch: u64,
    /// Verified profile selection witness (required whenever `profile_epoch > 0`).
    pub selection: Option<&'a VerifiedProfileSelection>,
    /// Verified reduced-suite exception witness (required for reduced suites such as `mns2`).
    pub exception: Option<&'a VerifiedProfileException>,
    /// Expected governance trust root binding for non-genesis selections or exceptions.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Optional caller-observed assurance label checked against the evaluated policy decision.
    pub observed_assurance_label: Option<AssuranceLabel>,
    /// Governance / trust-root public keys that MUST NOT overlap with trusted anchor keys.
    ///
    /// Verification fails closed when this slice is empty unless bootstrap mode is explicitly
    /// enabled via `with_bootstrap_empty_governance_keys` (gated behind the non-default
    /// `bootstrap-empty-governance` feature or unit tests).
    pub governance_keys: &'a [TrustedComponentKey],
    /// Explicit checkpoint `(trust_root_id, role_id)` binding policy evaluated fail-closed on
    /// acknowledgements, anchored fresh heads, checkpoint entries, rollover markers, and replay
    /// chains.
    ///
    /// Verification fails closed when `None`.
    pub checkpoint_trust_policy: Option<CheckpointTrustPolicy>,
    /// Explicit checkpoint `key_set_epoch` policy evaluated fail-closed on anchored fresh heads,
    /// checkpoint entries, rollover markers, and replay chains.
    ///
    /// Verification fails closed when `None`.
    pub key_set_epoch_policy: Option<KeySetEpochPolicy>,
    /// Optional independent minimum `signing_key_set_epoch` floor enforced on fresh signed
    /// artifacts (acknowledgements, `Empty` and `Anchored` fresh heads, and compaction rollover
    /// markers) independently of historical checkpoint verification under
    /// [`Self::key_set_epoch_policy`].
    ///
    /// Retaining older per-epoch key bindings and a wider [`Self::key_set_epoch_policy`] range
    /// lets callers replay and verify historical checkpoints signed under retired epochs while
    /// raising `min_signing_key_set_epoch` immediately retires those older epochs for fresh
    /// signatures.
    ///
    /// # Provisioning and Protection
    ///
    /// Production callers MUST provision `min_signing_key_set_epoch` from an independently
    /// trusted, integrity-protected configuration source or signed key-rotation manifest outside
    /// the rollbackable local management store. Per-tenant signing-epoch ratcheting persisted via
    /// [`LocalFloorIntentStore`] supplements this floor across ordinary restarts, but cannot by
    /// itself survive a rollback of the same local store.
    ///
    /// When `None`, fresh-artifact `signing_key_set_epoch` admission uses the lower bound of
    /// [`Self::key_set_epoch_policy`]. When `Some(min_signing_epoch)`, the floor MUST be admitted
    /// by [`Self::key_set_epoch_policy`] or [`Self::validate_binding_configuration`] fails closed.
    pub min_signing_key_set_epoch: Option<u64>,
    /// Optional expected anchor directory identity pinned across signed acknowledgements, fresh
    /// heads, and rollover markers.
    ///
    /// When `Some(expected)`, verification fails closed with
    /// [`TrustAnchorError::CoordinateMismatch`] if a signed acknowledgement, fresh head, or
    /// rollover marker carries a different [`AnchorId`].
    pub expected_anchor_id: Option<AnchorId>,
    allow_empty_governance_keys: bool,
}

impl<'a> AnchorCryptoPolicy<'a> {
    /// Construct a genesis (epoch 0, no exception) policy bound to `profile` and `suite`.
    ///
    /// Reduced suites such as `mns2` still fail closed unless a verified
    /// [`VerifiedProfileException`] and matching trust root binding are supplied. Callers must
    /// populate [`Self::governance_keys`] (or explicitly invoke
    /// `with_bootstrap_empty_governance_keys` when compiled with the non-default
    /// `bootstrap-empty-governance` feature), [`Self::checkpoint_trust_policy`], and
    /// [`Self::key_set_epoch_policy`] before verification succeeds.
    #[must_use]
    pub const fn genesis(profile: CryptoProfile, suite: SignatureSuite) -> Self {
        Self {
            profile,
            suite,
            profile_epoch: 0,
            selection: None,
            exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
            governance_keys: &[],
            checkpoint_trust_policy: None,
            key_set_epoch_policy: None,
            min_signing_key_set_epoch: None,
            expected_anchor_id: None,
            allow_empty_governance_keys: false,
        }
    }

    /// Construct a genesis policy for the default full-diversity suite
    /// (`mns3-ed25519-mldsa65-slh192s-01`) under `hybrid-defense-in-depth`.
    #[must_use]
    pub const fn default_hybrid_genesis() -> Self {
        Self::genesis(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        )
    }

    /// Override the active cryptographic profile-selection epoch evaluated when verifying anchor
    /// co-signature envelopes.
    #[must_use]
    pub const fn with_profile_epoch(mut self, profile_epoch: u64) -> Self {
        self.profile_epoch = profile_epoch;
        self
    }

    /// Bind non-overlapping governance / trust-root public keys to this policy.
    #[must_use]
    pub const fn with_governance_keys(
        mut self,
        governance_keys: &'a [TrustedComponentKey],
    ) -> Self {
        self.governance_keys = governance_keys;
        self
    }

    /// Pin verification to an exact non-zero `(trust_root_id, role_id)` checkpoint trust
    /// coordinate.
    #[must_use]
    pub const fn with_checkpoint_trust_binding(mut self, trust_root_id: u64, role_id: u64) -> Self {
        self.checkpoint_trust_policy =
            Some(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
                trust_root_id,
                role_id,
            }));
        self
    }

    /// Configure an explicit [`CheckpointTrustPolicy`] for checkpoint, ack, fresh-head, rollover,
    /// and replay-chain verification.
    #[must_use]
    pub const fn with_checkpoint_trust_policy(mut self, policy: CheckpointTrustPolicy) -> Self {
        self.checkpoint_trust_policy = Some(policy);
        self
    }

    /// Pin verification to an exact admissible `key_set_epoch`.
    #[must_use]
    pub const fn with_key_set_epoch(mut self, key_set_epoch: u64) -> Self {
        self.key_set_epoch_policy = Some(KeySetEpochPolicy::Exact(key_set_epoch));
        self
    }

    /// Pin verification to an inclusive `[min_epoch, max_epoch]` range of admissible
    /// `key_set_epoch` values.
    #[must_use]
    pub const fn with_key_set_epoch_range(mut self, min_epoch: u64, max_epoch: u64) -> Self {
        self.key_set_epoch_policy = Some(KeySetEpochPolicy::Range {
            min_epoch,
            max_epoch,
        });
        self
    }

    /// Configure an explicit [`KeySetEpochPolicy`] for checkpoint, fresh-head, rollover, and
    /// replay-chain verification.
    #[must_use]
    pub const fn with_key_set_epoch_policy(mut self, policy: KeySetEpochPolicy) -> Self {
        self.key_set_epoch_policy = Some(policy);
        self
    }

    /// Configure an independent minimum `signing_key_set_epoch` floor for fresh signed artifacts
    /// (acknowledgements, `Empty` and `Anchored` fresh heads, and rollover markers) while keeping
    /// older epochs admitted by [`Self::key_set_epoch_policy`] valid for historical checkpoint
    /// verification.
    #[must_use]
    pub const fn with_min_signing_key_set_epoch(mut self, min_signing_key_set_epoch: u64) -> Self {
        self.min_signing_key_set_epoch = Some(min_signing_key_set_epoch);
        self
    }

    /// Pin verification to an exact [`AnchorId`] across acknowledgements, fresh heads, and
    /// rollover markers.
    #[must_use]
    pub const fn with_expected_anchor_id(mut self, anchor_id: AnchorId) -> Self {
        self.expected_anchor_id = Some(anchor_id);
        self
    }

    /// Enforce [`Self::expected_anchor_id`] against `anchor_id` when configured.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::CoordinateMismatch`] if [`Self::expected_anchor_id`] is set
    /// and differs from `anchor_id`.
    pub fn validate_anchor_id(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
        if let Some(expected) = self.expected_anchor_id
            && anchor_id != expected
        {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        Ok(())
    }

    /// Explicitly opt into an empty `governance_keys` list for isolated bootstrap or tests.
    ///
    /// Gated behind the non-default `bootstrap-empty-governance` feature (and `cfg(test)`) so
    /// default production builds cannot accidentally waive the non-empty governance key-set
    /// requirement. Even when enabled, any governance keys supplied in [`Self::governance_keys`]
    /// are still strictly checked for overlap with trusted anchor keys.
    ///
    /// Production callers MUST supply non-empty [`Self::governance_keys`] so governance/anchor
    /// key separation is enforced fail-closed.
    #[cfg(any(test, feature = "bootstrap-empty-governance"))]
    #[must_use]
    pub const fn with_bootstrap_empty_governance_keys(mut self) -> Self {
        self.allow_empty_governance_keys = true;
        self
    }

    /// Return `true` iff this policy explicitly opted into bootstrap empty-governance mode via
    /// `with_bootstrap_empty_governance_keys` (available only under `cfg(test)` or the non-default
    /// `bootstrap-empty-governance` feature).
    #[must_use]
    pub const fn allows_empty_governance_keys(&self) -> bool {
        self.allow_empty_governance_keys
    }

    /// Validate that both [`Self::checkpoint_trust_policy`] and [`Self::key_set_epoch_policy`] are
    /// explicitly configured and well-formed.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if either policy is unset, a pinned
    /// coordinate uses `0`, or an epoch range is inverted (`min_epoch > max_epoch`).
    pub const fn validate_binding_configuration(&self) -> Result<(), TrustAnchorError> {
        match self.checkpoint_trust_policy {
            None => {
                return Err(TrustAnchorError::VerificationFailed(
                    "checkpoint trust policy must be configured",
                ));
            }
            Some(CheckpointTrustPolicy::Pinned(binding))
                if binding.trust_root_id == 0 || binding.role_id == 0 =>
            {
                return Err(TrustAnchorError::VerificationFailed(
                    "pinned checkpoint trust coordinate must be non-zero",
                ));
            }
            Some(CheckpointTrustPolicy::Pinned(_) | CheckpointTrustPolicy::ConsistentChainOnly) => {
            }
        }
        match self.key_set_epoch_policy {
            None => Err(TrustAnchorError::VerificationFailed(
                "key-set epoch policy must be configured",
            )),
            Some(KeySetEpochPolicy::Range {
                min_epoch,
                max_epoch,
            }) if min_epoch > max_epoch => Err(TrustAnchorError::VerificationFailed(
                "key-set epoch policy range is inverted",
            )),
            Some(KeySetEpochPolicy::Exact(expected)) => {
                if let Some(min_signing) = self.min_signing_key_set_epoch
                    && min_signing != expected
                {
                    return Err(TrustAnchorError::VerificationFailed(
                        "min_signing_key_set_epoch violates key-set epoch policy",
                    ));
                }
                Ok(())
            }
            Some(KeySetEpochPolicy::Range {
                min_epoch,
                max_epoch,
            }) => {
                if let Some(min_signing) = self.min_signing_key_set_epoch
                    && (min_signing < min_epoch || min_signing > max_epoch)
                {
                    return Err(TrustAnchorError::VerificationFailed(
                        "min_signing_key_set_epoch violates key-set epoch policy",
                    ));
                }
                Ok(())
            }
        }
    }

    /// Enforce [`Self::checkpoint_trust_policy`] against `(trust_root_id, role_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if the policy is unset or invalid, or
    /// [`TrustAnchorError::CoordinateMismatch`] if `(trust_root_id, role_id)` violates the policy.
    pub fn validate_checkpoint_trust(
        &self,
        trust_root_id: u64,
        role_id: u64,
    ) -> Result<(), TrustAnchorError> {
        self.validate_binding_configuration()?;
        if trust_root_id == 0 || role_id == 0 {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        match self.checkpoint_trust_policy {
            Some(CheckpointTrustPolicy::Pinned(binding)) => {
                if trust_root_id != binding.trust_root_id || role_id != binding.role_id {
                    return Err(TrustAnchorError::CoordinateMismatch);
                }
                Ok(())
            }
            Some(CheckpointTrustPolicy::ConsistentChainOnly) => Ok(()),
            None => Err(TrustAnchorError::VerificationFailed(
                "checkpoint trust policy must be configured",
            )),
        }
    }

    /// Enforce [`Self::key_set_epoch_policy`] against `key_set_epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if the policy is unset, invalid, or does
    /// not admit `key_set_epoch`.
    pub fn validate_key_set_epoch(&self, key_set_epoch: u64) -> Result<(), TrustAnchorError> {
        self.validate_binding_configuration()?;
        match self.key_set_epoch_policy {
            Some(KeySetEpochPolicy::Exact(expected)) => {
                if key_set_epoch != expected {
                    return Err(TrustAnchorError::VerificationFailed(
                        "checkpoint key_set_epoch violates policy",
                    ));
                }
                Ok(())
            }
            Some(KeySetEpochPolicy::Range {
                min_epoch,
                max_epoch,
            }) => {
                if key_set_epoch < min_epoch || key_set_epoch > max_epoch {
                    return Err(TrustAnchorError::VerificationFailed(
                        "checkpoint key_set_epoch violates policy",
                    ));
                }
                Ok(())
            }
            None => Err(TrustAnchorError::VerificationFailed(
                "key-set epoch policy must be configured",
            )),
        }
    }

    /// Enforce [`Self::key_set_epoch_policy`] AND [`Self::min_signing_key_set_epoch`] against the
    /// `signing_key_set_epoch` of a fresh signed artifact (acknowledgement, `Empty` or `Anchored`
    /// fresh head, or rollover marker).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if the policy is unset, invalid, does not
    /// admit `signing_key_set_epoch`, or if `signing_key_set_epoch` is below
    /// [`Self::min_signing_key_set_epoch`].
    pub fn validate_signing_key_set_epoch(
        &self,
        signing_key_set_epoch: u64,
    ) -> Result<(), TrustAnchorError> {
        self.validate_key_set_epoch(signing_key_set_epoch)?;
        if let Some(min_signing_epoch) = self.min_signing_key_set_epoch
            && signing_key_set_epoch < min_signing_epoch
        {
            return Err(TrustAnchorError::VerificationFailed(
                "signing_key_set_epoch is below min_signing_key_set_epoch floor",
            ));
        }
        Ok(())
    }

    /// Require an explicit [`Self::min_signing_key_set_epoch`] floor when a production client or
    /// coordinator is configured with a multi-epoch [`KeySetEpochPolicy::Range`] (`min < max`).
    ///
    /// Without an explicit out-of-band floor, a freshly constructed client whose range retains
    /// retired historical epochs for replay could accept fresh heads signed by a retired epoch on
    /// first use before any local floor is ratcheted.
    pub(crate) fn validate_production_signing_epoch_floor(&self) -> Result<(), TrustAnchorError> {
        if matches!(
            self.key_set_epoch_policy,
            Some(KeySetEpochPolicy::Range {
                min_epoch,
                max_epoch,
            }) if min_epoch < max_epoch
        ) && self.min_signing_key_set_epoch.is_none()
        {
            return Err(TrustAnchorError::InvalidInput(
                "multi-epoch key_set_epoch_policy range requires explicit min_signing_key_set_epoch in production constructors; use *_allow_first_use_discovery for explicit bootstrap",
            ));
        }
        Ok(())
    }

    /// Enforce that governance keys are configured (unless explicitly opted out) and that no
    /// trusted freshness-anchor key overlaps with any governance / trust-root key configured in
    /// [`Self::governance_keys`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if `governance_keys` is empty without
    /// `with_bootstrap_empty_governance_keys` enabled, or if any trusted anchor key shares
    /// a `key_id` or non-empty `public_key` with a governance key.
    pub fn ensure_key_separation(
        &self,
        trusted_keys: &[TrustedComponentKey],
    ) -> Result<(), TrustAnchorError> {
        if self.governance_keys.is_empty() && !self.allow_empty_governance_keys {
            return Err(TrustAnchorError::VerificationFailed(
                "governance keys must be configured unless bootstrap empty-governance opt-in is enabled",
            ));
        }
        for anchor_key in trusted_keys {
            for gov_key in self.governance_keys {
                if anchor_key.key_id == gov_key.key_id
                    || (!anchor_key.public_key.is_empty()
                        && anchor_key.public_key == gov_key.public_key)
                {
                    return Err(TrustAnchorError::VerificationFailed(
                        "anchor key overlaps with governance key",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Trusted freshness-anchor public keys explicitly bound to a single `key_set_epoch`.
///
/// Supplying per-epoch key bindings via [`AnchorVerifier::new_pinned`] ensures that every single- or
/// multi-epoch verification accepts signatures ONLY from the key set explicitly bound to each
/// artifact's signed `key_set_epoch`, preventing a retired or compromised key set from one epoch
/// from forging artifacts for another epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochTrustedKeys {
    /// Exact `key_set_epoch` for which `trusted_keys` are authoritative.
    pub key_set_epoch: u64,
    /// Ordered trusted public keys authoritative for `key_set_epoch`.
    pub trusted_keys: Vec<TrustedComponentKey>,
}

impl EpochTrustedKeys {
    /// Construct a per-epoch trusted key binding.
    #[must_use]
    pub const fn new(key_set_epoch: u64, trusted_keys: Vec<TrustedComponentKey>) -> Self {
        Self {
            key_set_epoch,
            trusted_keys,
        }
    }
}

/// Restricted verifier constructed by [`AnchorVerifier::new_for_historical_replay`] for
/// verifying historical checkpoint entries and contiguous replay chains without enforcing a
/// fresh-signature retirement floor ([`AnchorCryptoPolicy::min_signing_key_set_epoch`]).
///
/// Live verification methods (`verify_ack`, `verify_fresh_head`, `to_anchor_read`,
/// `to_asserted_anchor_read`, `evaluate_reconcile`, `to_restore_anchor_read`,
/// `to_asserted_restore_anchor_read`, `evaluate_restore_admission`, and `verify_rollover_marker`)
/// are intentionally absent so retired epochs admitted for historical replay cannot be accepted
/// for fresh responses:
///
/// ```compile_fail
/// use munio_trust_anchor::{
///     AnchorPinScope, HistoricalReplayVerifier, IssuedAnchorChallenge, SignedFreshHead,
///     SigningEpochFloorStore,
/// };
///
/// fn misuse(
///     v: &HistoricalReplayVerifier<'_>,
///     head: &SignedFreshHead,
///     ch: IssuedAnchorChallenge,
///     scope: &AnchorPinScope,
///     store: &dyn SigningEpochFloorStore,
/// ) {
///     let _ = v.verify_fresh_head(head, ch, scope, store);
/// }
/// ```
///
/// ```compile_fail
/// use munio_trust_anchor::{
///     HistoricalReplayVerifier, SignedAnchorAck, SigningEpochFloorStore,
/// };
///
/// fn misuse(
///     v: &HistoricalReplayVerifier<'_>,
///     ack: &SignedAnchorAck,
///     store: &dyn SigningEpochFloorStore,
/// ) {
///     let _ = v.verify_ack(ack, store);
/// }
/// ```
#[derive(Clone, Copy)]
pub struct HistoricalReplayVerifier<'a> {
    pub(super) inner: AnchorVerifier<'a>,
}

impl HistoricalReplayVerifier<'_> {
    /// Configure the maximum number of checkpoint entries accepted in a single replay-chain
    /// verification.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `max_replay_entries == 0`, or
    /// [`TrustAnchorError::CapacityExceeded`] if `max_replay_entries` exceeds
    /// [`MAX_REPLAY_ENTRIES_CEILING`].
    pub fn with_max_replay_entries(
        mut self,
        max_replay_entries: usize,
    ) -> Result<Self, TrustAnchorError> {
        self.inner = self.inner.with_max_replay_entries(max_replay_entries)?;
        Ok(self)
    }

    /// Return the configured maximum number of checkpoint entries accepted in a single
    /// replay-chain verification.
    #[must_use]
    pub const fn max_replay_entries(&self) -> usize {
        self.inner.max_replay_entries()
    }

    /// Enforce governance-key separation and non-empty per-epoch key bindings.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if key-separation checks fail.
    pub fn ensure_key_separation(&self) -> Result<(), TrustAnchorError> {
        self.inner.ensure_key_separation()
    }

    /// Cryptographically verify one historical [`SignedCheckpointEntry`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if policy, signature, payload, key-set-epoch, anchor-id,
    /// trust-coordinate, or digest validation fails.
    pub fn verify_checkpoint_entry(
        &self,
        entry: &SignedCheckpointEntry,
    ) -> Result<(), TrustAnchorError> {
        self.inner.verify_checkpoint_entry(entry)
    }

    /// Verify a contiguous, signed, hash-chained historical replay sequence connecting
    /// `expected_origin_epoch` to `(expected_anchor_epoch, expected_anchor_digest)` for
    /// `expected_tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the chain is empty, misaligned, broken, or fails
    /// cryptographic verification.
    pub fn verify_replay_chain(
        &self,
        expected_tenant: &TenantId,
        entries: &[SignedCheckpointEntry],
        expected_origin_epoch: u64,
        expected_anchor_epoch: u64,
        expected_anchor_digest: &Sha512Digest,
    ) -> Result<AssertedReplayChain, TrustAnchorError> {
        self.inner.verify_replay_chain(
            expected_tenant,
            entries,
            expected_origin_epoch,
            expected_anchor_epoch,
            expected_anchor_digest,
        )
    }
}

#[cfg(feature = "bootstrap-first-use-discovery")]
fn validate_first_use_discovery_verifier(
    verifier: &AnchorVerifier<'_>,
) -> Result<(), TrustAnchorError> {
    verifier.policy.validate_binding_configuration()?;
    verifier.ensure_key_separation()
}

/// Cryptographic verification boundary for freshness-anchor acknowledgements, fresh heads, and
/// checkpoint replay chains.
///
/// Only after closed cryptographic policy evaluation, strict composite co-signature
/// AND-verification, and canonical subject decoding does this boundary construct `munio-kernel`
/// asserted-verified records.
#[derive(Clone, Copy)]
pub struct AnchorVerifier<'a> {
    pub(super) policy: AnchorCryptoPolicy<'a>,
    pub(super) epoch_keys: &'a [EpochTrustedKeys],
    pub(super) verifier: &'a dyn SignatureVerifier,
    pub(super) max_replay_entries: usize,
}

impl<'a> AnchorVerifier<'a> {
    /// Internal unchecked constructor for authority and client code that already validated
    /// policy, pinning, and key-separation invariants.
    pub(crate) const fn new_unchecked(
        policy: AnchorCryptoPolicy<'a>,
        epoch_keys: &'a [EpochTrustedKeys],
        verifier: &'a dyn SignatureVerifier,
    ) -> Self {
        Self {
            policy,
            epoch_keys,
            verifier,
            max_replay_entries: DEFAULT_MAX_CLIENT_REPLAY_ENTRIES,
        }
    }

    /// Construct a production verifier pinned to [`AnchorCryptoPolicy::expected_anchor_id`],
    /// enforcing complete binding configuration, non-empty key separation, and an explicit
    /// [`AnchorCryptoPolicy::min_signing_key_set_epoch`] whenever
    /// [`AnchorCryptoPolicy::key_set_epoch_policy`] is a multi-epoch range.
    ///
    /// For historical checkpoint replay without imposing fresh-signature retirement rules, use
    /// [`Self::new_for_historical_replay`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `expected_anchor_id` is unset or a
    /// multi-epoch range omits `min_signing_key_set_epoch`, or
    /// [`TrustAnchorError::VerificationFailed`] if policy binding or key-separation checks fail.
    pub fn new_pinned(
        policy: AnchorCryptoPolicy<'a>,
        epoch_keys: &'a [EpochTrustedKeys],
        verifier: &'a dyn SignatureVerifier,
    ) -> Result<Self, TrustAnchorError> {
        if policy.expected_anchor_id.is_none() {
            return Err(TrustAnchorError::InvalidInput(
                "anchor verifier requires expected_anchor_id pinning; use new_for_historical_replay for checkpoint replay or enable bootstrap-first-use-discovery for initial bootstrap",
            ));
        }
        policy.validate_binding_configuration()?;
        policy.validate_production_signing_epoch_floor()?;
        let av = Self::new_unchecked(policy, epoch_keys, verifier);
        av.ensure_key_separation()?;
        Ok(av)
    }

    /// Construct a restricted [`HistoricalReplayVerifier`] pinned to
    /// [`AnchorCryptoPolicy::expected_anchor_id`] for historical checkpoint replay under the
    /// policy's historical epoch range without requiring
    /// [`AnchorCryptoPolicy::min_signing_key_set_epoch`].
    ///
    /// The returned [`HistoricalReplayVerifier`] intentionally omits fresh-response verification
    /// methods (`verify_ack`, `verify_fresh_head`, `to_anchor_read`, `to_asserted_anchor_read`,
    /// `evaluate_reconcile`, `to_restore_anchor_read`, `to_asserted_restore_anchor_read`,
    /// `evaluate_restore_admission`, and `verify_rollover_marker`).
    /// Callers verifying fresh signed heads, acknowledgements, or rollover markers in production
    /// MUST use [`Self::new_pinned`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `expected_anchor_id` is unset, or
    /// [`TrustAnchorError::VerificationFailed`] if policy binding or key-separation checks fail.
    pub fn new_for_historical_replay(
        policy: AnchorCryptoPolicy<'a>,
        epoch_keys: &'a [EpochTrustedKeys],
        verifier: &'a dyn SignatureVerifier,
    ) -> Result<HistoricalReplayVerifier<'a>, TrustAnchorError> {
        if policy.expected_anchor_id.is_none() {
            return Err(TrustAnchorError::InvalidInput(
                "historical replay verifier requires expected_anchor_id pinning",
            ));
        }
        policy.validate_binding_configuration()?;
        let inner = Self::new_unchecked(policy, epoch_keys, verifier);
        inner.ensure_key_separation()?;
        Ok(HistoricalReplayVerifier { inner })
    }

    /// Construct a verifier permitting unpinned initial bootstrap discovery before an anchor
    /// identity or signing-epoch floor is provisioned.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if policy binding or key-separation
    /// checks fail.
    #[cfg(feature = "bootstrap-first-use-discovery")]
    pub fn new_allow_first_use_discovery(
        policy: AnchorCryptoPolicy<'a>,
        epoch_keys: &'a [EpochTrustedKeys],
        verifier: &'a dyn SignatureVerifier,
    ) -> Result<Self, TrustAnchorError> {
        let av = Self::new_unchecked(policy, epoch_keys, verifier);
        validate_first_use_discovery_verifier(&av)?;
        Ok(av)
    }

    /// Test-only constructor without up-front pinning or signing-epoch floor enforcement.
    ///
    /// Production callers MUST use [`Self::new_pinned`] (or [`Self::new_for_historical_replay`]
    /// for historical checkpoint replay).
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn new(
        policy: AnchorCryptoPolicy<'a>,
        epoch_keys: &'a [EpochTrustedKeys],
        verifier: &'a dyn SignatureVerifier,
    ) -> Self {
        Self::new_unchecked(policy, epoch_keys, verifier)
    }

    /// Configure the maximum number of checkpoint entries accepted in a single replay-chain
    /// verification.
    ///
    /// Operators should size this ceiling alongside the authority's retained entry budget
    /// ([`crate::AnchorAuthorityConfig::max_entries_per_tenant`]) or compact tenant logs before
    /// active recovery spans exceed `max_replay_entries`; otherwise superseded pending-intent
    /// recovery and retained-entry verification fail closed with
    /// [`TrustAnchorError::ReplaySpanExceedsLimit`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `max_replay_entries == 0`, or
    /// [`TrustAnchorError::CapacityExceeded`] if `max_replay_entries` exceeds
    /// [`MAX_REPLAY_ENTRIES_CEILING`].
    pub fn with_max_replay_entries(
        mut self,
        max_replay_entries: usize,
    ) -> Result<Self, TrustAnchorError> {
        if max_replay_entries == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "max_replay_entries must be positive",
            ));
        }
        if max_replay_entries > MAX_REPLAY_ENTRIES_CEILING {
            return Err(TrustAnchorError::CapacityExceeded(
                "max_replay_entries exceeds MAX_REPLAY_ENTRIES_CEILING",
            ));
        }
        self.max_replay_entries = max_replay_entries;
        Ok(self)
    }

    /// Return the configured maximum number of checkpoint entries accepted in a single
    /// replay-chain verification.
    #[must_use]
    pub const fn max_replay_entries(&self) -> usize {
        self.max_replay_entries
    }

    pub(super) fn checked_replay_span(
        &self,
        origin_epoch: u64,
        anchor_epoch: u64,
    ) -> Result<usize, TrustAnchorError> {
        let span = anchor_epoch
            .checked_sub(origin_epoch)
            .and_then(|diff| diff.checked_add(1))
            .ok_or(TrustAnchorError::InvalidInput(
                "invalid replay chain bounds",
            ))?;
        let len = usize::try_from(span).map_err(|_| TrustAnchorError::ReplaySpanExceedsLimit {
            required_span: span,
            max_replay_entries: self.max_replay_entries,
        })?;
        if len > self.max_replay_entries {
            return Err(TrustAnchorError::ReplaySpanExceedsLimit {
                required_span: span,
                max_replay_entries: self.max_replay_entries,
            });
        }
        Ok(len)
    }

    fn replay_span_exceeds_limit(&self, origin_epoch: u64, anchor_epoch: u64) -> bool {
        let Some(span) = anchor_epoch
            .checked_sub(origin_epoch)
            .and_then(|diff| diff.checked_add(1))
        else {
            return true;
        };
        match usize::try_from(span) {
            Ok(len) => len > self.max_replay_entries,
            Err(_) => true,
        }
    }

    /// Enforce that governance keys are configured (unless explicitly opted out) and that no
    /// trusted freshness-anchor key overlaps with any governance / trust-root key configured in
    /// [`AnchorCryptoPolicy::governance_keys`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if `governance_keys` is empty without
    /// `AnchorCryptoPolicy::with_bootstrap_empty_governance_keys` enabled, if per-epoch bindings
    /// are empty, or if any trusted anchor key shares a `key_id` or non-empty `public_key` with a
    /// governance key.
    pub fn ensure_key_separation(&self) -> Result<(), TrustAnchorError> {
        if self.epoch_keys.is_empty() {
            return Err(TrustAnchorError::VerificationFailed(
                "epoch trusted key bindings must be non-empty",
            ));
        }
        for set in self.epoch_keys {
            self.policy.ensure_key_separation(&set.trusted_keys)?;
        }
        Ok(())
    }

    fn validate_key_binding_configuration(&self) -> Result<(), TrustAnchorError> {
        self.policy.validate_binding_configuration()?;
        self.ensure_key_separation()?;
        for (idx, set) in self.epoch_keys.iter().enumerate() {
            if set.trusted_keys.is_empty() {
                return Err(TrustAnchorError::VerificationFailed(
                    "epoch trusted key binding must contain at least one key",
                ));
            }
            self.policy.validate_key_set_epoch(set.key_set_epoch)?;
            if self.epoch_keys[..idx]
                .iter()
                .any(|prev| prev.key_set_epoch == set.key_set_epoch)
            {
                return Err(TrustAnchorError::VerificationFailed(
                    "duplicate key_set_epoch in epoch trusted key bindings",
                ));
            }
        }
        Ok(())
    }

    fn select_keys_for_epoch(
        &self,
        key_set_epoch: u64,
    ) -> Result<&'a [TrustedComponentKey], TrustAnchorError> {
        self.validate_key_binding_configuration()?;
        self.policy.validate_key_set_epoch(key_set_epoch)?;
        self.epoch_keys
            .iter()
            .find(|set| set.key_set_epoch == key_set_epoch)
            .map(|set| set.trusted_keys.as_slice())
            .ok_or(TrustAnchorError::VerificationFailed(
                "no trusted keys bound for key_set_epoch",
            ))
    }

    fn select_keys_for_signing_epoch(
        &self,
        signing_key_set_epoch: u64,
    ) -> Result<&'a [TrustedComponentKey], TrustAnchorError> {
        let keys = self.select_keys_for_epoch(signing_key_set_epoch)?;
        self.policy
            .validate_signing_key_set_epoch(signing_key_set_epoch)?;
        Ok(keys)
    }

    pub(super) fn verify_envelope_with_keys(
        &self,
        envelope: &CoSignatureEnvelope,
        trusted_keys: &[TrustedComponentKey],
        err_msg: &'static str,
    ) -> Result<(), TrustAnchorError> {
        if envelope.canonical_subject.len() > crate::codec::MAX_CANONICAL_SUBJECT_BYTES {
            return Err(TrustAnchorError::CapacityExceeded(
                "canonical subject exceeds maximum byte size",
            ));
        }
        let _decision = verify_cosignature_envelope_with_policy(
            envelope,
            self.policy.profile,
            SignatureDomain::FreshnessAnchor,
            self.policy.suite,
            self.policy.profile_epoch,
            self.policy.selection,
            self.policy.exception,
            self.policy.expected_trust_root,
            self.policy.observed_assurance_label,
            trusted_keys,
            self.verifier,
        )
        .map_err(|_| TrustAnchorError::VerificationFailed(err_msg))?;
        Ok(())
    }

    fn enforce_and_ratchet_signing_epoch_store(
        &self,
        signing_epoch_floor_store: &dyn SigningEpochFloorStore,
        pin_scope: &AnchorPinScope,
        anchor_id: AnchorId,
        tenant_id: &TenantId,
        signing_key_set_epoch: u64,
        allow_first_use_pin: bool,
    ) -> Result<(), TrustAnchorError> {
        self.policy
            .validate_checkpoint_trust(pin_scope.trust_root_id, pin_scope.role_id)?;
        if let Some(persisted) = signing_epoch_floor_store.load_pinned_anchor_id(pin_scope)?
            && persisted != anchor_id
        {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        let scope = SigningEpochFloorScope {
            anchor_id,
            tenant_id: tenant_id.clone(),
            trust_root_id: pin_scope.trust_root_id,
            role_id: pin_scope.role_id,
        };
        let persisted_epoch = signing_epoch_floor_store.load_min_signing_epoch(&scope)?;
        let effective_floor = [self.policy.min_signing_key_set_epoch, persisted_epoch]
            .into_iter()
            .flatten()
            .max();
        if let Some(min_epoch) = effective_floor
            && signing_key_set_epoch < min_epoch
        {
            return Err(TrustAnchorError::VerificationFailed(
                "signing_key_set_epoch regressed below observed client signing-epoch floor",
            ));
        }
        signing_epoch_floor_store.ratchet_min_signing_epoch(&scope, signing_key_set_epoch)?;
        if allow_first_use_pin && self.policy.expected_anchor_id.is_none() {
            signing_epoch_floor_store.pin_or_verify_anchor_id(pin_scope, anchor_id)?;
        }
        Ok(())
    }

    pub(crate) fn verify_ack_with_anchor_id_signature_only(
        &self,
        ack: &SignedAnchorAck,
    ) -> Result<(AnchorId, AnchorAckRecord), TrustAnchorError> {
        if ack.envelope.canonical_subject.len() > crate::codec::MAX_CANONICAL_SUBJECT_BYTES {
            return Err(TrustAnchorError::CapacityExceeded(
                "canonical subject exceeds maximum byte size",
            ));
        }
        self.validate_key_binding_configuration()?;
        let decoded = decode_ack_subject(&ack.envelope.canonical_subject)?;
        crate::authority::ensure_non_nil_tenant(&decoded.coordinate.tenant_id)?;
        let epoch_keys = self.select_keys_for_signing_epoch(decoded.signing_key_set_epoch)?;
        self.verify_envelope_with_keys(
            &ack.envelope,
            epoch_keys,
            "anchor ack co-signature invalid",
        )?;

        if decoded.anchor_id != ack.anchor_id
            || decoded.coordinate != ack.coordinate
            || decoded.key_set_epoch != ack.key_set_epoch
            || decoded.signing_key_set_epoch != ack.signing_key_set_epoch
            || decoded.checkpoint_digest != ack.checkpoint_digest
        {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        self.policy.validate_anchor_id(decoded.anchor_id)?;
        self.policy.validate_checkpoint_trust(
            decoded.coordinate.trust_root_id,
            decoded.coordinate.role_id,
        )?;
        self.policy.validate_key_set_epoch(decoded.key_set_epoch)?;
        if decoded.signing_key_set_epoch < decoded.key_set_epoch {
            return Err(TrustAnchorError::VerificationFailed(
                "ack signing_key_set_epoch predates checkpoint key_set_epoch",
            ));
        }

        Ok((
            decoded.anchor_id,
            AnchorAckRecord::asserted_verified(
                decoded.coordinate.tenant_id,
                decoded.coordinate.trust_root_id,
                decoded.coordinate.role_id,
                decoded.coordinate.sequence,
                decoded.checkpoint_digest,
            ),
        ))
    }

    /// Cryptographically verify a [`SignedAnchorAck`], enforce and ratchet the durable
    /// `signing_key_set_epoch` floor (and any persisted anchor-identity pin) in
    /// `signing_epoch_floor_store`, and lift it into its verified [`AnchorId`] and kernel
    /// [`AnchorAckRecord`].
    ///
    /// Prefer this method (or configure [`AnchorCryptoPolicy::with_expected_anchor_id`]) when
    /// multiple anchors share signing keys so callers can enforce same-anchor continuity between
    /// fresh-head reads and append acknowledgements.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if policy evaluation, per-epoch key
    /// binding, co-signature verification, subject decoding, or signing-epoch floor enforcement
    /// fails, [`TrustAnchorError::CoordinateMismatch`] if the outer ack struct or persisted
    /// anchor pin disagrees with the signed subject bytes, or another [`TrustAnchorError`] if
    /// `signing_epoch_floor_store` fails.
    pub fn verify_ack_with_anchor_id(
        &self,
        ack: &SignedAnchorAck,
        signing_epoch_floor_store: &dyn SigningEpochFloorStore,
    ) -> Result<(AnchorId, AnchorAckRecord), TrustAnchorError> {
        let (anchor_id, record) = self.verify_ack_with_anchor_id_signature_only(ack)?;
        let pin_scope = AnchorPinScope {
            trust_root_id: record.trust_root_id(),
            role_id: record.role_id(),
        };
        self.enforce_and_ratchet_signing_epoch_store(
            signing_epoch_floor_store,
            &pin_scope,
            anchor_id,
            record.tenant_id(),
            ack.signing_key_set_epoch,
            false,
        )?;
        Ok((anchor_id, record))
    }

    /// Cryptographically verify a [`SignedAnchorAck`], enforce and ratchet the durable
    /// `signing_key_set_epoch` floor in `signing_epoch_floor_store`, and lift it into a kernel
    /// [`AnchorAckRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if policy evaluation, co-signature
    /// verification, subject decoding, or signing-epoch floor enforcement fails,
    /// [`TrustAnchorError::CoordinateMismatch`] if the outer ack struct or persisted anchor pin
    /// disagrees with the signed subject bytes, or another [`TrustAnchorError`] if
    /// `signing_epoch_floor_store` fails.
    pub fn verify_ack(
        &self,
        ack: &SignedAnchorAck,
        signing_epoch_floor_store: &dyn SigningEpochFloorStore,
    ) -> Result<AnchorAckRecord, TrustAnchorError> {
        let (_, record) = self.verify_ack_with_anchor_id(ack, signing_epoch_floor_store)?;
        Ok(record)
    }

    /// Cryptographically verify a [`SignedFreshHead`] by consuming a single-use
    /// [`IssuedAnchorChallenge`] from [`AnchorChallengeIssuer`], enforcing tenant binding,
    /// challenge freshness, checkpoint coordinate parity against `pin_scope`, and durable
    /// `signing_key_set_epoch` floor ratcheting (plus persisted anchor-pin verification) via
    /// `signing_epoch_floor_store`.
    ///
    /// Because `challenge` is moved by value and is neither `Copy` nor `Clone`, a single issued
    /// challenge cannot be reused across two verifications:
    ///
    /// ```compile_fail
    /// use munio_contracts::ids::TenantId;
    /// use munio_crypto::roles::SignatureVerifier;
    /// use munio_trust_anchor::{
    ///     AnchorChallengeIssuer, AnchorCryptoPolicy, AnchorPinScope, AnchorVerifier,
    ///     SignedFreshHead, SigningEpochFloorStore,
    /// };
    ///
    /// struct DummyVerifier;
    /// impl SignatureVerifier for DummyVerifier {
    ///     fn verify_component(&self, _: &str, _: &[u8], _: &[u8], _: Option<&[u8]>, _: &[u8]) -> bool {
    ///         false
    ///     }
    /// }
    ///
    /// fn reuse_denied(
    ///     head: &SignedFreshHead,
    ///     av: &AnchorVerifier<'_>,
    ///     pin_scope: &AnchorPinScope,
    ///     store: &dyn SigningEpochFloorStore,
    /// ) {
    ///     let mut issuer = AnchorChallengeIssuer::with_os_rng();
    ///     if let Ok(tenant) = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab") {
    ///         if let Ok(challenge) = issuer.issue(tenant) {
    ///             let _ = av.verify_fresh_head(head, challenge, pin_scope, store);
    ///             // Reusing the same challenge fails to compile because it was moved.
    ///             let _ = av.verify_fresh_head(head, challenge, pin_scope, store);
    ///         }
    ///     }
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] on policy rejection, invalid signature,
    /// signing-epoch floor regression, or tampered payload, [`TrustAnchorError::TenantMismatch`]
    /// on wrong tenant, [`TrustAnchorError::StaleNonce`] when the signed nonce does not match
    /// `challenge`, [`TrustAnchorError::CoordinateMismatch`] on anchor-pin or checkpoint
    /// coordinate mismatch, or another [`TrustAnchorError`] if `signing_epoch_floor_store` fails.
    pub fn verify_fresh_head(
        &self,
        head: &SignedFreshHead,
        challenge: IssuedAnchorChallenge,
        pin_scope: &AnchorPinScope,
        signing_epoch_floor_store: &dyn SigningEpochFloorStore,
    ) -> Result<AnchorHeadPayload, TrustAnchorError> {
        let decoded =
            self.verify_fresh_head_signature_only(head, challenge.tenant_id(), challenge.nonce())?;
        if let AnchorHeadPayload::Anchored {
            trust_root_id,
            role_id,
            ..
        } = &decoded
            && (*trust_root_id != pin_scope.trust_root_id || *role_id != pin_scope.role_id)
        {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        self.enforce_and_ratchet_signing_epoch_store(
            signing_epoch_floor_store,
            pin_scope,
            decoded.anchor_id(),
            decoded.tenant_id(),
            decoded.signing_key_set_epoch(),
            true,
        )?;
        Ok(decoded)
    }

    /// Validate candidate checkpoint trust coordinates (`trust_root_id`, `role_id`) and
    /// `key_set_epoch` against this verifier's [`AnchorCryptoPolicy`] before persisting local
    /// pending intents or submitting records to an anchor transport.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::CoordinateMismatch`] or
    /// [`TrustAnchorError::VerificationFailed`] when `(trust_root_id, role_id)` violates the
    /// configured [`CheckpointTrustPolicy`], or [`TrustAnchorError::VerificationFailed`] when
    /// `key_set_epoch` violates the configured [`KeySetEpochPolicy`].
    pub fn validate_candidate_policy(
        &self,
        trust_root_id: u64,
        role_id: u64,
        key_set_epoch: u64,
    ) -> Result<(), TrustAnchorError> {
        self.policy
            .validate_checkpoint_trust(trust_root_id, role_id)?;
        let _ = self.select_keys_for_epoch(key_set_epoch)?;
        Ok(())
    }

    /// Cryptographically verify a [`SignedFreshHead`]'s signature, tenant binding, and equality
    /// against a raw `expected_nonce` WITHOUT enforcing single-use challenge issuance or replay
    /// deduplication.
    ///
    /// Callers requiring freshness / anti-replay enforcement MUST issue a single-use
    /// [`IssuedAnchorChallenge`] via [`AnchorChallengeIssuer`] and call
    /// [`Self::verify_fresh_head`] (or use [`AnchorFirstCoordinator`] /
    /// [`VerifiedFreshnessAnchorClient`]).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] on policy rejection, invalid signature, or
    /// tampered payload, [`TrustAnchorError::TenantMismatch`] on wrong tenant, or
    /// [`TrustAnchorError::StaleNonce`] when the signed nonce does not equal `expected_nonce`.
    pub(crate) fn verify_fresh_head_signature_only(
        &self,
        head: &SignedFreshHead,
        expected_tenant: &TenantId,
        expected_nonce: AnchorNonce,
    ) -> Result<AnchorHeadPayload, TrustAnchorError> {
        if head.envelope.canonical_subject.len() > crate::codec::MAX_CANONICAL_SUBJECT_BYTES {
            return Err(TrustAnchorError::CapacityExceeded(
                "canonical subject exceeds maximum byte size",
            ));
        }
        crate::authority::ensure_non_nil_tenant(expected_tenant)?;
        self.validate_key_binding_configuration()?;
        let decoded = decode_fresh_head_subject(&head.envelope.canonical_subject)?;
        let epoch_keys = self.select_keys_for_signing_epoch(decoded.signing_key_set_epoch())?;
        self.verify_envelope_with_keys(
            &head.envelope,
            epoch_keys,
            "anchor fresh-head co-signature invalid",
        )?;

        if decoded != head.payload {
            return Err(TrustAnchorError::VerificationFailed(
                "fresh-head payload does not match signed subject",
            ));
        }
        if decoded.tenant_id() != expected_tenant {
            return Err(TrustAnchorError::TenantMismatch);
        }
        if decoded.nonce() != expected_nonce {
            return Err(TrustAnchorError::StaleNonce);
        }
        self.policy.validate_anchor_id(decoded.anchor_id())?;
        if let AnchorHeadPayload::Anchored {
            signing_key_set_epoch,
            trust_root_id,
            role_id,
            latest_key_set_epoch,
            ..
        } = &decoded
        {
            self.policy
                .validate_checkpoint_trust(*trust_root_id, *role_id)?;
            self.policy.validate_key_set_epoch(*latest_key_set_epoch)?;
            if *signing_key_set_epoch < *latest_key_set_epoch {
                return Err(TrustAnchorError::VerificationFailed(
                    "fresh-head signing_key_set_epoch predates latest checkpoint key_set_epoch",
                ));
            }
        }
        Ok(decoded)
    }

    /// Cryptographically verify one [`SignedCheckpointEntry`], checking cryptographic policy,
    /// signature, canonical subject parity, anchor-identity pinning, checkpoint trust-coordinate
    /// and key-set-epoch policies, and domain-separated SHA-512 `checkpoint_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] on any policy, signature, payload,
    /// key-set-epoch, or digest mismatch, or [`TrustAnchorError::CoordinateMismatch`] if
    /// `anchor_id` disagrees with the signed subject or [`AnchorCryptoPolicy::expected_anchor_id`],
    /// or if `(trust_root_id, role_id)` violates [`AnchorCryptoPolicy::checkpoint_trust_policy`].
    pub fn verify_checkpoint_entry(
        &self,
        entry: &SignedCheckpointEntry,
    ) -> Result<(), TrustAnchorError> {
        if entry.envelope.canonical_subject.len() > crate::codec::MAX_CANONICAL_SUBJECT_BYTES {
            return Err(TrustAnchorError::CapacityExceeded(
                "canonical subject exceeds maximum byte size",
            ));
        }
        self.validate_key_binding_configuration()?;
        let (decoded_anchor_id, decoded) =
            decode_checkpoint_subject(&entry.envelope.canonical_subject)?;
        crate::authority::ensure_non_nil_tenant(&decoded.tenant_id)?;
        let epoch_keys = self.select_keys_for_epoch(decoded.key_set_epoch)?;
        self.verify_envelope_with_keys(
            &entry.envelope,
            epoch_keys,
            "checkpoint entry co-signature invalid",
        )?;

        if decoded_anchor_id != entry.anchor_id {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        if decoded != entry.record {
            return Err(TrustAnchorError::VerificationFailed(
                "checkpoint entry record does not match signed subject",
            ));
        }
        self.policy.validate_anchor_id(decoded_anchor_id)?;
        self.policy
            .validate_checkpoint_trust(decoded.trust_root_id, decoded.role_id)?;
        self.policy.validate_key_set_epoch(decoded.key_set_epoch)?;
        let recomputed = decoded.checkpoint_digest()?;
        if recomputed != entry.checkpoint_digest {
            return Err(TrustAnchorError::VerificationFailed(
                "checkpoint entry digest mismatch",
            ));
        }
        Ok(())
    }

    pub(crate) fn verify_rollover_marker_signature_only(
        &self,
        marker: &SignedRolloverMarker,
        expected_tenant: &TenantId,
    ) -> Result<(), TrustAnchorError> {
        if marker.envelope.canonical_subject.len() > crate::codec::MAX_CANONICAL_SUBJECT_BYTES {
            return Err(TrustAnchorError::CapacityExceeded(
                "canonical subject exceeds maximum byte size",
            ));
        }
        crate::authority::ensure_non_nil_tenant(expected_tenant)?;
        self.validate_key_binding_configuration()?;
        let decoded = decode_rollover_subject(&marker.envelope.canonical_subject)?;
        let epoch_keys = self.select_keys_for_signing_epoch(decoded.signing_key_set_epoch)?;
        self.verify_envelope_with_keys(
            &marker.envelope,
            epoch_keys,
            "rollover marker co-signature invalid",
        )?;

        if decoded != marker.payload {
            return Err(TrustAnchorError::VerificationFailed(
                "rollover marker payload does not match signed subject",
            ));
        }
        if decoded.tenant_id != *expected_tenant {
            return Err(TrustAnchorError::TenantMismatch);
        }
        self.policy.validate_anchor_id(decoded.anchor_id)?;
        self.policy.validate_checkpoint_trust(
            decoded.retired_head_trust_root_id,
            decoded.retired_head_role_id,
        )?;
        self.policy
            .validate_key_set_epoch(decoded.retired_head_key_set_epoch)?;
        if decoded.signing_key_set_epoch < decoded.retired_head_key_set_epoch {
            return Err(TrustAnchorError::VerificationFailed(
                "rollover signing_key_set_epoch predates retired head key_set_epoch",
            ));
        }
        Ok(())
    }

    /// Cryptographically verify a [`SignedRolloverMarker`] bounding a compacted tenant log and
    /// enforce and ratchet the durable `signing_key_set_epoch` floor (and any persisted
    /// anchor-identity pin) in `signing_epoch_floor_store`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] on policy, signature, key-set-epoch,
    /// signing-epoch floor regression, or payload mismatch,
    /// [`TrustAnchorError::CoordinateMismatch`] if
    /// `(retired_head_trust_root_id, retired_head_role_id)` violates
    /// [`AnchorCryptoPolicy::checkpoint_trust_policy`] or a persisted anchor pin disagrees,
    /// [`TrustAnchorError::TenantMismatch`] when the signed tenant differs from
    /// `expected_tenant`, or another [`TrustAnchorError`] if `signing_epoch_floor_store` fails.
    pub fn verify_rollover_marker(
        &self,
        marker: &SignedRolloverMarker,
        expected_tenant: &TenantId,
        signing_epoch_floor_store: &dyn SigningEpochFloorStore,
    ) -> Result<(), TrustAnchorError> {
        self.verify_rollover_marker_signature_only(marker, expected_tenant)?;
        let pin_scope = AnchorPinScope {
            trust_root_id: marker.payload.retired_head_trust_root_id,
            role_id: marker.payload.retired_head_role_id,
        };
        self.enforce_and_ratchet_signing_epoch_store(
            signing_epoch_floor_store,
            &pin_scope,
            marker.payload.anchor_id,
            expected_tenant,
            marker.payload.signing_key_set_epoch,
            false,
        )
    }

    /// Verify a contiguous, signed, hash-chained replay sequence connecting `expected_origin_epoch`
    /// to `(expected_anchor_epoch, expected_anchor_digest)` for `expected_tenant`.
    ///
    /// Returns [`AssertedReplayChain::AssertedComplete`] only when every entry passes composite
    /// signature verification, tenant binding, strict unit sequence progression, hash-chain
    /// linkage, and terminal anchor digest equality.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the chain is empty, misaligned, broken, or fails
    /// cryptographic verification.
    pub fn verify_replay_chain(
        &self,
        expected_tenant: &TenantId,
        entries: &[SignedCheckpointEntry],
        expected_origin_epoch: u64,
        expected_anchor_epoch: u64,
        expected_anchor_digest: &Sha512Digest,
    ) -> Result<AssertedReplayChain, TrustAnchorError> {
        crate::authority::ensure_non_nil_tenant(expected_tenant)?;
        if entries.is_empty()
            || expected_origin_epoch == 0
            || expected_origin_epoch > expected_anchor_epoch
        {
            return Err(TrustAnchorError::InvalidInput(
                "invalid replay chain bounds",
            ));
        }

        let span = expected_anchor_epoch
            .checked_sub(expected_origin_epoch)
            .and_then(|diff| diff.checked_add(1))
            .ok_or(TrustAnchorError::EpochExhausted)?;
        let Ok(expected_len) = usize::try_from(span) else {
            return Err(TrustAnchorError::ReplaySpanExceedsLimit {
                required_span: span,
                max_replay_entries: self.max_replay_entries,
            });
        };
        if expected_len > self.max_replay_entries {
            return Err(TrustAnchorError::ReplaySpanExceedsLimit {
                required_span: span,
                max_replay_entries: self.max_replay_entries,
            });
        }
        if entries.len() > self.max_replay_entries {
            return Err(TrustAnchorError::ReplaySpanExceedsLimit {
                required_span: u64::try_from(entries.len()).unwrap_or(u64::MAX),
                max_replay_entries: self.max_replay_entries,
            });
        }
        if entries.len() != expected_len {
            return Err(TrustAnchorError::ChainBroken {
                sequence: entries
                    .last()
                    .map_or(expected_origin_epoch, |entry| entry.record.sequence),
            });
        }

        // Structural pre-pass before any expensive post-quantum signature verification.
        self.policy.validate_binding_configuration()?;
        let mut expected_seq = expected_origin_epoch;
        let mut prev_digest: Option<Sha512Digest> = None;
        let mut prev_monotonic: Option<(FloorVector, u64)> = None;
        let mut chain_anchor_id: Option<AnchorId> = None;
        let mut chain_trust_coord: Option<(u64, u64)> = None;
        for entry in entries {
            if entry.record.tenant_id != *expected_tenant {
                return Err(TrustAnchorError::TenantMismatch);
            }
            self.policy.validate_anchor_id(entry.anchor_id)?;
            if let Some(expected_anchor) = chain_anchor_id {
                if entry.anchor_id != expected_anchor {
                    return Err(TrustAnchorError::CoordinateMismatch);
                }
            } else {
                chain_anchor_id = Some(entry.anchor_id);
            }
            self.policy
                .validate_checkpoint_trust(entry.record.trust_root_id, entry.record.role_id)?;
            self.policy
                .validate_key_set_epoch(entry.record.key_set_epoch)?;
            if let Some((expected_root, expected_role)) = chain_trust_coord {
                if entry.record.trust_root_id != expected_root
                    || entry.record.role_id != expected_role
                {
                    return Err(TrustAnchorError::CoordinateMismatch);
                }
            } else {
                chain_trust_coord = Some((entry.record.trust_root_id, entry.record.role_id));
            }
            if entry.record.sequence != expected_seq {
                return Err(TrustAnchorError::ChainBroken {
                    sequence: entry.record.sequence,
                });
            }
            if let Some(prev) = prev_digest {
                if entry.record.prev_checkpoint_digest != prev {
                    return Err(TrustAnchorError::ChainBroken {
                        sequence: entry.record.sequence,
                    });
                }
            } else if expected_origin_epoch == 1
                && entry.record.prev_checkpoint_digest != GENESIS_PREV_DIGEST
            {
                return Err(TrustAnchorError::ChainBroken { sequence: 1 });
            }
            if let Some((prev_floors, prev_key_set_epoch)) = prev_monotonic
                && !crate::authority::is_monotonic_successor(
                    prev_floors,
                    prev_key_set_epoch,
                    entry.record.floors,
                    entry.record.key_set_epoch,
                )
            {
                return Err(TrustAnchorError::SequenceRegression {
                    current: entry.record.sequence.saturating_sub(1),
                    candidate: entry.record.sequence,
                });
            }
            prev_digest = Some(entry.checkpoint_digest);
            prev_monotonic = Some((entry.record.floors, entry.record.key_set_epoch));
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or(TrustAnchorError::EpochExhausted)?;
        }

        let Some(last) = entries.last() else {
            return Err(TrustAnchorError::InvalidInput("empty replay chain"));
        };
        if last.record.sequence != expected_anchor_epoch
            || last.checkpoint_digest != *expected_anchor_digest
        {
            return Err(TrustAnchorError::ChainBroken {
                sequence: last.record.sequence,
            });
        }

        for entry in entries {
            self.verify_checkpoint_entry(entry)?;
        }

        let Some(first) = entries.first() else {
            return Err(TrustAnchorError::InvalidInput("missing replay origin"));
        };
        Ok(AssertedReplayChain::AssertedComplete {
            origin: AnchoredCheckpoint {
                epoch: first.record.sequence,
                digest: first.checkpoint_digest,
            },
        })
    }

    /// Convert a transport fresh-head result into a kernel [`AnchorRead`], consuming a single-use
    /// [`IssuedAnchorChallenge`] and enforcing durable per-tenant `signing_key_set_epoch` floor
    /// ratcheting and anchor-pin continuity via `signing_epoch_floor_store`.
    #[must_use]
    pub fn to_anchor_read(
        &self,
        head_result: Result<SignedFreshHead, AnchorTransportError>,
        challenge: IssuedAnchorChallenge,
        pin_scope: &AnchorPinScope,
        signing_epoch_floor_store: &dyn SigningEpochFloorStore,
    ) -> AnchorRead {
        match head_result {
            Err(
                AnchorTransportError::Unavailable(_)
                | AnchorTransportError::TimeoutUncertain(_)
                | AnchorTransportError::LockContention(_),
            ) => AnchorRead::Missing,
            Err(AnchorTransportError::PreCommitRejected(_) | AnchorTransportError::Protocol(_)) => {
                AnchorRead::Unverifiable
            }
            Ok(head) => {
                match self.verify_fresh_head(&head, challenge, pin_scope, signing_epoch_floor_store)
                {
                    Ok(AnchorHeadPayload::Anchored {
                        tenant_id,
                        latest_floors,
                        ..
                    }) => AnchorRead::AssertedFreshVerified {
                        tenant_id,
                        floors: latest_floors,
                    },
                    Ok(AnchorHeadPayload::Empty { .. }) => AnchorRead::Missing,
                    Err(TrustAnchorError::StaleNonce) => AnchorRead::Stale,
                    Err(_) => AnchorRead::Unverifiable,
                }
            }
        }
    }

    /// Convert a transport fresh-head result into a witness-gated [`AssertedReconcileAnchorRead`]
    /// for storage-neutral reconciliation orchestration, consuming a single-use
    /// [`IssuedAnchorChallenge`] and enforcing durable per-tenant `signing_key_set_epoch` floor
    /// ratcheting and anchor-pin continuity via `signing_epoch_floor_store`.
    #[must_use]
    pub fn to_asserted_anchor_read(
        &self,
        head_result: Result<SignedFreshHead, AnchorTransportError>,
        challenge: IssuedAnchorChallenge,
        pin_scope: &AnchorPinScope,
        signing_epoch_floor_store: &dyn SigningEpochFloorStore,
    ) -> AssertedReconcileAnchorRead {
        lift_anchor_read_to_asserted(self.to_anchor_read(
            head_result,
            challenge,
            pin_scope,
            signing_epoch_floor_store,
        ))
    }

    /// Verify `head_result` against a single-use [`IssuedAnchorChallenge`] and durable
    /// `signing_epoch_floor_store`, then reconcile `restored` floors with `receipts` via
    /// [`munio_kernel::trust::reconcile`].
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "reconcile requires explicit pin-scope and durable signing-epoch floor store alongside freshness and receipt inputs"
    )]
    pub fn evaluate_reconcile(
        &self,
        challenge: IssuedAnchorChallenge,
        pin_scope: &AnchorPinScope,
        signing_epoch_floor_store: &dyn SigningEpochFloorStore,
        restored: &RestoredFloorObservation,
        head_result: Result<SignedFreshHead, AnchorTransportError>,
        receipts: &[FloorReceiptObservation],
        max_receipt_advance: u64,
    ) -> ReconcileOutcome {
        let expected_tenant = challenge.tenant_id().clone();
        let anchor_read =
            self.to_anchor_read(head_result, challenge, pin_scope, signing_epoch_floor_store);
        reconcile(
            &expected_tenant,
            restored,
            &anchor_read,
            receipts,
            max_receipt_advance,
        )
    }

    fn map_replay_evidence_to_asserted_chain(
        &self,
        head: &AnchoredHeadBounds<'_>,
        backup_epoch: u64,
        replay_evidence: RestoreReplayEvidence<'_>,
    ) -> Result<AssertedReplayChain, ()> {
        match replay_evidence {
            RestoreReplayEvidence::NotProvided => Ok(AssertedReplayChain::Incomplete),
            RestoreReplayEvidence::Compacted { earliest_retained } => {
                if earliest_retained == 0
                    || earliest_retained != head.earliest_retained_sequence
                    || earliest_retained > head.latest_sequence
                    || (backup_epoch <= head.latest_sequence && earliest_retained <= backup_epoch)
                {
                    return Err(());
                }
                Ok(AssertedReplayChain::Incomplete)
            }
            RestoreReplayEvidence::Entries(_)
                if backup_epoch == 0
                    || backup_epoch > head.latest_sequence
                    || self.replay_span_exceeds_limit(backup_epoch, head.latest_sequence) =>
            {
                Ok(AssertedReplayChain::Incomplete)
            }
            RestoreReplayEvidence::Entries(entries) => {
                if entries
                    .iter()
                    .any(|entry| entry.anchor_id != head.head_anchor_id)
                {
                    return Err(());
                }
                self.verify_replay_chain(
                    head.expected_tenant,
                    entries,
                    backup_epoch,
                    head.latest_sequence,
                    head.latest_checkpoint_digest,
                )
                .map_err(|_| ())
            }
        }
    }

    /// Verify `input.head_result` and `input.replay_evidence` into a typed kernel
    /// [`RestoreAnchorRead`], consuming `input.challenge` and enforcing durable
    /// `signing_key_set_epoch` floor ratcheting and anchor-pin continuity via
    /// `input.signing_epoch_floor_store`.
    ///
    /// Missing replay evidence (`RestoreReplayEvidence::NotProvided`), a valid compacted-history
    /// boundary (`RestoreReplayEvidence::Compacted`), or out-of-range replay requests
    /// (`backup_epoch == 0`, `backup_epoch > latest_sequence`, or replay span above
    /// `max_replay_entries`) map uniformly to [`AssertedReplayChain::Incomplete`], whereas
    /// cryptographic tampering, signature failure, signing-epoch regression, tenant mismatch,
    /// invalid compaction bounds, or broken hash-chain linkage fail closed as
    /// [`RestoreAnchorRead::Unverifiable`].
    #[must_use]
    pub fn to_restore_anchor_read(&self, input: RestoreAdmissionInput<'_>) -> RestoreAnchorRead {
        let RestoreAdmissionInput {
            challenge,
            anchor_pin_scope,
            signing_epoch_floor_store,
            backup_epoch,
            head_result,
            replay_evidence,
            ..
        } = input;
        match head_result {
            Err(
                AnchorTransportError::Unavailable(_)
                | AnchorTransportError::TimeoutUncertain(_)
                | AnchorTransportError::LockContention(_),
            ) => RestoreAnchorRead::Missing,
            Err(AnchorTransportError::PreCommitRejected(_) | AnchorTransportError::Protocol(_)) => {
                RestoreAnchorRead::Unverifiable
            }
            Ok(head) => {
                let expected_tenant = challenge.tenant_id().clone();
                match self.verify_fresh_head(
                    &head,
                    challenge,
                    &anchor_pin_scope,
                    signing_epoch_floor_store,
                ) {
                    Ok(AnchorHeadPayload::Empty { .. }) => RestoreAnchorRead::Missing,
                    Ok(AnchorHeadPayload::Anchored {
                        anchor_id: head_anchor_id,
                        tenant_id,
                        latest_sequence,
                        latest_checkpoint_digest,
                        earliest_retained_sequence,
                        ..
                    }) => {
                        let Ok(replay_chain) = self.map_replay_evidence_to_asserted_chain(
                            &AnchoredHeadBounds {
                                expected_tenant: &expected_tenant,
                                head_anchor_id,
                                latest_sequence,
                                earliest_retained_sequence,
                                latest_checkpoint_digest: &latest_checkpoint_digest,
                            },
                            backup_epoch,
                            replay_evidence,
                        ) else {
                            return RestoreAnchorRead::Unverifiable;
                        };
                        RestoreAnchorRead::AssertedFreshVerified {
                            tenant_id,
                            anchor_epoch: latest_sequence,
                            anchor_digest: latest_checkpoint_digest,
                            replay_chain,
                        }
                    }
                    Err(TrustAnchorError::StaleNonce) => RestoreAnchorRead::Stale,
                    Err(_) => RestoreAnchorRead::Unverifiable,
                }
            }
        }
    }

    /// Verify `input.head_result` and `input.replay_evidence` into a witness-gated
    /// [`AssertedRestoreAnchorRead`] for storage-neutral restore admission orchestration,
    /// consuming `input.challenge` and enforcing durable `signing_key_set_epoch` floor ratcheting
    /// and anchor-pin continuity via `input.signing_epoch_floor_store`.
    ///
    /// Fails closed to [`AssertedRestoreAnchorRead::unverifiable`] if verification fails or if
    /// the observed anchor epoch falls outside `1..=MAX_ADMITTED_FLOOR_EPOCH`.
    #[must_use]
    pub fn to_asserted_restore_anchor_read(
        &self,
        input: RestoreAdmissionInput<'_>,
    ) -> AssertedRestoreAnchorRead {
        lift_restore_anchor_read_to_asserted(self.to_restore_anchor_read(input))
    }

    /// Verify `input.head_result` and `input.replay_evidence` (enforcing durable
    /// `signing_key_set_epoch` floor ratcheting via `input.signing_epoch_floor_store`), then
    /// evaluate epoch-fenced restore admission via [`munio_kernel::trust::restore_admission`],
    /// consuming `input.challenge`.
    #[must_use]
    pub fn evaluate_restore_admission(&self, input: RestoreAdmissionInput<'_>) -> RestoreDecision {
        let expected_tenant = input.challenge.tenant_id().clone();
        let backup_tenant = input.backup_tenant;
        let backup_epoch = input.backup_epoch;
        let backup_digest = input.backup_digest;
        let local_epoch = input.local_epoch;
        let restore_anchor_read = self.to_restore_anchor_read(input);

        restore_admission(
            &expected_tenant,
            backup_tenant,
            backup_epoch,
            backup_digest,
            local_epoch,
            &restore_anchor_read,
        )
    }

    pub(super) fn build_restore_anchor_read_from_transport<T: AnchorTransport>(
        &self,
        transport: &T,
        challenge: IssuedAnchorChallenge,
        backup_epoch: u64,
        head_admission_guard: &mut impl FnMut(&AnchorHeadPayload) -> Result<(), TrustAnchorError>,
    ) -> RestoreAnchorRead {
        let expected_tenant = challenge.tenant_id().clone();
        let head_result = transport.read_fresh_head(&expected_tenant, challenge.nonce());
        match &head_result {
            Err(
                AnchorTransportError::Unavailable(_)
                | AnchorTransportError::TimeoutUncertain(_)
                | AnchorTransportError::LockContention(_),
            ) => RestoreAnchorRead::Missing,
            Err(AnchorTransportError::PreCommitRejected(_) | AnchorTransportError::Protocol(_)) => {
                RestoreAnchorRead::Unverifiable
            }
            Ok(head) => match self.verify_fresh_head_signature_only(
                head,
                challenge.tenant_id(),
                challenge.nonce(),
            ) {
                Ok(verified) => {
                    if head_admission_guard(&verified).is_err() {
                        return RestoreAnchorRead::Unverifiable;
                    }
                    match verified {
                        AnchorHeadPayload::Empty { .. } => RestoreAnchorRead::Missing,
                        AnchorHeadPayload::Anchored {
                            anchor_id: head_anchor_id,
                            tenant_id,
                            latest_sequence,
                            latest_checkpoint_digest,
                            earliest_retained_sequence,
                            ..
                        } => {
                            let fetched_entries;
                            let replay_evidence = if backup_epoch == 0
                                || backup_epoch > latest_sequence
                                || self.replay_span_exceeds_limit(backup_epoch, latest_sequence)
                            {
                                RestoreReplayEvidence::NotProvided
                            } else {
                                let Ok(expected_span) = usize::try_from(
                                    latest_sequence
                                        .saturating_sub(backup_epoch)
                                        .saturating_add(1),
                                ) else {
                                    return RestoreAnchorRead::Unverifiable;
                                };
                                match transport.replay_range(
                                    &expected_tenant,
                                    backup_epoch,
                                    expected_span,
                                ) {
                                    Ok(mut entries) => {
                                        // Bound the verified slice strictly to `backup_epoch..=latest_sequence`
                                        // so concurrent appends arriving after `read_fresh_head` cannot trigger
                                        // a spurious chain-tail mismatch against `latest_checkpoint_digest`.
                                        entries.truncate(expected_span);
                                        fetched_entries = entries;
                                        RestoreReplayEvidence::Entries(&fetched_entries)
                                    }
                                    Err(AnchorTransportError::Protocol(
                                        TrustAnchorError::HistoryCompacted {
                                            earliest_retained,
                                            ..
                                        },
                                    )) => {
                                        if earliest_retained != earliest_retained_sequence {
                                            return RestoreAnchorRead::Unverifiable;
                                        }
                                        RestoreReplayEvidence::Compacted { earliest_retained }
                                    }
                                    Err(
                                        AnchorTransportError::Unavailable(_)
                                        | AnchorTransportError::TimeoutUncertain(_)
                                        | AnchorTransportError::LockContention(_),
                                    ) => RestoreReplayEvidence::NotProvided,
                                    Err(
                                        AnchorTransportError::PreCommitRejected(_)
                                        | AnchorTransportError::Protocol(_),
                                    ) => {
                                        return RestoreAnchorRead::Unverifiable;
                                    }
                                }
                            };
                            let Ok(replay_chain) = self.map_replay_evidence_to_asserted_chain(
                                &AnchoredHeadBounds {
                                    expected_tenant: &expected_tenant,
                                    head_anchor_id,
                                    latest_sequence,
                                    earliest_retained_sequence,
                                    latest_checkpoint_digest: &latest_checkpoint_digest,
                                },
                                backup_epoch,
                                replay_evidence,
                            ) else {
                                return RestoreAnchorRead::Unverifiable;
                            };
                            RestoreAnchorRead::AssertedFreshVerified {
                                tenant_id,
                                anchor_epoch: latest_sequence,
                                anchor_digest: latest_checkpoint_digest,
                                replay_chain,
                            }
                        }
                    }
                }
                Err(TrustAnchorError::StaleNonce) => RestoreAnchorRead::Stale,
                Err(_) => RestoreAnchorRead::Unverifiable,
            },
        }
    }

    pub(super) fn evaluate_restore_admission_from_transport<T: AnchorTransport>(
        &self,
        transport: &T,
        challenge: IssuedAnchorChallenge,
        query: &LiveRestoreQuery<'_>,
        head_admission_guard: &mut impl FnMut(&AnchorHeadPayload) -> Result<(), TrustAnchorError>,
    ) -> RestoreDecision {
        let restore_anchor_read = self.build_restore_anchor_read_from_transport(
            transport,
            challenge,
            query.backup_epoch,
            head_admission_guard,
        );

        restore_admission(
            query.expected_tenant,
            query.backup_tenant,
            query.backup_epoch,
            query.backup_digest,
            query.local_epoch,
            &restore_anchor_read,
        )
    }
}

pub(super) fn lift_anchor_read_to_asserted(read: AnchorRead) -> AssertedReconcileAnchorRead {
    match read {
        AnchorRead::AssertedFreshVerified { tenant_id, floors } => {
            AssertedReconcileAnchorRead::asserted_verified(
                tenant_id,
                AnchoredFloorSnapshot {
                    trust_floor: floors.trust_floor,
                    revocation_epoch: floors.revocation_epoch,
                    profile_epoch: floors.profile_epoch,
                    recovery_generation: floors.recovery_generation,
                },
            )
        }
        AnchorRead::Stale => AssertedReconcileAnchorRead::stale(),
        AnchorRead::Missing => AssertedReconcileAnchorRead::missing(),
        AnchorRead::Unverifiable => AssertedReconcileAnchorRead::unverifiable(),
    }
}

pub(super) fn lift_restore_anchor_read_to_asserted(
    read: RestoreAnchorRead,
) -> AssertedRestoreAnchorRead {
    match read {
        RestoreAnchorRead::AssertedFreshVerified {
            tenant_id,
            anchor_epoch,
            anchor_digest,
            replay_chain,
        } => {
            let Ok(checkpoint) = AssertedAnchorCheckpoint::asserted_verified(FloorCheckpoint {
                tenant_id,
                epoch: anchor_epoch,
                state_digest: anchor_digest,
            }) else {
                return AssertedRestoreAnchorRead::unverifiable();
            };
            let replay_origin = match replay_chain {
                AssertedReplayChain::AssertedComplete { origin } => Some(AnchoredReplayOrigin {
                    epoch: origin.epoch,
                    digest: origin.digest,
                }),
                AssertedReplayChain::Incomplete => None,
            };
            AssertedRestoreAnchorRead::asserted_verified(checkpoint, replay_origin)
        }
        RestoreAnchorRead::Stale => AssertedRestoreAnchorRead::stale(),
        RestoreAnchorRead::Missing => AssertedRestoreAnchorRead::missing(),
        RestoreAnchorRead::Unverifiable => AssertedRestoreAnchorRead::unverifiable(),
    }
}

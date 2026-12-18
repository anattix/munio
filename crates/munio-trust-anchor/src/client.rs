//! Anchor signature verification, replay-chain validation, two-phase anchor-first coordination,
//! and `FreshnessAnchor` port integration.

use core::fmt;
use std::collections::{BTreeSet, VecDeque};
use std::sync::Mutex;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{FloorCheckpoint, FreshnessAnchor};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, SignatureDomain, SignatureSuite,
    VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, TrustedComponentKey, verify_cosignature_envelope_with_policy,
};
use munio_custody::sign::SignatureSigner;
use munio_kernel::trust::{
    AdvanceOutcome, AnchorAckRecord, AnchorAckState, AnchorRead, AnchoredCheckpoint,
    AssertedReplayChain, FloorReceiptObservation, FloorVector, PendingAdvance, ReconcileOutcome,
    RestoreAnchorRead, RestoreDecision, RestoredFloorObservation, commit_advance,
    evaluate_trust_floor, reconcile, restore_admission,
};

use crate::authority::FileAnchorAuthority;
use crate::codec::{
    decode_ack_subject, decode_checkpoint_subject, decode_fresh_head_subject,
    decode_rollover_subject,
};
use crate::error::TrustAnchorError;
use crate::model::{
    AnchorHeadPayload, AnchorNonce, AnchoredFloorRecord, GENESIS_PREV_DIGEST,
    IssuedAnchorChallenge, SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead,
    SignedRolloverMarker,
};

/// Default maximum number of challenge nonces tracked per client/coordinator instance for
/// in-process replay deduplication.
///
/// Arbitrary [`NonceProvider`] implementations — and all generic `new(...)` constructors — fail
/// closed with [`TrustAnchorError::NonceQuotaExhausted`] once this lifetime quota is reached
/// because deterministic or non-CSPRNG sources can collide across an eviction window. Vetted
/// 256-bit CSPRNG providers implementing the sealed [`CsprngNonceProvider`] trait (such as
/// [`OsRngNonceProvider`]) enable bounded sliding-window deduplication via `with_os_rng` or
/// `with_csprng_sliding_window`, or perform explicit rotation via `rotate_csprng_nonce_tracker`.
pub const DEFAULT_MAX_TRACKED_NONCES: usize = 65_536;

/// Hard upper ceiling on the number of challenge nonces tracked in memory by
/// [`AnchorChallengeIssuer`], [`AnchorFirstCoordinator`], or [`VerifiedFreshnessAnchorClient`].
///
/// Prevents unbounded in-memory nonce sets when callers configure custom tracking limits or
/// sliding windows.
pub const MAX_TRACKED_NONCES_CEILING: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonceTrackingPolicy {
    StrictLifetimeQuota,
    SlidingWindow,
}

#[derive(Debug)]
struct NonceTracker {
    used: BTreeSet<AnchorNonce>,
    order: VecDeque<AnchorNonce>,
    max_tracked: usize,
    policy: NonceTrackingPolicy,
}

impl NonceTracker {
    const fn new() -> Self {
        Self {
            used: BTreeSet::new(),
            order: VecDeque::new(),
            max_tracked: DEFAULT_MAX_TRACKED_NONCES,
            policy: NonceTrackingPolicy::StrictLifetimeQuota,
        }
    }

    const fn new_sliding_window() -> Self {
        Self {
            used: BTreeSet::new(),
            order: VecDeque::new(),
            max_tracked: DEFAULT_MAX_TRACKED_NONCES,
            policy: NonceTrackingPolicy::SlidingWindow,
        }
    }

    fn set_max_tracked(&mut self, max_tracked: usize) -> Result<(), TrustAnchorError> {
        if max_tracked == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "max_tracked_nonces must be positive",
            ));
        }
        if max_tracked > MAX_TRACKED_NONCES_CEILING {
            return Err(TrustAnchorError::InvalidInput(
                "max_tracked_nonces exceeds MAX_TRACKED_NONCES_CEILING",
            ));
        }
        self.max_tracked = max_tracked;
        if self.policy == NonceTrackingPolicy::SlidingWindow {
            self.evict_excess();
        }
        Ok(())
    }

    fn enable_sliding_window(&mut self, window_size: usize) -> Result<(), TrustAnchorError> {
        if window_size == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "nonce sliding window size must be positive",
            ));
        }
        if window_size > MAX_TRACKED_NONCES_CEILING {
            return Err(TrustAnchorError::InvalidInput(
                "nonce sliding window size exceeds MAX_TRACKED_NONCES_CEILING",
            ));
        }
        self.policy = NonceTrackingPolicy::SlidingWindow;
        self.max_tracked = window_size;
        self.evict_excess();
        Ok(())
    }

    fn rotate(&mut self) {
        self.used.clear();
        self.order.clear();
    }

    fn evict_excess(&mut self) {
        while self.used.len() > self.max_tracked {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            let _ = self.used.remove(&oldest);
        }
    }

    fn record(&mut self, nonce: AnchorNonce) -> Result<(), TrustAnchorError> {
        if self.used.contains(&nonce) {
            return Err(TrustAnchorError::StaleNonce);
        }
        match self.policy {
            NonceTrackingPolicy::StrictLifetimeQuota => {
                if self.used.len() >= self.max_tracked {
                    return Err(TrustAnchorError::NonceQuotaExhausted);
                }
                let _ = self.used.insert(nonce);
                self.order.push_back(nonce);
                Ok(())
            }
            NonceTrackingPolicy::SlidingWindow => {
                while self.used.len() >= self.max_tracked {
                    let Some(oldest) = self.order.pop_front() else {
                        break;
                    };
                    let _ = self.used.remove(&oldest);
                }
                let _ = self.used.insert(nonce);
                self.order.push_back(nonce);
                Ok(())
            }
        }
    }
}

/// Stateful issuer of single-use [`IssuedAnchorChallenge`] values enforcing in-process nonce
/// deduplication and quota bounds.
///
/// Generic `new(...)` constructors enforce strict lifetime nonce quotas
/// ([`DEFAULT_MAX_TRACKED_NONCES`]) and fail closed with [`TrustAnchorError::NonceQuotaExhausted`].
/// Long-lived issuers backed by a vetted 256-bit [`CsprngNonceProvider`] (such as
/// [`OsRngNonceProvider`]) can construct via [`Self::with_os_rng`], opt into bounded
/// sliding-window deduplication via [`Self::with_csprng_sliding_window`], or explicitly rotate via
/// [`Self::rotate_csprng_nonce_tracker`].
///
/// Non-CSPRNG providers cannot opt into sliding-window eviction or tracker rotation:
///
/// ```compile_fail
/// use munio_trust_anchor::{AnchorChallengeIssuer, AnchorNonce, NonceProvider, TrustAnchorError};
///
/// struct CounterNonce;
/// impl NonceProvider for CounterNonce {
///     fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
///         AnchorNonce::from_bytes([9u8; 32])
///     }
/// }
///
/// let _ = AnchorChallengeIssuer::new(CounterNonce).with_csprng_sliding_window(8);
/// ```
///
/// ```compile_fail
/// use munio_trust_anchor::{AnchorChallengeIssuer, AnchorNonce, NonceProvider, TrustAnchorError};
///
/// struct CounterNonce;
/// impl NonceProvider for CounterNonce {
///     fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
///         AnchorNonce::from_bytes([10u8; 32])
///     }
/// }
///
/// let mut issuer = AnchorChallengeIssuer::new(CounterNonce);
/// issuer.rotate_csprng_nonce_tracker();
/// ```
pub struct AnchorChallengeIssuer<N: NonceProvider> {
    nonces: N,
    nonce_tracker: NonceTracker,
}

impl<N: NonceProvider> AnchorChallengeIssuer<N> {
    /// Construct a challenge issuer with strict lifetime nonce quota
    /// ([`DEFAULT_MAX_TRACKED_NONCES`]).
    #[must_use]
    pub const fn new(nonces: N) -> Self {
        Self {
            nonces,
            nonce_tracker: NonceTracker::new(),
        }
    }

    /// Configure the maximum number of tracked nonces before failing closed with
    /// [`TrustAnchorError::NonceQuotaExhausted`] under strict lifetime tracking (or evicting the
    /// oldest tracked nonce when sliding-window mode is enabled on a vetted CSPRNG provider).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `max_tracked_nonces == 0` or exceeds
    /// [`MAX_TRACKED_NONCES_CEILING`].
    pub fn with_max_tracked_nonces(
        mut self,
        max_tracked_nonces: usize,
    ) -> Result<Self, TrustAnchorError> {
        self.nonce_tracker.set_max_tracked(max_tracked_nonces)?;
        Ok(self)
    }

    /// Issue a fresh, single-use [`IssuedAnchorChallenge`] bound to `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if nonce generation fails, the provider repeats an already
    /// tracked nonce ([`TrustAnchorError::StaleNonce`]), or the strict lifetime quota is exhausted
    /// ([`TrustAnchorError::NonceQuotaExhausted`]).
    pub fn issue(
        &mut self,
        tenant_id: TenantId,
    ) -> Result<IssuedAnchorChallenge, TrustAnchorError> {
        let nonce = self.nonces.next_nonce()?;
        self.nonce_tracker.record(nonce)?;
        Ok(IssuedAnchorChallenge::new_issued(tenant_id, nonce))
    }
}

impl AnchorChallengeIssuer<OsRngNonceProvider> {
    /// Construct a long-lived challenge issuer backed by [`OsRngNonceProvider`] with bounded
    /// sliding-window nonce deduplication ([`DEFAULT_MAX_TRACKED_NONCES`]) enabled by default.
    #[must_use]
    pub const fn with_os_rng() -> Self {
        Self {
            nonces: OsRngNonceProvider,
            nonce_tracker: NonceTracker::new_sliding_window(),
        }
    }
}

impl<N: CsprngNonceProvider> AnchorChallengeIssuer<N> {
    /// Enable bounded sliding-window nonce deduplication for a long-lived issuer backed by a
    /// vetted 256-bit [`CsprngNonceProvider`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `window_size == 0` or exceeds
    /// [`MAX_TRACKED_NONCES_CEILING`].
    pub fn with_csprng_sliding_window(
        mut self,
        window_size: usize,
    ) -> Result<Self, TrustAnchorError> {
        self.nonce_tracker.enable_sliding_window(window_size)?;
        Ok(self)
    }

    /// Explicitly rotate (clear) the in-process deduplication set for an issuer backed by a vetted
    /// 256-bit [`CsprngNonceProvider`].
    pub fn rotate_csprng_nonce_tracker(&mut self) {
        self.nonce_tracker.rotate();
    }
}

/// Default maximum number of checkpoint entries accepted in a single client replay-chain
/// verification before failing closed.
pub const DEFAULT_MAX_CLIENT_REPLAY_ENTRIES: usize = 4_096;

/// Typed replay evidence supplied to [`AnchorVerifier::to_restore_anchor_read`] and
/// [`AnchorVerifier::evaluate_restore_admission`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreReplayEvidence<'a> {
    /// No replay chain was fetched or supplied.
    NotProvided,
    /// Contiguous signed checkpoint entries covering `backup_epoch..=anchor_epoch`.
    Entries(&'a [SignedCheckpointEntry]),
    /// The anchor compacted history past `backup_epoch`, retaining entries from
    /// `earliest_retained` onward.
    Compacted {
        /// Earliest retained checkpoint sequence in the compacted anchor log.
        earliest_retained: u64,
    },
}

/// Transport-level failure when talking to an independent freshness anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorTransportError {
    /// Anchor endpoint could not be reached before submission.
    Unavailable(String),
    /// Request may have reached the anchor, but the acknowledgement outcome is unknown.
    TimeoutUncertain(String),
    /// Anchor lock was contended past the bounded wait deadline; caller may safely retry.
    LockContention(String),
    /// Anchor responded with a typed protocol error.
    Protocol(TrustAnchorError),
}

impl AnchorTransportError {
    /// Return `true` when this transport failure is transient and safe for the caller to retry
    /// idempotently.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Unavailable(_) | Self::TimeoutUncertain(_) | Self::LockContention(_)
        )
    }
}

impl fmt::Display for AnchorTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "freshness anchor unavailable: {msg}"),
            Self::TimeoutUncertain(msg) => {
                write!(f, "freshness anchor acknowledgement uncertain: {msg}")
            }
            Self::LockContention(msg) => {
                write!(f, "freshness anchor lock contended (retryable): {msg}")
            }
            Self::Protocol(err) => write!(f, "freshness anchor protocol error: {err}"),
        }
    }
}

impl std::error::Error for AnchorTransportError {}

/// Transport boundary decoupling anchor clients from the hosting process or network protocol.
pub trait AnchorTransport {
    /// Append `record` to the independent anchor and return its co-signed acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`AnchorTransportError`] if unreachable, timed out, or rejected by the anchor.
    fn append_checkpoint(
        &mut self,
        record: AnchoredFloorRecord,
    ) -> Result<SignedAnchorAck, AnchorTransportError>;

    /// Query a fresh challenge-nonce-bound head for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`AnchorTransportError`] if unreachable, timed out, or rejected by the anchor.
    fn read_fresh_head(
        &self,
        tenant_id: &TenantId,
        nonce: AnchorNonce,
    ) -> Result<SignedFreshHead, AnchorTransportError>;

    /// Look up a persisted anchored checkpoint by `checkpoint_digest` within `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`AnchorTransportError`] if unreachable, timed out, or rejected by the anchor.
    fn lookup_by_digest(
        &self,
        tenant_id: &TenantId,
        checkpoint_digest: &Sha512Digest,
    ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError>;

    /// Fetch the contiguous anchor replay chain starting at `from_sequence_inclusive`.
    ///
    /// Transport implementations SHOULD enforce response-size and entry-count budgets before
    /// allocating unbounded checkpoint vectors.
    ///
    /// # Errors
    ///
    /// Returns [`AnchorTransportError`] if unreachable, timed out, or rejected by the anchor.
    fn replay_from(
        &self,
        tenant_id: &TenantId,
        from_sequence_inclusive: u64,
    ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError>;

    /// Fetch at most `max_entries` contiguous anchor checkpoint entries starting at
    /// `from_sequence_inclusive`.
    ///
    /// Implementations MUST bound disk reads, network responses, and signature verification to
    /// `max_entries` before materializing the returned vector so single-sequence verification and
    /// bounded restore spans never materialize an unbounded log tail.
    ///
    /// # Errors
    ///
    /// Returns [`AnchorTransportError`] if unreachable, timed out, or rejected by the anchor.
    fn replay_range(
        &self,
        tenant_id: &TenantId,
        from_sequence_inclusive: u64,
        max_entries: usize,
    ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError>;
}

fn map_authority_error(err: TrustAnchorError) -> AnchorTransportError {
    match err {
        TrustAnchorError::LockContention => {
            AnchorTransportError::LockContention(String::from("anchor directory lock contended"))
        }
        other => AnchorTransportError::Protocol(other),
    }
}

impl<S: SignatureSigner> AnchorTransport for FileAnchorAuthority<S> {
    fn append_checkpoint(
        &mut self,
        record: AnchoredFloorRecord,
    ) -> Result<SignedAnchorAck, AnchorTransportError> {
        self.append_checkpoint(record).map_err(map_authority_error)
    }

    fn read_fresh_head(
        &self,
        tenant_id: &TenantId,
        nonce: AnchorNonce,
    ) -> Result<SignedFreshHead, AnchorTransportError> {
        self.read_fresh_head(tenant_id, nonce)
            .map_err(map_authority_error)
    }

    fn lookup_by_digest(
        &self,
        tenant_id: &TenantId,
        checkpoint_digest: &Sha512Digest,
    ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
        self.lookup_by_digest(tenant_id, checkpoint_digest)
            .map_err(map_authority_error)
    }

    fn replay_from(
        &self,
        tenant_id: &TenantId,
        from_sequence_inclusive: u64,
    ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
        self.replay_from(tenant_id, from_sequence_inclusive)
            .map_err(map_authority_error)
    }

    fn replay_range(
        &self,
        tenant_id: &TenantId,
        from_sequence_inclusive: u64,
        max_entries: usize,
    ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
        self.replay_range(tenant_id, from_sequence_inclusive, max_entries)
            .map_err(map_authority_error)
    }
}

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
    /// Verification fails closed when this slice is empty unless explicitly opted out via
    /// [`Self::with_bootstrap_empty_governance_keys`].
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
    allow_empty_governance_keys: bool,
}

impl<'a> AnchorCryptoPolicy<'a> {
    /// Construct a genesis (epoch 0, no exception) policy bound to `profile` and `suite`.
    ///
    /// Reduced suites such as `mns2` still fail closed unless a verified
    /// [`VerifiedProfileException`] and matching trust root binding are supplied. Callers must
    /// populate [`Self::governance_keys`] (or explicitly invoke
    /// [`Self::with_bootstrap_empty_governance_keys`]), [`Self::checkpoint_trust_policy`], and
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

    /// Explicitly opt into an empty `governance_keys` list for bootstrap or isolated tests.
    ///
    /// Production callers MUST supply non-empty [`Self::governance_keys`] so governance/anchor
    /// key separation is enforced fail-closed.
    #[must_use]
    pub const fn with_bootstrap_empty_governance_keys(mut self) -> Self {
        self.allow_empty_governance_keys = true;
        self
    }

    /// Return `true` iff this policy explicitly opted into bootstrap empty-governance mode via
    /// [`Self::with_bootstrap_empty_governance_keys`].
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
            Some(KeySetEpochPolicy::Exact(_) | KeySetEpochPolicy::Range { .. }) => Ok(()),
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

    /// Enforce that governance keys are configured (unless explicitly opted out) and that no
    /// trusted freshness-anchor key overlaps with any governance / trust-root key configured in
    /// [`Self::governance_keys`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if `governance_keys` is empty without
    /// [`Self::with_bootstrap_empty_governance_keys`] enabled, or if any trusted anchor key shares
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

/// Cryptographic verification boundary for freshness-anchor acknowledgements, fresh heads, and
/// checkpoint replay chains.
///
/// Only after closed cryptographic policy evaluation, strict composite co-signature
/// AND-verification, and canonical subject decoding does this boundary construct `munio-kernel`
/// asserted-verified records.
#[derive(Clone, Copy)]
pub struct AnchorVerifier<'a> {
    policy: AnchorCryptoPolicy<'a>,
    trusted_keys: &'a [TrustedComponentKey],
    verifier: &'a dyn SignatureVerifier,
    max_replay_entries: usize,
}

impl<'a> AnchorVerifier<'a> {
    /// Construct a verifier bound to `policy`, `trusted_keys`, and a pure-Rust `verifier` with
    /// [`DEFAULT_MAX_CLIENT_REPLAY_ENTRIES`].
    #[must_use]
    pub const fn new(
        policy: AnchorCryptoPolicy<'a>,
        trusted_keys: &'a [TrustedComponentKey],
        verifier: &'a dyn SignatureVerifier,
    ) -> Self {
        Self {
            policy,
            trusted_keys,
            verifier,
            max_replay_entries: DEFAULT_MAX_CLIENT_REPLAY_ENTRIES,
        }
    }

    /// Configure the maximum number of checkpoint entries accepted in a single replay-chain
    /// verification.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `max_replay_entries == 0`.
    pub fn with_max_replay_entries(
        mut self,
        max_replay_entries: usize,
    ) -> Result<Self, TrustAnchorError> {
        if max_replay_entries == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "max_replay_entries must be positive",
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
    /// [`AnchorCryptoPolicy::with_bootstrap_empty_governance_keys`] enabled, or if any trusted
    /// anchor key shares a `key_id` or non-empty `public_key` with a governance key.
    pub fn ensure_key_separation(&self) -> Result<(), TrustAnchorError> {
        self.policy.ensure_key_separation(self.trusted_keys)
    }

    fn verify_envelope(
        &self,
        envelope: &CoSignatureEnvelope,
        err_msg: &'static str,
    ) -> Result<(), TrustAnchorError> {
        if envelope.canonical_subject.len() > crate::codec::MAX_CANONICAL_SUBJECT_BYTES {
            return Err(TrustAnchorError::CapacityExceeded(
                "canonical subject exceeds maximum byte size",
            ));
        }
        self.policy.validate_binding_configuration()?;
        self.ensure_key_separation()?;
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
            self.trusted_keys,
            self.verifier,
        )
        .map_err(|_| TrustAnchorError::VerificationFailed(err_msg))?;
        Ok(())
    }

    /// Cryptographically verify a [`SignedAnchorAck`] and lift it into a kernel
    /// [`AnchorAckRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if policy evaluation, co-signature
    /// verification, or subject decoding fails, or [`TrustAnchorError::CoordinateMismatch`] if
    /// the outer ack struct does not match the signed subject bytes.
    pub fn verify_ack(&self, ack: &SignedAnchorAck) -> Result<AnchorAckRecord, TrustAnchorError> {
        self.verify_envelope(&ack.envelope, "anchor ack co-signature invalid")?;

        let (decoded_coord, decoded_digest) = decode_ack_subject(&ack.envelope.canonical_subject)?;
        if decoded_coord != ack.coordinate || decoded_digest != ack.checkpoint_digest {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        self.policy
            .validate_checkpoint_trust(decoded_coord.trust_root_id, decoded_coord.role_id)?;

        Ok(AnchorAckRecord {
            tenant_id: decoded_coord.tenant_id,
            trust_root_id: decoded_coord.trust_root_id,
            role_id: decoded_coord.role_id,
            sequence: decoded_coord.sequence,
            checkpoint_digest: decoded_digest,
        })
    }

    /// Cryptographically verify a [`SignedFreshHead`] by consuming a single-use
    /// [`IssuedAnchorChallenge`] from [`AnchorChallengeIssuer`], enforcing tenant and challenge
    /// freshness binding.
    ///
    /// Because `challenge` is moved by value and is neither `Copy` nor `Clone`, a single issued
    /// challenge cannot be reused across two verifications:
    ///
    /// ```compile_fail
    /// use munio_contracts::ids::TenantId;
    /// use munio_crypto::roles::SignatureVerifier;
    /// use munio_trust_anchor::{
    ///     AnchorChallengeIssuer, AnchorCryptoPolicy, AnchorVerifier, SignedFreshHead,
    /// };
    ///
    /// struct DummyVerifier;
    /// impl SignatureVerifier for DummyVerifier {
    ///     fn verify_component(&self, _: &str, _: &[u8], _: &[u8], _: Option<&[u8]>, _: &[u8]) -> bool {
    ///         false
    ///     }
    /// }
    ///
    /// fn reuse_denied(head: &SignedFreshHead) {
    ///     let v = DummyVerifier;
    ///     let av = AnchorVerifier::new(AnchorCryptoPolicy::default_hybrid_genesis(), &[], &v);
    ///     let mut issuer = AnchorChallengeIssuer::with_os_rng();
    ///     if let Ok(tenant) = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab") {
    ///         if let Ok(challenge) = issuer.issue(tenant) {
    ///             let _ = av.verify_fresh_head(head, challenge);
    ///             // Reusing the same challenge fails to compile because it was moved.
    ///             let _ = av.verify_fresh_head(head, challenge);
    ///         }
    ///     }
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] on policy rejection, invalid signature, or
    /// tampered payload, [`TrustAnchorError::TenantMismatch`] on wrong tenant, or
    /// [`TrustAnchorError::StaleNonce`] when the signed nonce does not match `challenge`.
    pub fn verify_fresh_head(
        &self,
        head: &SignedFreshHead,
        challenge: IssuedAnchorChallenge,
    ) -> Result<AnchorHeadPayload, TrustAnchorError> {
        self.verify_fresh_head_signature_only(head, challenge.tenant_id(), challenge.nonce())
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
        self.policy.validate_key_set_epoch(key_set_epoch)?;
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
        self.verify_envelope(&head.envelope, "anchor fresh-head co-signature invalid")?;

        let decoded = decode_fresh_head_subject(&head.envelope.canonical_subject)?;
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
        if let AnchorHeadPayload::Anchored {
            trust_root_id,
            role_id,
            latest_key_set_epoch,
            ..
        } = &decoded
        {
            self.policy
                .validate_checkpoint_trust(*trust_root_id, *role_id)?;
            self.policy.validate_key_set_epoch(*latest_key_set_epoch)?;
        }
        Ok(decoded)
    }

    /// Cryptographically verify one [`SignedCheckpointEntry`], checking cryptographic policy,
    /// signature, canonical subject parity, checkpoint trust-coordinate and key-set-epoch
    /// policies, and domain-separated SHA-512 `checkpoint_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] on any policy, signature, payload,
    /// key-set-epoch, or digest mismatch, or [`TrustAnchorError::CoordinateMismatch`] if
    /// `(trust_root_id, role_id)` violates [`AnchorCryptoPolicy::checkpoint_trust_policy`].
    pub fn verify_checkpoint_entry(
        &self,
        entry: &SignedCheckpointEntry,
    ) -> Result<(), TrustAnchorError> {
        self.verify_envelope(&entry.envelope, "checkpoint entry co-signature invalid")?;

        let decoded = decode_checkpoint_subject(&entry.envelope.canonical_subject)?;
        if decoded != entry.record {
            return Err(TrustAnchorError::VerificationFailed(
                "checkpoint entry record does not match signed subject",
            ));
        }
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

    /// Cryptographically verify a [`SignedRolloverMarker`] bounding a compacted tenant log.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] on policy, signature, key-set-epoch, or
    /// payload mismatch, [`TrustAnchorError::CoordinateMismatch`] if
    /// `(retired_head_trust_root_id, retired_head_role_id)` violates
    /// [`AnchorCryptoPolicy::checkpoint_trust_policy`], or [`TrustAnchorError::TenantMismatch`]
    /// when the signed tenant differs from `expected_tenant`.
    pub fn verify_rollover_marker(
        &self,
        marker: &SignedRolloverMarker,
        expected_tenant: &TenantId,
    ) -> Result<(), TrustAnchorError> {
        self.verify_envelope(&marker.envelope, "rollover marker co-signature invalid")?;
        let decoded = decode_rollover_subject(&marker.envelope.canonical_subject)?;
        if decoded != marker.payload {
            return Err(TrustAnchorError::VerificationFailed(
                "rollover marker payload does not match signed subject",
            ));
        }
        if decoded.tenant_id != *expected_tenant {
            return Err(TrustAnchorError::TenantMismatch);
        }
        self.policy.validate_checkpoint_trust(
            decoded.retired_head_trust_root_id,
            decoded.retired_head_role_id,
        )?;
        self.policy
            .validate_key_set_epoch(decoded.retired_head_key_set_epoch)?;
        Ok(())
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
            return Err(TrustAnchorError::CapacityExceeded(
                "replay chain span exceeds verifier max_replay_entries",
            ));
        };
        if expected_len > self.max_replay_entries || entries.len() > self.max_replay_entries {
            return Err(TrustAnchorError::CapacityExceeded(
                "replay chain span exceeds verifier max_replay_entries",
            ));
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
        let mut chain_trust_coord: Option<(u64, u64)> = None;
        for entry in entries {
            if entry.record.tenant_id != *expected_tenant {
                return Err(TrustAnchorError::TenantMismatch);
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
    /// [`IssuedAnchorChallenge`].
    #[must_use]
    pub fn to_anchor_read(
        &self,
        head_result: Result<SignedFreshHead, AnchorTransportError>,
        challenge: IssuedAnchorChallenge,
    ) -> AnchorRead {
        match head_result {
            Err(
                AnchorTransportError::Unavailable(_)
                | AnchorTransportError::TimeoutUncertain(_)
                | AnchorTransportError::LockContention(_),
            ) => AnchorRead::Missing,
            Err(AnchorTransportError::Protocol(_)) => AnchorRead::Unverifiable,
            Ok(head) => match self.verify_fresh_head(&head, challenge) {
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
            },
        }
    }

    /// Verify `head_result` against a single-use [`IssuedAnchorChallenge`] and reconcile
    /// `restored` floors with `receipts` via [`munio_kernel::trust::reconcile`].
    #[must_use]
    pub fn evaluate_reconcile(
        &self,
        challenge: IssuedAnchorChallenge,
        restored: &RestoredFloorObservation,
        head_result: Result<SignedFreshHead, AnchorTransportError>,
        receipts: &[FloorReceiptObservation],
        max_receipt_advance: u64,
    ) -> ReconcileOutcome {
        let expected_tenant = challenge.tenant_id().clone();
        let anchor_read = self.to_anchor_read(head_result, challenge);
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
        expected_tenant: &TenantId,
        backup_epoch: u64,
        latest_sequence: u64,
        latest_checkpoint_digest: &Sha512Digest,
        replay_evidence: RestoreReplayEvidence<'_>,
    ) -> Result<AssertedReplayChain, ()> {
        match replay_evidence {
            RestoreReplayEvidence::NotProvided => Ok(AssertedReplayChain::Incomplete),
            RestoreReplayEvidence::Compacted { earliest_retained } => {
                if earliest_retained == 0
                    || earliest_retained > latest_sequence
                    || (backup_epoch <= latest_sequence && earliest_retained <= backup_epoch)
                {
                    return Err(());
                }
                Ok(AssertedReplayChain::Incomplete)
            }
            RestoreReplayEvidence::Entries(_)
                if backup_epoch == 0
                    || backup_epoch > latest_sequence
                    || self.replay_span_exceeds_limit(backup_epoch, latest_sequence) =>
            {
                Ok(AssertedReplayChain::Incomplete)
            }
            RestoreReplayEvidence::Entries(entries) => self
                .verify_replay_chain(
                    expected_tenant,
                    entries,
                    backup_epoch,
                    latest_sequence,
                    latest_checkpoint_digest,
                )
                .map_err(|_| ()),
        }
    }

    /// Verify `input.head_result` and `input.replay_evidence` into a typed kernel
    /// [`RestoreAnchorRead`], consuming `input.challenge`.
    ///
    /// Missing replay evidence (`RestoreReplayEvidence::NotProvided`), a valid compacted-history
    /// boundary (`RestoreReplayEvidence::Compacted`), or out-of-range replay requests
    /// (`backup_epoch == 0`, `backup_epoch > latest_sequence`, or replay span above
    /// `max_replay_entries`) map uniformly to [`AssertedReplayChain::Incomplete`], whereas
    /// cryptographic tampering, signature failure, tenant mismatch, invalid compaction bounds, or
    /// broken hash-chain linkage fail closed as [`RestoreAnchorRead::Unverifiable`].
    #[must_use]
    pub fn to_restore_anchor_read(&self, input: RestoreAdmissionInput<'_>) -> RestoreAnchorRead {
        let RestoreAdmissionInput {
            challenge,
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
            Err(AnchorTransportError::Protocol(_)) => RestoreAnchorRead::Unverifiable,
            Ok(head) => {
                let expected_tenant = challenge.tenant_id().clone();
                match self.verify_fresh_head(&head, challenge) {
                    Ok(AnchorHeadPayload::Empty { .. }) => RestoreAnchorRead::Missing,
                    Ok(AnchorHeadPayload::Anchored {
                        tenant_id,
                        latest_sequence,
                        latest_checkpoint_digest,
                        ..
                    }) => {
                        let Ok(replay_chain) = self.map_replay_evidence_to_asserted_chain(
                            &expected_tenant,
                            backup_epoch,
                            latest_sequence,
                            &latest_checkpoint_digest,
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

    /// Verify `input.head_result` and `input.replay_evidence`, then evaluate epoch-fenced restore
    /// admission via [`munio_kernel::trust::restore_admission`], consuming `input.challenge`.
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

    fn build_restore_anchor_read_from_transport<T: AnchorTransport>(
        &self,
        transport: &T,
        challenge: IssuedAnchorChallenge,
        backup_epoch: u64,
    ) -> RestoreAnchorRead {
        let expected_tenant = challenge.tenant_id().clone();
        let head_result = transport.read_fresh_head(&expected_tenant, challenge.nonce());
        match &head_result {
            Err(
                AnchorTransportError::Unavailable(_)
                | AnchorTransportError::TimeoutUncertain(_)
                | AnchorTransportError::LockContention(_),
            ) => RestoreAnchorRead::Missing,
            Err(AnchorTransportError::Protocol(_)) => RestoreAnchorRead::Unverifiable,
            Ok(head) => match self.verify_fresh_head(head, challenge) {
                Ok(AnchorHeadPayload::Empty { .. }) => RestoreAnchorRead::Missing,
                Ok(AnchorHeadPayload::Anchored {
                    tenant_id,
                    latest_sequence,
                    latest_checkpoint_digest,
                    ..
                }) => {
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
                        match transport.replay_range(&expected_tenant, backup_epoch, expected_span)
                        {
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
                                    earliest_retained, ..
                                },
                            )) => RestoreReplayEvidence::Compacted { earliest_retained },
                            Err(
                                AnchorTransportError::Unavailable(_)
                                | AnchorTransportError::TimeoutUncertain(_)
                                | AnchorTransportError::LockContention(_),
                            ) => RestoreReplayEvidence::NotProvided,
                            Err(AnchorTransportError::Protocol(_)) => {
                                return RestoreAnchorRead::Unverifiable;
                            }
                        }
                    };
                    let Ok(replay_chain) = self.map_replay_evidence_to_asserted_chain(
                        &expected_tenant,
                        backup_epoch,
                        latest_sequence,
                        &latest_checkpoint_digest,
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
            },
        }
    }

    fn evaluate_restore_admission_from_transport<T: AnchorTransport>(
        &self,
        transport: &T,
        challenge: IssuedAnchorChallenge,
        query: &LiveRestoreQuery<'_>,
    ) -> RestoreDecision {
        let restore_anchor_read =
            self.build_restore_anchor_read_from_transport(transport, challenge, query.backup_epoch);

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

struct LiveRestoreQuery<'a> {
    expected_tenant: &'a TenantId,
    backup_tenant: &'a TenantId,
    backup_epoch: u64,
    backup_digest: &'a Sha512Digest,
    local_epoch: u64,
}

/// Typed input bundle for [`AnchorVerifier::evaluate_restore_admission`].
#[derive(Debug)]
pub struct RestoreAdmissionInput<'a> {
    /// Single-use freshness challenge binding the expected tenant and nonce to `head_result`.
    pub challenge: IssuedAnchorChallenge,
    /// Tenant identifier embedded in the backup archive.
    pub backup_tenant: &'a TenantId,
    /// Monotonic checkpoint epoch of the backup archive.
    pub backup_epoch: u64,
    /// Checkpoint digest recorded in the backup archive.
    pub backup_digest: &'a Sha512Digest,
    /// Current local floor epoch before restore.
    pub local_epoch: u64,
    /// Raw transport outcome of querying the independent freshness anchor head.
    pub head_result: Result<SignedFreshHead, AnchorTransportError>,
    /// Typed replay evidence covering `backup_epoch..=anchor_epoch` or a compaction boundary.
    pub replay_evidence: RestoreReplayEvidence<'a>,
}

/// Decoupled local-store intent port used by [`AnchorFirstCoordinator`] so `munio-trust-anchor`
/// never depends on `munio-store-local` or `munio-store-pg` (planned).
pub trait LocalFloorIntentStore {
    /// Storage-adapter error type.
    type Error;

    /// Read the currently committed local floor checkpoint for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the local store cannot be read.
    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error>;

    /// Durably record a pending advance intent BEFORE contacting the independent freshness anchor.
    ///
    /// [`AnchorFirstCoordinator`] checks [`Self::pending_intent`] and refuses to start a new
    /// advance while an unresolved intent exists; implementations SHOULD also reject silent
    /// replacement of an unresolved intent as defense-in-depth.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the pending intent cannot be durably written.
    fn record_pending_intent(
        &mut self,
        record: &AnchoredFloorRecord,
        pending: &PendingAdvance,
    ) -> Result<(), Self::Error>;

    /// Load an uncompleted pending advance intent for `tenant_id`, if any.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the local store cannot be read.
    fn pending_intent(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<(AnchoredFloorRecord, PendingAdvance)>, Self::Error>;

    /// Commit the local compare-and-advance floor transition ONLY after a verified anchor
    /// acknowledgement has been accepted by [`commit_advance`].
    ///
    /// Implementations MUST enforce compare-and-swap against `expected_prior` and strict
    /// monotonicity so stale or reordered commits can never regress local floor state.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the local commit or compare-and-swap check fails.
    fn commit_anchored_advance(
        &mut self,
        expected_prior: Option<&FloorCheckpoint>,
        checkpoint: FloorCheckpoint,
        verified_ack: &AnchorAckRecord,
    ) -> Result<(), Self::Error>;

    /// Clear a resolved pending intent after local commit or confirmed terminal conflict.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if clearing fails.
    fn clear_pending_intent(&mut self, tenant_id: &TenantId) -> Result<(), Self::Error>;
}

/// Error returned by [`AnchorFirstCoordinator`] when pre-checks or local persistence fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordinatorError<E> {
    /// Pure kernel trust-floor admission refused the candidate transition before anchor submission.
    FloorAdmissionDenied(munio_kernel::KernelError),
    /// Anchor protocol or cryptographic pre-check failed (any pending intent was retained unless
    /// non-commitment was cryptographically proven).
    Anchor(TrustAnchorError),
    /// The anchor rejected the pending advance and authenticated evidence proved the pending
    /// checkpoint was NOT committed, so the local pending intent was safely cleared.
    AnchorRejectedCleared(TrustAnchorError),
    /// Local intent or floor persistence failed.
    LocalStore(E),
}

impl<E: fmt::Display> fmt::Display for CoordinatorError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FloorAdmissionDenied(err) => write!(f, "trust-floor admission denied: {err}"),
            Self::Anchor(err) => write!(f, "anchor coordinator error: {err}"),
            Self::AnchorRejectedCleared(err) => {
                write!(
                    f,
                    "anchor coordinator rejected and cleared pending intent: {err}"
                )
            }
            Self::LocalStore(err) => write!(f, "local floor intent store error: {err}"),
        }
    }
}

enum RejectionResolution {
    ProvenNotCommitted,
    ProvenCommitted(AnchorAckRecord),
    Unresolved,
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for CoordinatorError<E> {}

/// Two-phase anchor-first coordinator enforcing the non-negotiable write order:
/// `evaluate_trust_floor` -> `record_pending_intent` -> `anchor.append_checkpoint` ->
/// `verify_ack` -> `commit_advance` -> `local.commit_anchored_advance`.
pub struct AnchorFirstCoordinator<'a, T: AnchorTransport, N: NonceProvider> {
    transport: &'a mut T,
    verifier: AnchorVerifier<'a>,
    nonces: N,
    nonce_tracker: NonceTracker,
}

impl<'a, T: AnchorTransport, N: NonceProvider> AnchorFirstCoordinator<'a, T, N> {
    /// Construct a coordinator over an independent [`AnchorTransport`], [`AnchorVerifier`], and
    /// [`NonceProvider`].
    ///
    /// Always starts with strict lifetime nonce quota ([`DEFAULT_MAX_TRACKED_NONCES`]) regardless
    /// of the provider type. Long-lived coordinators backed by a vetted 256-bit
    /// [`CsprngNonceProvider`] (such as [`OsRngNonceProvider`]) can opt into bounded
    /// sliding-window deduplication via [`Self::with_csprng_sliding_window`] or construct via
    /// [`AnchorFirstCoordinator::with_os_rng`].
    #[must_use]
    pub const fn new(transport: &'a mut T, verifier: AnchorVerifier<'a>, nonces: N) -> Self {
        Self {
            transport,
            verifier,
            nonces,
            nonce_tracker: NonceTracker::new(),
        }
    }

    /// Configure the maximum number of challenge nonces retained for in-process deduplication
    /// before failing closed with [`TrustAnchorError::NonceQuotaExhausted`] under the default
    /// strict lifetime quota.
    ///
    /// Previously issued nonces are never silently evicted for arbitrary [`NonceProvider`]
    /// implementations. Long-lived coordinators backed by a vetted [`CsprngNonceProvider`] (such
    /// as [`OsRngNonceProvider`]) may construct with [`AnchorFirstCoordinator::with_os_rng`], opt
    /// into bounded sliding-window deduplication via [`Self::with_csprng_sliding_window`], or
    /// invoke explicit rotation via [`Self::rotate_csprng_nonce_tracker`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `max_tracked_nonces == 0` or exceeds
    /// [`MAX_TRACKED_NONCES_CEILING`].
    pub fn with_max_tracked_nonces(
        mut self,
        max_tracked_nonces: usize,
    ) -> Result<Self, TrustAnchorError> {
        self.nonce_tracker.set_max_tracked(max_tracked_nonces)?;
        Ok(self)
    }

    fn next_unique_nonce(&mut self) -> Result<AnchorNonce, TrustAnchorError> {
        let nonce = self.nonces.next_nonce()?;
        self.nonce_tracker.record(nonce)?;
        Ok(nonce)
    }

    /// Perform live, nonce-owned epoch-fenced restore admission against the independent freshness
    /// anchor.
    ///
    /// Generates a fresh unique challenge nonce internally, queries the anchor head, fetches the
    /// contiguous replay chain when `0 < backup_epoch <= anchor_epoch` (mapping
    /// [`TrustAnchorError::HistoryCompacted`] cleanly to [`AssertedReplayChain::Incomplete`]),
    /// and evaluates [`munio_kernel::trust::restore_admission`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if nonce generation fails, the nonce provider repeats a
    /// challenge, or the tracked nonce capacity is reached. Transport and verification failures
    /// fail closed as [`RestoreDecision::Refused`].
    pub fn evaluate_restore_admission_live(
        &mut self,
        expected_tenant: &TenantId,
        backup_tenant: &TenantId,
        backup_epoch: u64,
        backup_digest: &Sha512Digest,
        local_epoch: u64,
    ) -> Result<RestoreDecision, TrustAnchorError> {
        let challenge =
            IssuedAnchorChallenge::new_issued(expected_tenant.clone(), self.next_unique_nonce()?);
        Ok(self.verifier.evaluate_restore_admission_from_transport(
            self.transport,
            challenge,
            &LiveRestoreQuery {
                expected_tenant,
                backup_tenant,
                backup_epoch,
                backup_digest,
                local_epoch,
            },
        ))
    }

    /// Execute the full 4-step anchor-first floor advance protocol for `record`.
    ///
    /// Guarantees that `local.commit_anchored_advance` is NEVER called unless the independent
    /// anchor returned a cryptographically verified acknowledgement matching every field of
    /// `PendingAdvance`, that an unresolved pending intent for `record.tenant_id` is never
    /// silently overwritten, and that [`AdvanceOutcome::Committed`] is returned ONLY after local
    /// commit succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`CoordinatorError`] if an unresolved pending intent already exists for the tenant,
    /// kernel floor evaluation refuses `record`, nonce generation fails or hits capacity/replay,
    /// anchor verification or protocol checks fail, local pending intent persistence fails, or
    /// local commit after verified acknowledgement fails.
    pub fn advance_floor<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        record: AnchoredFloorRecord,
    ) -> Result<AdvanceOutcome, CoordinatorError<L::Error>> {
        if local
            .pending_intent(&record.tenant_id)
            .map_err(CoordinatorError::LocalStore)?
            .is_some()
        {
            return Err(CoordinatorError::Anchor(TrustAnchorError::InvalidInput(
                "unresolved pending advance intent exists for tenant",
            )));
        }

        // Enforce the client verifier's pinned trust-coordinate and key-set-epoch policy before
        // contacting the anchor or persisting any local pending intent so a stricter client never
        // writes an un-verifiable record to a permissive authority.
        self.verifier
            .validate_candidate_policy(record.trust_root_id, record.role_id, record.key_set_epoch)
            .map_err(CoordinatorError::Anchor)?;

        let current = local
            .current_floor(&record.tenant_id)
            .map_err(CoordinatorError::LocalStore)?;
        let candidate_cp = record.to_floor_checkpoint();
        // Always enforce local monotonicity before contacting the anchor or persisting a pending
        // intent so an unreachable anchor can never queue a stale or regressing candidate.
        evaluate_trust_floor(current.as_ref(), None, &candidate_cp)
            .map_err(CoordinatorError::FloorAdmissionDenied)?;

        let head_challenge = IssuedAnchorChallenge::new_issued(
            record.tenant_id.clone(),
            self.next_unique_nonce().map_err(CoordinatorError::Anchor)?,
        );
        let verified_head = match self
            .transport
            .read_fresh_head(head_challenge.tenant_id(), head_challenge.nonce())
        {
            Ok(signed_head) => self
                .verifier
                .verify_fresh_head(&signed_head, head_challenge)
                .map_err(CoordinatorError::Anchor)?,
            Err(
                AnchorTransportError::Unavailable(_)
                | AnchorTransportError::TimeoutUncertain(_)
                | AnchorTransportError::LockContention(_),
            ) => {
                // Anchor is unreachable or lock-contended: fail closed without mutating local
                // floor state so the caller can retry idempotently.
                let pending = record
                    .to_pending_advance()
                    .map_err(CoordinatorError::Anchor)?;
                local
                    .record_pending_intent(&record, &pending)
                    .map_err(CoordinatorError::LocalStore)?;
                return Ok(AdvanceOutcome::Pending);
            }
            Err(AnchorTransportError::Protocol(err)) => {
                return Err(CoordinatorError::Anchor(err));
            }
        };

        let anchor_checkpoint = verified_head.to_floor_checkpoint();
        evaluate_trust_floor(current.as_ref(), anchor_checkpoint.as_ref(), &candidate_cp)
            .map_err(CoordinatorError::FloorAdmissionDenied)?;
        match &verified_head {
            AnchorHeadPayload::Empty { .. } => {
                if record.prev_checkpoint_digest != GENESIS_PREV_DIGEST {
                    return Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                        sequence: record.sequence,
                    }));
                }
            }
            AnchorHeadPayload::Anchored {
                trust_root_id,
                role_id,
                latest_sequence,
                latest_checkpoint_digest,
                latest_floors,
                latest_key_set_epoch,
                ..
            } => {
                if record.sequence > *latest_sequence {
                    if record.trust_root_id != *trust_root_id || record.role_id != *role_id {
                        return Err(CoordinatorError::Anchor(
                            TrustAnchorError::CoordinateMismatch,
                        ));
                    }
                    if record.prev_checkpoint_digest != *latest_checkpoint_digest {
                        return Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                            sequence: record.sequence,
                        }));
                    }
                }
                if record.sequence >= *latest_sequence
                    && !crate::authority::is_monotonic_successor(
                        *latest_floors,
                        *latest_key_set_epoch,
                        record.floors,
                        record.key_set_epoch,
                    )
                {
                    return Err(CoordinatorError::Anchor(
                        TrustAnchorError::SequenceRegression {
                            current: *latest_sequence,
                            candidate: record.sequence,
                        },
                    ));
                }
            }
        }

        let pending = record
            .to_pending_advance()
            .map_err(CoordinatorError::Anchor)?;
        local
            .record_pending_intent(&record, &pending)
            .map_err(CoordinatorError::LocalStore)?;

        self.submit_and_finalize(local, record, &pending)
    }

    /// Retry a previously recorded pending intent idempotently after a crash or uncertain anchor
    /// timeout.
    ///
    /// Verifies that the stored `record` belongs to `tenant_id` and recomputes
    /// `record.to_pending_advance()` against the stored `pending` coordinate before contacting the
    /// anchor. Returns `Ok(None)` if no pending intent exists for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`CoordinatorError`] if reading or committing local store state fails, if the
    /// stored record and pending coordinate diverge, if the pending intent is now stale relative
    /// to the committed local floor, or if anchor verification or protocol validation fails.
    pub fn retry_pending_advance<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        tenant_id: &TenantId,
    ) -> Result<Option<AdvanceOutcome>, CoordinatorError<L::Error>> {
        let Some((record, pending)) = local
            .pending_intent(tenant_id)
            .map_err(CoordinatorError::LocalStore)?
        else {
            return Ok(None);
        };
        let recomputed = record
            .to_pending_advance()
            .map_err(CoordinatorError::Anchor)?;
        if record.tenant_id != *tenant_id || recomputed != pending {
            return Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch,
            ));
        }
        let outcome = self.submit_and_finalize(local, record, &pending)?;
        Ok(Some(outcome))
    }

    fn verify_signed_conflict(&self, record: &AnchoredFloorRecord) -> Result<(), TrustAnchorError> {
        let expected_digest = record.checkpoint_digest()?;
        let entries = self
            .transport
            .replay_range(&record.tenant_id, record.sequence, 1)
            .map_err(map_transport_to_anchor_error)?;
        let Some(existing) = entries.first() else {
            return Err(TrustAnchorError::VerificationFailed(
                "conflict response missing signed checkpoint entry",
            ));
        };
        if existing.record.tenant_id != record.tenant_id
            || existing.record.sequence != record.sequence
        {
            return Err(TrustAnchorError::VerificationFailed(
                "conflict response checkpoint coordinate mismatch",
            ));
        }
        self.verifier.verify_checkpoint_entry(existing)?;
        if existing.checkpoint_digest == expected_digest {
            return Err(TrustAnchorError::VerificationFailed(
                "conflict response contradicted by matching anchored checkpoint",
            ));
        }
        Ok(())
    }

    fn resolve_protocol_rejection(
        &mut self,
        record: &AnchoredFloorRecord,
    ) -> Result<RejectionResolution, TrustAnchorError> {
        let expected_digest = record.checkpoint_digest()?;
        let head_nonce = self.next_unique_nonce()?;
        let head_challenge =
            IssuedAnchorChallenge::new_issued(record.tenant_id.clone(), head_nonce);
        let Ok(signed_head) = self
            .transport
            .read_fresh_head(head_challenge.tenant_id(), head_challenge.nonce())
        else {
            return Ok(RejectionResolution::Unresolved);
        };
        let Ok(verified_head) = self
            .verifier
            .verify_fresh_head(&signed_head, head_challenge)
        else {
            return Ok(RejectionResolution::Unresolved);
        };
        match verified_head {
            AnchorHeadPayload::Empty { .. } => Ok(RejectionResolution::ProvenNotCommitted),
            AnchorHeadPayload::Anchored {
                latest_sequence,
                latest_checkpoint_digest,
                ..
            } => {
                if record.sequence > latest_sequence {
                    return Ok(RejectionResolution::ProvenNotCommitted);
                }
                if record.sequence == latest_sequence && latest_checkpoint_digest != expected_digest
                {
                    return Ok(RejectionResolution::ProvenNotCommitted);
                }
                let Ok(entries) =
                    self.transport
                        .replay_range(&record.tenant_id, record.sequence, 1)
                else {
                    return Ok(RejectionResolution::Unresolved);
                };
                let Some(existing) = entries.first() else {
                    return Ok(RejectionResolution::Unresolved);
                };
                if existing.record.tenant_id != record.tenant_id
                    || existing.record.sequence != record.sequence
                {
                    return Ok(RejectionResolution::Unresolved);
                }
                if self.verifier.verify_checkpoint_entry(existing).is_err() {
                    return Ok(RejectionResolution::Unresolved);
                }
                if record.sequence == latest_sequence
                    && existing.checkpoint_digest != latest_checkpoint_digest
                {
                    return Ok(RejectionResolution::Unresolved);
                }
                if existing.checkpoint_digest != expected_digest {
                    return Ok(RejectionResolution::ProvenNotCommitted);
                }
                if existing.record != *record {
                    return Ok(RejectionResolution::Unresolved);
                }
                Ok(RejectionResolution::ProvenCommitted(AnchorAckRecord {
                    tenant_id: existing.record.tenant_id.clone(),
                    trust_root_id: existing.record.trust_root_id,
                    role_id: existing.record.role_id,
                    sequence: existing.record.sequence,
                    checkpoint_digest: existing.checkpoint_digest,
                }))
            }
        }
    }

    fn submit_and_finalize<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        record: AnchoredFloorRecord,
        pending: &PendingAdvance,
    ) -> Result<AdvanceOutcome, CoordinatorError<L::Error>> {
        self.verifier
            .validate_candidate_policy(record.trust_root_id, record.role_id, record.key_set_epoch)
            .map_err(CoordinatorError::Anchor)?;
        let candidate_cp = record.to_floor_checkpoint();
        let current = local
            .current_floor(&record.tenant_id)
            .map_err(CoordinatorError::LocalStore)?;
        if current.as_ref() == Some(&candidate_cp) {
            let Some(existing) = self
                .transport
                .lookup_by_digest(&record.tenant_id, &pending.checkpoint_digest)
                .map_err(map_transport_to_anchor_error)
                .map_err(CoordinatorError::Anchor)?
            else {
                return Err(CoordinatorError::Anchor(
                    TrustAnchorError::VerificationFailed(
                        "local floor matches pending candidate without a matching anchored checkpoint",
                    ),
                ));
            };
            self.verifier
                .verify_checkpoint_entry(&existing)
                .map_err(CoordinatorError::Anchor)?;
            if existing.record != record {
                return Err(CoordinatorError::Anchor(
                    TrustAnchorError::CoordinateMismatch,
                ));
            }
            local
                .clear_pending_intent(&record.tenant_id)
                .map_err(CoordinatorError::LocalStore)?;
            return Ok(AdvanceOutcome::Committed);
        }
        evaluate_trust_floor(current.as_ref(), None, &candidate_cp)
            .map_err(CoordinatorError::FloorAdmissionDenied)?;

        let (ack_state, verified_record) = match self.transport.append_checkpoint(record.clone()) {
            Ok(signed_ack) => {
                let ack_rec = self
                    .verifier
                    .verify_ack(&signed_ack)
                    .map_err(CoordinatorError::Anchor)?;
                (
                    AnchorAckState::AssertedVerified(ack_rec.clone()),
                    Some(ack_rec),
                )
            }
            Err(AnchorTransportError::TimeoutUncertain(_)) => (AnchorAckState::Uncertain, None),
            Err(AnchorTransportError::Unavailable(_) | AnchorTransportError::LockContention(_)) => {
                (AnchorAckState::Absent, None)
            }
            Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict { .. })) => {
                // Only clear the pending intent after cryptographically verifying that the anchor
                // holds a differing co-signed checkpoint at the exact `(tenant_id, sequence)`.
                self.verify_signed_conflict(&record)
                    .map_err(CoordinatorError::Anchor)?;
                local
                    .clear_pending_intent(&record.tenant_id)
                    .map_err(CoordinatorError::LocalStore)?;
                return Ok(AdvanceOutcome::Conflict);
            }
            Err(AnchorTransportError::Protocol(
                err @ (TrustAnchorError::ChainBroken { .. }
                | TrustAnchorError::SequenceJump { .. }
                | TrustAnchorError::SequenceRegression { .. }
                | TrustAnchorError::HistoryCompacted { .. }),
            )) => match self.resolve_protocol_rejection(&record) {
                Ok(RejectionResolution::ProvenNotCommitted) => {
                    local
                        .clear_pending_intent(&record.tenant_id)
                        .map_err(CoordinatorError::LocalStore)?;
                    return Err(CoordinatorError::AnchorRejectedCleared(err));
                }
                Ok(RejectionResolution::ProvenCommitted(ack_rec)) => (
                    AnchorAckState::AssertedVerified(ack_rec.clone()),
                    Some(ack_rec),
                ),
                Ok(RejectionResolution::Unresolved) => {
                    return Err(CoordinatorError::Anchor(err));
                }
                Err(resolution_err) => {
                    return Err(CoordinatorError::Anchor(resolution_err));
                }
            },
            Err(AnchorTransportError::Protocol(err)) => {
                return Err(CoordinatorError::Anchor(err));
            }
        };

        let outcome = commit_advance(pending, &ack_state);
        match outcome {
            AdvanceOutcome::Committed => {
                if let Some(ack_rec) = verified_record {
                    let latest_current = local
                        .current_floor(&record.tenant_id)
                        .map_err(CoordinatorError::LocalStore)?;
                    if latest_current.as_ref() != Some(&candidate_cp) {
                        evaluate_trust_floor(latest_current.as_ref(), None, &candidate_cp)
                            .map_err(CoordinatorError::FloorAdmissionDenied)?;
                        local
                            .commit_anchored_advance(
                                latest_current.as_ref(),
                                candidate_cp,
                                &ack_rec,
                            )
                            .map_err(CoordinatorError::LocalStore)?;
                    }
                    local
                        .clear_pending_intent(&record.tenant_id)
                        .map_err(CoordinatorError::LocalStore)?;
                }
                Ok(AdvanceOutcome::Committed)
            }
            AdvanceOutcome::Conflict => {
                local
                    .clear_pending_intent(&record.tenant_id)
                    .map_err(CoordinatorError::LocalStore)?;
                Ok(AdvanceOutcome::Conflict)
            }
            AdvanceOutcome::Mismatch => Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch,
            )),
            AdvanceOutcome::Pending | AdvanceOutcome::Unknown => Ok(outcome),
        }
    }
}

impl<'a, T: AnchorTransport> AnchorFirstCoordinator<'a, T, OsRngNonceProvider> {
    /// Construct a long-lived coordinator backed by [`OsRngNonceProvider`] with bounded
    /// sliding-window nonce deduplication ([`DEFAULT_MAX_TRACKED_NONCES`]) enabled by default.
    #[must_use]
    pub const fn with_os_rng(transport: &'a mut T, verifier: AnchorVerifier<'a>) -> Self {
        Self {
            transport,
            verifier,
            nonces: OsRngNonceProvider,
            nonce_tracker: NonceTracker::new_sliding_window(),
        }
    }
}

impl<T: AnchorTransport, N: CsprngNonceProvider> AnchorFirstCoordinator<'_, T, N> {
    /// Enable bounded sliding-window nonce deduplication for a long-lived coordinator backed by a
    /// vetted 256-bit [`CsprngNonceProvider`].
    ///
    /// Duplicates within the most recent `window_size` challenges still fail closed with
    /// [`TrustAnchorError::StaleNonce`], while the oldest challenge is evicted once the window is
    /// full so long-lived CSPRNG coordinators never stall after [`DEFAULT_MAX_TRACKED_NONCES`]
    /// requests (including challenges consumed by failed transport calls).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `window_size == 0` or exceeds
    /// [`MAX_TRACKED_NONCES_CEILING`].
    pub fn with_csprng_sliding_window(
        mut self,
        window_size: usize,
    ) -> Result<Self, TrustAnchorError> {
        self.nonce_tracker.enable_sliding_window(window_size)?;
        Ok(self)
    }

    /// Explicitly rotate (clear) the in-process deduplication set for a coordinator backed by a
    /// vetted 256-bit [`CsprngNonceProvider`].
    ///
    /// Safe exclusively for [`CsprngNonceProvider`] implementations whose 256-bit random
    /// challenges are unpredictable and collision-resistant across rotations and restarts.
    pub fn rotate_csprng_nonce_tracker(&mut self) {
        self.nonce_tracker.rotate();
    }
}

mod sealed {
    pub trait CsprngNonceSealed {}
}

/// Sealed marker trait for [`NonceProvider`] implementations backed by a vetted 256-bit
/// cryptographically secure random number generator (CSPRNG) whose output is unpredictable and
/// statistically collision-free across sliding eviction windows, rotations, and process restarts.
///
/// # Security Contract
///
/// This trait is sealed to prevent external crates from marking deterministic, counter-based, or
/// unvetted [`NonceProvider`] implementations as CSPRNG-backed: if an evicted challenge could ever
/// be repeated by the provider, an old signed anchor head could be replayed against it. Only
/// crate-vetted OS/hardware CSPRNG providers (such as [`OsRngNonceProvider`]) implement
/// [`CsprngNonceProvider`] to unlock `with_csprng_sliding_window` and
/// `rotate_csprng_nonce_tracker`.
///
/// Non-CSPRNG providers are rejected at compile time when opting into sliding-window eviction:
///
/// ```compile_fail
/// use munio_contracts::digest::Sha512Digest;
/// use munio_contracts::ids::TenantId;
/// use munio_crypto::roles::SignatureVerifier;
/// use munio_trust_anchor::{
///     AnchorCryptoPolicy, AnchorFirstCoordinator, AnchorNonce, AnchorTransport,
///     AnchorTransportError, AnchorVerifier, AnchoredFloorRecord, NonceProvider,
///     SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead, TrustAnchorError,
/// };
///
/// struct CounterNonce;
/// impl NonceProvider for CounterNonce {
///     fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
///         AnchorNonce::from_bytes([1u8; 32])
///     }
/// }
/// struct DummyVerifier;
/// impl SignatureVerifier for DummyVerifier {
///     fn verify_component(
///         &self,
///         _: &str,
///         _: &[u8],
///         _: &[u8],
///         _: Option<&[u8]>,
///         _: &[u8],
///     ) -> bool {
///         false
///     }
/// }
/// struct DummyTransport;
/// impl AnchorTransport for DummyTransport {
///     fn append_checkpoint(&mut self, _: AnchoredFloorRecord) -> Result<SignedAnchorAck, AnchorTransportError> {
///         Err(AnchorTransportError::Unavailable(String::new()))
///     }
///     fn read_fresh_head(&self, _: &TenantId, _: AnchorNonce) -> Result<SignedFreshHead, AnchorTransportError> {
///         Err(AnchorTransportError::Unavailable(String::new()))
///     }
///     fn lookup_by_digest(&self, _: &TenantId, _: &Sha512Digest) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(None)
///     }
///     fn replay_from(&self, _: &TenantId, _: u64) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(Vec::new())
///     }
///     fn replay_range(&self, _: &TenantId, _: u64, _: usize) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(Vec::new())
///     }
/// }
///
/// let mut tr = DummyTransport;
/// let v = DummyVerifier;
/// let av = AnchorVerifier::new(AnchorCryptoPolicy::default_hybrid_genesis(), &[], &v);
/// // CounterNonce does NOT implement CsprngNonceProvider, so sliding-window opt-in is rejected at compile time.
/// let _ = AnchorFirstCoordinator::new(&mut tr, av, CounterNonce).with_csprng_sliding_window(8);
/// ```
///
/// The same static boundary rejects sliding-window opt-in and explicit tracker rotation on
/// [`VerifiedFreshnessAnchorClient`] and [`AnchorFirstCoordinator::rotate_csprng_nonce_tracker`]:
///
/// ```compile_fail
/// use munio_contracts::digest::Sha512Digest;
/// use munio_contracts::ids::TenantId;
/// use munio_crypto::roles::SignatureVerifier;
/// use munio_trust_anchor::{
///     AnchorCryptoPolicy, AnchorNonce, AnchorTransport, AnchorTransportError, AnchorVerifier,
///     AnchoredFloorRecord, NonceProvider, SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead,
///     TrustAnchorError, VerifiedFreshnessAnchorClient,
/// };
///
/// struct CounterNonce;
/// impl NonceProvider for CounterNonce {
///     fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
///         AnchorNonce::from_bytes([2u8; 32])
///     }
/// }
/// struct DummyVerifier;
/// impl SignatureVerifier for DummyVerifier {
///     fn verify_component(&self, _: &str, _: &[u8], _: &[u8], _: Option<&[u8]>, _: &[u8]) -> bool {
///         false
///     }
/// }
/// struct DummyTransport;
/// impl AnchorTransport for DummyTransport {
///     fn append_checkpoint(&mut self, _: AnchoredFloorRecord) -> Result<SignedAnchorAck, AnchorTransportError> {
///         Err(AnchorTransportError::Unavailable(String::new()))
///     }
///     fn read_fresh_head(&self, _: &TenantId, _: AnchorNonce) -> Result<SignedFreshHead, AnchorTransportError> {
///         Err(AnchorTransportError::Unavailable(String::new()))
///     }
///     fn lookup_by_digest(&self, _: &TenantId, _: &Sha512Digest) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(None)
///     }
///     fn replay_from(&self, _: &TenantId, _: u64) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(Vec::new())
///     }
///     fn replay_range(&self, _: &TenantId, _: u64, _: usize) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(Vec::new())
///     }
/// }
///
/// let v = DummyVerifier;
/// let av = AnchorVerifier::new(AnchorCryptoPolicy::default_hybrid_genesis(), &[], &v);
/// if let Ok(client) = VerifiedFreshnessAnchorClient::new(DummyTransport, av, CounterNonce, 1, 1, 1) {
///     let _ = client.with_csprng_sliding_window(8);
/// }
/// ```
///
/// ```compile_fail
/// use munio_contracts::digest::Sha512Digest;
/// use munio_contracts::ids::TenantId;
/// use munio_crypto::roles::SignatureVerifier;
/// use munio_trust_anchor::{
///     AnchorCryptoPolicy, AnchorNonce, AnchorTransport, AnchorTransportError, AnchorVerifier,
///     AnchoredFloorRecord, NonceProvider, SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead,
///     TrustAnchorError, VerifiedFreshnessAnchorClient,
/// };
///
/// struct CounterNonce;
/// impl NonceProvider for CounterNonce {
///     fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
///         AnchorNonce::from_bytes([3u8; 32])
///     }
/// }
/// struct DummyVerifier;
/// impl SignatureVerifier for DummyVerifier {
///     fn verify_component(&self, _: &str, _: &[u8], _: &[u8], _: Option<&[u8]>, _: &[u8]) -> bool {
///         false
///     }
/// }
/// struct DummyTransport;
/// impl AnchorTransport for DummyTransport {
///     fn append_checkpoint(&mut self, _: AnchoredFloorRecord) -> Result<SignedAnchorAck, AnchorTransportError> {
///         Err(AnchorTransportError::Unavailable(String::new()))
///     }
///     fn read_fresh_head(&self, _: &TenantId, _: AnchorNonce) -> Result<SignedFreshHead, AnchorTransportError> {
///         Err(AnchorTransportError::Unavailable(String::new()))
///     }
///     fn lookup_by_digest(&self, _: &TenantId, _: &Sha512Digest) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(None)
///     }
///     fn replay_from(&self, _: &TenantId, _: u64) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(Vec::new())
///     }
///     fn replay_range(&self, _: &TenantId, _: u64, _: usize) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(Vec::new())
///     }
/// }
///
/// let v = DummyVerifier;
/// let av = AnchorVerifier::new(AnchorCryptoPolicy::default_hybrid_genesis(), &[], &v);
/// if let Ok(client) = VerifiedFreshnessAnchorClient::new(DummyTransport, av, CounterNonce, 1, 1, 1) {
///     let _ = client.rotate_csprng_nonce_tracker();
/// }
/// ```
///
/// ```compile_fail
/// use munio_contracts::digest::Sha512Digest;
/// use munio_contracts::ids::TenantId;
/// use munio_crypto::roles::SignatureVerifier;
/// use munio_trust_anchor::{
///     AnchorCryptoPolicy, AnchorFirstCoordinator, AnchorNonce, AnchorTransport,
///     AnchorTransportError, AnchorVerifier, AnchoredFloorRecord, NonceProvider,
///     SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead, TrustAnchorError,
/// };
///
/// struct CounterNonce;
/// impl NonceProvider for CounterNonce {
///     fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
///         AnchorNonce::from_bytes([4u8; 32])
///     }
/// }
/// struct DummyVerifier;
/// impl SignatureVerifier for DummyVerifier {
///     fn verify_component(&self, _: &str, _: &[u8], _: &[u8], _: Option<&[u8]>, _: &[u8]) -> bool {
///         false
///     }
/// }
/// struct DummyTransport;
/// impl AnchorTransport for DummyTransport {
///     fn append_checkpoint(&mut self, _: AnchoredFloorRecord) -> Result<SignedAnchorAck, AnchorTransportError> {
///         Err(AnchorTransportError::Unavailable(String::new()))
///     }
///     fn read_fresh_head(&self, _: &TenantId, _: AnchorNonce) -> Result<SignedFreshHead, AnchorTransportError> {
///         Err(AnchorTransportError::Unavailable(String::new()))
///     }
///     fn lookup_by_digest(&self, _: &TenantId, _: &Sha512Digest) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(None)
///     }
///     fn replay_from(&self, _: &TenantId, _: u64) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(Vec::new())
///     }
///     fn replay_range(&self, _: &TenantId, _: u64, _: usize) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(Vec::new())
///     }
/// }
///
/// let mut tr = DummyTransport;
/// let v = DummyVerifier;
/// let av = AnchorVerifier::new(AnchorCryptoPolicy::default_hybrid_genesis(), &[], &v);
/// let mut coord = AnchorFirstCoordinator::new(&mut tr, av, CounterNonce);
/// coord.rotate_csprng_nonce_tracker();
/// ```
///
/// External crates also cannot implement [`CsprngNonceProvider`] directly because it is sealed:
///
/// ```compile_fail
/// use munio_trust_anchor::{AnchorNonce, CsprngNonceProvider, NonceProvider, TrustAnchorError};
///
/// struct ForgedCsprng;
/// impl NonceProvider for ForgedCsprng {
///     fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
///         AnchorNonce::from_bytes([7u8; 32])
///     }
/// }
/// impl CsprngNonceProvider for ForgedCsprng {}
/// ```
///
/// Vetted [`OsRngNonceProvider`] compiles cleanly with both sliding-window opt-in and the
/// ergonomic [`AnchorFirstCoordinator::with_os_rng`] /
/// [`VerifiedFreshnessAnchorClient::with_os_rng`] constructors:
///
/// ```no_run
/// use munio_contracts::digest::Sha512Digest;
/// use munio_contracts::ids::TenantId;
/// use munio_crypto::roles::SignatureVerifier;
/// use munio_trust_anchor::{
///     AnchorCryptoPolicy, AnchorFirstCoordinator, AnchorNonce, AnchorTransport,
///     AnchorTransportError, AnchorVerifier, AnchoredFloorRecord, OsRngNonceProvider,
///     SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead, VerifiedFreshnessAnchorClient,
/// };
///
/// struct DummyVerifier;
/// impl SignatureVerifier for DummyVerifier {
///     fn verify_component(
///         &self,
///         _: &str,
///         _: &[u8],
///         _: &[u8],
///         _: Option<&[u8]>,
///         _: &[u8],
///     ) -> bool {
///         false
///     }
/// }
/// struct DummyTransport;
/// impl AnchorTransport for DummyTransport {
///     fn append_checkpoint(&mut self, _: AnchoredFloorRecord) -> Result<SignedAnchorAck, AnchorTransportError> {
///         Err(AnchorTransportError::Unavailable(String::new()))
///     }
///     fn read_fresh_head(&self, _: &TenantId, _: AnchorNonce) -> Result<SignedFreshHead, AnchorTransportError> {
///         Err(AnchorTransportError::Unavailable(String::new()))
///     }
///     fn lookup_by_digest(&self, _: &TenantId, _: &Sha512Digest) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(None)
///     }
///     fn replay_from(&self, _: &TenantId, _: u64) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(Vec::new())
///     }
///     fn replay_range(&self, _: &TenantId, _: u64, _: usize) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(Vec::new())
///     }
/// }
///
/// let mut tr = DummyTransport;
/// let v = DummyVerifier;
/// let av = AnchorVerifier::new(AnchorCryptoPolicy::default_hybrid_genesis(), &[], &v);
/// let _ = AnchorFirstCoordinator::new(&mut tr, av, OsRngNonceProvider).with_csprng_sliding_window(8);
/// let mut tr2 = DummyTransport;
/// let _ = AnchorFirstCoordinator::with_os_rng(&mut tr2, av);
/// if let Ok(client) = VerifiedFreshnessAnchorClient::new(DummyTransport, av, OsRngNonceProvider, 1, 1, 1) {
///     let _ = client.with_csprng_sliding_window(8);
/// }
/// let _ = VerifiedFreshnessAnchorClient::with_os_rng(DummyTransport, av, 1, 1, 1);
/// ```
pub trait CsprngNonceProvider: NonceProvider + sealed::CsprngNonceSealed {}

/// Nonce source trait for [`AnchorFirstCoordinator`] and [`VerifiedFreshnessAnchorClient`].
///
/// # Security Requirements
///
/// Production implementations MUST draw 256-bit non-zero challenges from a cryptographically secure
/// random number generator (CSPRNG) providing both **cryptographic unpredictability** and
/// **cross-session / cross-restart collision resistance**.
///
/// In-process nonce deduplication inside [`AnchorFirstCoordinator`] and
/// [`VerifiedFreshnessAnchorClient`] only spans a single client instance; deterministic counters
/// that reset across restarts violate cross-session freshness because a previously signed anchor
/// head can be replayed against a repeated challenge. Production callers MUST use
/// [`OsRngNonceProvider`] (or an equivalent hardware/OS CSPRNG implementation).
pub trait NonceProvider {
    /// Produce a cryptographically unpredictable, non-zero 32-byte [`AnchorNonce`] for one anchor
    /// read.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if nonce generation fails.
    fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError>;
}

/// Production [`NonceProvider`] sourcing 256-bit nonces directly from the host operating system's
/// kernel CSPRNG syscall interface via `getrandom::fill` (Linux `getrandom(2)`, macOS/iOS
/// `getentropy`/`CCRandomGenerateBytes`, Windows `ProcessPrng`/`BCryptGenRandom`, and BSD kernel
/// CSPRNGs) without relying on mutable filesystem device paths such as `/dev/urandom`.
///
/// Guarantees cryptographic unpredictability and cross-session / cross-restart collision
/// resistance across all supported platforms. Fails closed with [`TrustAnchorError::Io`] if the
/// host CSPRNG backend reports an error (or on unsupported targets) and with
/// [`TrustAnchorError::InvalidInput`] if an all-zero buffer were ever produced.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRngNonceProvider;

impl NonceProvider for OsRngNonceProvider {
    fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes)
            .map_err(|err| TrustAnchorError::Io(format!("OS CSPRNG getrandom failed: {err}")))?;
        AnchorNonce::from_bytes(bytes)
    }
}

impl sealed::CsprngNonceSealed for OsRngNonceProvider {}

impl CsprngNonceProvider for OsRngNonceProvider {}

/// Verified [`FreshnessAnchor`] adapter backed by an [`AnchorTransport`] and [`AnchorVerifier`].
///
/// Wraps every head read in challenge-nonce freshness verification and composite co-signature
/// validation, and appends monotonic checkpoints with hash-chain linkage derived from the latest
/// verified head.
///
/// ## `FloorCheckpoint` to `FloorVector` Mapping Contract
///
/// The [`FreshnessAnchor`] port carries only a single-epoch [`FloorCheckpoint`]. When
/// [`FreshnessAnchor::acknowledge`] constructs an [`AnchoredFloorRecord`]:
/// - **Genesis append (empty anchor head):** uses [`Self::with_genesis_floors`] (defaulting to
///   zeroed floors) with `trust_floor = genesis_floors.trust_floor.max(checkpoint.epoch)` and
///   `revocation_epoch`, `profile_epoch`, `recovery_generation` taken verbatim from
///   `genesis_floors`.
/// - **Successor append (`checkpoint.epoch > latest_sequence`):** carries the anchor head's
///   `revocation_epoch`, `profile_epoch`, and `recovery_generation` forward unchanged and sets
///   `trust_floor = latest_floors.trust_floor.max(checkpoint.epoch)`.
/// - **Retry at or below head (`checkpoint.epoch <= latest_sequence`):** replays and verifies the
///   existing anchored record so idempotent retries preserve the exact original floor vector,
///   while differing coordinates or `state_digest` fail closed with [`TrustAnchorError::Conflict`].
///
/// Callers that need to advance `revocation_epoch`, `profile_epoch`, or `recovery_generation`
/// independently MUST call [`Self::acknowledge_record`] (or use [`AnchorFirstCoordinator`]) with
/// an explicit [`AnchoredFloorRecord`] carrying the full [`FloorVector`].
pub struct VerifiedFreshnessAnchorClient<'a, T: AnchorTransport, N: NonceProvider> {
    transport: T,
    verifier: AnchorVerifier<'a>,
    nonces: N,
    nonce_tracker: Mutex<NonceTracker>,
    trust_root_id: u64,
    role_id: u64,
    key_set_epoch: u64,
    genesis_floors: FloorVector,
}

impl<'a, T: AnchorTransport, N: NonceProvider> VerifiedFreshnessAnchorClient<'a, T, N> {
    /// Construct a verified [`FreshnessAnchor`] client bound to `(trust_root_id, role_id,
    /// key_set_epoch)` with zeroed default genesis floors and [`DEFAULT_MAX_TRACKED_NONCES`].
    ///
    /// Always starts with strict lifetime nonce quota regardless of the provider type. Long-lived
    /// clients backed by a vetted 256-bit [`CsprngNonceProvider`] (such as
    /// [`OsRngNonceProvider`]) can opt into bounded sliding-window deduplication via
    /// [`Self::with_csprng_sliding_window`] or construct via
    /// [`VerifiedFreshnessAnchorClient::with_os_rng`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::CoordinateMismatch`] or
    /// [`TrustAnchorError::VerificationFailed`] when `(trust_root_id, role_id)` or `key_set_epoch`
    /// violates `verifier`'s configured [`AnchorCryptoPolicy`].
    pub fn new(
        transport: T,
        verifier: AnchorVerifier<'a>,
        nonces: N,
        trust_root_id: u64,
        role_id: u64,
        key_set_epoch: u64,
    ) -> Result<Self, TrustAnchorError> {
        verifier.validate_candidate_policy(trust_root_id, role_id, key_set_epoch)?;
        Ok(Self {
            transport,
            verifier,
            nonces,
            nonce_tracker: Mutex::new(NonceTracker::new()),
            trust_root_id,
            role_id,
            key_set_epoch,
            genesis_floors: FloorVector {
                trust_floor: 0,
                revocation_epoch: 0,
                profile_epoch: 0,
                recovery_generation: 0,
            },
        })
    }

    /// Configure the explicit genesis [`FloorVector`] applied when
    /// [`FreshnessAnchor::acknowledge`] initializes an empty tenant log.
    #[must_use]
    pub const fn with_genesis_floors(mut self, genesis_floors: FloorVector) -> Self {
        self.genesis_floors = genesis_floors;
        self
    }

    /// Configure the maximum number of challenge nonces retained for in-process deduplication
    /// before failing closed with [`TrustAnchorError::NonceQuotaExhausted`] under the default
    /// strict lifetime quota.
    ///
    /// Previously issued nonces are never silently evicted for arbitrary [`NonceProvider`]
    /// implementations. Long-lived clients backed by a vetted [`CsprngNonceProvider`] (such as
    /// [`OsRngNonceProvider`]) may construct with [`VerifiedFreshnessAnchorClient::with_os_rng`],
    /// opt into bounded sliding-window deduplication via [`Self::with_csprng_sliding_window`], or
    /// invoke explicit rotation via [`Self::rotate_csprng_nonce_tracker`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `max_tracked_nonces == 0` or exceeds
    /// [`MAX_TRACKED_NONCES_CEILING`], or [`TrustAnchorError::Io`] if the internal nonce tracker
    /// mutex is poisoned.
    pub fn with_max_tracked_nonces(
        mut self,
        max_tracked_nonces: usize,
    ) -> Result<Self, TrustAnchorError> {
        let tracker = self
            .nonce_tracker
            .get_mut()
            .map_err(|_| TrustAnchorError::Io(String::from("nonce tracker lock poisoned")))?;
        tracker.set_max_tracked(max_tracked_nonces)?;
        Ok(self)
    }

    fn next_unique_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
        let nonce = self.nonces.next_nonce()?;
        let mut guard = self
            .nonce_tracker
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("nonce tracker lock poisoned")))?;
        guard.record(nonce)?;
        Ok(nonce)
    }

    /// Append and cryptographically verify an explicit [`AnchoredFloorRecord`] carrying a full
    /// caller-chosen [`FloorVector`], returning the verified [`AnchorAckRecord`].
    ///
    /// Use this method instead of [`FreshnessAnchor::acknowledge`] whenever `revocation_epoch`,
    /// `profile_epoch`, or `recovery_generation` advance independently of `checkpoint.epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if encoding, transport submission, co-signature verification,
    /// or acknowledgement coordinate matching fails.
    pub fn acknowledge_record(
        &mut self,
        record: AnchoredFloorRecord,
    ) -> Result<AnchorAckRecord, TrustAnchorError> {
        self.verifier.validate_candidate_policy(
            record.trust_root_id,
            record.role_id,
            record.key_set_epoch,
        )?;
        let pending = record.to_pending_advance()?;
        let ack = self
            .transport
            .append_checkpoint(record)
            .map_err(map_transport_to_anchor_error)?;
        let verified_ack = self.verifier.verify_ack(&ack)?;
        match commit_advance(
            &pending,
            &AnchorAckState::AssertedVerified(verified_ack.clone()),
        ) {
            AdvanceOutcome::Committed => Ok(verified_ack),
            AdvanceOutcome::Conflict => Err(TrustAnchorError::Conflict {
                sequence: pending.sequence,
            }),
            AdvanceOutcome::Mismatch => Err(TrustAnchorError::CoordinateMismatch),
            AdvanceOutcome::Pending | AdvanceOutcome::Unknown => {
                Err(TrustAnchorError::VerificationFailed(
                    "anchor acknowledgement did not satisfy pending advance",
                ))
            }
        }
    }

    /// Perform live, nonce-owned epoch-fenced restore admission against the independent freshness
    /// anchor.
    ///
    /// Generates a fresh unique challenge nonce internally, queries the anchor head, fetches the
    /// contiguous replay chain when `0 < backup_epoch <= anchor_epoch` (mapping
    /// [`TrustAnchorError::HistoryCompacted`] cleanly to [`AssertedReplayChain::Incomplete`]),
    /// and evaluates [`munio_kernel::trust::restore_admission`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if nonce generation fails, the nonce provider repeats a
    /// challenge, or the tracked nonce capacity is reached. Transport and verification failures
    /// fail closed as [`RestoreDecision::Refused`].
    pub fn evaluate_restore_admission_live(
        &self,
        expected_tenant: &TenantId,
        backup_tenant: &TenantId,
        backup_epoch: u64,
        backup_digest: &Sha512Digest,
        local_epoch: u64,
    ) -> Result<RestoreDecision, TrustAnchorError> {
        let challenge =
            IssuedAnchorChallenge::new_issued(expected_tenant.clone(), self.next_unique_nonce()?);
        Ok(self.verifier.evaluate_restore_admission_from_transport(
            &self.transport,
            challenge,
            &LiveRestoreQuery {
                expected_tenant,
                backup_tenant,
                backup_epoch,
                backup_digest,
                local_epoch,
            },
        ))
    }
}

impl<'a, T: AnchorTransport> VerifiedFreshnessAnchorClient<'a, T, OsRngNonceProvider> {
    /// Construct a long-lived verified [`FreshnessAnchor`] client backed by
    /// [`OsRngNonceProvider`] with bounded sliding-window nonce deduplication
    /// ([`DEFAULT_MAX_TRACKED_NONCES`]) enabled by default.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::CoordinateMismatch`] or
    /// [`TrustAnchorError::VerificationFailed`] when `(trust_root_id, role_id)` or `key_set_epoch`
    /// violates `verifier`'s configured [`AnchorCryptoPolicy`].
    pub fn with_os_rng(
        transport: T,
        verifier: AnchorVerifier<'a>,
        trust_root_id: u64,
        role_id: u64,
        key_set_epoch: u64,
    ) -> Result<Self, TrustAnchorError> {
        verifier.validate_candidate_policy(trust_root_id, role_id, key_set_epoch)?;
        Ok(Self {
            transport,
            verifier,
            nonces: OsRngNonceProvider,
            nonce_tracker: Mutex::new(NonceTracker::new_sliding_window()),
            trust_root_id,
            role_id,
            key_set_epoch,
            genesis_floors: FloorVector {
                trust_floor: 0,
                revocation_epoch: 0,
                profile_epoch: 0,
                recovery_generation: 0,
            },
        })
    }
}

impl<T: AnchorTransport, N: CsprngNonceProvider> VerifiedFreshnessAnchorClient<'_, T, N> {
    /// Enable bounded sliding-window nonce deduplication for a long-lived client backed by a
    /// vetted 256-bit [`CsprngNonceProvider`].
    ///
    /// Duplicates within the most recent `window_size` challenges still fail closed with
    /// [`TrustAnchorError::StaleNonce`], while the oldest challenge is evicted once the window is
    /// full so long-lived CSPRNG clients never stall after [`DEFAULT_MAX_TRACKED_NONCES`]
    /// requests (including challenges consumed by failed transport calls).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `window_size == 0` or exceeds
    /// [`MAX_TRACKED_NONCES_CEILING`], or [`TrustAnchorError::Io`] if the internal nonce tracker
    /// mutex is poisoned.
    pub fn with_csprng_sliding_window(
        mut self,
        window_size: usize,
    ) -> Result<Self, TrustAnchorError> {
        let tracker = self
            .nonce_tracker
            .get_mut()
            .map_err(|_| TrustAnchorError::Io(String::from("nonce tracker lock poisoned")))?;
        tracker.enable_sliding_window(window_size)?;
        Ok(self)
    }

    /// Explicitly rotate (clear) the in-process deduplication set for a client backed by a vetted
    /// 256-bit [`CsprngNonceProvider`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::Io`] if the internal nonce tracker mutex is poisoned.
    pub fn rotate_csprng_nonce_tracker(&self) -> Result<(), TrustAnchorError> {
        let mut guard = self
            .nonce_tracker
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("nonce tracker lock poisoned")))?;
        guard.rotate();
        Ok(())
    }
}

fn map_transport_to_anchor_error(err: AnchorTransportError) -> TrustAnchorError {
    match err {
        AnchorTransportError::Protocol(inner) => inner,
        AnchorTransportError::LockContention(_) => TrustAnchorError::LockContention,
        AnchorTransportError::TimeoutUncertain(msg) => TrustAnchorError::OutcomeUncertain(msg),
        AnchorTransportError::Unavailable(msg) => TrustAnchorError::Io(msg),
    }
}

impl<T: AnchorTransport, N: NonceProvider> FreshnessAnchor
    for VerifiedFreshnessAnchorClient<'_, T, N>
{
    type Error = TrustAnchorError;

    fn latest_anchor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
        let challenge =
            IssuedAnchorChallenge::new_issued(tenant_id.clone(), self.next_unique_nonce()?);
        let head = self
            .transport
            .read_fresh_head(challenge.tenant_id(), challenge.nonce())
            .map_err(map_transport_to_anchor_error)?;
        let verified = self.verifier.verify_fresh_head(&head, challenge)?;
        Ok(verified.to_floor_checkpoint())
    }

    fn acknowledge(&mut self, checkpoint: FloorCheckpoint) -> Result<(), Self::Error> {
        let challenge = IssuedAnchorChallenge::new_issued(
            checkpoint.tenant_id.clone(),
            self.next_unique_nonce()?,
        );
        let head = self
            .transport
            .read_fresh_head(challenge.tenant_id(), challenge.nonce())
            .map_err(map_transport_to_anchor_error)?;
        let verified_head = self.verifier.verify_fresh_head(&head, challenge)?;

        let record = match verified_head {
            AnchorHeadPayload::Empty { .. } => AnchoredFloorRecord {
                tenant_id: checkpoint.tenant_id,
                trust_root_id: self.trust_root_id,
                role_id: self.role_id,
                sequence: checkpoint.epoch,
                floors: FloorVector {
                    trust_floor: self.genesis_floors.trust_floor.max(checkpoint.epoch),
                    revocation_epoch: self.genesis_floors.revocation_epoch,
                    profile_epoch: self.genesis_floors.profile_epoch,
                    recovery_generation: self.genesis_floors.recovery_generation,
                },
                key_set_epoch: self.key_set_epoch,
                state_digest: checkpoint.state_digest,
                prev_checkpoint_digest: GENESIS_PREV_DIGEST,
            },
            AnchorHeadPayload::Anchored {
                latest_sequence, ..
            } if checkpoint.epoch <= latest_sequence => {
                // Retry / duplicate acknowledgement at or below the current anchor head: replay
                // and cryptographically authenticate the committed record so idempotent re-acks
                // preserve the exact original `prev_checkpoint_digest` and floor vector, while
                // any conflicting state fails closed with `Conflict`.
                let entries = self
                    .transport
                    .replay_range(&checkpoint.tenant_id, checkpoint.epoch, 1)
                    .map_err(map_transport_to_anchor_error)?;
                let Some(existing) = entries.first() else {
                    return Err(TrustAnchorError::Conflict {
                        sequence: checkpoint.epoch,
                    });
                };
                if existing.record.sequence != checkpoint.epoch {
                    return Err(TrustAnchorError::Conflict {
                        sequence: checkpoint.epoch,
                    });
                }
                self.verifier.verify_checkpoint_entry(existing)?;
                if existing.record.tenant_id != checkpoint.tenant_id
                    || existing.record.trust_root_id != self.trust_root_id
                    || existing.record.role_id != self.role_id
                    || existing.record.state_digest != checkpoint.state_digest
                {
                    return Err(TrustAnchorError::Conflict {
                        sequence: checkpoint.epoch,
                    });
                }
                existing.record.clone()
            }
            AnchorHeadPayload::Anchored {
                trust_root_id,
                role_id,
                latest_sequence,
                latest_checkpoint_digest,
                latest_floors,
                latest_key_set_epoch,
                ..
            } => {
                if self.trust_root_id != trust_root_id || self.role_id != role_id {
                    return Err(TrustAnchorError::CoordinateMismatch);
                }
                if self.key_set_epoch < latest_key_set_epoch {
                    return Err(TrustAnchorError::SequenceRegression {
                        current: latest_sequence,
                        candidate: checkpoint.epoch,
                    });
                }
                AnchoredFloorRecord {
                    tenant_id: checkpoint.tenant_id,
                    trust_root_id: self.trust_root_id,
                    role_id: self.role_id,
                    sequence: checkpoint.epoch,
                    floors: FloorVector {
                        trust_floor: latest_floors.trust_floor.max(checkpoint.epoch),
                        revocation_epoch: latest_floors.revocation_epoch,
                        profile_epoch: latest_floors.profile_epoch,
                        recovery_generation: latest_floors.recovery_generation,
                    },
                    key_set_epoch: self.key_set_epoch,
                    state_digest: checkpoint.state_digest,
                    prev_checkpoint_digest: latest_checkpoint_digest,
                }
            }
        };
        let _ack = self.acknowledge_record(record)?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use munio_crypto::registry::SignatureSuite;

    use super::*;
    use crate::authority::test_util::{DeterministicAnchorCrypto, TempDir};
    use crate::authority::{AnchorAuthorityConfig, AnchorTailAuthenticator, FileAnchorAuthority};

    struct SeqNonce(AtomicU64);

    impl NonceProvider for SeqNonce {
        fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
            let v = self.0.fetch_add(1, Ordering::Relaxed) + 1;
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&v.to_le_bytes());
            AnchorNonce::from_bytes(bytes)
        }
    }

    struct FixedNonce([u8; 32]);

    impl NonceProvider for FixedNonce {
        fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
            AnchorNonce::from_bytes(self.0)
        }
    }

    struct CountingVerifier<'a> {
        inner: &'a dyn SignatureVerifier,
        calls: AtomicUsize,
    }

    impl SignatureVerifier for CountingVerifier<'_> {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.inner
                .verify_component(algorithm, public_key, message, context, signature)
        }
    }

    #[derive(Default)]
    struct InMemoryIntentStore {
        floors: BTreeMap<TenantId, FloorCheckpoint>,
        pending: BTreeMap<TenantId, (AnchoredFloorRecord, PendingAdvance)>,
        fail_on_clear_pending: bool,
    }

    impl LocalFloorIntentStore for InMemoryIntentStore {
        type Error = &'static str;

        fn current_floor(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<FloorCheckpoint>, Self::Error> {
            Ok(self.floors.get(tenant_id).cloned())
        }

        fn record_pending_intent(
            &mut self,
            record: &AnchoredFloorRecord,
            pending: &PendingAdvance,
        ) -> Result<(), Self::Error> {
            self.pending
                .insert(record.tenant_id.clone(), (record.clone(), pending.clone()));
            Ok(())
        }

        fn pending_intent(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<(AnchoredFloorRecord, PendingAdvance)>, Self::Error> {
            Ok(self.pending.get(tenant_id).cloned())
        }

        fn commit_anchored_advance(
            &mut self,
            expected_prior: Option<&FloorCheckpoint>,
            checkpoint: FloorCheckpoint,
            _verified_ack: &AnchorAckRecord,
        ) -> Result<(), Self::Error> {
            let actual = self.floors.get(&checkpoint.tenant_id);
            if actual != expected_prior {
                return Err("local floor compare-and-swap mismatch");
            }
            if let Some(prev) = actual
                && checkpoint.epoch <= prev.epoch
            {
                return Err("local floor monotonicity violation");
            }
            self.floors.insert(checkpoint.tenant_id.clone(), checkpoint);
            Ok(())
        }

        fn clear_pending_intent(&mut self, tenant_id: &TenantId) -> Result<(), Self::Error> {
            if self.fail_on_clear_pending {
                return Err("clear pending intent failed");
            }
            self.pending.remove(tenant_id);
            Ok(())
        }
    }

    fn sample_tenant() -> Result<TenantId, TrustAnchorError> {
        TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| TrustAnchorError::InvalidInput("tenant"))
    }

    fn distinct_gov_keys(suite: SignatureSuite, tag: &str) -> Vec<TrustedComponentKey> {
        DeterministicAnchorCrypto::keypair_for_suite(suite, tag).1
    }

    fn issued(tenant: &TenantId, nonce: AnchorNonce) -> IssuedAnchorChallenge {
        IssuedAnchorChallenge::new_issued(tenant.clone(), nonce)
    }

    fn with_test_checkpoint_policies(policy: AnchorCryptoPolicy<'_>) -> AnchorCryptoPolicy<'_> {
        policy
            .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
            .with_key_set_epoch_range(0, u64::MAX)
    }

    fn test_hybrid_policy(gov: &[TrustedComponentKey]) -> AnchorCryptoPolicy<'_> {
        with_test_checkpoint_policies(
            AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(gov),
        )
    }

    #[cfg(unix)]
    #[test]
    fn verified_freshness_anchor_client_and_coordinator_end_to_end() -> Result<(), TrustAnchorError>
    {
        let dir = TempDir::new("munio-anchor-client")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "cli-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cli");
        let auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);
        let mut client = VerifiedFreshnessAnchorClient::new(
            auth,
            verifier,
            SeqNonce(AtomicU64::new(0)),
            1,
            1,
            1,
        )?;

        let t = sample_tenant()?;
        assert_eq!(client.latest_anchor(&t)?, None);

        let cp1 = FloorCheckpoint {
            tenant_id: t.clone(),
            epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
        };
        client.acknowledge(cp1.clone())?;
        assert_eq!(client.latest_anchor(&t)?, Some(cp1));

        let cp2 = FloorCheckpoint {
            tenant_id: t.clone(),
            epoch: 2,
            state_digest: Sha512Digest::from_bytes([0x22; 64]),
        };
        client.acknowledge(cp2.clone())?;
        assert_eq!(client.latest_anchor(&t)?, Some(cp2));

        // Direct coordinator advance on a fresh authority.
        let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord");
        let mut auth2 = FileAnchorAuthority::open(
            dir.path().join("anchor2"),
            AnchorAuthorityConfig::new(suite, sk2)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk2.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let mut store = InMemoryIntentStore::default();
        let mut coord = AnchorFirstCoordinator::new(
            &mut auth2,
            AnchorVerifier::new(policy, &pk2, &DeterministicAnchorCrypto),
            SeqNonce(AtomicU64::new(0)),
        );
        let r1 = AnchoredFloorRecord {
            tenant_id: t.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0xaa; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let outcome = coord
            .advance_floor(&mut store, r1)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
        assert_eq!(outcome, AdvanceOutcome::Committed);
        assert_eq!(store.floors.get(&t).map(|c| c.epoch), Some(1));
        assert!(store.pending.is_empty());
        assert_eq!(
            coord
                .retry_pending_advance(&mut store, &t)
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            None
        );

        // Verify Display impls and retryability on error wrappers.
        let te1 = AnchorTransportError::Unavailable(String::from("down"));
        let te2 = AnchorTransportError::TimeoutUncertain(String::from("slow"));
        let te3 = AnchorTransportError::LockContention(String::from("busy"));
        let te4 = AnchorTransportError::Protocol(TrustAnchorError::StaleNonce);
        assert!(te1.is_retryable());
        assert!(te2.is_retryable());
        assert!(te3.is_retryable());
        assert!(!te4.is_retryable());
        assert!(te1.to_string().contains("unavailable"));
        assert!(te2.to_string().contains("uncertain"));
        assert!(te3.to_string().contains("contended"));
        assert!(te4.to_string().contains("protocol"));
        let ce1: CoordinatorError<&str> =
            CoordinatorError::FloorAdmissionDenied(munio_kernel::KernelError::TenantMismatch);
        let ce2: CoordinatorError<&str> = CoordinatorError::Anchor(TrustAnchorError::StaleNonce);
        let ce3: CoordinatorError<&str> = CoordinatorError::LocalStore("io");
        assert!(ce1.to_string().contains("admission"));
        assert!(ce2.to_string().contains("coordinator"));
        assert!(ce3.to_string().contains("local floor intent"));
        Ok(())
    }

    struct ScriptedTransport {
        head_outcome: Box<dyn Fn() -> Result<SignedFreshHead, AnchorTransportError>>,
        append_outcome: Box<dyn Fn() -> Result<SignedAnchorAck, AnchorTransportError>>,
        replay_outcome: Box<dyn Fn() -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError>>,
    }

    impl ScriptedTransport {
        fn new(
            head_outcome: impl Fn() -> Result<SignedFreshHead, AnchorTransportError> + 'static,
            append_outcome: impl Fn() -> Result<SignedAnchorAck, AnchorTransportError> + 'static,
        ) -> Self {
            Self {
                head_outcome: Box::new(head_outcome),
                append_outcome: Box::new(append_outcome),
                replay_outcome: Box::new(|| Ok(Vec::new())),
            }
        }

        fn with_replay(
            mut self,
            replay_outcome: impl Fn() -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError>
            + 'static,
        ) -> Self {
            self.replay_outcome = Box::new(replay_outcome);
            self
        }
    }

    impl AnchorTransport for ScriptedTransport {
        fn append_checkpoint(
            &mut self,
            _record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            (self.append_outcome)()
        }

        fn read_fresh_head(
            &self,
            _tenant_id: &TenantId,
            _nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            (self.head_outcome)()
        }

        fn lookup_by_digest(
            &self,
            _tenant_id: &TenantId,
            _checkpoint_digest: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }

        fn replay_from(
            &self,
            _tenant_id: &TenantId,
            _from_sequence_inclusive: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            (self.replay_outcome)()
        }

        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_sequence_inclusive: u64,
            max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            if max_entries == 0 {
                return Ok(Vec::new());
            }
            let mut entries = self.replay_from(tenant_id, from_sequence_inclusive)?;
            entries.truncate(max_entries);
            Ok(entries)
        }
    }

    #[cfg(unix)]
    #[test]
    fn verifier_transport_coordinator_and_client_cover_all_error_branches()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-client-edges")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "c-edge-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "c-edge");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);

        let t1 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789cd")
            .map_err(|_| TrustAnchorError::InvalidInput("t1"))?;
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ce")
            .map_err(|_| TrustAnchorError::InvalidInput("t2"))?;
        let n1 = AnchorNonce::from_bytes([0x11; 32])?;
        let n2 = AnchorNonce::from_bytes([0x22; 32])?;

        // Empty head -> AnchorRead::Missing & RestoreDecision::FailClosed.
        let empty_head = auth.read_fresh_head(&t1, n1)?;
        assert_eq!(
            verifier.to_anchor_read(Ok(empty_head.clone()), issued(&t1, n1)),
            AnchorRead::Missing
        );
        assert_eq!(
            verifier.to_anchor_read(
                Err(AnchorTransportError::Unavailable(String::from("off"))),
                issued(&t1, n1)
            ),
            AnchorRead::Missing
        );
        assert_eq!(
            verifier.to_anchor_read(
                Err(AnchorTransportError::TimeoutUncertain(String::from("t/o"))),
                issued(&t1, n1)
            ),
            AnchorRead::Missing
        );
        assert_eq!(
            verifier.to_anchor_read(
                Err(AnchorTransportError::Protocol(
                    TrustAnchorError::CorruptLog("bad")
                )),
                issued(&t1, n1)
            ),
            AnchorRead::Unverifiable
        );

        // Tampered head signature, payload mismatch, tenant mismatch, stale nonce.
        let mut bad_sig_head = empty_head.clone();
        bad_sig_head.envelope.components[0].signature[0] ^= 0xff;
        assert!(matches!(
            verifier.verify_fresh_head(&bad_sig_head, issued(&t1, n1)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert_eq!(
            verifier.to_anchor_read(Ok(bad_sig_head.clone()), issued(&t1, n1)),
            AnchorRead::Unverifiable
        );

        let mut payload_mismatch_head = empty_head.clone();
        payload_mismatch_head.payload = AnchorHeadPayload::Empty {
            tenant_id: t1.clone(),
            nonce: n2,
        };
        assert!(matches!(
            verifier.verify_fresh_head(&payload_mismatch_head, issued(&t1, n1)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert_eq!(
            verifier.verify_fresh_head(&empty_head, issued(&t2, n1)),
            Err(TrustAnchorError::TenantMismatch)
        );
        assert_eq!(
            verifier.verify_fresh_head(&empty_head, issued(&t1, n2)),
            Err(TrustAnchorError::StaleNonce)
        );
        assert_eq!(
            verifier.to_anchor_read(Ok(empty_head.clone()), issued(&t1, n2)),
            AnchorRead::Stale
        );

        // Append two checkpoints and exercise AnchorTransport trait methods on FileAnchorAuthority.
        let r1 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let d1 = r1.checkpoint_digest()?;
        let ack1 = AnchorTransport::append_checkpoint(&mut auth, r1.clone())
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
        assert!(verifier.verify_ack(&ack1).is_ok());

        // Ack coordinate mismatch.
        let mut bad_ack = ack1.clone();
        bad_ack.coordinate.sequence = 99;
        assert_eq!(
            verifier.verify_ack(&bad_ack),
            Err(TrustAnchorError::CoordinateMismatch)
        );

        let r2 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 2,
            floors: FloorVector {
                trust_floor: 2,
                revocation_epoch: 2,
                profile_epoch: 2,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x22; 64]),
            prev_checkpoint_digest: d1,
        };
        let d2 = r2.checkpoint_digest()?;
        let _ack2 = AnchorTransport::append_checkpoint(&mut auth, r2)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;

        let looked = AnchorTransport::lookup_by_digest(&auth, &t1, &d1)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
        assert!(looked.is_some());
        let entries = AnchorTransport::replay_from(&auth, &t1, 1)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
        assert_eq!(entries.len(), 2);

        // verify_checkpoint_entry error paths.
        let mut bad_sig_entry = entries[0].clone();
        bad_sig_entry.envelope.components[0].signature[0] ^= 0xff;
        assert!(verifier.verify_checkpoint_entry(&bad_sig_entry).is_err());

        let mut bad_rec_entry = entries[0].clone();
        bad_rec_entry.record.role_id = 999;
        assert!(verifier.verify_checkpoint_entry(&bad_rec_entry).is_err());

        let mut bad_dig_entry = entries[0].clone();
        bad_dig_entry.checkpoint_digest = Sha512Digest::from_bytes([0xee; 64]);
        assert!(verifier.verify_checkpoint_entry(&bad_dig_entry).is_err());

        // verify_replay_chain bounds & broken chain errors.
        assert!(verifier.verify_replay_chain(&t1, &[], 1, 2, &d2).is_err());
        assert!(
            verifier
                .verify_replay_chain(&t1, &entries, 0, 2, &d2)
                .is_err()
        );
        assert!(
            verifier
                .verify_replay_chain(&t1, &entries, 3, 2, &d2)
                .is_err()
        );
        assert_eq!(
            verifier.verify_replay_chain(&t2, &entries, 1, 2, &d2),
            Err(TrustAnchorError::TenantMismatch)
        );
        assert!(
            verifier
                .verify_replay_chain(&t1, &entries[1..], 1, 2, &d2)
                .is_err()
        );
        assert!(
            verifier
                .verify_replay_chain(&t1, &entries, 1, 2, &d1)
                .is_err()
        );
        assert!(
            verifier
                .verify_replay_chain(&t1, &entries[..1], 1, 2, &d2)
                .is_err()
        );
        // Valid chain starting at epoch 1 and valid single-entry chain starting at epoch 2.
        assert!(
            verifier
                .verify_replay_chain(&t1, &entries, 1, 2, &d2)
                .is_ok()
        );
        assert!(
            verifier
                .verify_replay_chain(&t1, &entries[1..], 2, 2, &d2)
                .is_ok()
        );
        // Non-genesis prev_checkpoint_digest when origin == 1 rejected.
        let mut fake_seq1 = entries[1].clone();
        fake_seq1.record.sequence = 1;
        let fake_subj = crate::codec::encode_checkpoint_subject(&fake_seq1.record)?;
        let (sk_tmp, pk_tmp) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fake1");
        let fake_env = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &fake_subj,
            &sk_tmp,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let fake_dig = fake_seq1.record.checkpoint_digest()?;
        fake_seq1.checkpoint_digest = fake_dig;
        fake_seq1.envelope = fake_env;
        let tmp_verifier = AnchorVerifier::new(policy, &pk_tmp, &DeterministicAnchorCrypto);
        assert_eq!(
            tmp_verifier.verify_replay_chain(&t1, &[fake_seq1], 1, 1, &fake_dig),
            Err(TrustAnchorError::ChainBroken { sequence: 1 })
        );

        // Broken mid-chain prev_checkpoint_digest.
        let mut broken_pair = entries.clone();
        let mut rec2_bad = broken_pair[1].record.clone();
        rec2_bad.prev_checkpoint_digest = Sha512Digest::from_bytes([0x99; 64]);
        let rec2_subj = crate::codec::encode_checkpoint_subject(&rec2_bad)?;
        let (sk_b, pk_b) = DeterministicAnchorCrypto::keypair_for_suite(suite, "broken");
        let rec1_subj = crate::codec::encode_checkpoint_subject(&broken_pair[0].record)?;
        broken_pair[0].envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &rec1_subj,
            &sk_b,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        broken_pair[1].record = rec2_bad.clone();
        broken_pair[1].checkpoint_digest = rec2_bad.checkpoint_digest()?;
        broken_pair[1].envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &rec2_subj,
            &sk_b,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let b_verifier = AnchorVerifier::new(policy, &pk_b, &DeterministicAnchorCrypto);
        assert_eq!(
            b_verifier.verify_replay_chain(
                &t1,
                &broken_pair,
                1,
                2,
                &broken_pair[1].checkpoint_digest
            ),
            Err(TrustAnchorError::ChainBroken { sequence: 2 })
        );

        // evaluate_restore_admission transport & error variants.
        for head_res in [
            Err(AnchorTransportError::Protocol(
                TrustAnchorError::CorruptLog("bad"),
            )),
            Ok(empty_head.clone()),
            Ok(bad_sig_head.clone()),
        ] {
            let dec = verifier.evaluate_restore_admission(RestoreAdmissionInput {
                challenge: issued(&t1, n1),
                backup_tenant: &t1,
                backup_epoch: 1,
                backup_digest: &d1,
                local_epoch: 0,
                head_result: head_res,
                replay_evidence: RestoreReplayEvidence::NotProvided,
            });
            assert_eq!(dec, RestoreDecision::Refused);
        }
        let stale_dec = verifier.evaluate_restore_admission(RestoreAdmissionInput {
            challenge: issued(&t1, n2),
            backup_tenant: &t1,
            backup_epoch: 1,
            backup_digest: &d1,
            local_epoch: 0,
            head_result: Ok(empty_head.clone()),
            replay_evidence: RestoreReplayEvidence::NotProvided,
        });
        assert_eq!(stale_dec, RestoreDecision::Refused);

        // Coordinator unreachable head, protocol head error, floor admission denied, and append error variants.
        let mut store = InMemoryIntentStore::default();
        let mut t_unavail = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
            || Err(AnchorTransportError::TimeoutUncertain(String::from("t/o"))),
        );
        let mut coord_unavail =
            AnchorFirstCoordinator::new(&mut t_unavail, verifier, SeqNonce(AtomicU64::new(0)));
        assert_eq!(
            coord_unavail
                .advance_floor(&mut store, r1.clone())
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            AdvanceOutcome::Pending
        );
        assert!(store.pending.contains_key(&t1));
        assert_eq!(
            coord_unavail
                .retry_pending_advance(&mut store, &t1)
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            Some(AdvanceOutcome::Unknown)
        );

        // Build a genuinely signed differing checkpoint entry at (t1, seq 1) to substantiate Conflict.
        let mut conflict_entry = entries[0].clone();
        conflict_entry.record.state_digest = Sha512Digest::from_bytes([0xfe; 64]);
        conflict_entry.checkpoint_digest = conflict_entry.record.checkpoint_digest()?;
        let (sk_c, pk_c) = DeterministicAnchorCrypto::keypair_for_suite(suite, "c-edge");
        let conflict_subj = crate::codec::encode_checkpoint_subject(&conflict_entry.record)?;
        conflict_entry.envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &conflict_subj,
            &sk_c,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        assert_eq!(pk_c, pk);
        let conflict_entry_clone = conflict_entry;

        let mut t_proto = ScriptedTransport::new(
            || {
                Err(AnchorTransportError::Protocol(
                    TrustAnchorError::LockContention,
                ))
            },
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 1,
                }))
            },
        )
        .with_replay(move || Ok(vec![conflict_entry_clone.clone()]));
        let mut coord_proto =
            AnchorFirstCoordinator::new(&mut t_proto, verifier, SeqNonce(AtomicU64::new(0)));
        // Protocol error on head read is surfaced when no pending intent exists.
        let mut empty_store = InMemoryIntentStore::default();
        assert!(matches!(
            coord_proto.advance_floor(&mut empty_store, r1.clone()),
            Err(CoordinatorError::Anchor(TrustAnchorError::LockContention))
        ));
        // Genuine cryptographically signed Conflict clears the pending intent.
        assert_eq!(
            coord_proto
                .retry_pending_advance(&mut store, &t1)
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            Some(AdvanceOutcome::Conflict)
        );
        assert!(store.pending.is_empty());

        // VerifiedFreshnessAnchorClient transport error paths (Unavailable, Protocol, Mismatch).
        let t_client_err = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
        );
        let mut client_err = VerifiedFreshnessAnchorClient::new(
            t_client_err,
            verifier,
            SeqNonce(AtomicU64::new(0)),
            1,
            1,
            1,
        )?;
        assert!(matches!(
            client_err.latest_anchor(&t1),
            Err(TrustAnchorError::Io(_))
        ));
        assert!(matches!(
            client_err.acknowledge(r1.to_floor_checkpoint()),
            Err(TrustAnchorError::Io(_))
        ));

        let head_ok_clone = empty_head;
        let bad_ack_for_client = ack1;
        let t_client_mismatch = ScriptedTransport::new(
            move || Ok(head_ok_clone.clone()),
            move || Ok(bad_ack_for_client.clone()),
        );
        let client_mismatch = VerifiedFreshnessAnchorClient::new(
            t_client_mismatch,
            verifier,
            SeqNonce(AtomicU64::new(0)),
            1,
            1,
            1,
        )?;
        let mut cp_wrong_state = r1.to_floor_checkpoint();
        cp_wrong_state.state_digest = Sha512Digest::from_bytes([0xee; 64]);
        // Force fresh head nonce to match what SeqNonce returns on first call ([1, 0, ...])
        let first_nonce = SeqNonce(AtomicU64::new(0)).next_nonce()?;
        let matching_empty = auth.read_fresh_head(&t2, first_nonce)?;
        let bad_coord_ack = auth.append_checkpoint(AnchoredFloorRecord {
            tenant_id: t2.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 0,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x55; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        })?;
        // Use matching_empty + valid ack for a different state_digest -> Conflict from commit_advance!
        let t_client_conflict = ScriptedTransport::new(
            move || Ok(matching_empty.clone()),
            move || Ok(bad_coord_ack.clone()),
        );
        let mut client_conflict = VerifiedFreshnessAnchorClient::new(
            t_client_conflict,
            verifier,
            SeqNonce(AtomicU64::new(0)),
            1,
            1,
            1,
        )?;
        let mut cp_t2 = cp_wrong_state;
        cp_t2.tenant_id = t2.clone();
        assert_eq!(
            client_conflict.acknowledge(cp_t2),
            Err(TrustAnchorError::Conflict { sequence: 1 })
        );
        // Also cover Protocol error path on latest_anchor & append_checkpoint.
        let t_client_proto = ScriptedTransport::new(
            || {
                Err(AnchorTransportError::Protocol(
                    TrustAnchorError::LockContention,
                ))
            },
            || {
                Err(AnchorTransportError::Protocol(
                    TrustAnchorError::LockContention,
                ))
            },
        );
        let mut client_proto = VerifiedFreshnessAnchorClient::new(
            t_client_proto,
            verifier,
            SeqNonce(AtomicU64::new(0)),
            1,
            1,
            1,
        )?;
        assert_eq!(
            client_proto.latest_anchor(&t1),
            Err(TrustAnchorError::LockContention)
        );
        assert_eq!(
            client_proto.acknowledge(r1.to_floor_checkpoint()),
            Err(TrustAnchorError::LockContention)
        );
        // Cover nonce mismatch on latest_anchor via client_mismatch.
        assert_eq!(
            client_mismatch.latest_anchor(&t1),
            Err(TrustAnchorError::StaleNonce)
        );

        // Cover every individual condition of verify_replay_chain bounds check.
        let entries_t1 = auth.replay_from(&t1, 1)?;
        assert!(!entries_t1.is_empty());
        let first_only = &entries_t1[..1];
        let d1 = first_only[0].checkpoint_digest;
        assert_eq!(
            verifier.verify_replay_chain(&t1, &[], 1, 1, &d1),
            Err(TrustAnchorError::InvalidInput(
                "invalid replay chain bounds"
            ))
        );
        assert_eq!(
            verifier.verify_replay_chain(&t1, first_only, 0, 1, &d1),
            Err(TrustAnchorError::InvalidInput(
                "invalid replay chain bounds"
            ))
        );
        assert_eq!(
            verifier.verify_replay_chain(&t1, first_only, 2, 1, &d1),
            Err(TrustAnchorError::InvalidInput(
                "invalid replay chain bounds"
            ))
        );
        assert!(matches!(
            verifier.verify_replay_chain(&t1, first_only, 1, 1, &d1),
            Ok(AssertedReplayChain::AssertedComplete { .. })
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn anchor_crypto_policy_fails_closed_on_reduced_suite_profile_mismatch_epoch_and_label()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-policy")?;
        let t = sample_tenant()?;
        let n = AnchorNonce::from_bytes([0x44; 32])?;

        // Reduced hybrid suite `mns2` fails closed without a verified exception.
        let mns2 = SignatureSuite::Mns2Ed25519MlDsa65;
        let gov_mns2 = distinct_gov_keys(mns2, "pol-mns2-gov");
        let (sk_mns2, pk_mns2) = DeterministicAnchorCrypto::keypair_for_suite(mns2, "pol-mns2");
        let auth_mns2 = FileAnchorAuthority::open(
            dir.path().join("mns2"),
            AnchorAuthorityConfig::new(mns2, sk_mns2)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov_mns2.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::genesis(
                    CryptoProfile::HybridDefenseInDepth,
                    pk_mns2.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let head_mns2 = auth_mns2.read_fresh_head(&t, n)?;
        let mns2_policy = with_test_checkpoint_policies(
            AnchorCryptoPolicy::genesis(CryptoProfile::HybridDefenseInDepth, mns2)
                .with_governance_keys(&gov_mns2),
        );
        let mns2_verifier = AnchorVerifier::new(mns2_policy, &pk_mns2, &DeterministicAnchorCrypto);
        assert!(matches!(
            mns2_verifier.verify_fresh_head(&head_mns2, issued(&t, n)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // Full-diversity `mns3` verifies at genesis with matching assurance label and fails closed
        // on cross-profile mismatch, non-genesis epoch without selection, or wrong assurance label.
        let mns3 = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov_mns3 = distinct_gov_keys(mns3, "pol-mns3-gov");
        let (sk_mns3, pk_mns3) = DeterministicAnchorCrypto::keypair_for_suite(mns3, "pol-mns3");
        let auth_mns3 = FileAnchorAuthority::open(
            dir.path().join("mns3"),
            AnchorAuthorityConfig::new(mns3, sk_mns3)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov_mns3.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk_mns3.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let head_mns3 = auth_mns3.read_fresh_head(&t, n)?;

        // Empty governance_keys MUST fail closed by default, and succeed only with explicit opt-in.
        let empty_gov_default =
            with_test_checkpoint_policies(AnchorCryptoPolicy::default_hybrid_genesis());
        assert!(!empty_gov_default.allows_empty_governance_keys());
        assert!(matches!(
            AnchorVerifier::new(empty_gov_default, &pk_mns3, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_mns3, issued(&t, n)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        let empty_gov_opt_in = with_test_checkpoint_policies(
            AnchorCryptoPolicy::default_hybrid_genesis().with_bootstrap_empty_governance_keys(),
        );
        assert!(empty_gov_opt_in.allows_empty_governance_keys());
        assert!(
            AnchorVerifier::new(empty_gov_opt_in, &pk_mns3, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_mns3, issued(&t, n))
                .is_ok()
        );

        let mut ok_label_policy = test_hybrid_policy(&gov_mns3);
        ok_label_policy.observed_assurance_label = Some(AssuranceLabel::FullDiversity);
        assert!(
            AnchorVerifier::new(ok_label_policy, &pk_mns3, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_mns3, issued(&t, n))
                .is_ok()
        );

        let mut wrong_label_policy = test_hybrid_policy(&gov_mns3);
        wrong_label_policy.observed_assurance_label = Some(AssuranceLabel::ReducedDiversity);
        assert!(matches!(
            AnchorVerifier::new(wrong_label_policy, &pk_mns3, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_mns3, issued(&t, n)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        let cross_profile_policy = with_test_checkpoint_policies(
            AnchorCryptoPolicy::genesis(CryptoProfile::Cnsa2_0, mns3)
                .with_governance_keys(&gov_mns3),
        );
        assert!(matches!(
            AnchorVerifier::new(cross_profile_policy, &pk_mns3, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_mns3, issued(&t, n)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        let mut non_genesis_policy = test_hybrid_policy(&gov_mns3);
        non_genesis_policy.profile_epoch = 1;
        assert!(matches!(
            AnchorVerifier::new(non_genesis_policy, &pk_mns3, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_mns3, issued(&t, n)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // CNSA 2.0 profile fails closed at genesis unless a verified `VerifiedProfileSelection`
        // witness authorizes the non-default profile.
        let cnsa = SignatureSuite::Cnsa2MlDsa87Slh256s;
        let gov_cnsa = distinct_gov_keys(cnsa, "pol-cnsa-gov");
        let (sk_cnsa, pk_cnsa) = DeterministicAnchorCrypto::keypair_for_suite(cnsa, "pol-cnsa");
        let auth_cnsa = FileAnchorAuthority::open(
            dir.path().join("cnsa"),
            AnchorAuthorityConfig::new(cnsa, sk_cnsa)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov_cnsa.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::genesis(
                    CryptoProfile::Cnsa2_0,
                    pk_cnsa.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let head_cnsa = auth_cnsa.read_fresh_head(&t, n)?;
        let mut cnsa_policy = with_test_checkpoint_policies(
            AnchorCryptoPolicy::genesis(CryptoProfile::Cnsa2_0, cnsa)
                .with_governance_keys(&gov_cnsa),
        );
        cnsa_policy.observed_assurance_label = Some(AssuranceLabel::CnsaHashHedged);
        assert!(matches!(
            AnchorVerifier::new(cnsa_policy, &pk_cnsa, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_cnsa, issued(&t, n)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn key_separation_domain_isolation_and_rollover_verification() -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-domain-sep")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (sk_anchor, pk_anchor) = DeterministicAnchorCrypto::keypair_for_suite(suite, "anc");
        let (sk_anchor_auth, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "anc");
        let (_, pk_gov_distinct) = DeterministicAnchorCrypto::keypair_for_suite(suite, "gov");
        let t = sample_tenant()?;
        let t_other = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789cf")
            .map_err(|_| TrustAnchorError::InvalidInput("t_other"))?;
        let n = AnchorNonce::from_bytes([0x55; 32])?;

        let auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk_anchor_auth)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(pk_gov_distinct.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk_anchor.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let head = auth.read_fresh_head(&t, n)?;

        // Distinct governance keys pass separation check.
        let distinct_policy = test_hybrid_policy(&pk_gov_distinct);
        let distinct_verifier =
            AnchorVerifier::new(distinct_policy, &pk_anchor, &DeterministicAnchorCrypto);
        assert!(
            distinct_verifier
                .verify_fresh_head(&head, issued(&t, n))
                .is_ok()
        );

        // Overlap by key_id is refused.
        let mut id_overlap_gov = pk_gov_distinct.clone();
        id_overlap_gov[0].key_id = pk_anchor[0].key_id.clone();
        let id_overlap_policy = test_hybrid_policy(&id_overlap_gov);
        let id_overlap_verifier =
            AnchorVerifier::new(id_overlap_policy, &pk_anchor, &DeterministicAnchorCrypto);
        assert!(matches!(
            id_overlap_verifier.verify_fresh_head(&head, issued(&t, n)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // Overlap by public_key bytes (even with distinct key_id) is refused.
        let mut pk_overlap_gov = pk_gov_distinct.clone();
        pk_overlap_gov[0].public_key = pk_anchor[0].public_key.clone();
        let pk_overlap_policy = test_hybrid_policy(&pk_overlap_gov);
        let pk_overlap_verifier =
            AnchorVerifier::new(pk_overlap_policy, &pk_anchor, &DeterministicAnchorCrypto);
        assert!(matches!(
            pk_overlap_verifier.verify_fresh_head(&head, issued(&t, n)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // Envelope signed under SignatureDomain::TrustRootUpdate is rejected by anchor verifier.
        let wrong_domain_env = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::TrustRootUpdate,
            suite,
            &head.envelope.canonical_subject,
            &sk_anchor,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let mut wrong_domain_head = head;
        wrong_domain_head.envelope = wrong_domain_env;
        assert!(matches!(
            distinct_verifier.verify_fresh_head(&wrong_domain_head, issued(&t, n)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // Rollover marker verification checks signature, payload match, and tenant match.
        let payload = crate::model::RolloverMarkerPayload {
            tenant_id: t.clone(),
            retired_head_trust_root_id: 1,
            retired_head_role_id: 1,
            first_retained_sequence: 4,
            retired_head_digest: Sha512Digest::from_bytes([0x33; 64]),
            retired_head_floors: FloorVector {
                trust_floor: 3,
                revocation_epoch: 3,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            retired_head_key_set_epoch: 1,
        };
        let rollover_subj = crate::codec::encode_rollover_subject(&payload)?;
        let rollover_env = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &rollover_subj,
            &sk_anchor,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let marker = SignedRolloverMarker {
            payload,
            envelope: rollover_env,
        };
        assert!(
            distinct_verifier
                .verify_rollover_marker(&marker, &t)
                .is_ok()
        );
        assert_eq!(
            distinct_verifier.verify_rollover_marker(&marker, &t_other),
            Err(TrustAnchorError::TenantMismatch)
        );
        let mut bad_payload_marker = marker;
        bad_payload_marker.payload.first_retained_sequence = 99;
        assert!(matches!(
            distinct_verifier.verify_rollover_marker(&bad_payload_marker, &t),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn coordinator_rejects_stale_offline_and_stale_retry_and_enforces_cas()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-cas")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "cas-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cas");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);
        let t = sample_tenant()?;
        let mut store = InMemoryIntentStore::default();

        // Advance cleanly to epoch 1, then epoch 2.
        let r1 = AnchoredFloorRecord {
            tenant_id: t.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let d1 = r1.checkpoint_digest()?;
        let r2 = AnchoredFloorRecord {
            tenant_id: t.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 2,
            floors: FloorVector {
                trust_floor: 2,
                revocation_epoch: 2,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x22; 64]),
            prev_checkpoint_digest: d1,
        };
        {
            let mut coord =
                AnchorFirstCoordinator::new(&mut auth, verifier, SeqNonce(AtomicU64::new(0)));
            assert_eq!(
                coord
                    .advance_floor(&mut store, r1.clone())
                    .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
                AdvanceOutcome::Committed
            );
            assert_eq!(
                coord
                    .advance_floor(&mut store, r2.clone())
                    .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
                AdvanceOutcome::Committed
            );
        }

        // Offline anchor MUST NOT persist a pending intent for a stale/regressing candidate.
        let mut t_offline = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("off"))),
            || Err(AnchorTransportError::Unavailable(String::from("off"))),
        );
        {
            let mut coord_off =
                AnchorFirstCoordinator::new(&mut t_offline, verifier, SeqNonce(AtomicU64::new(0)));
            assert!(matches!(
                coord_off.advance_floor(&mut store, r1.clone()),
                Err(CoordinatorError::FloorAdmissionDenied(_))
            ));
        }
        assert!(store.pending.is_empty());

        // A stale pending intent (epoch 1) while local store is at epoch 2 MUST be refused on
        // retry before touching the anchor or local store.
        let stale_pending = r1.to_pending_advance()?;
        store
            .record_pending_intent(&r1, &stale_pending)
            .map_err(|e| TrustAnchorError::Io(String::from(e)))?;
        {
            let mut coord =
                AnchorFirstCoordinator::new(&mut auth, verifier, SeqNonce(AtomicU64::new(0)));
            assert!(matches!(
                coord.retry_pending_advance(&mut store, &t),
                Err(CoordinatorError::FloorAdmissionDenied(_))
            ));
        }
        assert_eq!(store.floors.get(&t).map(|c| c.epoch), Some(2));

        // Already-committed pending intent (epoch 2 matching local floor) cleans up idempotently.
        let matching_pending = r2.to_pending_advance()?;
        store
            .record_pending_intent(&r2, &matching_pending)
            .map_err(|e| TrustAnchorError::Io(String::from(e)))?;
        {
            let mut coord =
                AnchorFirstCoordinator::new(&mut auth, verifier, SeqNonce(AtomicU64::new(0)));
            assert_eq!(
                coord
                    .retry_pending_advance(&mut store, &t)
                    .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
                Some(AdvanceOutcome::Committed)
            );
        }
        assert!(store.pending.is_empty());

        // Direct CAS mismatch on InMemoryIntentStore is rejected.
        let dummy_ack = AnchorAckRecord {
            tenant_id: t.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 3,
            checkpoint_digest: Sha512Digest::from_bytes([0x33; 64]),
        };
        assert!(
            store
                .commit_anchored_advance(
                    None,
                    FloorCheckpoint {
                        tenant_id: t,
                        epoch: 3,
                        state_digest: Sha512Digest::from_bytes([0x33; 64]),
                    },
                    &dummy_ack,
                )
                .is_err()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn verified_freshness_anchor_client_idempotent_duplicate_and_conflict_ack()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-idem-ack")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "idem-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "idem");
        let hwm = Arc::new(crate::authority::InMemoryHighWaterStore::new());
        let auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_high_water_store(Arc::clone(&hwm) as _)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);
        let mut client = VerifiedFreshnessAnchorClient::new(
            auth,
            verifier,
            SeqNonce(AtomicU64::new(0)),
            1,
            1,
            1,
        )?;
        let t = sample_tenant()?;

        let cp1 = FloorCheckpoint {
            tenant_id: t.clone(),
            epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
        };
        let cp2 = FloorCheckpoint {
            tenant_id: t.clone(),
            epoch: 2,
            state_digest: Sha512Digest::from_bytes([0x22; 64]),
        };
        client.acknowledge(cp1.clone())?;
        // Duplicate acknowledge of head checkpoint succeeds idempotently.
        client.acknowledge(cp1.clone())?;
        client.acknowledge(cp2.clone())?;
        // Duplicate acknowledge of an earlier checkpoint also succeeds idempotently.
        client.acknowledge(cp1)?;
        assert_eq!(client.latest_anchor(&t)?, Some(cp2));

        // Conflicting state digest at an already-anchored epoch fails closed with Conflict.
        let cp1_conflict = FloorCheckpoint {
            tenant_id: t.clone(),
            epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x99; 64]),
        };
        assert_eq!(
            client.acknowledge(cp1_conflict),
            Err(TrustAnchorError::Conflict { sequence: 1 })
        );

        // Retry with ONLY trust_root_id differing or ONLY role_id differing must fail closed with
        // Conflict.
        let cp1_same = FloorCheckpoint {
            tenant_id: t,
            epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
        };
        let (sk_tr, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "idem");
        let auth_tr = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk_tr)
                .with_high_water_store(Arc::clone(&hwm) as _)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let mut client_diff_tr = VerifiedFreshnessAnchorClient::new(
            auth_tr,
            verifier,
            SeqNonce(AtomicU64::new(10)),
            2,
            1,
            1,
        )?;
        assert_eq!(
            client_diff_tr.acknowledge(cp1_same.clone()),
            Err(TrustAnchorError::Conflict { sequence: 1 })
        );

        let (sk_role, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "idem");
        let auth_role = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk_role)
                .with_high_water_store(Arc::clone(&hwm) as _)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let mut client_diff_role = VerifiedFreshnessAnchorClient::new(
            auth_role,
            verifier,
            SeqNonce(AtomicU64::new(20)),
            1,
            2,
            1,
        )?;
        assert_eq!(
            client_diff_role.acknowledge(cp1_same),
            Err(TrustAnchorError::Conflict { sequence: 1 })
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn restore_anchor_read_distinguishes_tampered_replay_from_missing_and_handles_lock_contention()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-restore-read")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "rr-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rr");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_lock_timeout(std::time::Duration::from_millis(20))
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);
        let t1 = sample_tenant()?;
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ee")
            .map_err(|_| TrustAnchorError::InvalidInput("t2"))?;
        let n1 = AnchorNonce::from_bytes([0x66; 32])?;

        let r1 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let d1 = r1.checkpoint_digest()?;
        auth.append_checkpoint(r1.clone())?;
        let r2 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 2,
            floors: FloorVector {
                trust_floor: 2,
                revocation_epoch: 2,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x22; 64]),
            prev_checkpoint_digest: d1,
        };
        let d2 = r2.checkpoint_digest()?;
        auth.append_checkpoint(r2)?;

        let head = auth.read_fresh_head(&t1, n1)?;
        let entries = auth.replay_from(&t1, 1)?;

        // Complete valid chain yields AssertedFreshVerified { AssertedComplete }.
        let ok_read = verifier.to_restore_anchor_read(RestoreAdmissionInput {
            challenge: issued(&t1, n1),
            backup_tenant: &t1,
            backup_epoch: 1,
            backup_digest: &d1,
            local_epoch: 0,
            head_result: Ok(head.clone()),
            replay_evidence: RestoreReplayEvidence::Entries(&entries),
        });
        assert_eq!(
            ok_read,
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: t1.clone(),
                anchor_epoch: 2,
                anchor_digest: d2,
                replay_chain: AssertedReplayChain::AssertedComplete {
                    origin: AnchoredCheckpoint {
                        epoch: 1,
                        digest: d1,
                    },
                },
            }
        );

        // Missing replay entries yields AssertedFreshVerified { Incomplete }.
        let incomplete_read = verifier.to_restore_anchor_read(RestoreAdmissionInput {
            challenge: issued(&t1, n1),
            backup_tenant: &t1,
            backup_epoch: 1,
            backup_digest: &d1,
            local_epoch: 0,
            head_result: Ok(head.clone()),
            replay_evidence: RestoreReplayEvidence::NotProvided,
        });
        assert_eq!(
            incomplete_read,
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: t1.clone(),
                anchor_epoch: 2,
                anchor_digest: d2,
                replay_chain: AssertedReplayChain::Incomplete,
            }
        );

        // Tampered replay signature MUST map to RestoreAnchorRead::Unverifiable (never Incomplete).
        let mut bad_sig_entries = entries.clone();
        bad_sig_entries[0].envelope.components[0].signature[0] ^= 0xff;
        assert_eq!(
            verifier.to_restore_anchor_read(RestoreAdmissionInput {
                challenge: issued(&t1, n1),
                backup_tenant: &t1,
                backup_epoch: 1,
                backup_digest: &d1,
                local_epoch: 0,
                head_result: Ok(head.clone()),
                replay_evidence: RestoreReplayEvidence::Entries(&bad_sig_entries),
            }),
            RestoreAnchorRead::Unverifiable
        );

        // Broken chain / truncated replay MUST map to RestoreAnchorRead::Unverifiable.
        assert_eq!(
            verifier.to_restore_anchor_read(RestoreAdmissionInput {
                challenge: issued(&t1, n1),
                backup_tenant: &t1,
                backup_epoch: 1,
                backup_digest: &d1,
                local_epoch: 0,
                head_result: Ok(head.clone()),
                replay_evidence: RestoreReplayEvidence::Entries(&entries[..1]),
            }),
            RestoreAnchorRead::Unverifiable
        );

        // Tenant mismatch in replay entries MUST map to RestoreAnchorRead::Unverifiable.
        let r_other = AnchoredFloorRecord {
            tenant_id: t2.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x33; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        auth.append_checkpoint(r_other)?;
        let other_entries = auth.replay_from(&t2, 1)?;
        assert_eq!(
            verifier.to_restore_anchor_read(RestoreAdmissionInput {
                challenge: issued(&t1, n1),
                backup_tenant: &t1,
                backup_epoch: 1,
                backup_digest: &d1,
                local_epoch: 0,
                head_result: Ok(head),
                replay_evidence: RestoreReplayEvidence::Entries(&other_entries),
            }),
            RestoreAnchorRead::Unverifiable
        );

        // Retryable LockContention maps cleanly across transport, verifier, coordinator, and client.
        assert_eq!(
            verifier.to_anchor_read(
                Err(AnchorTransportError::LockContention(String::from("busy"))),
                issued(&t1, n1)
            ),
            AnchorRead::Missing
        );
        assert_eq!(
            verifier.to_restore_anchor_read(RestoreAdmissionInput {
                challenge: issued(&t1, n1),
                backup_tenant: &t1,
                backup_epoch: 1,
                backup_digest: &d1,
                local_epoch: 0,
                head_result: Err(AnchorTransportError::LockContention(String::from("busy"))),
                replay_evidence: RestoreReplayEvidence::NotProvided,
            }),
            RestoreAnchorRead::Missing
        );

        let mut store = InMemoryIntentStore::default();
        let mut t_contended = ScriptedTransport::new(
            || Err(AnchorTransportError::LockContention(String::from("busy"))),
            || Err(AnchorTransportError::LockContention(String::from("busy"))),
        );
        {
            let mut coord = AnchorFirstCoordinator::new(
                &mut t_contended,
                verifier,
                SeqNonce(AtomicU64::new(0)),
            );
            assert_eq!(
                coord
                    .advance_floor(&mut store, r1.clone())
                    .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
                AdvanceOutcome::Pending
            );
            assert_eq!(
                coord
                    .retry_pending_advance(&mut store, &t1)
                    .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
                Some(AdvanceOutcome::Pending)
            );
        }

        let t_client_contended = ScriptedTransport::new(
            || Err(AnchorTransportError::LockContention(String::from("busy"))),
            || Err(AnchorTransportError::LockContention(String::from("busy"))),
        );
        let mut client_contended = VerifiedFreshnessAnchorClient::new(
            t_client_contended,
            verifier,
            SeqNonce(AtomicU64::new(0)),
            1,
            1,
            1,
        )?;
        assert_eq!(
            client_contended.latest_anchor(&t1),
            Err(TrustAnchorError::LockContention)
        );
        assert_eq!(
            client_contended.acknowledge(r1.to_floor_checkpoint()),
            Err(TrustAnchorError::LockContention)
        );

        // Live FileAnchorAuthority contention maps to AnchorTransportError::LockContention.
        let _shared_guard = crate::authority::lock_anchor_dir_shared(&dir.path().join("anchor"))?;
        let Err(err) = AnchorTransport::append_checkpoint(&mut auth, r1) else {
            return Err(TrustAnchorError::InvalidInput(
                "shared lock must contend writer",
            ));
        };
        assert!(matches!(err, AnchorTransportError::LockContention(_)));
        assert!(err.is_retryable());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn replay_prepass_nonce_replay_ahead_of_anchor_and_conflict_cleanup()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-hardening")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "hard-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hard");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;

        let t1 = sample_tenant()?;
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789f0")
            .map_err(|_| TrustAnchorError::InvalidInput("t2"))?;
        let r1 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let d1 = r1.checkpoint_digest()?;
        let ack1 = auth.append_checkpoint(r1.clone())?;
        let r2 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 2,
            floors: FloorVector {
                trust_floor: 2,
                revocation_epoch: 2,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x22; 64]),
            prev_checkpoint_digest: d1,
        };
        let d2 = r2.checkpoint_digest()?;
        let _ack2 = auth.append_checkpoint(r2)?;
        let entries = auth.replay_from(&t1, 1)?;
        let n1 = AnchorNonce::from_bytes([0x71; 32])?;
        let head = auth.read_fresh_head(&t1, n1)?;

        // Structural pre-pass rejects mismatched length, tenant, sequence, prev_digest, and
        // terminal digest with ZERO signature-verifier invocations.
        let counting = CountingVerifier {
            inner: &DeterministicAnchorCrypto,
            calls: AtomicUsize::new(0),
        };
        let counting_verifier = AnchorVerifier::new(policy, &pk, &counting);

        // Wrong length (too short and too long).
        assert!(matches!(
            counting_verifier.verify_replay_chain(&t1, &entries[..1], 1, 2, &d2),
            Err(TrustAnchorError::ChainBroken { .. })
        ));
        assert!(matches!(
            counting_verifier.verify_replay_chain(&t1, &entries, 1, 1, &d1),
            Err(TrustAnchorError::ChainBroken { .. })
        ));
        // Wrong tenant.
        assert_eq!(
            counting_verifier.verify_replay_chain(&t2, &entries, 1, 2, &d2),
            Err(TrustAnchorError::TenantMismatch)
        );
        // Wrong sequence.
        let mut bad_seq = entries.clone();
        bad_seq[1].record.sequence = 3;
        assert_eq!(
            counting_verifier.verify_replay_chain(&t1, &bad_seq, 1, 2, &d2),
            Err(TrustAnchorError::ChainBroken { sequence: 3 })
        );
        // Wrong genesis prev_checkpoint_digest.
        let mut bad_genesis = entries.clone();
        bad_genesis[0].record.prev_checkpoint_digest = Sha512Digest::from_bytes([0xee; 64]);
        assert_eq!(
            counting_verifier.verify_replay_chain(&t1, &bad_genesis, 1, 2, &d2),
            Err(TrustAnchorError::ChainBroken { sequence: 1 })
        );
        // Wrong mid-chain prev_checkpoint_digest.
        let mut bad_mid = entries.clone();
        bad_mid[1].record.prev_checkpoint_digest = Sha512Digest::from_bytes([0xdd; 64]);
        assert_eq!(
            counting_verifier.verify_replay_chain(&t1, &bad_mid, 1, 2, &d2),
            Err(TrustAnchorError::ChainBroken { sequence: 2 })
        );
        // Wrong terminal anchor digest.
        assert_eq!(
            counting_verifier.verify_replay_chain(&t1, &entries, 1, 2, &d1),
            Err(TrustAnchorError::ChainBroken { sequence: 2 })
        );
        assert_eq!(
            counting.calls.load(Ordering::Relaxed),
            0,
            "structural replay mismatches must fail before any signature verification"
        );

        // Structurally valid chain DOES invoke signature verification and fails closed on tampered sig.
        let mut bad_sig = entries.clone();
        bad_sig[1].envelope.components[0].signature[0] ^= 0xff;
        assert!(matches!(
            counting_verifier.verify_replay_chain(&t1, &bad_sig, 1, 2, &d2),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert!(counting.calls.load(Ordering::Relaxed) > 0);

        // Restore admission with backup_epoch > anchor_epoch yields AheadOfAnchor even when
        // replay_evidence is NotProvided or Entries.
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);
        for replay in [
            RestoreReplayEvidence::NotProvided,
            RestoreReplayEvidence::Entries(&[]),
            RestoreReplayEvidence::Entries(entries.as_slice()),
        ] {
            let dec = verifier.evaluate_restore_admission(RestoreAdmissionInput {
                challenge: issued(&t1, n1),
                backup_tenant: &t1,
                backup_epoch: 5,
                backup_digest: &Sha512Digest::from_bytes([0x55; 64]),
                local_epoch: 2,
                head_result: Ok(head.clone()),
                replay_evidence: replay,
            });
            assert_eq!(dec, RestoreDecision::AheadOfAnchor);
        }

        // Coordinator fails closed with CoordinatorError::Anchor on tampered ack signature and on
        // non-Conflict protocol errors (never downgrading to Pending).
        let mut store = InMemoryIntentStore::default();
        let pending_r1 = r1.to_pending_advance()?;
        store
            .record_pending_intent(&r1, &pending_r1)
            .map_err(|e| TrustAnchorError::Io(String::from(e)))?;

        let mut bad_ack = ack1;
        bad_ack.envelope.components[0].signature[0] ^= 0xff;
        let bad_ack_clone = bad_ack.clone();
        let mut t_bad_ack = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
            move || Ok(bad_ack_clone.clone()),
        );
        let mut coord_bad_ack =
            AnchorFirstCoordinator::new(&mut t_bad_ack, verifier, SeqNonce(AtomicU64::new(0)));
        assert!(matches!(
            coord_bad_ack.retry_pending_advance(&mut store, &t1),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
        assert!(store.floors.is_empty());

        let mut t_corrupt = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
            || {
                Err(AnchorTransportError::Protocol(
                    TrustAnchorError::CorruptLog("broken"),
                ))
            },
        );
        let mut coord_corrupt =
            AnchorFirstCoordinator::new(&mut t_corrupt, verifier, SeqNonce(AtomicU64::new(0)));
        assert!(matches!(
            coord_corrupt.retry_pending_advance(&mut store, &t1),
            Err(CoordinatorError::Anchor(TrustAnchorError::CorruptLog(_)))
        ));

        // Conflict error with signed differing entry propagates clear_pending_intent failure cleanly.
        let mut conflict_e1 = entries[0].clone();
        conflict_e1.record.state_digest = Sha512Digest::from_bytes([0xfa; 64]);
        conflict_e1.checkpoint_digest = conflict_e1.record.checkpoint_digest()?;
        let (sk_hard, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hard");
        let conflict_subj = crate::codec::encode_checkpoint_subject(&conflict_e1.record)?;
        conflict_e1.envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &conflict_subj,
            &sk_hard,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let conflict_e1_clone = conflict_e1;
        let mut t_conflict = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 1,
                }))
            },
        )
        .with_replay(move || Ok(vec![conflict_e1_clone.clone()]));
        store.fail_on_clear_pending = true;
        let mut coord_conflict =
            AnchorFirstCoordinator::new(&mut t_conflict, verifier, SeqNonce(AtomicU64::new(0)));
        assert!(matches!(
            coord_conflict.retry_pending_advance(&mut store, &t1),
            Err(CoordinatorError::LocalStore(_))
        ));
        store.fail_on_clear_pending = false;
        assert_eq!(
            coord_conflict
                .retry_pending_advance(&mut store, &t1)
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            Some(AdvanceOutcome::Conflict)
        );
        assert!(store.pending.is_empty());

        // Nonce replay defense: repeating NonceProvider is rejected BEFORE contacting transport
        // in both AnchorFirstCoordinator and VerifiedFreshnessAnchorClient.
        let head_calls = Arc::new(AtomicUsize::new(0));
        let head_calls_coord = Arc::clone(&head_calls);
        let mut t_count = ScriptedTransport::new(
            move || {
                head_calls_coord.fetch_add(1, Ordering::Relaxed);
                Err(AnchorTransportError::Unavailable(String::from("down")))
            },
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
        );
        let mut coord_replay =
            AnchorFirstCoordinator::new(&mut t_count, verifier, FixedNonce([0xab; 32]));
        assert_eq!(
            coord_replay
                .advance_floor(&mut store, r1.clone())
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            AdvanceOutcome::Pending
        );
        assert_eq!(head_calls.load(Ordering::Relaxed), 1);
        store.pending.remove(&t1);
        assert!(matches!(
            coord_replay.advance_floor(&mut store, r1.clone()),
            Err(CoordinatorError::Anchor(TrustAnchorError::StaleNonce))
        ));
        assert_eq!(
            head_calls.load(Ordering::Relaxed),
            1,
            "replayed nonce must fail before contacting transport"
        );

        let client_calls = Arc::new(AtomicUsize::new(0));
        let client_calls_inner = Arc::clone(&client_calls);
        let t_client_count = ScriptedTransport::new(
            move || {
                client_calls_inner.fetch_add(1, Ordering::Relaxed);
                Err(AnchorTransportError::Unavailable(String::from("down")))
            },
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
        );
        let mut client_replay = VerifiedFreshnessAnchorClient::new(
            t_client_count,
            verifier,
            FixedNonce([0xcd; 32]),
            1,
            1,
            1,
        )?;
        assert!(matches!(
            client_replay.latest_anchor(&t1),
            Err(TrustAnchorError::Io(_))
        ));
        assert_eq!(client_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            client_replay.latest_anchor(&t1),
            Err(TrustAnchorError::StaleNonce)
        );
        assert_eq!(
            client_replay.acknowledge(r1.to_floor_checkpoint()),
            Err(TrustAnchorError::StaleNonce)
        );
        assert_eq!(
            client_calls.load(Ordering::Relaxed),
            1,
            "replayed nonce in client must fail before contacting transport"
        );

        // Boundary check on `to_restore_anchor_read`: `backup_epoch == latest_sequence` MUST
        // verify the replay chain (Complete), while `backup_epoch > latest_sequence` maps to
        // `AssertedReplayChain::Incomplete`.
        let eq_read = verifier.to_restore_anchor_read(RestoreAdmissionInput {
            challenge: issued(&t1, n1),
            backup_tenant: &t1,
            backup_epoch: 2,
            backup_digest: &d2,
            local_epoch: 2,
            head_result: Ok(head.clone()),
            replay_evidence: RestoreReplayEvidence::Entries(&entries[1..]),
        });
        assert!(matches!(
            eq_read,
            RestoreAnchorRead::AssertedFreshVerified {
                replay_chain: AssertedReplayChain::AssertedComplete { .. },
                ..
            }
        ));
        let gt_read = verifier.to_restore_anchor_read(RestoreAdmissionInput {
            challenge: issued(&t1, n1),
            backup_tenant: &t1,
            backup_epoch: 3,
            backup_digest: &d2,
            local_epoch: 2,
            head_result: Ok(head),
            replay_evidence: RestoreReplayEvidence::Entries(&entries[1..]),
        });
        assert!(matches!(
            gt_read,
            RestoreAnchorRead::AssertedFreshVerified {
                replay_chain: AssertedReplayChain::Incomplete,
                ..
            }
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn hardening_covers_os_rng_nonce_caps_conflict_proof_intent_guards_floors_and_compacted_restore()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-client-hardening")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "ch-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ch");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);
        let t1 = sample_tenant()?;
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789f9")
            .map_err(|_| TrustAnchorError::InvalidInput("t2"))?;

        // 1. OsRngNonceProvider draws distinct non-zero challenges and rejects response replay
        // across client reconstruction.
        let os_n1 = OsRngNonceProvider.next_nonce()?;
        let os_n2 = OsRngNonceProvider.next_nonce()?;
        assert_ne!(os_n1, os_n2);
        let captured_head = auth.read_fresh_head(&t1, os_n1)?;
        let replayed_head = captured_head.clone();
        let replay_transport = ScriptedTransport::new(
            move || Ok(replayed_head.clone()),
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
        );
        let reconstructed_client = VerifiedFreshnessAnchorClient::new(
            replay_transport,
            verifier,
            OsRngNonceProvider,
            1,
            1,
            1,
        )?;
        assert_eq!(
            reconstructed_client.latest_anchor(&t1),
            Err(TrustAnchorError::StaleNonce)
        );

        // 2. Bounded nonce tracking on both AnchorFirstCoordinator and VerifiedFreshnessAnchorClient:
        // zero cap rejected, failed requests consume capacity, duplicate still returns StaleNonce,
        // and new nonce beyond capacity fails closed with NonceQuotaExhausted before transport.
        let mut t_zero = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
        );
        assert!(matches!(
            AnchorFirstCoordinator::new(&mut t_zero, verifier, SeqNonce(AtomicU64::new(0)))
                .with_max_tracked_nonces(0),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(matches!(
            VerifiedFreshnessAnchorClient::new(
                ScriptedTransport::new(
                    || Err(AnchorTransportError::Unavailable(String::from("down"))),
                    || Err(AnchorTransportError::Unavailable(String::from("down"))),
                ),
                verifier,
                SeqNonce(AtomicU64::new(0)),
                1,
                1,
                1,
            )?
            .with_max_tracked_nonces(0),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        let coord_cap_calls = Arc::new(AtomicUsize::new(0));
        let coord_cap_calls_inner = Arc::clone(&coord_cap_calls);
        let mut t_cap = ScriptedTransport::new(
            move || {
                coord_cap_calls_inner.fetch_add(1, Ordering::Relaxed);
                Err(AnchorTransportError::Unavailable(String::from("down")))
            },
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
        );
        let mut coord_cap =
            AnchorFirstCoordinator::new(&mut t_cap, verifier, SeqNonce(AtomicU64::new(0)))
                .with_max_tracked_nonces(2)?;
        let r1 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let mut cap_store = InMemoryIntentStore::default();
        assert_eq!(
            coord_cap
                .advance_floor(&mut cap_store, r1.clone())
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            AdvanceOutcome::Pending
        );
        cap_store.pending.clear();
        assert_eq!(
            coord_cap
                .advance_floor(&mut cap_store, r1.clone())
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            AdvanceOutcome::Pending
        );
        cap_store.pending.clear();
        assert_eq!(coord_cap_calls.load(Ordering::Relaxed), 2);
        assert_eq!(
            coord_cap.advance_floor(&mut cap_store, r1.clone()),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::NonceQuotaExhausted
            ))
        );
        assert_eq!(
            coord_cap_calls.load(Ordering::Relaxed),
            2,
            "capacity exceeded must fail before contacting transport"
        );

        let cli_cap_calls = Arc::new(AtomicUsize::new(0));
        let cli_cap_calls_inner = Arc::clone(&cli_cap_calls);
        let cli_cap = VerifiedFreshnessAnchorClient::new(
            ScriptedTransport::new(
                move || {
                    cli_cap_calls_inner.fetch_add(1, Ordering::Relaxed);
                    Err(AnchorTransportError::Unavailable(String::from("down")))
                },
                || Err(AnchorTransportError::Unavailable(String::from("down"))),
            ),
            verifier,
            SeqNonce(AtomicU64::new(0)),
            1,
            1,
            1,
        )?
        .with_max_tracked_nonces(2)?;
        assert!(matches!(
            cli_cap.latest_anchor(&t1),
            Err(TrustAnchorError::Io(_))
        ));
        assert!(matches!(
            cli_cap.latest_anchor(&t1),
            Err(TrustAnchorError::Io(_))
        ));
        assert_eq!(cli_cap_calls.load(Ordering::Relaxed), 2);
        assert_eq!(
            cli_cap.latest_anchor(&t1),
            Err(TrustAnchorError::NonceQuotaExhausted)
        );
        assert_eq!(cli_cap_calls.load(Ordering::Relaxed), 2);

        // Even at capacity (max=1), a replayed nonce still returns StaleNonce (never evicted).
        let cli_dup_at_cap = VerifiedFreshnessAnchorClient::new(
            ScriptedTransport::new(
                || Err(AnchorTransportError::Unavailable(String::from("down"))),
                || Err(AnchorTransportError::Unavailable(String::from("down"))),
            ),
            verifier,
            FixedNonce([0xef; 32]),
            1,
            1,
            1,
        )?
        .with_max_tracked_nonces(1)?;
        assert!(matches!(
            cli_dup_at_cap.latest_anchor(&t1),
            Err(TrustAnchorError::Io(_))
        ));
        assert_eq!(
            cli_dup_at_cap.latest_anchor(&t1),
            Err(TrustAnchorError::StaleNonce)
        );

        // 3. Unresolved pending intent blocks a second `advance_floor` without overwriting it,
        // and `retry_pending_advance` rejects divergent `(record, pending)` or wrong-tenant pairs.
        let mut guard_store = InMemoryIntentStore::default();
        let p1 = r1.to_pending_advance()?;
        guard_store
            .record_pending_intent(&r1, &p1)
            .map_err(|e| TrustAnchorError::Io(String::from(e)))?;
        let guard_calls = Arc::new(AtomicUsize::new(0));
        let guard_calls_inner = Arc::clone(&guard_calls);
        let mut t_guard = ScriptedTransport::new(
            move || {
                guard_calls_inner.fetch_add(1, Ordering::Relaxed);
                Err(AnchorTransportError::Unavailable(String::from("down")))
            },
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
        );
        {
            let mut coord_guard =
                AnchorFirstCoordinator::new(&mut t_guard, verifier, SeqNonce(AtomicU64::new(0)));
            let mut r1_alt = r1.clone();
            r1_alt.state_digest = Sha512Digest::from_bytes([0x99; 64]);
            assert!(matches!(
                coord_guard.advance_floor(&mut guard_store, r1_alt),
                Err(CoordinatorError::Anchor(TrustAnchorError::InvalidInput(_)))
            ));
            assert_eq!(
                guard_store.pending.get(&t1),
                Some(&(r1.clone(), p1.clone()))
            );

            // Divergent pending digest rejected before contacting transport.
            let mut bad_pending = p1.clone();
            bad_pending.checkpoint_digest = Sha512Digest::from_bytes([0xee; 64]);
            guard_store
                .pending
                .insert(t1.clone(), (r1.clone(), bad_pending));
            assert_eq!(
                coord_guard.retry_pending_advance(&mut guard_store, &t1),
                Err(CoordinatorError::Anchor(
                    TrustAnchorError::CoordinateMismatch
                ))
            );
            // Wrong-tenant stored record under t2 key rejected before contacting transport.
            guard_store.pending.insert(t2.clone(), (r1.clone(), p1));
            assert_eq!(
                coord_guard.retry_pending_advance(&mut guard_store, &t2),
                Err(CoordinatorError::Anchor(
                    TrustAnchorError::CoordinateMismatch
                ))
            );
        }
        assert_eq!(guard_calls.load(Ordering::Relaxed), 0);

        // 4. Unauthenticated / spoofed Conflict preserves pending intent; only a validly signed
        // differing checkpoint at `(tenant_id, sequence)` clears it.
        let ack1 = auth.append_checkpoint(r1.clone())?;
        let d1 = ack1.checkpoint_digest;
        let real_e1 = auth.replay_from(&t1, 1)?[0].clone();
        let mut spoof_store = InMemoryIntentStore::default();
        spoof_store
            .record_pending_intent(&r1, &r1.to_pending_advance()?)
            .map_err(|e| TrustAnchorError::Io(String::from(e)))?;

        // 4a. Empty replay on Conflict -> error, pending preserved.
        let mut t_spoof_empty = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 1,
                }))
            },
        );
        assert!(matches!(
            AnchorFirstCoordinator::new(&mut t_spoof_empty, verifier, SeqNonce(AtomicU64::new(0)))
                .retry_pending_advance(&mut spoof_store, &t1),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
        assert!(spoof_store.pending.contains_key(&t1));

        // 4b. Replay returning OUR OWN matching record on Conflict -> contradicted, pending preserved.
        let same_e1 = real_e1.clone();
        let mut t_spoof_same = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 1,
                }))
            },
        )
        .with_replay(move || Ok(vec![same_e1.clone()]));
        assert!(matches!(
            AnchorFirstCoordinator::new(&mut t_spoof_same, verifier, SeqNonce(AtomicU64::new(0)))
                .retry_pending_advance(&mut spoof_store, &t1),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
        assert!(spoof_store.pending.contains_key(&t1));

        // 4c. Replay returning tampered signature on Conflict -> error, pending preserved.
        let mut bad_sig_e1 = real_e1.clone();
        bad_sig_e1.envelope.components[0].signature[0] ^= 0xff;
        let mut t_spoof_sig = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 1,
                }))
            },
        )
        .with_replay(move || Ok(vec![bad_sig_e1.clone()]));
        assert!(matches!(
            AnchorFirstCoordinator::new(&mut t_spoof_sig, verifier, SeqNonce(AtomicU64::new(0)))
                .retry_pending_advance(&mut spoof_store, &t1),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
        assert!(spoof_store.pending.contains_key(&t1));

        // 4d. Replay returning wrong sequence on Conflict -> error, pending preserved.
        let mut wrong_seq_e1 = real_e1;
        wrong_seq_e1.record.sequence = 2;
        let mut t_spoof_seq = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 1,
                }))
            },
        )
        .with_replay(move || Ok(vec![wrong_seq_e1.clone()]));
        assert!(matches!(
            AnchorFirstCoordinator::new(&mut t_spoof_seq, verifier, SeqNonce(AtomicU64::new(0)))
                .retry_pending_advance(&mut spoof_store, &t1),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
        assert!(spoof_store.pending.contains_key(&t1));

        // 5. VerifiedFreshnessAnchorClient explicit genesis floors & `acknowledge_record`.
        let (sk_fl, pk_fl) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ch-fl");
        let auth_fl = FileAnchorAuthority::open(
            dir.path().join("anchor-fl"),
            AnchorAuthorityConfig::new(suite, sk_fl)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk_fl.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let fl_verifier = AnchorVerifier::new(policy, &pk_fl, &DeterministicAnchorCrypto);
        let mut fl_client =
            VerifiedFreshnessAnchorClient::new(auth_fl, fl_verifier, OsRngNonceProvider, 1, 1, 1)?
                .with_genesis_floors(FloorVector {
                    trust_floor: 5,
                    revocation_epoch: 3,
                    profile_epoch: 2,
                    recovery_generation: 1,
                });
        fl_client.acknowledge(FloorCheckpoint {
            tenant_id: t1.clone(),
            epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x31; 64]),
        })?;
        // Successor acknowledge carries genesis revocation/profile/recovery floors forward.
        fl_client.acknowledge(FloorCheckpoint {
            tenant_id: t1.clone(),
            epoch: 2,
            state_digest: Sha512Digest::from_bytes([0x32; 64]),
        })?;
        let summary_fl = crate::authority::inspect_tenant_log(&dir.path().join("anchor-fl"), &t1)?;
        let latest_fl = summary_fl
            .latest
            .ok_or(TrustAnchorError::InvalidInput("missing fl latest"))?;
        assert_eq!(
            latest_fl.record.floors,
            FloorVector {
                trust_floor: 5,
                revocation_epoch: 3,
                profile_epoch: 2,
                recovery_generation: 1,
            }
        );
        // `acknowledge_record` advances independent floor coordinates directly.
        let explicit_rec = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 3,
            floors: FloorVector {
                trust_floor: 6,
                revocation_epoch: 9,
                profile_epoch: 4,
                recovery_generation: 2,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x33; 64]),
            prev_checkpoint_digest: latest_fl.checkpoint_digest,
        };
        let explicit_ack = fl_client.acknowledge_record(explicit_rec.clone())?;
        assert_eq!(explicit_ack.sequence, 3);
        assert_eq!(
            explicit_ack.checkpoint_digest,
            explicit_rec.checkpoint_digest()?
        );

        // 6. Typed RestoreReplayEvidence::Compacted + live nonce-owned restore admission across
        // compaction boundaries (both AnchorFirstCoordinator and VerifiedFreshnessAnchorClient).
        let r2 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 2,
            floors: FloorVector {
                trust_floor: 2,
                revocation_epoch: 2,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x22; 64]),
            prev_checkpoint_digest: d1,
        };
        let d2 = auth.append_checkpoint(r2)?.checkpoint_digest;
        let r3 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 3,
            floors: FloorVector {
                trust_floor: 3,
                revocation_epoch: 3,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x33; 64]),
            prev_checkpoint_digest: d2,
        };
        let d3 = auth.append_checkpoint(r3)?.checkpoint_digest;
        let n_live = OsRngNonceProvider.next_nonce()?;
        let head3 = auth.read_fresh_head(&t1, n_live)?;

        // Valid compacted boundary (earliest_retained = 3 > backup_epoch = 1) -> Incomplete.
        assert_eq!(
            verifier.to_restore_anchor_read(RestoreAdmissionInput {
                challenge: issued(&t1, n_live),
                backup_tenant: &t1,
                backup_epoch: 1,
                backup_digest: &d1,
                local_epoch: 1,
                head_result: Ok(head3.clone()),
                replay_evidence: RestoreReplayEvidence::Compacted {
                    earliest_retained: 3,
                },
            }),
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: t1.clone(),
                anchor_epoch: 3,
                anchor_digest: d3,
                replay_chain: AssertedReplayChain::Incomplete,
            }
        );
        // Invalid compaction claims fail closed as Unverifiable.
        for bad_earliest in [0, 1, 4] {
            assert_eq!(
                verifier.to_restore_anchor_read(RestoreAdmissionInput {
                    challenge: issued(&t1, n_live),
                    backup_tenant: &t1,
                    backup_epoch: 1,
                    backup_digest: &d1,
                    local_epoch: 1,
                    head_result: Ok(head3.clone()),
                    replay_evidence: RestoreReplayEvidence::Compacted {
                        earliest_retained: bad_earliest,
                    },
                }),
                RestoreAnchorRead::Unverifiable
            );
        }

        // Live restore admission on AnchorFirstCoordinator before and after compaction.
        {
            let mut coord_live =
                AnchorFirstCoordinator::new(&mut auth, verifier, OsRngNonceProvider);
            assert_eq!(
                coord_live.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
                RestoreDecision::ReplayRequired
            );
            assert_eq!(
                coord_live.evaluate_restore_admission_live(&t1, &t1, 3, &d3, 3)?,
                RestoreDecision::Admit
            );
            assert_eq!(
                coord_live.evaluate_restore_admission_live(&t1, &t1, 5, &d3, 3)?,
                RestoreDecision::AheadOfAnchor
            );
            assert_eq!(
                coord_live.evaluate_restore_admission_live(&t1, &t1, 0, &d1, 0)?,
                RestoreDecision::Refused
            );
        }
        // Compact log to retain only sequence 3 -> backup_epoch 1 hits HistoryCompacted -> Refused.
        assert_eq!(auth.compact_tenant_log(&t1, 1)?, 2);
        let live_client =
            VerifiedFreshnessAnchorClient::new(auth, verifier, OsRngNonceProvider, 1, 1, 1)?;
        assert_eq!(
            live_client.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
            RestoreDecision::Refused
        );
        assert_eq!(
            live_client.evaluate_restore_admission_live(&t1, &t1, 3, &d3, 3)?,
            RestoreDecision::Admit
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn evaluate_restore_admission_live_and_acknowledge_edge_branches()
    -> Result<(), TrustAnchorError> {
        struct ScriptedLiveTransport {
            head: Result<SignedFreshHead, AnchorTransportError>,
            replay: Result<Vec<SignedCheckpointEntry>, AnchorTransportError>,
            ack: Result<SignedAnchorAck, AnchorTransportError>,
        }

        impl AnchorTransport for ScriptedLiveTransport {
            fn append_checkpoint(
                &mut self,
                _record: AnchoredFloorRecord,
            ) -> Result<SignedAnchorAck, AnchorTransportError> {
                self.ack.clone()
            }

            fn read_fresh_head(
                &self,
                _tenant_id: &TenantId,
                _nonce: AnchorNonce,
            ) -> Result<SignedFreshHead, AnchorTransportError> {
                self.head.clone()
            }

            fn replay_from(
                &self,
                _tenant_id: &TenantId,
                _from_sequence: u64,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                self.replay.clone()
            }

            fn replay_range(
                &self,
                _tenant_id: &TenantId,
                _from_sequence: u64,
                max_entries: usize,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                if max_entries == 0 {
                    return Ok(Vec::new());
                }
                let mut entries = self.replay.clone()?;
                entries.truncate(max_entries);
                Ok(entries)
            }

            fn lookup_by_digest(
                &self,
                _tenant_id: &TenantId,
                _checkpoint_digest: &Sha512Digest,
            ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
                Ok(None)
            }
        }

        let dir = TempDir::new("client-live-edges")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "live-edge-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "live-edge-anchor");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);
        let t1 = sample_tenant()?;
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789f8")
            .map_err(|_| TrustAnchorError::InvalidInput("t2"))?;
        let r1 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let d1 = r1.checkpoint_digest()?;
        let ack1 = auth.append_checkpoint(r1.clone())?;
        let r2 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 2,
            floors: FloorVector {
                trust_floor: 2,
                revocation_epoch: 2,
                profile_epoch: 2,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x22; 64]),
            prev_checkpoint_digest: d1,
        };
        let d2 = r2.checkpoint_digest()?;
        let ack2 = auth.append_checkpoint(r2.clone())?;

        // Build a fixed nonce so ScriptedLiveTransport returns heads signed for that exact nonce.
        let fixed_nonce = AnchorNonce::from_bytes([0x77; 32])?;
        let head_ok = auth.read_fresh_head(&t1, fixed_nonce)?;
        let head_empty = auth.read_fresh_head(&t2, fixed_nonce)?;
        let head_stale = auth.read_fresh_head(&t1, AnchorNonce::from_bytes([0x88; 32])?)?;
        let mut head_tampered = head_ok.clone();
        head_tampered.envelope.components[0].signature[0] ^= 0xff;
        let valid_entries = auth.replay_from(&t1, 1)?;
        let mut tampered_entries = valid_entries.clone();
        tampered_entries[0].envelope.components[0].signature[0] ^= 0xff;

        struct SingleNonce(AnchorNonce);
        impl NonceProvider for SingleNonce {
            fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
                Ok(self.0)
            }
        }

        // 1. Head transport errors: Unavailable/TimeoutUncertain/LockContention -> Missing (Refused)
        //    and Protocol -> Unverifiable (Refused).
        for head_err in [
            AnchorTransportError::Unavailable(String::from("down")),
            AnchorTransportError::TimeoutUncertain(String::from("timeout")),
            AnchorTransportError::LockContention(String::from("busy")),
            AnchorTransportError::Protocol(TrustAnchorError::CorruptLog("corrupt")),
        ] {
            let mut tr = ScriptedLiveTransport {
                head: Err(head_err),
                replay: Ok(vec![]),
                ack: Ok(ack1.clone()),
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SingleNonce(fixed_nonce));
            assert_eq!(
                coord.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
                RestoreDecision::Refused
            );
        }

        // 2. Empty head, stale nonce head, and tampered head all refuse restore admission.
        for bad_head in [head_empty, head_stale, head_tampered] {
            let mut tr = ScriptedLiveTransport {
                head: Ok(bad_head),
                replay: Ok(valid_entries.clone()),
                ack: Ok(ack1.clone()),
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SingleNonce(fixed_nonce));
            assert_eq!(
                coord.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
                RestoreDecision::Refused
            );
        }

        // 3. Anchored head with failing/tampered/compacted/unavailable/protocol replay responses.
        let replay_cases: Vec<Result<Vec<SignedCheckpointEntry>, AnchorTransportError>> = vec![
            Ok(tampered_entries),
            Err(AnchorTransportError::Protocol(
                TrustAnchorError::HistoryCompacted {
                    earliest_retained: 0,
                    requested: 1,
                },
            )),
            Err(AnchorTransportError::Protocol(
                TrustAnchorError::HistoryCompacted {
                    earliest_retained: 3,
                    requested: 1,
                },
            )),
            Err(AnchorTransportError::Protocol(
                TrustAnchorError::HistoryCompacted {
                    earliest_retained: 1,
                    requested: 1,
                },
            )),
            Err(AnchorTransportError::Unavailable(String::from(
                "replay-down",
            ))),
            Err(AnchorTransportError::TimeoutUncertain(String::from(
                "replay-timeout",
            ))),
            Err(AnchorTransportError::LockContention(String::from(
                "replay-lock",
            ))),
            Err(AnchorTransportError::Protocol(
                TrustAnchorError::CorruptLog("replay-corrupt"),
            )),
        ];
        for replay_res in replay_cases {
            let mut tr = ScriptedLiveTransport {
                head: Ok(head_ok.clone()),
                replay: replay_res,
                ack: Ok(ack1.clone()),
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SingleNonce(fixed_nonce));
            assert_eq!(
                coord.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
                RestoreDecision::Refused
            );
        }

        // 3b. Verify exact RestoreAnchorRead classification across backup_epoch and
        //     HistoryCompacted boundary conditions (distinguishing Unverifiable from Incomplete
        //     and AssertedComplete).
        let exact_head_tr = ScriptedLiveTransport {
            head: Ok(head_ok.clone()),
            replay: Ok(vec![valid_entries[1].clone()]),
            ack: Ok(ack1.clone()),
        };
        let issue_fixed = || -> Result<IssuedAnchorChallenge, TrustAnchorError> {
            AnchorChallengeIssuer::new(SingleNonce(fixed_nonce)).issue(t1.clone())
        };
        assert_eq!(
            verifier.build_restore_anchor_read_from_transport(&exact_head_tr, issue_fixed()?, 2),
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: t1.clone(),
                anchor_epoch: 2,
                anchor_digest: d2,
                replay_chain: AssertedReplayChain::AssertedComplete {
                    origin: AnchoredCheckpoint {
                        epoch: 2,
                        digest: d2,
                    },
                },
            }
        );
        assert_eq!(
            verifier.build_restore_anchor_read_from_transport(&exact_head_tr, issue_fixed()?, 0),
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: t1.clone(),
                anchor_epoch: 2,
                anchor_digest: d2,
                replay_chain: AssertedReplayChain::Incomplete,
            }
        );
        assert_eq!(
            verifier.build_restore_anchor_read_from_transport(&exact_head_tr, issue_fixed()?, 3),
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: t1.clone(),
                anchor_epoch: 2,
                anchor_digest: d2,
                replay_chain: AssertedReplayChain::Incomplete,
            }
        );
        // Valid compaction (backup_epoch=1 < earliest_retained=2 <= latest_sequence=2) -> Incomplete.
        let valid_compacted_tr = ScriptedLiveTransport {
            head: Ok(head_ok.clone()),
            replay: Err(AnchorTransportError::Protocol(
                TrustAnchorError::HistoryCompacted {
                    earliest_retained: 2,
                    requested: 1,
                },
            )),
            ack: Ok(ack1.clone()),
        };
        assert_eq!(
            verifier.build_restore_anchor_read_from_transport(
                &valid_compacted_tr,
                issue_fixed()?,
                1,
            ),
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: t1.clone(),
                anchor_epoch: 2,
                anchor_digest: d2,
                replay_chain: AssertedReplayChain::Incomplete,
            }
        );
        // Contradictory compaction bounds -> Unverifiable.
        for bad_earliest in [0u64, 1, 3] {
            let bad_compacted_tr = ScriptedLiveTransport {
                head: Ok(head_ok.clone()),
                replay: Err(AnchorTransportError::Protocol(
                    TrustAnchorError::HistoryCompacted {
                        earliest_retained: bad_earliest,
                        requested: 1,
                    },
                )),
                ack: Ok(ack1.clone()),
            };
            assert_eq!(
                verifier.build_restore_anchor_read_from_transport(
                    &bad_compacted_tr,
                    issue_fixed()?,
                    1,
                ),
                RestoreAnchorRead::Unverifiable,
                "expected Unverifiable for earliest_retained={bad_earliest}"
            );
        }

        // 3c. verify_signed_conflict independently rejects mismatched sequence (same tenant) AND
        //     mismatched tenant (same sequence).
        let r_t2_seq1 = AnchoredFloorRecord {
            tenant_id: t2.clone(),
            ..r1.clone()
        };
        let _ = auth.append_checkpoint(r_t2_seq1)?;
        let t2_entry_seq1 = auth.replay_from(&t2, 1)?[0].clone();
        for mismatched_entry in [valid_entries[1].clone(), t2_entry_seq1] {
            let mut tr = ScriptedLiveTransport {
                head: Ok(head_ok.clone()),
                replay: Ok(vec![mismatched_entry]),
                ack: Ok(ack1.clone()),
            };
            let coord = AnchorFirstCoordinator::new(&mut tr, verifier, SingleNonce(fixed_nonce));
            assert_eq!(
                coord.verify_signed_conflict(&r1),
                Err(TrustAnchorError::VerificationFailed(
                    "conflict response checkpoint coordinate mismatch"
                ))
            );
        }

        // 4. VerifiedFreshnessAnchorClient::acknowledge_record returns CoordinateMismatch when the
        //    anchor signs an ack for a different coordinate (seq 2 returned for seq 1 request).
        let mut mismatch_client = VerifiedFreshnessAnchorClient::new(
            ScriptedLiveTransport {
                head: Ok(head_ok.clone()),
                replay: Ok(valid_entries.clone()),
                ack: Ok(ack2.clone()),
            },
            verifier,
            SingleNonce(fixed_nonce),
            1,
            1,
            1,
        )?;
        assert_eq!(
            mismatch_client.acknowledge_record(r1.clone()),
            Err(TrustAnchorError::CoordinateMismatch)
        );

        // 5. Duplicate FreshnessAnchor::acknowledge fails closed with Conflict when replay returns
        //    empty entries or a mismatched sequence.
        for bad_replay in [vec![], vec![valid_entries[1].clone()]] {
            let mut dup_client = VerifiedFreshnessAnchorClient::new(
                ScriptedLiveTransport {
                    head: Ok(head_ok.clone()),
                    replay: Ok(bad_replay),
                    ack: Ok(ack1.clone()),
                },
                verifier,
                SingleNonce(fixed_nonce),
                1,
                1,
                1,
            )?;
            assert_eq!(
                dup_client.acknowledge(FloorCheckpoint {
                    tenant_id: t1.clone(),
                    epoch: 1,
                    state_digest: r1.state_digest,
                }),
                Err(TrustAnchorError::Conflict { sequence: 1 })
            );
        }
        let _ = (r2, d2, ack2);
        Ok(())
    }

    #[test]
    fn coordinator_prechecks_prev_digest_and_resolves_protocol_rejections()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-client-rejection-resolution")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "rej-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rej");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);
        let t1 = sample_tenant()?;

        // Display coverage for AnchorRejectedCleared.
        let cleared_err: CoordinatorError<&str> =
            CoordinatorError::AnchorRejectedCleared(TrustAnchorError::ChainBroken { sequence: 1 });
        assert!(cleared_err.to_string().contains("cleared pending intent"));

        let make_rec = |seq: u64, state_byte: u8, prev: Sha512Digest| AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: seq,
            floors: FloorVector {
                trust_floor: seq,
                revocation_epoch: 0,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([state_byte; 64]),
            prev_checkpoint_digest: prev,
        };

        // 1. Pre-intent prev_checkpoint_digest mismatch on empty head fails closed WITHOUT
        //    persisting a pending intent.
        let mut store = InMemoryIntentStore::default();
        let bad_genesis = make_rec(1, 0x11, Sha512Digest::from_bytes([0xee; 64]));
        {
            let mut coord =
                AnchorFirstCoordinator::new(&mut auth, verifier, SeqNonce(AtomicU64::new(0)));
            assert_eq!(
                coord.advance_floor(&mut store, bad_genesis),
                Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                    sequence: 1
                }))
            );
        }
        assert!(store.pending.is_empty());

        // Commit valid seq 1.
        let r1 = make_rec(1, 0x11, GENESIS_PREV_DIGEST);
        let d1 = r1.checkpoint_digest()?;
        {
            let mut coord =
                AnchorFirstCoordinator::new(&mut auth, verifier, SeqNonce(AtomicU64::new(10)));
            assert_eq!(
                coord.advance_floor(&mut store, r1.clone()),
                Ok(AdvanceOutcome::Committed)
            );
        }

        // 2. Pre-intent prev_checkpoint_digest mismatch on anchored head fails closed WITHOUT
        //    persisting a pending intent.
        let r2_bad_prev = make_rec(2, 0x22, Sha512Digest::from_bytes([0xdd; 64]));
        {
            let mut coord =
                AnchorFirstCoordinator::new(&mut auth, verifier, SeqNonce(AtomicU64::new(20)));
            assert_eq!(
                coord.advance_floor(&mut store, r2_bad_prev.clone()),
                Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                    sequence: 2
                }))
            );
        }
        assert!(store.pending.is_empty());

        // 3. ChainBroken on retry after an Unavailable head read queued `r2_bad_prev`:
        //    fresh head proves latest_sequence=1 < 2 -> pending intent cleared, caller unblocked.
        struct UnavailableTransport;
        impl AnchorTransport for UnavailableTransport {
            fn append_checkpoint(
                &mut self,
                _record: AnchoredFloorRecord,
            ) -> Result<SignedAnchorAck, AnchorTransportError> {
                Err(AnchorTransportError::Unavailable(String::from("down")))
            }
            fn read_fresh_head(
                &self,
                _tenant_id: &TenantId,
                _nonce: AnchorNonce,
            ) -> Result<SignedFreshHead, AnchorTransportError> {
                Err(AnchorTransportError::Unavailable(String::from("down")))
            }
            fn lookup_by_digest(
                &self,
                _tenant_id: &TenantId,
                _checkpoint_digest: &Sha512Digest,
            ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
                Err(AnchorTransportError::Unavailable(String::from("down")))
            }
            fn replay_from(
                &self,
                _tenant_id: &TenantId,
                _from_sequence_inclusive: u64,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                Err(AnchorTransportError::Unavailable(String::from("down")))
            }
            fn replay_range(
                &self,
                _tenant_id: &TenantId,
                _from_sequence_inclusive: u64,
                _max_entries: usize,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                Err(AnchorTransportError::Unavailable(String::from("down")))
            }
        }
        let mut down = UnavailableTransport;
        {
            let mut coord =
                AnchorFirstCoordinator::new(&mut down, verifier, SeqNonce(AtomicU64::new(30)));
            assert_eq!(
                coord.advance_floor(&mut store, r2_bad_prev),
                Ok(AdvanceOutcome::Pending)
            );
        }
        assert!(store.pending.contains_key(&t1));
        {
            let mut coord =
                AnchorFirstCoordinator::new(&mut auth, verifier, SeqNonce(AtomicU64::new(40)));
            assert_eq!(
                coord.retry_pending_advance(&mut store, &t1),
                Err(CoordinatorError::AnchorRejectedCleared(
                    TrustAnchorError::ChainBroken { sequence: 2 }
                ))
            );
        }
        assert!(!store.pending.contains_key(&t1));

        // Caller can now immediately advance with the valid seq 2 record!
        let r2 = make_rec(2, 0x22, d1);
        let d2 = r2.checkpoint_digest()?;
        {
            let mut coord =
                AnchorFirstCoordinator::new(&mut auth, verifier, SeqNonce(AtomicU64::new(50)));
            assert_eq!(
                coord.advance_floor(&mut store, r2.clone()),
                Ok(AdvanceOutcome::Committed)
            );
        }

        // Scripted wrapper that injects specific append errors while delegating head/replay to `auth`.
        struct RejectingAppendTransport<'a, S: SignatureSigner> {
            auth: &'a FileAnchorAuthority<S>,
            append_err: TrustAnchorError,
            fail_head: bool,
        }
        impl<S: SignatureSigner> AnchorTransport for RejectingAppendTransport<'_, S> {
            fn append_checkpoint(
                &mut self,
                _record: AnchoredFloorRecord,
            ) -> Result<SignedAnchorAck, AnchorTransportError> {
                Err(AnchorTransportError::Protocol(self.append_err.clone()))
            }
            fn read_fresh_head(
                &self,
                tenant_id: &TenantId,
                nonce: AnchorNonce,
            ) -> Result<SignedFreshHead, AnchorTransportError> {
                if self.fail_head {
                    return Err(AnchorTransportError::Unavailable(String::from("head down")));
                }
                self.auth
                    .read_fresh_head(tenant_id, nonce)
                    .map_err(map_authority_error)
            }
            fn lookup_by_digest(
                &self,
                tenant_id: &TenantId,
                checkpoint_digest: &Sha512Digest,
            ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
                self.auth
                    .lookup_by_digest(tenant_id, checkpoint_digest)
                    .map_err(map_authority_error)
            }
            fn replay_from(
                &self,
                tenant_id: &TenantId,
                from_sequence_inclusive: u64,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                self.auth
                    .replay_from(tenant_id, from_sequence_inclusive)
                    .map_err(map_authority_error)
            }
            fn replay_range(
                &self,
                tenant_id: &TenantId,
                from_sequence_inclusive: u64,
                max_entries: usize,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                self.auth
                    .replay_range(tenant_id, from_sequence_inclusive, max_entries)
                    .map_err(map_authority_error)
            }
        }

        // 4. SequenceJump proven non-committed (head=2 < pending seq=3) -> cleared.
        let r3 = make_rec(3, 0x33, d2);
        let p3 = r3.to_pending_advance()?;
        store.pending.insert(t1.clone(), (r3.clone(), p3.clone()));
        {
            let mut tr = RejectingAppendTransport {
                auth: &auth,
                append_err: TrustAnchorError::SequenceJump {
                    expected: 2,
                    candidate: 3,
                },
                fail_head: false,
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SeqNonce(AtomicU64::new(60)));
            assert_eq!(
                coord.retry_pending_advance(&mut store, &t1),
                Err(CoordinatorError::AnchorRejectedCleared(
                    TrustAnchorError::SequenceJump {
                        expected: 2,
                        candidate: 3
                    }
                ))
            );
        }
        assert!(!store.pending.contains_key(&t1));

        // 5. SequenceRegression against a diverging checkpoint at seq=2 when anchor is at seq=3:
        //    authenticated replay at seq=2 proves non-commitment -> cleared.
        let _ack3 = auth.append_checkpoint(r3.clone())?;
        let mut stale_store = InMemoryIntentStore::default();
        stale_store
            .floors
            .insert(t1.clone(), r1.to_floor_checkpoint());
        let r2_diverge = make_rec(2, 0x99, d1);
        let p2_diverge = r2_diverge.to_pending_advance()?;
        stale_store
            .pending
            .insert(t1.clone(), (r2_diverge, p2_diverge));
        {
            let mut tr = RejectingAppendTransport {
                auth: &auth,
                append_err: TrustAnchorError::SequenceRegression {
                    current: 3,
                    candidate: 2,
                },
                fail_head: false,
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SeqNonce(AtomicU64::new(70)));
            assert_eq!(
                coord.retry_pending_advance(&mut stale_store, &t1),
                Err(CoordinatorError::AnchorRejectedCleared(
                    TrustAnchorError::SequenceRegression {
                        current: 3,
                        candidate: 2
                    }
                ))
            );
        }
        assert!(!stale_store.pending.contains_key(&t1));

        // 6. SequenceRegression when the exact pending record actually committed at seq=2:
        //    authenticated replay proves commitment -> commits locally and clears intent.
        let mut converge_store = InMemoryIntentStore::default();
        converge_store
            .floors
            .insert(t1.clone(), r1.to_floor_checkpoint());
        let p2 = r2.to_pending_advance()?;
        converge_store.pending.insert(t1.clone(), (r2.clone(), p2));
        {
            let mut tr = RejectingAppendTransport {
                auth: &auth,
                append_err: TrustAnchorError::SequenceRegression {
                    current: 3,
                    candidate: 2,
                },
                fail_head: false,
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SeqNonce(AtomicU64::new(80)));
            assert_eq!(
                coord.retry_pending_advance(&mut converge_store, &t1),
                Ok(Some(AdvanceOutcome::Committed))
            );
        }
        assert!(!converge_store.pending.contains_key(&t1));
        assert_eq!(
            converge_store.floors.get(&t1),
            Some(&r2.to_floor_checkpoint())
        );

        // 7. Unavailable head evidence during rejection resolution -> pending intent RETAINED.
        let mut unavail_store = InMemoryIntentStore::default();
        unavail_store
            .floors
            .insert(t1.clone(), r2.to_floor_checkpoint());
        unavail_store.pending.insert(t1.clone(), (r3.clone(), p3));
        {
            let mut tr = RejectingAppendTransport {
                auth: &auth,
                append_err: TrustAnchorError::ChainBroken { sequence: 3 },
                fail_head: true,
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SeqNonce(AtomicU64::new(90)));
            assert_eq!(
                coord.retry_pending_advance(&mut unavail_store, &t1),
                Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                    sequence: 3
                }))
            );
        }
        assert!(unavail_store.pending.contains_key(&t1));

        // 8. HistoryCompacted when history IS compacted past pending seq=1 -> pending intent
        //    MUST be retained (cannot establish non-commitment).
        let _marker = auth.compact_tenant_log(&t1, 1)?;
        let mut compacted_store = InMemoryIntentStore::default();
        let p1 = r1.to_pending_advance()?;
        compacted_store.pending.insert(t1.clone(), (r1, p1));
        {
            let mut tr = RejectingAppendTransport {
                auth: &auth,
                append_err: TrustAnchorError::HistoryCompacted {
                    earliest_retained: 3,
                    requested: 1,
                },
                fail_head: false,
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SeqNonce(AtomicU64::new(100)));
            assert_eq!(
                coord.retry_pending_advance(&mut compacted_store, &t1),
                Err(CoordinatorError::Anchor(
                    TrustAnchorError::HistoryCompacted {
                        earliest_retained: 3,
                        requested: 1
                    }
                ))
            );
        }
        assert!(compacted_store.pending.contains_key(&t1));

        // 9. HistoryCompacted when fresh head is Empty (different tenant) -> non-commitment
        //    cryptographically proven -> pending intent cleared.
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")
            .map_err(|_| TrustAnchorError::InvalidInput("t2"))?;
        let r_t2 = AnchoredFloorRecord {
            tenant_id: t2.clone(),
            ..make_rec(1, 0x44, GENESIS_PREV_DIGEST)
        };
        let p_t2 = r_t2.to_pending_advance()?;
        let mut empty_head_store = InMemoryIntentStore::default();
        empty_head_store.pending.insert(t2.clone(), (r_t2, p_t2));
        {
            let mut tr = RejectingAppendTransport {
                auth: &auth,
                append_err: TrustAnchorError::HistoryCompacted {
                    earliest_retained: 2,
                    requested: 1,
                },
                fail_head: false,
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SeqNonce(AtomicU64::new(110)));
            assert_eq!(
                coord.retry_pending_advance(&mut empty_head_store, &t2),
                Err(CoordinatorError::AnchorRejectedCleared(
                    TrustAnchorError::HistoryCompacted {
                        earliest_retained: 2,
                        requested: 1
                    }
                ))
            );
        }
        assert!(!empty_head_store.pending.contains_key(&t2));

        Ok(())
    }

    #[test]
    fn verifier_bounds_canonical_subject_size_and_replay_work() -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-client-bounded-replay")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "bnd-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "bnd");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let t1 = sample_tenant()?;

        let mut prev = GENESIS_PREV_DIGEST;
        let mut last_digest = GENESIS_PREV_DIGEST;
        for seq in 1u64..=3 {
            let rec = AnchoredFloorRecord {
                tenant_id: t1.clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: seq,
                floors: FloorVector {
                    trust_floor: seq,
                    revocation_epoch: 0,
                    profile_epoch: 0,
                    recovery_generation: 0,
                },
                key_set_epoch: 1,
                state_digest: Sha512Digest::from_bytes([u8::try_from(seq).unwrap_or(0); 64]),
                prev_checkpoint_digest: prev,
            };
            last_digest = rec.checkpoint_digest()?;
            let _ = auth.append_checkpoint(rec)?;
            prev = last_digest;
        }
        let entries = auth.replay_from(&t1, 1)?;
        let nonce = AnchorNonce::from_bytes([0x5a; 32])?;
        let head = auth.read_fresh_head(&t1, nonce)?;

        let counting = CountingVerifier {
            inner: &DeterministicAnchorCrypto,
            calls: AtomicUsize::new(0),
        };
        let base_verifier = AnchorVerifier::new(policy, &pk, &counting);
        assert_eq!(
            base_verifier.max_replay_entries(),
            DEFAULT_MAX_CLIENT_REPLAY_ENTRIES
        );
        assert_eq!(
            base_verifier.with_max_replay_entries(0).err(),
            Some(TrustAnchorError::InvalidInput(
                "max_replay_entries must be positive"
            ))
        );
        let bounded_verifier = base_verifier.with_max_replay_entries(2)?;
        assert_eq!(bounded_verifier.max_replay_entries(), 2);

        // 1. Oversized canonical_subject rejected BEFORE signature verification (0 crypto calls).
        let mut oversized_head = head.clone();
        oversized_head.envelope.canonical_subject =
            vec![b'x'; crate::codec::MAX_CANONICAL_SUBJECT_BYTES + 1];
        assert_eq!(
            bounded_verifier.verify_fresh_head(&oversized_head, issued(&t1, nonce)),
            Err(TrustAnchorError::CapacityExceeded(
                "canonical subject exceeds maximum byte size"
            ))
        );
        assert_eq!(counting.calls.load(Ordering::Relaxed), 0);

        // 2. verify_replay_chain rejects span > max_replay_entries BEFORE signature verification.
        assert_eq!(
            bounded_verifier.verify_replay_chain(&t1, &entries, 1, 3, &last_digest),
            Err(TrustAnchorError::CapacityExceeded(
                "replay chain span exceeds verifier max_replay_entries"
            ))
        );
        assert_eq!(counting.calls.load(Ordering::Relaxed), 0);

        // 3. to_restore_anchor_read maps span > max_replay_entries to Incomplete (only head verified).
        let read_offline = bounded_verifier.to_restore_anchor_read(RestoreAdmissionInput {
            challenge: issued(&t1, nonce),
            backup_tenant: &t1,
            backup_epoch: 1,
            backup_digest: &entries[0].checkpoint_digest,
            local_epoch: 0,
            head_result: Ok(head.clone()),
            replay_evidence: RestoreReplayEvidence::Entries(&entries),
        });
        assert_eq!(
            read_offline,
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: t1.clone(),
                anchor_epoch: 3,
                anchor_digest: last_digest,
                replay_chain: AssertedReplayChain::Incomplete,
            }
        );
        // Only the 3-component fresh-head signature was checked; zero replay entries verified.
        let calls_after_head = counting.calls.load(Ordering::Relaxed);
        assert_eq!(calls_after_head, 3);

        // 4. build_restore_anchor_read_from_transport short-circuits BEFORE calling transport.replay_from.
        struct ReplayCountingTransport<'a, S: SignatureSigner> {
            auth: &'a FileAnchorAuthority<S>,
            replay_calls: AtomicUsize,
        }
        impl<S: SignatureSigner> AnchorTransport for ReplayCountingTransport<'_, S> {
            fn append_checkpoint(
                &mut self,
                _record: AnchoredFloorRecord,
            ) -> Result<SignedAnchorAck, AnchorTransportError> {
                Err(AnchorTransportError::Unavailable(String::from("unused")))
            }
            fn read_fresh_head(
                &self,
                tenant_id: &TenantId,
                n: AnchorNonce,
            ) -> Result<SignedFreshHead, AnchorTransportError> {
                self.auth
                    .read_fresh_head(tenant_id, n)
                    .map_err(map_authority_error)
            }
            fn lookup_by_digest(
                &self,
                tenant_id: &TenantId,
                digest: &Sha512Digest,
            ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
                self.auth
                    .lookup_by_digest(tenant_id, digest)
                    .map_err(map_authority_error)
            }
            fn replay_from(
                &self,
                tenant_id: &TenantId,
                from_seq: u64,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                self.replay_calls.fetch_add(1, Ordering::Relaxed);
                self.auth
                    .replay_from(tenant_id, from_seq)
                    .map_err(map_authority_error)
            }
            fn replay_range(
                &self,
                tenant_id: &TenantId,
                from_seq: u64,
                max_entries: usize,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                self.replay_calls.fetch_add(1, Ordering::Relaxed);
                self.auth
                    .replay_range(tenant_id, from_seq, max_entries)
                    .map_err(map_authority_error)
            }
        }
        let replay_tr = ReplayCountingTransport {
            auth: &auth,
            replay_calls: AtomicUsize::new(0),
        };
        let read_live = bounded_verifier.build_restore_anchor_read_from_transport(
            &replay_tr,
            issued(&t1, nonce),
            1,
        );
        assert_eq!(
            read_live,
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: t1.clone(),
                anchor_epoch: 3,
                anchor_digest: last_digest,
                replay_chain: AssertedReplayChain::Incomplete,
            }
        );
        assert_eq!(replay_tr.replay_calls.load(Ordering::Relaxed), 0);

        // With default max_replay_entries (span 0..=3 fits within limit), backup_epoch == 0 and
        // backup_epoch > latest_sequence must still short-circuit before calling replay_from.
        for skip_epoch in [0u64, 4u64] {
            let skipped = base_verifier.build_restore_anchor_read_from_transport(
                &replay_tr,
                issued(&t1, nonce),
                skip_epoch,
            );
            assert_eq!(
                skipped,
                RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 3,
                    anchor_digest: last_digest,
                    replay_chain: AssertedReplayChain::Incomplete,
                }
            );
            assert_eq!(replay_tr.replay_calls.load(Ordering::Relaxed), 0);
        }

        // Within limit (span 2..=3 = 2 <= 2) succeeds and verifies cleanly.
        let read_within = bounded_verifier.build_restore_anchor_read_from_transport(
            &replay_tr,
            issued(&t1, nonce),
            2,
        );
        assert!(matches!(
            read_within,
            RestoreAnchorRead::AssertedFreshVerified {
                replay_chain: AssertedReplayChain::AssertedComplete { .. },
                ..
            }
        ));
        assert_eq!(replay_tr.replay_calls.load(Ordering::Relaxed), 1);

        // 5. Exact MAX_CANONICAL_SUBJECT_BYTES is NOT rejected as CapacityExceeded (reaches signature check).
        let mut exact_max_head = head.clone();
        exact_max_head.envelope.canonical_subject =
            vec![b'x'; crate::codec::MAX_CANONICAL_SUBJECT_BYTES];
        assert!(matches!(
            bounded_verifier.verify_fresh_head(&exact_max_head, issued(&t1, nonce)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // 6. Asymmetric verify_replay_chain bounds: either expected_len > max OR entries.len() > max
        //    must fail with CapacityExceeded (not ChainBroken).
        assert_eq!(
            bounded_verifier.verify_replay_chain(&t1, &entries, 3, 3, &last_digest),
            Err(TrustAnchorError::CapacityExceeded(
                "replay chain span exceeds verifier max_replay_entries"
            ))
        );
        assert_eq!(
            bounded_verifier.verify_replay_chain(&t1, &entries[..1], 1, 3, &last_digest),
            Err(TrustAnchorError::CapacityExceeded(
                "replay chain span exceeds verifier max_replay_entries"
            ))
        );

        // 7. backup_epoch == 0 with RestoreReplayEvidence::Entries maps uniformly with the live
        //    transport path to AssertedFreshVerified { replay_chain: Incomplete }, and
        //    restore_admission fails closed as Refused.
        let zero_backup_read = bounded_verifier.to_restore_anchor_read(RestoreAdmissionInput {
            challenge: issued(&t1, nonce),
            backup_tenant: &t1,
            backup_epoch: 0,
            backup_digest: &GENESIS_PREV_DIGEST,
            local_epoch: 0,
            head_result: Ok(head),
            replay_evidence: RestoreReplayEvidence::Entries(&[]),
        });
        assert_eq!(
            zero_backup_read,
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: t1.clone(),
                anchor_epoch: 3,
                anchor_digest: last_digest,
                replay_chain: AssertedReplayChain::Incomplete,
            }
        );
        assert_eq!(
            restore_admission(&t1, &t1, 0, &GENESIS_PREV_DIGEST, 0, &zero_backup_read,),
            RestoreDecision::Refused
        );

        Ok(())
    }

    #[test]
    fn coordinator_idempotent_at_head_and_rejection_resolution_edges()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-client-coord-edges")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "ce-gov");
        let policy = test_hybrid_policy(&gov);
        let (_, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ce");
        let make_auth = |sub: &str| -> Result<
            FileAnchorAuthority<DeterministicAnchorCrypto>,
            TrustAnchorError,
        > {
            let (sk_local, pk_local) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ce");
            FileAnchorAuthority::open(
                dir.path().join(sub),
                AnchorAuthorityConfig::new(suite, sk_local)
                    .with_ephemeral_in_memory_high_water_store()
                    .with_excluded_governance_keys(gov.clone())
                    .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                        pk_local,
                        Arc::new(DeterministicAnchorCrypto),
                    )),
                DeterministicAnchorCrypto,
            )
        };
        let mut auth = make_auth("primary")?;
        let mut equiv_auth = make_auth("equiv")?;
        let t1 = sample_tenant()?;
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ad")
            .map_err(|_| TrustAnchorError::InvalidInput("t2"))?;

        let make_rec =
            |tenant: &TenantId, seq: u64, byte: u8, prev: Sha512Digest| AnchoredFloorRecord {
                tenant_id: tenant.clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: seq,
                floors: FloorVector {
                    trust_floor: seq,
                    revocation_epoch: 0,
                    profile_epoch: 0,
                    recovery_generation: 0,
                },
                key_set_epoch: 1,
                state_digest: Sha512Digest::from_bytes([byte; 64]),
                prev_checkpoint_digest: prev,
            };

        let r1 = make_rec(&t1, 1, 0x11, GENESIS_PREV_DIGEST);
        let d1 = r1.checkpoint_digest()?;
        let _ = auth.append_checkpoint(r1.clone())?;
        let r2 = make_rec(&t1, 2, 0x22, d1);
        let _ = auth.append_checkpoint(r2.clone())?;
        let r2_alt = make_rec(&t1, 2, 0x99, d1);

        // Build an alternate signed entry at seq=2 for t1 (different state_digest) and for t2.
        let _ = equiv_auth.append_checkpoint(r1.clone())?;
        let _ = equiv_auth.append_checkpoint(r2_alt.clone())?;
        let r1_t2 = make_rec(&t2, 1, 0x31, GENESIS_PREV_DIGEST);
        let d1_t2 = r1_t2.checkpoint_digest()?;
        let _ = equiv_auth.append_checkpoint(r1_t2)?;
        let r2_t2 = make_rec(&t2, 2, 0x32, d1_t2);
        let _ = equiv_auth.append_checkpoint(r2_t2)?;

        let entries_t1 = auth.replay_from(&t1, 1)?;
        let equiv_r2_entries = equiv_auth.replay_from(&t1, 2)?;
        let wrong_tenant_r1_entries = equiv_auth.replay_from(&t2, 1)?;
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);

        let store_at_r1 = || {
            let mut s = InMemoryIntentStore::default();
            s.floors.insert(t1.clone(), r1.to_floor_checkpoint());
            s
        };

        // 1. advance_floor idempotently catches up when record.sequence == latest_sequence
        //    (prev_checkpoint_digest == d1 != latest_checkpoint_digest).
        let mut catchup_store = store_at_r1();
        {
            let mut coord =
                AnchorFirstCoordinator::new(&mut auth, verifier, SeqNonce(AtomicU64::new(1)));
            assert_eq!(
                coord.advance_floor(&mut catchup_store, r2.clone()),
                Ok(AdvanceOutcome::Committed)
            );
        }
        assert_eq!(
            catchup_store.floors.get(&t1),
            Some(&r2.to_floor_checkpoint())
        );

        enum ReplayOverride {
            PassThrough,
            FailUnavailable,
            Return(Vec<SignedCheckpointEntry>),
        }
        struct CustomRejectTransport<'a, S: SignatureSigner> {
            auth: &'a FileAnchorAuthority<S>,
            append_err: TrustAnchorError,
            replay: ReplayOverride,
        }
        impl<S: SignatureSigner> AnchorTransport for CustomRejectTransport<'_, S> {
            fn append_checkpoint(
                &mut self,
                _record: AnchoredFloorRecord,
            ) -> Result<SignedAnchorAck, AnchorTransportError> {
                Err(map_authority_error(self.append_err.clone()))
            }
            fn read_fresh_head(
                &self,
                tenant_id: &TenantId,
                nonce: AnchorNonce,
            ) -> Result<SignedFreshHead, AnchorTransportError> {
                self.auth
                    .read_fresh_head(tenant_id, nonce)
                    .map_err(map_authority_error)
            }
            fn lookup_by_digest(
                &self,
                tenant_id: &TenantId,
                digest: &Sha512Digest,
            ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
                self.auth
                    .lookup_by_digest(tenant_id, digest)
                    .map_err(map_authority_error)
            }
            fn replay_from(
                &self,
                tenant_id: &TenantId,
                from_seq: u64,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                match &self.replay {
                    ReplayOverride::PassThrough => self
                        .auth
                        .replay_from(tenant_id, from_seq)
                        .map_err(map_authority_error),
                    ReplayOverride::FailUnavailable => {
                        Err(AnchorTransportError::Unavailable(String::from("down")))
                    }
                    ReplayOverride::Return(v) => Ok(v.clone()),
                }
            }
            fn replay_range(
                &self,
                tenant_id: &TenantId,
                from_seq: u64,
                max_entries: usize,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                if max_entries == 0 {
                    return Ok(Vec::new());
                }
                match &self.replay {
                    ReplayOverride::PassThrough => self
                        .auth
                        .replay_range(tenant_id, from_seq, max_entries)
                        .map_err(map_authority_error),
                    ReplayOverride::FailUnavailable => {
                        Err(AnchorTransportError::Unavailable(String::from("down")))
                    }
                    ReplayOverride::Return(v) => {
                        let mut out = v.clone();
                        out.truncate(max_entries);
                        Ok(out)
                    }
                }
            }
        }

        // 2. Protocol rejection when record.sequence == latest_sequence AND record IS committed
        //    -> ProvenCommitted -> retry_pending_advance commits local floor and clears pending.
        let p2 = r2.to_pending_advance()?;
        let mut committed_at_head = store_at_r1();
        committed_at_head
            .pending
            .insert(t1.clone(), (r2.clone(), p2.clone()));
        {
            let mut tr = CustomRejectTransport {
                auth: &auth,
                append_err: TrustAnchorError::ChainBroken { sequence: 2 },
                replay: ReplayOverride::PassThrough,
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SeqNonce(AtomicU64::new(10)));
            assert_eq!(
                coord.retry_pending_advance(&mut committed_at_head, &t1),
                Ok(Some(AdvanceOutcome::Committed))
            );
        }
        assert!(!committed_at_head.pending.contains_key(&t1));
        assert_eq!(
            committed_at_head.floors.get(&t1),
            Some(&r2.to_floor_checkpoint())
        );

        // 3. Protocol rejection when record.sequence == latest_sequence AND latest_checkpoint_digest
        //    != expected_digest -> short-circuits ProvenNotCommitted without needing replay_from.
        let p2_alt = r2_alt.to_pending_advance()?;
        let mut diverged_at_head = store_at_r1();
        diverged_at_head
            .pending
            .insert(t1.clone(), (r2_alt.clone(), p2_alt));
        {
            let mut tr = CustomRejectTransport {
                auth: &auth,
                append_err: TrustAnchorError::ChainBroken { sequence: 2 },
                replay: ReplayOverride::FailUnavailable,
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SeqNonce(AtomicU64::new(20)));
            assert_eq!(
                coord.retry_pending_advance(&mut diverged_at_head, &t1),
                Err(CoordinatorError::AnchorRejectedCleared(
                    TrustAnchorError::ChainBroken { sequence: 2 }
                ))
            );
        }
        assert!(!diverged_at_head.pending.contains_key(&t1));

        // 4. Replay entry with wrong tenant_id when record.sequence < latest_sequence (seq=1 < 2)
        //    -> Unresolved (pending retained; must not fall through to ProvenNotCommitted).
        let p1 = r1.to_pending_advance()?;
        let mut bad_tenant_replay = InMemoryIntentStore::default();
        bad_tenant_replay
            .pending
            .insert(t1.clone(), (r1.clone(), p1.clone()));
        {
            let mut tr = CustomRejectTransport {
                auth: &auth,
                append_err: TrustAnchorError::ChainBroken { sequence: 1 },
                replay: ReplayOverride::Return(vec![wrong_tenant_r1_entries[0].clone()]),
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SeqNonce(AtomicU64::new(30)));
            assert_eq!(
                coord.retry_pending_advance(&mut bad_tenant_replay, &t1),
                Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                    sequence: 1
                }))
            );
        }
        assert!(bad_tenant_replay.pending.contains_key(&t1));

        // 5. Replay entry with same tenant_id but wrong sequence (seq=2 when pending is seq=1 < 2)
        //    -> Unresolved (pending retained; must not fall through to ProvenNotCommitted).
        let mut bad_seq_replay = InMemoryIntentStore::default();
        bad_seq_replay.pending.insert(t1.clone(), (r1.clone(), p1));
        {
            let mut tr = CustomRejectTransport {
                auth: &auth,
                append_err: TrustAnchorError::ChainBroken { sequence: 1 },
                replay: ReplayOverride::Return(vec![entries_t1[1].clone()]),
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SeqNonce(AtomicU64::new(40)));
            assert_eq!(
                coord.retry_pending_advance(&mut bad_seq_replay, &t1),
                Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                    sequence: 1
                }))
            );
        }
        assert!(bad_seq_replay.pending.contains_key(&t1));

        // 6. Equivocating replay at latest_sequence (head matches r2, replay returns signed r2_alt
        //    at seq=2) -> Unresolved (pending retained).
        let mut equiv_replay = store_at_r1();
        equiv_replay.pending.insert(t1.clone(), (r2, p2));
        {
            let mut tr = CustomRejectTransport {
                auth: &auth,
                append_err: TrustAnchorError::ChainBroken { sequence: 2 },
                replay: ReplayOverride::Return(equiv_r2_entries),
            };
            let mut coord =
                AnchorFirstCoordinator::new(&mut tr, verifier, SeqNonce(AtomicU64::new(50)));
            assert_eq!(
                coord.retry_pending_advance(&mut equiv_replay, &t1),
                Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                    sequence: 2
                }))
            );
        }
        assert!(equiv_replay.pending.contains_key(&t1));

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn csprng_sliding_window_and_rotation_operate_beyond_quota_and_reject_window_duplicates()
    -> Result<(), TrustAnchorError> {
        // Direct NonceTracker unit tests: sliding window evicts oldest beyond cap while still
        // rejecting duplicates inside the active window, and shrinking window trims excess.
        let mut tracker = NonceTracker::new();
        assert_eq!(
            tracker.enable_sliding_window(0),
            Err(TrustAnchorError::InvalidInput(
                "nonce sliding window size must be positive",
            ))
        );
        tracker.enable_sliding_window(3)?;
        let n1 = AnchorNonce::from_bytes([0x01; 32])?;
        let n2 = AnchorNonce::from_bytes([0x02; 32])?;
        let n3 = AnchorNonce::from_bytes([0x03; 32])?;
        let n4 = AnchorNonce::from_bytes([0x04; 32])?;
        tracker.record(n1)?;
        tracker.record(n2)?;
        tracker.record(n3)?;
        // Duplicate inside active window MUST fail closed with StaleNonce.
        assert_eq!(tracker.record(n2), Err(TrustAnchorError::StaleNonce));
        // 4th distinct nonce evicts n1 and succeeds without stalling.
        tracker.record(n4)?;
        assert_eq!(tracker.record(n3), Err(TrustAnchorError::StaleNonce));
        // Shrinking max_tracked under SlidingWindow evicts excess cleanly.
        tracker.set_max_tracked(1)?;
        assert_eq!(tracker.record(n4), Err(TrustAnchorError::StaleNonce));
        tracker.rotate();
        tracker.record(n4)?;

        // End-to-end long-lived VerifiedFreshnessAnchorClient and AnchorFirstCoordinator backed
        // by OsRngNonceProvider (cross-platform getrandom syscall CSPRNG).
        let dir = TempDir::new("munio-client-csprng-window")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "cw-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cw");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let t1 = sample_tenant()?;
        let r1 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x41; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let d1 = auth.append_checkpoint(r1)?.checkpoint_digest;
        let policy = test_hybrid_policy(&gov);
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);

        // Transport wrapper that alternates Unavailable failures and live reads to confirm that
        // failed requests consuming challenges never stall a sliding-window CSPRNG client.
        struct FlakyHeadTransport<'a, S: SignatureSigner> {
            auth: &'a FileAnchorAuthority<S>,
            calls: AtomicU64,
        }
        impl<S: SignatureSigner> AnchorTransport for FlakyHeadTransport<'_, S> {
            fn append_checkpoint(
                &mut self,
                _: AnchoredFloorRecord,
            ) -> Result<SignedAnchorAck, AnchorTransportError> {
                Err(AnchorTransportError::Unavailable(String::from("read-only")))
            }
            fn read_fresh_head(
                &self,
                tenant_id: &TenantId,
                nonce: AnchorNonce,
            ) -> Result<SignedFreshHead, AnchorTransportError> {
                let n = self
                    .calls
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if n.is_multiple_of(2) {
                    return Err(AnchorTransportError::Unavailable(String::from("transient")));
                }
                self.auth
                    .read_fresh_head(tenant_id, nonce)
                    .map_err(map_authority_error)
            }
            fn lookup_by_digest(
                &self,
                tenant_id: &TenantId,
                checkpoint_digest: &Sha512Digest,
            ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
                self.auth
                    .lookup_by_digest(tenant_id, checkpoint_digest)
                    .map_err(map_authority_error)
            }
            fn replay_from(
                &self,
                tenant_id: &TenantId,
                from_sequence_inclusive: u64,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                self.auth
                    .replay_from(tenant_id, from_sequence_inclusive)
                    .map_err(map_authority_error)
            }
            fn replay_range(
                &self,
                tenant_id: &TenantId,
                from_sequence_inclusive: u64,
                max_entries: usize,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                self.auth
                    .replay_range(tenant_id, from_sequence_inclusive, max_entries)
                    .map_err(map_authority_error)
            }
        }

        // 1. Sliding window of 3 sustains 12 consecutive operations (6 failed + 6 succeeded)
        //    without ever hitting NonceQuotaExhausted.
        assert!(
            VerifiedFreshnessAnchorClient::new(
                FlakyHeadTransport {
                    auth: &auth,
                    calls: AtomicU64::new(0),
                },
                verifier,
                OsRngNonceProvider,
                1,
                1,
                1,
            )?
            .with_csprng_sliding_window(0)
            .is_err()
        );
        let sliding_client = VerifiedFreshnessAnchorClient::new(
            FlakyHeadTransport {
                auth: &auth,
                calls: AtomicU64::new(0),
            },
            verifier,
            OsRngNonceProvider,
            1,
            1,
            1,
        )?
        .with_csprng_sliding_window(3)?;
        let mut successes = 0usize;
        let mut transient_errs = 0usize;
        for _ in 0..12 {
            match sliding_client.latest_anchor(&t1) {
                Ok(Some(cp)) => {
                    assert_eq!(cp.epoch, 1);
                    successes += 1;
                }
                Ok(None) => return Err(TrustAnchorError::InvalidInput("expected checkpoint")),
                Err(TrustAnchorError::Io(_)) => transient_errs += 1,
                Err(other) => return Err(other),
            }
        }
        assert_eq!(successes, 6);
        assert_eq!(transient_errs, 6);

        // 2. Generic `new(...)` ALWAYS enforces strict lifetime quota regardless of provider type
        //    (including OsRngNonceProvider); CSPRNG providers unlock explicit rotation or opt into
        //    sliding-window deduplication via `with_os_rng` / `with_csprng_sliding_window`.
        let strict_non_csprng = VerifiedFreshnessAnchorClient::new(
            FlakyHeadTransport {
                auth: &auth,
                calls: AtomicU64::new(1),
            },
            verifier,
            SeqNonce(AtomicU64::new(0)),
            1,
            1,
            1,
        )?
        .with_max_tracked_nonces(2)?;
        assert!(strict_non_csprng.latest_anchor(&t1)?.is_some());
        assert!(matches!(
            strict_non_csprng.latest_anchor(&t1),
            Err(TrustAnchorError::Io(_))
        ));
        assert_eq!(
            strict_non_csprng.latest_anchor(&t1),
            Err(TrustAnchorError::NonceQuotaExhausted)
        );

        let csprng_new_client = VerifiedFreshnessAnchorClient::new(
            FlakyHeadTransport {
                auth: &auth,
                calls: AtomicU64::new(1),
            },
            verifier,
            OsRngNonceProvider,
            1,
            1,
            1,
        )?
        .with_max_tracked_nonces(2)?;
        assert!(csprng_new_client.latest_anchor(&t1)?.is_some());
        assert!(matches!(
            csprng_new_client.latest_anchor(&t1),
            Err(TrustAnchorError::Io(_))
        ));
        // Generic `new(...)` stays on strict lifetime quota until rotated or configured via
        // `with_csprng_sliding_window` / `with_os_rng`.
        assert_eq!(
            csprng_new_client.latest_anchor(&t1),
            Err(TrustAnchorError::NonceQuotaExhausted)
        );
        csprng_new_client.rotate_csprng_nonce_tracker()?;
        assert!(
            csprng_new_client
                .nonce_tracker
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("lock poisoned")))?
                .used
                .is_empty()
        );
        assert!(csprng_new_client.latest_anchor(&t1)?.is_some());
        assert!(matches!(
            csprng_new_client.latest_anchor(&t1),
            Err(TrustAnchorError::Io(_))
        ));

        // 2b. Ergonomic `with_os_rng` client enables sliding-window deduplication by default.
        let os_rng_client = VerifiedFreshnessAnchorClient::with_os_rng(
            FlakyHeadTransport {
                auth: &auth,
                calls: AtomicU64::new(0),
            },
            verifier,
            1,
            1,
            1,
        )?
        .with_max_tracked_nonces(2)?;
        let mut os_rng_ok = 0usize;
        let mut os_rng_err = 0usize;
        for _ in 0..6 {
            match os_rng_client.latest_anchor(&t1) {
                Ok(Some(_)) => os_rng_ok += 1,
                Ok(None) => return Err(TrustAnchorError::InvalidInput("expected checkpoint")),
                Err(TrustAnchorError::Io(_)) => os_rng_err += 1,
                Err(other) => return Err(other),
            }
        }
        assert_eq!(os_rng_ok, 3);
        assert_eq!(os_rng_err, 3);

        // 3. AnchorFirstCoordinator sliding window + explicit rotation + with_os_rng.
        assert!(
            AnchorFirstCoordinator::new(&mut auth, verifier, OsRngNonceProvider)
                .with_csprng_sliding_window(0)
                .is_err()
        );
        let mut os_rng_coord =
            AnchorFirstCoordinator::with_os_rng(&mut auth, verifier).with_max_tracked_nonces(2)?;
        for _ in 0..6 {
            assert_eq!(
                os_rng_coord.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
                RestoreDecision::Admit
            );
        }
        let mut sliding_coord =
            AnchorFirstCoordinator::new(&mut auth, verifier, OsRngNonceProvider)
                .with_csprng_sliding_window(2)?;
        for _ in 0..6 {
            assert_eq!(
                sliding_coord.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
                RestoreDecision::Admit
            );
        }
        let mut strict_coord =
            AnchorFirstCoordinator::new(&mut auth, verifier, SeqNonce(AtomicU64::new(0)))
                .with_max_tracked_nonces(1)?;
        assert_eq!(
            strict_coord.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
            RestoreDecision::Admit
        );
        assert_eq!(
            strict_coord.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1),
            Err(TrustAnchorError::NonceQuotaExhausted)
        );
        let mut rotating_coord =
            AnchorFirstCoordinator::new(&mut auth, verifier, OsRngNonceProvider)
                .with_max_tracked_nonces(1)?;
        assert_eq!(
            rotating_coord.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
            RestoreDecision::Admit
        );
        // Generic `new(...)` enforces strict lifetime quota even for OsRngNonceProvider until
        // explicitly rotated or configured with `with_csprng_sliding_window` / `with_os_rng`.
        assert_eq!(
            rotating_coord.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1),
            Err(TrustAnchorError::NonceQuotaExhausted)
        );
        assert_eq!(rotating_coord.nonce_tracker.used.len(), 1);
        rotating_coord.rotate_csprng_nonce_tracker();
        assert!(rotating_coord.nonce_tracker.used.is_empty());
        assert_eq!(
            rotating_coord.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
            RestoreDecision::Admit
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn offline_and_live_restore_anchor_read_table_parity() -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-client-restore-parity")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "rp-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rp");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let t1 = sample_tenant()?;
        let mut prev = GENESIS_PREV_DIGEST;
        let mut digests = Vec::new();
        for seq in 1..=3u64 {
            let ack = auth.append_checkpoint(AnchoredFloorRecord {
                tenant_id: t1.clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: seq,
                floors: FloorVector {
                    trust_floor: seq,
                    revocation_epoch: 1,
                    profile_epoch: 1,
                    recovery_generation: 0,
                },
                key_set_epoch: 1,
                state_digest: Sha512Digest::from_bytes([u8::try_from(seq).unwrap_or(1); 64]),
                prev_checkpoint_digest: prev,
            })?;
            prev = ack.checkpoint_digest;
            digests.push(ack.checkpoint_digest);
        }
        let all_entries = auth.replay_from(&t1, 1)?;
        let policy = test_hybrid_policy(&gov);
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);

        enum MockReplay {
            Entries(Vec<SignedCheckpointEntry>),
            Compacted(u64),
        }
        struct ParityTransport<'a, S: SignatureSigner> {
            auth: &'a FileAnchorAuthority<S>,
            replay: MockReplay,
        }
        impl<S: SignatureSigner> AnchorTransport for ParityTransport<'_, S> {
            fn append_checkpoint(
                &mut self,
                _: AnchoredFloorRecord,
            ) -> Result<SignedAnchorAck, AnchorTransportError> {
                Err(AnchorTransportError::Unavailable(String::from("read-only")))
            }
            fn read_fresh_head(
                &self,
                tenant_id: &TenantId,
                nonce: AnchorNonce,
            ) -> Result<SignedFreshHead, AnchorTransportError> {
                self.auth
                    .read_fresh_head(tenant_id, nonce)
                    .map_err(map_authority_error)
            }
            fn lookup_by_digest(
                &self,
                tenant_id: &TenantId,
                checkpoint_digest: &Sha512Digest,
            ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
                self.auth
                    .lookup_by_digest(tenant_id, checkpoint_digest)
                    .map_err(map_authority_error)
            }
            fn replay_from(
                &self,
                _: &TenantId,
                _: u64,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                match &self.replay {
                    MockReplay::Entries(e) => Ok(e.clone()),
                    MockReplay::Compacted(earliest_retained) => Err(
                        AnchorTransportError::Protocol(TrustAnchorError::HistoryCompacted {
                            requested: 1,
                            earliest_retained: *earliest_retained,
                        }),
                    ),
                }
            }
            fn replay_range(
                &self,
                tenant_id: &TenantId,
                from_seq: u64,
                max_entries: usize,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                if max_entries == 0 {
                    return Ok(Vec::new());
                }
                let mut entries = self.replay_from(tenant_id, from_seq)?;
                entries.truncate(max_entries);
                Ok(entries)
            }
        }

        // Table-driven parity across (backup_epoch, earliest_retained: Option<u64>, latest_sequence=3).
        // `earliest_retained == None` exercises valid Entries replay; `Some(er)` exercises Compacted.
        let cases: &[(u64, Option<u64>, bool)] = &[
            // backup_epoch == 0: both offline Entries(&[]) and live yield Incomplete.
            (0, None, false),
            // backup_epoch == 1..=3 with valid entries: both yield AssertedComplete.
            (1, None, false),
            (2, None, false),
            (3, None, false),
            // backup_epoch > latest_sequence (4 > 3): both yield Incomplete.
            (4, None, false),
            // Valid compaction boundaries (backup_epoch < earliest_retained <= latest_sequence):
            (1, Some(2), false),
            (1, Some(3), false),
            (2, Some(3), false),
            // Invalid compaction boundaries (earliest_retained == 0, > latest, or <= backup_epoch):
            (1, Some(0), true),
            (1, Some(4), true),
            (1, Some(1), true),
            (2, Some(2), true),
            (3, Some(3), true),
        ];

        for (idx, &(backup_epoch, earliest_retained, expect_unverifiable)) in
            cases.iter().enumerate()
        {
            let nonce = AnchorNonce::from_bytes([u8::try_from(idx + 1).unwrap_or(1); 32])?;
            let head = auth.read_fresh_head(&t1, nonce)?;
            let slice_start = usize::try_from(backup_epoch.saturating_sub(1)).unwrap_or(0);
            let matching_entries: Vec<SignedCheckpointEntry> = if (1..=3).contains(&backup_epoch) {
                all_entries[slice_start..].to_vec()
            } else {
                Vec::new()
            };

            let (offline_evidence, mock_replay) = match earliest_retained {
                Some(er) => (
                    RestoreReplayEvidence::Compacted {
                        earliest_retained: er,
                    },
                    MockReplay::Compacted(er),
                ),
                None => (
                    RestoreReplayEvidence::Entries(&matching_entries),
                    MockReplay::Entries(matching_entries.clone()),
                ),
            };
            let offline = verifier.to_restore_anchor_read(RestoreAdmissionInput {
                challenge: issued(&t1, nonce),
                backup_tenant: &t1,
                backup_epoch,
                backup_digest: &digests[0],
                local_epoch: 0,
                head_result: Ok(head),
                replay_evidence: offline_evidence,
            });
            let transport = ParityTransport {
                auth: &auth,
                replay: mock_replay,
            };
            let live = verifier.build_restore_anchor_read_from_transport(
                &transport,
                issued(&t1, nonce),
                backup_epoch,
            );

            assert_eq!(
                offline, live,
                "offline/live mismatch for backup_epoch={backup_epoch}, earliest_retained={earliest_retained:?}"
            );
            if expect_unverifiable {
                assert_eq!(offline, RestoreAnchorRead::Unverifiable);
            } else {
                assert!(matches!(
                    offline,
                    RestoreAnchorRead::AssertedFreshVerified {
                        anchor_epoch: 3,
                        ..
                    }
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn nonce_tracker_set_max_tracked_and_evict_excess_boundaries() -> Result<(), TrustAnchorError> {
        let mut tracker = NonceTracker::new();
        let n1 = AnchorNonce::from_bytes([0x11; 32])?;
        let n2 = AnchorNonce::from_bytes([0x22; 32])?;
        let n3 = AnchorNonce::from_bytes([0x33; 32])?;
        let n4 = AnchorNonce::from_bytes([0x44; 32])?;
        let n5 = AnchorNonce::from_bytes([0x55; 32])?;

        tracker.record(n1)?;
        tracker.record(n2)?;
        tracker.record(n3)?;

        // In StrictLifetimeQuota mode, lowering max_tracked must NOT evict already-recorded nonces.
        tracker.set_max_tracked(2)?;
        assert_eq!(tracker.used.len(), 3);
        assert_eq!(tracker.record(n1), Err(TrustAnchorError::StaleNonce));

        // Enabling SlidingWindow with size 2 evicts only the excess oldest entry (n1).
        tracker.enable_sliding_window(2)?;
        assert_eq!(tracker.used.len(), 2);
        assert!(!tracker.used.contains(&n1));
        assert!(tracker.used.contains(&n2));
        assert!(tracker.used.contains(&n3));

        // Growing max_tracked above current len must NOT evict anything (catches `>` -> `<`).
        tracker.set_max_tracked(5)?;
        assert_eq!(tracker.used.len(), 2);
        assert!(tracker.used.contains(&n2));
        assert!(tracker.used.contains(&n3));

        // Setting max_tracked equal to current len must NOT evict anything (catches `>` -> `==`).
        tracker.set_max_tracked(2)?;
        assert_eq!(tracker.used.len(), 2);
        assert!(tracker.used.contains(&n2));
        assert!(tracker.used.contains(&n3));

        // Growing to 4, recording two more, then shrinking to 2 must evict both excess entries
        // (catches `evict_excess` -> `()`, `>` -> `==`, and `==` -> `!=` in `set_max_tracked`).
        tracker.set_max_tracked(4)?;
        tracker.record(n4)?;
        tracker.record(n5)?;
        assert_eq!(tracker.used.len(), 4);

        tracker.set_max_tracked(2)?;
        assert_eq!(tracker.used.len(), 2);
        assert!(!tracker.used.contains(&n2));
        assert!(!tracker.used.contains(&n3));
        assert!(tracker.used.contains(&n4));
        assert!(tracker.used.contains(&n5));
        Ok(())
    }

    #[test]
    fn coordinator_clears_pending_on_verified_conflict_ack_and_rejects_mismatched_ack_coordinate()
    -> Result<(), TrustAnchorError> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "ack-outcome-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ack-outcome");
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);

        let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ee")
            .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
        let record = AnchoredFloorRecord {
            tenant_id: tenant_id.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 1,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x41; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };

        // 1. Verified co-signed ack for the exact coordinate with a differing checkpoint digest
        //    proves an anchor conflict -> returns Conflict and clears the pending intent.
        let conflict_coord = record.coordinate();
        let conflict_digest = Sha512Digest::from_bytes([0xee; 64]);
        let conflict_subject = crate::codec::encode_ack_subject(&conflict_coord, &conflict_digest)?;
        let conflict_env = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &conflict_subject,
            &sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let conflict_ack = SignedAnchorAck {
            coordinate: conflict_coord,
            checkpoint_digest: conflict_digest,
            envelope: conflict_env,
        };

        let mut store = InMemoryIntentStore::default();
        let mut t_conflict = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
            move || Ok(conflict_ack.clone()),
        );
        let mut coord_conflict =
            AnchorFirstCoordinator::new(&mut t_conflict, verifier, SeqNonce(AtomicU64::new(0)));
        assert_eq!(
            coord_conflict
                .advance_floor(&mut store, record.clone())
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            AdvanceOutcome::Pending
        );
        assert!(store.pending.contains_key(&tenant_id));
        assert_eq!(
            coord_conflict
                .retry_pending_advance(&mut store, &tenant_id)
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            Some(AdvanceOutcome::Conflict)
        );
        assert!(store.pending.is_empty());
        assert!(store.floors.is_empty());

        // 2. Verified co-signed ack for a differing coordinate fails closed with
        //    CoordinateMismatch and preserves the pending intent so recovery cannot lose it.
        let mut mismatch_coord = record.coordinate();
        mismatch_coord.sequence = 2;
        let mismatch_digest = record.checkpoint_digest()?;
        let mismatch_subject = crate::codec::encode_ack_subject(&mismatch_coord, &mismatch_digest)?;
        let mismatch_env = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &mismatch_subject,
            &sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let mismatch_ack = SignedAnchorAck {
            coordinate: mismatch_coord,
            checkpoint_digest: mismatch_digest,
            envelope: mismatch_env,
        };

        let mut mismatch_store = InMemoryIntentStore::default();
        let mut t_mismatch = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
            move || Ok(mismatch_ack.clone()),
        );
        let mut coord_mismatch =
            AnchorFirstCoordinator::new(&mut t_mismatch, verifier, SeqNonce(AtomicU64::new(0)));
        assert_eq!(
            coord_mismatch
                .advance_floor(&mut mismatch_store, record)
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            AdvanceOutcome::Pending
        );
        assert!(mismatch_store.pending.contains_key(&tenant_id));
        assert!(matches!(
            coord_mismatch.retry_pending_advance(&mut mismatch_store, &tenant_id),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch
            ))
        ));
        assert!(mismatch_store.pending.contains_key(&tenant_id));
        assert!(mismatch_store.floors.is_empty());
        Ok(())
    }

    #[test]
    fn retry_pending_refuses_to_clear_when_local_matches_without_anchor_proof()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-local-without-anchor")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "replay-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "replay-anchor");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);
        let tenant_id = sample_tenant()?;
        let record = AnchoredFloorRecord {
            tenant_id: tenant_id.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x5a; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let pending = record.to_pending_advance()?;

        // Simulate a corrupted or bypassed local floor matching `candidate_cp` while the anchor
        // never persisted the checkpoint. `retry_pending_advance` must fail closed and retain
        // the pending intent rather than clearing it and claiming `Committed`.
        let mut store = InMemoryIntentStore::default();
        store
            .floors
            .insert(tenant_id.clone(), record.to_floor_checkpoint());
        store
            .pending
            .insert(tenant_id.clone(), (record.clone(), pending));
        let mut coord =
            AnchorFirstCoordinator::new(&mut auth, verifier, SeqNonce(AtomicU64::new(0)));
        assert!(matches!(
            coord.retry_pending_advance(&mut store, &tenant_id),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
        assert!(store.pending.contains_key(&tenant_id));

        // Once the anchor actually holds the signed checkpoint, retry verifies it and clears
        // the pending intent cleanly.
        let _ack = auth.append_checkpoint(record)?;
        let mut coord2 =
            AnchorFirstCoordinator::new(&mut auth, verifier, SeqNonce(AtomicU64::new(10)));
        assert_eq!(
            coord2
                .retry_pending_advance(&mut store, &tenant_id)
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            Some(AdvanceOutcome::Committed)
        );
        assert!(store.pending.is_empty());
        Ok(())
    }

    #[test]
    fn with_os_rng_constructors_exceed_default_nonce_window_without_exhaustion()
    -> Result<(), TrustAnchorError> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (_sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "osrng-win");
        let verifier = AnchorVerifier::new(
            with_test_checkpoint_policies(AnchorCryptoPolicy::default_hybrid_genesis()),
            &pk,
            &DeterministicAnchorCrypto,
        );
        let mut transport = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
        );
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier);
        for _ in 0..=DEFAULT_MAX_TRACKED_NONCES + 32 {
            let _nonce = coord.next_unique_nonce()?;
        }

        let transport2 = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
            || Err(AnchorTransportError::Unavailable(String::from("down"))),
        );
        let client = VerifiedFreshnessAnchorClient::with_os_rng(transport2, verifier, 1, 1, 1)?;
        for _ in 0..=DEFAULT_MAX_TRACKED_NONCES + 32 {
            let _nonce = client.next_unique_nonce()?;
        }
        Ok(())
    }

    #[test]
    fn live_restore_succeeds_when_concurrent_append_arrives_before_replay()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-concurrent-restore")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "conc-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "conc-anchor");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);
        let tenant_id = sample_tenant()?;

        let r1 = AnchoredFloorRecord {
            tenant_id: tenant_id.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let d1 = r1.checkpoint_digest()?;
        let _ = auth.append_checkpoint(r1)?;

        let r2 = AnchoredFloorRecord {
            tenant_id: tenant_id.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 2,
            floors: FloorVector {
                trust_floor: 2,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x22; 64]),
            prev_checkpoint_digest: d1,
        };
        let d2 = r2.checkpoint_digest()?;
        let _ = auth.append_checkpoint(r2)?;

        // Snapshot head at sequence 2, then append sequence 3 before replay is fetched.
        let nonce = AnchorNonce::from_bytes([0x77; 32])?;
        let head_at_2 = auth.read_fresh_head(&tenant_id, nonce)?;
        let r3 = AnchoredFloorRecord {
            tenant_id: tenant_id.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 3,
            floors: FloorVector {
                trust_floor: 3,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x33; 64]),
            prev_checkpoint_digest: d2,
        };
        let _ = auth.append_checkpoint(r3)?;
        let all_three = auth.replay_from(&tenant_id, 1)?;
        assert_eq!(all_three.len(), 3);

        let transport = ScriptedTransport::new(
            move || Ok(head_at_2.clone()),
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
        )
        .with_replay(move || Ok(all_three.clone()));

        let client = VerifiedFreshnessAnchorClient::new(
            transport,
            verifier,
            FixedNonce([0x77; 32]),
            1,
            1,
            1,
        )?;
        let decision = client.evaluate_restore_admission_live(&tenant_id, &tenant_id, 1, &d1, 2)?;
        assert_eq!(decision, RestoreDecision::ReplayRequired);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn challenge_issuer_monotonic_replay_and_pre_intent_floor_checks()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-rc3-af8")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "rc3-gov");
        let policy = test_hybrid_policy(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rc3");
        let (sk_for_sign, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rc3");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let verifier = AnchorVerifier::new(policy, &pk, &DeterministicAnchorCrypto);
        let t1 = sample_tenant()?;

        // 1. AnchorChallengeIssuer enforces strict lifetime quota, replay rejection, and CSPRNG
        //    sliding-window / rotation semantics.
        assert!(
            AnchorChallengeIssuer::new(SeqNonce(AtomicU64::new(0)))
                .with_max_tracked_nonces(0)
                .is_err()
        );
        let mut strict_issuer =
            AnchorChallengeIssuer::new(SeqNonce(AtomicU64::new(0))).with_max_tracked_nonces(1)?;
        let c1 = strict_issuer.issue(t1.clone())?;
        assert_eq!(c1.tenant_id(), &t1);
        assert_eq!(
            strict_issuer.issue(t1.clone()),
            Err(TrustAnchorError::NonceQuotaExhausted)
        );
        let head1 = auth.read_fresh_head(c1.tenant_id(), c1.nonce())?;
        // Stateless signature-only helper works without consuming a challenge.
        let sig_only =
            verifier.verify_fresh_head_signature_only(&head1, c1.tenant_id(), c1.nonce())?;
        assert_eq!(sig_only.tenant_id(), &t1);
        // Consuming `c1` verifies and prevents reuse at compile time.
        let verified_head = verifier.verify_fresh_head(&head1, c1)?;
        assert_eq!(verified_head, sig_only);

        let mut dup_issuer = AnchorChallengeIssuer::new(FixedNonce([0x44; 32]));
        let _first = dup_issuer.issue(t1.clone())?;
        assert_eq!(
            dup_issuer.issue(t1.clone()),
            Err(TrustAnchorError::StaleNonce)
        );

        assert!(
            AnchorChallengeIssuer::with_os_rng()
                .with_csprng_sliding_window(0)
                .is_err()
        );
        let mut os_issuer = AnchorChallengeIssuer::with_os_rng().with_csprng_sliding_window(2)?;
        for _ in 0..4 {
            let ch = os_issuer.issue(t1.clone())?;
            let h = auth.read_fresh_head(ch.tenant_id(), ch.nonce())?;
            assert!(verifier.verify_fresh_head(&h, ch).is_ok());
        }
        os_issuer.rotate_csprng_nonce_tracker();
        let ch_rot = os_issuer.issue(t1.clone())?;
        let h_rot = auth.read_fresh_head(ch_rot.tenant_id(), ch_rot.nonce())?;
        assert!(verifier.verify_fresh_head(&h_rot, ch_rot).is_ok());

        // 2. Policy cryptographic `profile_epoch` (0) is independent of tenant `FloorVector.profile_epoch` (7).
        let r1 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 5,
                revocation_epoch: 4,
                profile_epoch: 7,
                recovery_generation: 2,
            },
            key_set_epoch: 3,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let d1 = r1.checkpoint_digest()?;
        let _ = auth.append_checkpoint(r1.clone())?;
        let e1 = auth.replay_from(&t1, 1)?;
        assert_eq!(e1.len(), 1);
        assert!(verifier.verify_checkpoint_entry(&e1[0]).is_ok());

        // 3. `verify_replay_chain` rejects signed chains whose floor vector or key_set_epoch regresses.
        let sign_entry =
            |rec: AnchoredFloorRecord| -> Result<SignedCheckpointEntry, TrustAnchorError> {
                let subj = crate::codec::encode_checkpoint_subject(&rec)?;
                let digest = rec.checkpoint_digest()?;
                let env = munio_custody::sign::sign_cosignature_envelope(
                    SignatureDomain::FreshnessAnchor,
                    suite,
                    &subj,
                    &sk_for_sign,
                    &DeterministicAnchorCrypto,
                )
                .map_err(|_| TrustAnchorError::SigningFailed)?;
                Ok(SignedCheckpointEntry {
                    record: rec,
                    checkpoint_digest: digest,
                    envelope: env,
                })
            };
        let regress_floor_r2 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 2,
            floors: FloorVector {
                trust_floor: 5,
                revocation_epoch: 3, // regressed from 4
                profile_epoch: 7,
                recovery_generation: 2,
            },
            key_set_epoch: 3,
            state_digest: Sha512Digest::from_bytes([0x22; 64]),
            prev_checkpoint_digest: d1,
        };
        let e2_floor_reg = sign_entry(regress_floor_r2)?;
        assert_eq!(
            verifier.verify_replay_chain(
                &t1,
                &[e1[0].clone(), e2_floor_reg.clone()],
                1,
                2,
                &e2_floor_reg.checkpoint_digest,
            ),
            Err(TrustAnchorError::SequenceRegression {
                current: 1,
                candidate: 2
            })
        );

        let regress_key_epoch_r2 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 2,
            floors: r1.floors,
            key_set_epoch: 2, // regressed from 3
            state_digest: Sha512Digest::from_bytes([0x23; 64]),
            prev_checkpoint_digest: d1,
        };
        let e2_key_reg = sign_entry(regress_key_epoch_r2)?;
        assert_eq!(
            verifier.verify_replay_chain(
                &t1,
                &[e1[0].clone(), e2_key_reg.clone()],
                1,
                2,
                &e2_key_reg.checkpoint_digest,
            ),
            Err(TrustAnchorError::SequenceRegression {
                current: 1,
                candidate: 2
            })
        );

        // 4. `AnchorFirstCoordinator::advance_floor` rejects a floor regression BEFORE
        //    recording any pending intent in `LocalFloorIntentStore`.
        let mut store = InMemoryIntentStore::default();
        store.floors.insert(t1.clone(), r1.to_floor_checkpoint());
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth, verifier);
        let regressing_candidate = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 2,
            floors: FloorVector {
                trust_floor: 6,
                revocation_epoch: 3, // regresses below anchored revocation_epoch=4
                profile_epoch: 7,
                recovery_generation: 2,
            },
            key_set_epoch: 3,
            state_digest: Sha512Digest::from_bytes([0x24; 64]),
            prev_checkpoint_digest: d1,
        };
        assert_eq!(
            coord.advance_floor(&mut store, regressing_candidate),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::SequenceRegression {
                    current: 1,
                    candidate: 2
                }
            ))
        );
        assert!(
            store.pending.is_empty(),
            "regressing floor vector must fail before persisting a pending intent"
        );
        Ok(())
    }

    #[test]
    fn csprng_issuer_rotate_clears_strict_lifetime_quota() -> Result<(), TrustAnchorError> {
        let t1 = TenantId::parse("01950000-0000-7000-8000-0000000000f1")
            .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
        let mut issuer =
            AnchorChallengeIssuer::new(OsRngNonceProvider).with_max_tracked_nonces(1)?;
        let _first = issuer.issue(t1.clone())?;
        assert_eq!(
            issuer.issue(t1.clone()),
            Err(TrustAnchorError::NonceQuotaExhausted)
        );
        issuer.rotate_csprng_nonce_tracker();
        let _after_rotate = issuer.issue(t1)?;
        Ok(())
    }

    #[test]
    fn checkpoint_trust_policy_epoch_bounds_and_rejection_quota_regressions()
    -> Result<(), TrustAnchorError> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "policy-reg-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "policy-reg-anchor");
        let t1 = sample_tenant()?;

        // Sign a valid checkpoint entry, fresh anchored head, and rollover marker.
        let rec = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 5,
            state_digest: Sha512Digest::from_bytes([0x41; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let cp_digest = rec.checkpoint_digest()?;
        let cp_subject = crate::codec::encode_checkpoint_subject(&rec)?;
        let cp_env = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &cp_subject,
            &sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let entry = SignedCheckpointEntry {
            record: rec.clone(),
            checkpoint_digest: cp_digest,
            envelope: cp_env,
        };

        let nonce = AnchorNonce::from_bytes([0x5a; 32])?;
        let head_payload = AnchorHeadPayload::Anchored {
            tenant_id: t1.clone(),
            nonce,
            trust_root_id: 7,
            role_id: 3,
            latest_sequence: 1,
            latest_floors: rec.floors,
            latest_key_set_epoch: 5,
            latest_state_digest: rec.state_digest,
            latest_checkpoint_digest: cp_digest,
        };
        let head_subject = crate::codec::encode_fresh_head_subject(&head_payload)?;
        let head_env = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &head_subject,
            &sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let signed_head = SignedFreshHead {
            payload: head_payload,
            envelope: head_env,
        };

        let rollover_payload = crate::RolloverMarkerPayload {
            tenant_id: t1.clone(),
            first_retained_sequence: 2,
            retired_head_trust_root_id: 7,
            retired_head_role_id: 3,
            retired_head_floors: rec.floors,
            retired_head_key_set_epoch: 5,
            retired_head_digest: cp_digest,
        };
        let rollover_subject = crate::codec::encode_rollover_subject(&rollover_payload)?;
        let rollover_env = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &rollover_subject,
            &sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let signed_rollover = SignedRolloverMarker {
            payload: rollover_payload,
            envelope: rollover_env,
        };

        // 1. Unset checkpoint_trust_policy or key_set_epoch_policy fails closed.
        let unset_trust_policy = AnchorCryptoPolicy::default_hybrid_genesis()
            .with_governance_keys(&gov)
            .with_key_set_epoch(5);
        let unset_trust_verifier =
            AnchorVerifier::new(unset_trust_policy, &pk, &DeterministicAnchorCrypto);
        assert!(matches!(
            unset_trust_verifier.verify_checkpoint_entry(&entry),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        let unset_epoch_policy = AnchorCryptoPolicy::default_hybrid_genesis()
            .with_governance_keys(&gov)
            .with_checkpoint_trust_binding(7, 3);
        let unset_epoch_verifier =
            AnchorVerifier::new(unset_epoch_policy, &pk, &DeterministicAnchorCrypto);
        assert!(matches!(
            unset_epoch_verifier.verify_checkpoint_entry(&entry),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // 2. Matching pinned trust & epoch range succeeds across entry, fresh head, and rollover.
        let matching_policy = AnchorCryptoPolicy::default_hybrid_genesis()
            .with_governance_keys(&gov)
            .with_checkpoint_trust_binding(7, 3)
            .with_key_set_epoch_range(4, 6);
        let matching_verifier =
            AnchorVerifier::new(matching_policy, &pk, &DeterministicAnchorCrypto);
        matching_verifier.verify_checkpoint_entry(&entry)?;
        let _ = matching_verifier.verify_fresh_head(
            &signed_head,
            IssuedAnchorChallenge::new_issued(t1.clone(), nonce),
        )?;
        matching_verifier.verify_rollover_marker(&signed_rollover, &t1)?;

        // 3. Mismatched trust_root_id or role_id fails closed across entry, fresh head, rollover.
        let wrong_trust_policy = AnchorCryptoPolicy::default_hybrid_genesis()
            .with_governance_keys(&gov)
            .with_checkpoint_trust_binding(8, 3)
            .with_key_set_epoch(5);
        let wrong_trust_verifier =
            AnchorVerifier::new(wrong_trust_policy, &pk, &DeterministicAnchorCrypto);
        assert_eq!(
            wrong_trust_verifier.verify_checkpoint_entry(&entry),
            Err(TrustAnchorError::CoordinateMismatch)
        );
        assert_eq!(
            wrong_trust_verifier.verify_fresh_head(
                &signed_head,
                IssuedAnchorChallenge::new_issued(t1.clone(), nonce),
            ),
            Err(TrustAnchorError::CoordinateMismatch)
        );
        assert_eq!(
            wrong_trust_verifier.verify_rollover_marker(&signed_rollover, &t1),
            Err(TrustAnchorError::CoordinateMismatch)
        );

        // 4. Out-of-range key_set_epoch fails closed across entry, fresh head, and rollover.
        let wrong_epoch_policy = AnchorCryptoPolicy::default_hybrid_genesis()
            .with_governance_keys(&gov)
            .with_checkpoint_trust_binding(7, 3)
            .with_key_set_epoch_range(6, 10);
        let wrong_epoch_verifier =
            AnchorVerifier::new(wrong_epoch_policy, &pk, &DeterministicAnchorCrypto);
        assert!(matches!(
            wrong_epoch_verifier.verify_checkpoint_entry(&entry),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert!(matches!(
            wrong_epoch_verifier.verify_fresh_head(
                &signed_head,
                IssuedAnchorChallenge::new_issued(t1.clone(), nonce),
            ),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert!(matches!(
            wrong_epoch_verifier.verify_rollover_marker(&signed_rollover, &t1),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // 5. Protocol-rejection resolution surfaces NonceQuotaExhausted rather than masking it.
        let mut store = InMemoryIntentStore::default();
        let mut rejecting_transport = ScriptedTransport::new(
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 1,
                }))
            },
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
        );
        let mut coord = AnchorFirstCoordinator::new(
            &mut rejecting_transport,
            matching_verifier,
            SeqNonce(AtomicU64::new(0)),
        )
        .with_max_tracked_nonces(1)?;
        // First advance uses no nonce on append, then triggers resolve_protocol_rejection which
        // consumes the single quota slot (and returns Unresolved because read_fresh_head returns
        // Unavailable). Second attempt hits NonceQuotaExhausted inside resolve_protocol_rejection.
        let _ = coord.advance_floor(&mut store, rec.clone());
        store.pending.clear();
        assert_eq!(
            coord.advance_floor(&mut store, rec),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::NonceQuotaExhausted
            ))
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn binding_policy_replay_coordinator_and_client_coordinate_and_epoch_boundaries()
    -> Result<(), TrustAnchorError> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "client-bounds-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "client-bounds");
        let t1 = sample_tenant()?;

        // 1. Direct `AnchorCryptoPolicy::validate_binding_configuration`,
        //    `validate_checkpoint_trust`, and `validate_key_set_epoch` boundary checks.
        let base_policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);
        assert!(matches!(
            base_policy.validate_binding_configuration(),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert!(matches!(
            base_policy
                .with_checkpoint_trust_binding(0, 1)
                .with_key_set_epoch(1)
                .validate_binding_configuration(),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert!(matches!(
            base_policy
                .with_checkpoint_trust_binding(1, 0)
                .with_key_set_epoch(1)
                .validate_binding_configuration(),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert!(matches!(
            base_policy
                .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
                .validate_binding_configuration(),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        // Equal range bounds (`min_epoch == max_epoch`) are valid; inverted range fails.
        base_policy
            .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
            .with_key_set_epoch_range(5, 5)
            .validate_binding_configuration()?;
        assert!(matches!(
            base_policy
                .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
                .with_key_set_epoch_range(6, 5)
                .validate_binding_configuration(),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        let consistent_policy = base_policy
            .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
            .with_key_set_epoch_range(2, 5);
        assert_eq!(
            consistent_policy.validate_checkpoint_trust(0, 1),
            Err(TrustAnchorError::CoordinateMismatch)
        );
        assert_eq!(
            consistent_policy.validate_checkpoint_trust(1, 0),
            Err(TrustAnchorError::CoordinateMismatch)
        );
        consistent_policy.validate_checkpoint_trust(7, 3)?;
        consistent_policy.validate_key_set_epoch(2)?;
        consistent_policy.validate_key_set_epoch(5)?;
        assert!(matches!(
            consistent_policy.validate_key_set_epoch(1),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert!(matches!(
            consistent_policy.validate_key_set_epoch(6),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        let exact_epoch_policy = base_policy
            .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
            .with_key_set_epoch(3);
        exact_epoch_policy.validate_key_set_epoch(3)?;
        assert!(matches!(
            exact_epoch_policy.validate_key_set_epoch(4),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // Helper to sign checkpoint entries and anchored fresh heads.
        let sign_entry =
            |rec: AnchoredFloorRecord| -> Result<SignedCheckpointEntry, TrustAnchorError> {
                let subj = crate::codec::encode_checkpoint_subject(&rec)?;
                let digest = rec.checkpoint_digest()?;
                let env = munio_custody::sign::sign_cosignature_envelope(
                    SignatureDomain::FreshnessAnchor,
                    suite,
                    &subj,
                    &sk,
                    &DeterministicAnchorCrypto,
                )
                .map_err(|_| TrustAnchorError::SigningFailed)?;
                Ok(SignedCheckpointEntry {
                    record: rec,
                    checkpoint_digest: digest,
                    envelope: env,
                })
            };
        let sign_head = |payload: AnchorHeadPayload| -> Result<SignedFreshHead, TrustAnchorError> {
            let subj = crate::codec::encode_fresh_head_subject(&payload)?;
            let env = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subj,
                &sk,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| TrustAnchorError::SigningFailed)?;
            Ok(SignedFreshHead {
                payload,
                envelope: env,
            })
        };

        // 2. `verify_replay_chain` under `ConsistentChainOnly` rejects single-coordinate drift
        //    (trust_root_id-only change OR role_id-only change).
        let rec1 = AnchoredFloorRecord {
            tenant_id: t1.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 2,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let e1 = sign_entry(rec1.clone())?;
        let d1 = e1.checkpoint_digest;

        let mut rec2_root_drift = rec1.clone();
        rec2_root_drift.sequence = 2;
        rec2_root_drift.trust_root_id = 8;
        rec2_root_drift.floors.trust_floor = 2;
        rec2_root_drift.prev_checkpoint_digest = d1;
        let e2_root_drift = sign_entry(rec2_root_drift)?;

        let mut rec2_role_drift = rec1.clone();
        rec2_role_drift.sequence = 2;
        rec2_role_drift.role_id = 4;
        rec2_role_drift.floors.trust_floor = 2;
        rec2_role_drift.prev_checkpoint_digest = d1;
        let e2_role_drift = sign_entry(rec2_role_drift)?;

        let verifier = AnchorVerifier::new(consistent_policy, &pk, &DeterministicAnchorCrypto);
        let root_drift_digest = e2_root_drift.checkpoint_digest;
        assert_eq!(
            verifier.verify_replay_chain(
                &t1,
                &[e1.clone(), e2_root_drift],
                1,
                2,
                &root_drift_digest,
            ),
            Err(TrustAnchorError::CoordinateMismatch)
        );
        let role_drift_digest = e2_role_drift.checkpoint_digest;
        assert_eq!(
            verifier.verify_replay_chain(&t1, &[e1, e2_role_drift], 1, 2, &role_drift_digest),
            Err(TrustAnchorError::CoordinateMismatch)
        );

        // 3. `AnchorFirstCoordinator::advance_floor` under `ConsistentChainOnly` rejects
        //    single-coordinate mismatch before dispatching `append_checkpoint`.
        let fixed_nonce = AnchorNonce::from_bytes([0x99; 32])?;
        let anchored_head_1 = sign_head(AnchorHeadPayload::Anchored {
            tenant_id: t1.clone(),
            nonce: fixed_nonce,
            trust_root_id: 7,
            role_id: 3,
            latest_sequence: 1,
            latest_floors: rec1.floors,
            latest_key_set_epoch: 2,
            latest_state_digest: rec1.state_digest,
            latest_checkpoint_digest: d1,
        })?;
        for (bad_root, bad_role) in [(8u64, 3u64), (7u64, 4u64)] {
            let mut store = InMemoryIntentStore::default();
            store.floors.insert(
                t1.clone(),
                FloorCheckpoint {
                    tenant_id: t1.clone(),
                    epoch: 1,
                    state_digest: rec1.state_digest,
                },
            );
            let head_clone = anchored_head_1.clone();
            let mut transport = ScriptedTransport::new(
                move || Ok(head_clone.clone()),
                || {
                    Err(AnchorTransportError::Unavailable(String::from(
                        "must-not-append",
                    )))
                },
            );
            let mut coord = AnchorFirstCoordinator::new(
                &mut transport,
                AnchorVerifier::new(consistent_policy, &pk, &DeterministicAnchorCrypto),
                FixedNonce([0x99; 32]),
            );
            let cand = AnchoredFloorRecord {
                tenant_id: t1.clone(),
                trust_root_id: bad_root,
                role_id: bad_role,
                sequence: 2,
                floors: FloorVector {
                    trust_floor: 2,
                    ..rec1.floors
                },
                key_set_epoch: 2,
                state_digest: Sha512Digest::from_bytes([0x22; 64]),
                prev_checkpoint_digest: d1,
            };
            assert_eq!(
                coord.advance_floor(&mut store, cand),
                Err(CoordinatorError::Anchor(
                    TrustAnchorError::CoordinateMismatch
                ))
            );
        }

        // 4. `VerifiedFreshnessAnchorClient::acknowledge` rejects single-coordinate drift,
        //    rejects key_set_epoch regression (`<`), and admits key_set_epoch advance (`>`).
        let next_cp = FloorCheckpoint {
            tenant_id: t1.clone(),
            epoch: 2,
            state_digest: Sha512Digest::from_bytes([0x22; 64]),
        };
        for (bad_root, bad_role) in [(8u64, 3u64), (7u64, 4u64)] {
            let head_clone = anchored_head_1.clone();
            let transport = ScriptedTransport::new(
                move || Ok(head_clone.clone()),
                || {
                    Err(AnchorTransportError::Unavailable(String::from(
                        "must-not-append",
                    )))
                },
            );
            let mut client = VerifiedFreshnessAnchorClient::new(
                transport,
                AnchorVerifier::new(consistent_policy, &pk, &DeterministicAnchorCrypto),
                FixedNonce([0x99; 32]),
                bad_root,
                bad_role,
                2,
            )?;
            assert_eq!(
                client.acknowledge(next_cp.clone()),
                Err(TrustAnchorError::CoordinateMismatch)
            );
        }

        // Key-set epoch regression (`client.key_set_epoch = 2` vs `head.latest_key_set_epoch = 3`).
        let anchored_head_epoch3 = sign_head(AnchorHeadPayload::Anchored {
            tenant_id: t1.clone(),
            nonce: fixed_nonce,
            trust_root_id: 7,
            role_id: 3,
            latest_sequence: 1,
            latest_floors: rec1.floors,
            latest_key_set_epoch: 3,
            latest_state_digest: rec1.state_digest,
            latest_checkpoint_digest: d1,
        })?;
        let head_e3_clone = anchored_head_epoch3.clone();
        let regress_transport = ScriptedTransport::new(
            move || Ok(head_e3_clone.clone()),
            || {
                Err(AnchorTransportError::Unavailable(String::from(
                    "must-not-append",
                )))
            },
        );
        let mut regress_client = VerifiedFreshnessAnchorClient::new(
            regress_transport,
            AnchorVerifier::new(consistent_policy, &pk, &DeterministicAnchorCrypto),
            FixedNonce([0x99; 32]),
            7,
            3,
            2,
        )?;
        assert_eq!(
            regress_client.acknowledge(next_cp.clone()),
            Err(TrustAnchorError::SequenceRegression {
                current: 1,
                candidate: 2,
            })
        );

        // Key-set epoch advance (`client.key_set_epoch = 4 > head.latest_key_set_epoch = 2`)
        // succeeds when the authority accepts the record.
        let rec2_advance = AnchoredFloorRecord {
            tenant_id: t1,
            trust_root_id: 7,
            role_id: 3,
            sequence: 2,
            floors: FloorVector {
                trust_floor: 2,
                ..rec1.floors
            },
            key_set_epoch: 4,
            state_digest: next_cp.state_digest,
            prev_checkpoint_digest: d1,
        };
        let ack_coord = rec2_advance.coordinate();
        let ack_digest = rec2_advance.checkpoint_digest()?;
        let ack_subject = crate::codec::encode_ack_subject(&ack_coord, &ack_digest)?;
        let ack_env = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &ack_subject,
            &sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let ack_advance = SignedAnchorAck {
            coordinate: ack_coord,
            checkpoint_digest: ack_digest,
            envelope: ack_env,
        };
        let head_clone = anchored_head_1;
        let advance_transport = ScriptedTransport::new(
            move || Ok(head_clone.clone()),
            move || Ok(ack_advance.clone()),
        );
        let mut advance_client = VerifiedFreshnessAnchorClient::new(
            advance_transport,
            AnchorVerifier::new(consistent_policy, &pk, &DeterministicAnchorCrypto),
            FixedNonce([0x99; 32]),
            7,
            3,
            4,
        )?;
        advance_client.acknowledge(next_cp)?;

        Ok(())
    }

    #[test]
    fn pre_submission_policy_nonce_ceiling_and_outcome_uncertain_mapping()
    -> Result<(), TrustAnchorError> {
        struct CountingTransport<T> {
            inner: T,
            reads: Arc<AtomicUsize>,
            appends: Arc<AtomicUsize>,
            lookups: Arc<AtomicUsize>,
            force_unavailable: bool,
        }

        impl<T: AnchorTransport> AnchorTransport for CountingTransport<T> {
            fn append_checkpoint(
                &mut self,
                record: AnchoredFloorRecord,
            ) -> Result<SignedAnchorAck, AnchorTransportError> {
                self.appends.fetch_add(1, Ordering::Relaxed);
                if self.force_unavailable {
                    return Err(AnchorTransportError::Unavailable(String::from("down")));
                }
                self.inner.append_checkpoint(record)
            }

            fn read_fresh_head(
                &self,
                tenant_id: &TenantId,
                nonce: AnchorNonce,
            ) -> Result<SignedFreshHead, AnchorTransportError> {
                self.reads.fetch_add(1, Ordering::Relaxed);
                if self.force_unavailable {
                    return Err(AnchorTransportError::Unavailable(String::from("down")));
                }
                self.inner.read_fresh_head(tenant_id, nonce)
            }

            fn lookup_by_digest(
                &self,
                tenant_id: &TenantId,
                checkpoint_digest: &Sha512Digest,
            ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
                self.lookups.fetch_add(1, Ordering::Relaxed);
                if self.force_unavailable {
                    return Err(AnchorTransportError::Unavailable(String::from("down")));
                }
                self.inner.lookup_by_digest(tenant_id, checkpoint_digest)
            }

            fn replay_from(
                &self,
                tenant_id: &TenantId,
                from_sequence: u64,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                self.inner.replay_from(tenant_id, from_sequence)
            }

            fn replay_range(
                &self,
                tenant_id: &TenantId,
                from_sequence: u64,
                max_entries: usize,
            ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
                self.inner
                    .replay_range(tenant_id, from_sequence, max_entries)
            }
        }

        let dir = TempDir::new("munio-ta-presub-policy")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "presub-anchor");
        let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "presub-gov");
        let hwm = Arc::new(crate::authority::InMemoryHighWaterStore::new());
        let auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_high_water_store(hwm)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let strict_policy = AnchorCryptoPolicy::default_hybrid_genesis()
            .with_governance_keys(&gov)
            .with_checkpoint_trust_binding(7, 3)
            .with_key_set_epoch_range(10, 20);
        let strict_verifier = AnchorVerifier::new(strict_policy, &pk, &DeterministicAnchorCrypto);
        let t1 = sample_tenant()?;

        let make_rec =
            |trust_root_id: u64, role_id: u64, key_set_epoch: u64, seq: u64| AnchoredFloorRecord {
                tenant_id: t1.clone(),
                trust_root_id,
                role_id,
                sequence: seq,
                floors: FloorVector {
                    trust_floor: seq,
                    revocation_epoch: 1,
                    profile_epoch: 0,
                    recovery_generation: 0,
                },
                key_set_epoch,
                state_digest: Sha512Digest::from_bytes([0x5a; 64]),
                prev_checkpoint_digest: GENESIS_PREV_DIGEST,
            };

        let reads = Arc::new(AtomicUsize::new(0));
        let appends = Arc::new(AtomicUsize::new(0));
        let lookups = Arc::new(AtomicUsize::new(0));
        let mut transport = CountingTransport {
            inner: auth,
            reads: Arc::clone(&reads),
            appends: Arc::clone(&appends),
            lookups: Arc::clone(&lookups),
            force_unavailable: false,
        };

        let mut store = InMemoryIntentStore::default();
        // 1. AnchorFirstCoordinator::advance_floor rejects out-of-policy candidates BEFORE
        //    reading head, persisting any pending intent, or appending to the permissive authority
        //    (both when reachable and when unreachable).
        for force_unavailable in [false, true] {
            transport.force_unavailable = force_unavailable;
            let mut coord = AnchorFirstCoordinator::new(
                &mut transport,
                strict_verifier,
                SeqNonce(AtomicU64::new(0)),
            );
            for bad in [make_rec(8, 3, 12, 1), make_rec(7, 4, 12, 1)] {
                assert_eq!(
                    coord.advance_floor(&mut store, bad),
                    Err(CoordinatorError::Anchor(
                        TrustAnchorError::CoordinateMismatch
                    ))
                );
                assert!(store.pending.is_empty());
            }
            for bad in [make_rec(7, 3, 9, 1), make_rec(7, 3, 21, 1)] {
                assert!(matches!(
                    coord.advance_floor(&mut store, bad),
                    Err(CoordinatorError::Anchor(
                        TrustAnchorError::VerificationFailed(_)
                    ))
                ));
                assert!(store.pending.is_empty());
            }
        }
        assert_eq!(reads.load(Ordering::Relaxed), 0);
        assert_eq!(appends.load(Ordering::Relaxed), 0);

        // 2. AnchorFirstCoordinator::retry_pending_advance enforces candidate policy BEFORE
        //    contacting the anchor for a previously queued pending intent.
        transport.force_unavailable = false;
        let stale_policy_rec = make_rec(7, 3, 25, 1);
        let stale_pending = stale_policy_rec.to_pending_advance()?;
        store
            .pending
            .insert(t1.clone(), (stale_policy_rec, stale_pending));
        {
            let mut coord = AnchorFirstCoordinator::new(
                &mut transport,
                strict_verifier,
                SeqNonce(AtomicU64::new(10)),
            );
            assert!(matches!(
                coord.retry_pending_advance(&mut store, &t1),
                Err(CoordinatorError::Anchor(
                    TrustAnchorError::VerificationFailed(_)
                ))
            ));
        }
        assert_eq!(appends.load(Ordering::Relaxed), 0);
        assert_eq!(lookups.load(Ordering::Relaxed), 0);
        store.pending.clear();

        // Valid in-policy record succeeds cleanly through advance_floor.
        {
            let mut coord = AnchorFirstCoordinator::new(
                &mut transport,
                strict_verifier,
                SeqNonce(AtomicU64::new(20)),
            );
            let outcome = coord
                .advance_floor(&mut store, make_rec(7, 3, 15, 1))
                .map_err(|err| TrustAnchorError::Io(err.to_string()))?;
            assert_eq!(outcome, AdvanceOutcome::Committed);
        }
        assert_eq!(appends.load(Ordering::Relaxed), 1);

        // 3. VerifiedFreshnessAnchorClient::{new, with_os_rng} reject out-of-policy construction
        //    and acknowledge_record rejects out-of-policy records before touching transport.
        let never_transport = || {
            ScriptedTransport::new(
                || Err(AnchorTransportError::Unavailable(String::from("unused"))),
                || Err(AnchorTransportError::Unavailable(String::from("unused"))),
            )
        };
        for (tr, role, epoch) in [(8, 3, 12), (7, 4, 12)] {
            assert!(matches!(
                VerifiedFreshnessAnchorClient::new(
                    never_transport(),
                    strict_verifier,
                    SeqNonce(AtomicU64::new(0)),
                    tr,
                    role,
                    epoch,
                ),
                Err(TrustAnchorError::CoordinateMismatch)
            ));
            assert!(matches!(
                VerifiedFreshnessAnchorClient::with_os_rng(
                    never_transport(),
                    strict_verifier,
                    tr,
                    role,
                    epoch,
                ),
                Err(TrustAnchorError::CoordinateMismatch)
            ));
        }
        for (tr, role, epoch) in [(7, 3, 9), (7, 3, 21)] {
            assert!(matches!(
                VerifiedFreshnessAnchorClient::new(
                    never_transport(),
                    strict_verifier,
                    SeqNonce(AtomicU64::new(0)),
                    tr,
                    role,
                    epoch,
                ),
                Err(TrustAnchorError::VerificationFailed(_))
            ));
            assert!(matches!(
                VerifiedFreshnessAnchorClient::with_os_rng(
                    never_transport(),
                    strict_verifier,
                    tr,
                    role,
                    epoch,
                ),
                Err(TrustAnchorError::VerificationFailed(_))
            ));
        }

        let client_appends = Arc::new(AtomicUsize::new(0));
        let client_appends_inner = Arc::clone(&client_appends);
        let counting_client_transport = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
            move || {
                client_appends_inner.fetch_add(1, Ordering::Relaxed);
                Err(AnchorTransportError::Unavailable(String::from(
                    "must-not-append",
                )))
            },
        );
        let mut strict_client = VerifiedFreshnessAnchorClient::with_os_rng(
            counting_client_transport,
            strict_verifier,
            7,
            3,
            15,
        )?;
        for bad in [make_rec(8, 3, 15, 2), make_rec(7, 4, 15, 2)] {
            assert_eq!(
                strict_client.acknowledge_record(bad),
                Err(TrustAnchorError::CoordinateMismatch)
            );
        }
        for bad in [make_rec(7, 3, 9, 2), make_rec(7, 3, 21, 2)] {
            assert!(matches!(
                strict_client.acknowledge_record(bad),
                Err(TrustAnchorError::VerificationFailed(_))
            ));
        }
        assert_eq!(client_appends.load(Ordering::Relaxed), 0);

        // 4. Nonce tracker upper ceiling (1..=MAX_TRACKED_NONCES_CEILING) enforced across
        //    issuer, coordinator, and client for both strict quota and sliding-window modes.
        assert!(matches!(
            AnchorChallengeIssuer::new(OsRngNonceProvider)
                .with_max_tracked_nonces(MAX_TRACKED_NONCES_CEILING + 1),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(matches!(
            AnchorChallengeIssuer::new(OsRngNonceProvider)
                .with_csprng_sliding_window(MAX_TRACKED_NONCES_CEILING + 1),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        let _issuer_at_ceiling = AnchorChallengeIssuer::new(OsRngNonceProvider)
            .with_max_tracked_nonces(MAX_TRACKED_NONCES_CEILING)?;
        let _issuer_window_at_ceiling = AnchorChallengeIssuer::new(OsRngNonceProvider)
            .with_csprng_sliding_window(MAX_TRACKED_NONCES_CEILING)?;

        let mut dummy_t = never_transport();
        assert!(matches!(
            AnchorFirstCoordinator::new(&mut dummy_t, strict_verifier, OsRngNonceProvider)
                .with_max_tracked_nonces(MAX_TRACKED_NONCES_CEILING + 1),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(matches!(
            AnchorFirstCoordinator::new(&mut dummy_t, strict_verifier, OsRngNonceProvider)
                .with_csprng_sliding_window(MAX_TRACKED_NONCES_CEILING + 1),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        let _coord_at_ceiling =
            AnchorFirstCoordinator::new(&mut dummy_t, strict_verifier, OsRngNonceProvider)
                .with_max_tracked_nonces(MAX_TRACKED_NONCES_CEILING)?;
        let _coord_window_at_ceiling =
            AnchorFirstCoordinator::new(&mut dummy_t, strict_verifier, OsRngNonceProvider)
                .with_csprng_sliding_window(MAX_TRACKED_NONCES_CEILING)?;

        assert!(matches!(
            VerifiedFreshnessAnchorClient::with_os_rng(
                never_transport(),
                strict_verifier,
                7,
                3,
                15
            )?
            .with_max_tracked_nonces(MAX_TRACKED_NONCES_CEILING + 1),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(matches!(
            VerifiedFreshnessAnchorClient::with_os_rng(
                never_transport(),
                strict_verifier,
                7,
                3,
                15
            )?
            .with_csprng_sliding_window(MAX_TRACKED_NONCES_CEILING + 1),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        let _client_at_ceiling = VerifiedFreshnessAnchorClient::with_os_rng(
            never_transport(),
            strict_verifier,
            7,
            3,
            15,
        )?
        .with_max_tracked_nonces(MAX_TRACKED_NONCES_CEILING)?;
        let _client_window_at_ceiling = VerifiedFreshnessAnchorClient::with_os_rng(
            never_transport(),
            strict_verifier,
            7,
            3,
            15,
        )?
        .with_csprng_sliding_window(MAX_TRACKED_NONCES_CEILING)?;

        // 5. TimeoutUncertain maps to OutcomeUncertain (distinct from Unavailable -> Io).
        let timeout_transport = ScriptedTransport::new(
            || {
                Err(AnchorTransportError::TimeoutUncertain(String::from(
                    "read-timeout",
                )))
            },
            || {
                Err(AnchorTransportError::TimeoutUncertain(String::from(
                    "append-timeout",
                )))
            },
        );
        let mut timeout_client = VerifiedFreshnessAnchorClient::with_os_rng(
            timeout_transport,
            strict_verifier,
            7,
            3,
            15,
        )?;
        assert_eq!(
            timeout_client.latest_anchor(&t1),
            Err(TrustAnchorError::OutcomeUncertain(String::from(
                "read-timeout"
            )))
        );
        assert_eq!(
            timeout_client.acknowledge_record(make_rec(7, 3, 15, 2)),
            Err(TrustAnchorError::OutcomeUncertain(String::from(
                "append-timeout"
            )))
        );

        let unavail_transport = ScriptedTransport::new(
            || Err(AnchorTransportError::Unavailable(String::from("offline"))),
            || Err(AnchorTransportError::Unavailable(String::from("offline"))),
        );
        let mut unavail_client = VerifiedFreshnessAnchorClient::with_os_rng(
            unavail_transport,
            strict_verifier,
            7,
            3,
            15,
        )?;
        assert_eq!(
            unavail_client.latest_anchor(&t1),
            Err(TrustAnchorError::Io(String::from("offline")))
        );
        assert_eq!(
            unavail_client.acknowledge_record(make_rec(7, 3, 15, 2)),
            Err(TrustAnchorError::Io(String::from("offline")))
        );

        Ok(())
    }
}

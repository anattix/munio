//! Anchor signature verification, replay-chain validation, two-phase anchor-first coordination,
//! and `FreshnessAnchor` port integration.

use core::fmt;
use std::collections::BTreeSet;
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
    AnchorHeadPayload, AnchorNonce, AnchoredFloorRecord, GENESIS_PREV_DIGEST, SignedAnchorAck,
    SignedCheckpointEntry, SignedFreshHead, SignedRolloverMarker,
};

/// Default maximum number of challenge nonces tracked per client/coordinator instance for
/// in-process replay deduplication before failing closed with
/// [`TrustAnchorError::CapacityExceeded`].
pub const DEFAULT_MAX_TRACKED_NONCES: usize = 65_536;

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
    /// # Errors
    ///
    /// Returns [`AnchorTransportError`] if unreachable, timed out, or rejected by the anchor.
    fn replay_from(
        &self,
        tenant_id: &TenantId,
        from_sequence_inclusive: u64,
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
}

/// Explicit cryptographic policy inputs evaluated fail-closed before every anchor
/// co-signature verification.
#[derive(Debug, Clone, Copy)]
pub struct AnchorCryptoPolicy<'a> {
    /// Active cryptographic profile (`hybrid-defense-in-depth` or `cnsa-2.0`).
    pub profile: CryptoProfile,
    /// Expected composite signature suite admitted by `profile`.
    pub suite: SignatureSuite,
    /// Current cryptographic profile epoch (`0` for genesis).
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
    /// Verification fails closed when this slice is empty unless
    /// [`Self::allow_empty_governance_keys`] is explicitly set to `true`.
    pub governance_keys: &'a [TrustedComponentKey],
    /// Explicit opt-in allowing an empty `governance_keys` list (e.g. bootstrap or isolated tests).
    ///
    /// Defaults to `false` so callers cannot silently bypass governance/anchor key separation.
    pub allow_empty_governance_keys: bool,
}

impl<'a> AnchorCryptoPolicy<'a> {
    /// Construct a genesis (epoch 0, no exception) policy bound to `profile` and `suite`.
    ///
    /// Reduced suites such as `mns2` still fail closed unless a verified
    /// [`VerifiedProfileException`] and matching trust root binding are supplied. Callers must
    /// populate [`Self::governance_keys`] (or explicitly enable
    /// [`Self::allow_empty_governance_keys`]) before verification succeeds.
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

    /// Bind non-overlapping governance / trust-root public keys to this policy.
    #[must_use]
    pub const fn with_governance_keys(
        mut self,
        governance_keys: &'a [TrustedComponentKey],
    ) -> Self {
        self.governance_keys = governance_keys;
        self
    }

    /// Explicitly permit an empty `governance_keys` list (defaults to `false`).
    #[must_use]
    pub const fn with_allow_empty_governance_keys(mut self, allow: bool) -> Self {
        self.allow_empty_governance_keys = allow;
        self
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
}

impl<'a> AnchorVerifier<'a> {
    /// Construct a verifier bound to `policy`, `trusted_keys`, and a pure-Rust `verifier`.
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
        }
    }

    /// Enforce that governance keys are configured (unless explicitly opted out) and that no
    /// trusted freshness-anchor key overlaps with any governance / trust-root key configured in
    /// [`AnchorCryptoPolicy::governance_keys`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if `governance_keys` is empty without
    /// [`AnchorCryptoPolicy::allow_empty_governance_keys`] enabled, or if any trusted anchor key
    /// shares a `key_id` or non-empty `public_key` with a governance key.
    pub fn ensure_key_separation(&self) -> Result<(), TrustAnchorError> {
        if self.policy.governance_keys.is_empty() && !self.policy.allow_empty_governance_keys {
            return Err(TrustAnchorError::VerificationFailed(
                "governance keys must be configured unless allow_empty_governance_keys is enabled",
            ));
        }
        for anchor_key in self.trusted_keys {
            for gov_key in self.policy.governance_keys {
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

    fn verify_envelope(
        &self,
        envelope: &CoSignatureEnvelope,
        err_msg: &'static str,
    ) -> Result<(), TrustAnchorError> {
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

        Ok(AnchorAckRecord {
            tenant_id: decoded_coord.tenant_id,
            trust_root_id: decoded_coord.trust_root_id,
            role_id: decoded_coord.role_id,
            sequence: decoded_coord.sequence,
            checkpoint_digest: decoded_digest,
        })
    }

    /// Cryptographically verify a [`SignedFreshHead`], enforcing tenant and challenge-nonce
    /// freshness binding.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] on policy rejection, invalid signature, or
    /// tampered payload, [`TrustAnchorError::TenantMismatch`] on wrong tenant, or
    /// [`TrustAnchorError::StaleNonce`] when the signed nonce does not equal `expected_nonce`.
    pub fn verify_fresh_head(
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
        Ok(decoded)
    }

    /// Cryptographically verify one [`SignedCheckpointEntry`], checking cryptographic policy,
    /// signature, canonical subject parity, and domain-separated SHA-512 `checkpoint_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] on any policy, signature, payload, or
    /// digest mismatch.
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
    /// Returns [`TrustAnchorError::VerificationFailed`] on policy, signature, or payload mismatch,
    /// or [`TrustAnchorError::TenantMismatch`] when the signed tenant differs from
    /// `expected_tenant`.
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
            return Err(TrustAnchorError::InvalidInput(
                "replay chain span exceeds addressable length",
            ));
        };
        if entries.len() != expected_len {
            return Err(TrustAnchorError::ChainBroken {
                sequence: entries
                    .last()
                    .map_or(expected_origin_epoch, |entry| entry.record.sequence),
            });
        }

        // Structural pre-pass before any expensive post-quantum signature verification.
        let mut expected_seq = expected_origin_epoch;
        let mut prev_digest: Option<Sha512Digest> = None;
        for entry in entries {
            if entry.record.tenant_id != *expected_tenant {
                return Err(TrustAnchorError::TenantMismatch);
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
            prev_digest = Some(entry.checkpoint_digest);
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

    /// Convert a transport fresh-head result into a kernel [`AnchorRead`].
    #[must_use]
    pub fn to_anchor_read(
        &self,
        head_result: Result<SignedFreshHead, AnchorTransportError>,
        expected_tenant: &TenantId,
        expected_nonce: AnchorNonce,
    ) -> AnchorRead {
        match head_result {
            Err(
                AnchorTransportError::Unavailable(_)
                | AnchorTransportError::TimeoutUncertain(_)
                | AnchorTransportError::LockContention(_),
            ) => AnchorRead::Missing,
            Err(AnchorTransportError::Protocol(_)) => AnchorRead::Unverifiable,
            Ok(head) => match self.verify_fresh_head(&head, expected_tenant, expected_nonce) {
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

    /// Verify `head_result` and reconcile `restored` floors with `receipts` via
    /// [`munio_kernel::trust::reconcile`].
    #[must_use]
    pub fn evaluate_reconcile(
        &self,
        expected_tenant: &TenantId,
        expected_nonce: AnchorNonce,
        restored: &RestoredFloorObservation,
        head_result: Result<SignedFreshHead, AnchorTransportError>,
        receipts: &[FloorReceiptObservation],
        max_receipt_advance: u64,
    ) -> ReconcileOutcome {
        let anchor_read = self.to_anchor_read(head_result, expected_tenant, expected_nonce);
        reconcile(
            expected_tenant,
            restored,
            &anchor_read,
            receipts,
            max_receipt_advance,
        )
    }

    /// Verify `input.head_result` and `input.replay_evidence` into a typed kernel
    /// [`RestoreAnchorRead`].
    ///
    /// Missing replay evidence (`RestoreReplayEvidence::NotProvided`) or a valid compacted-history
    /// boundary (`RestoreReplayEvidence::Compacted`) maps to [`AssertedReplayChain::Incomplete`],
    /// whereas cryptographic tampering, signature failure, tenant mismatch, invalid compaction
    /// bounds, or broken hash-chain linkage fails closed as [`RestoreAnchorRead::Unverifiable`].
    #[must_use]
    pub fn to_restore_anchor_read(&self, input: &RestoreAdmissionInput<'_>) -> RestoreAnchorRead {
        match &input.head_result {
            Err(
                AnchorTransportError::Unavailable(_)
                | AnchorTransportError::TimeoutUncertain(_)
                | AnchorTransportError::LockContention(_),
            ) => RestoreAnchorRead::Missing,
            Err(AnchorTransportError::Protocol(_)) => RestoreAnchorRead::Unverifiable,
            Ok(head) => {
                match self.verify_fresh_head(head, input.expected_tenant, input.expected_nonce) {
                    Ok(AnchorHeadPayload::Empty { .. }) => RestoreAnchorRead::Missing,
                    Ok(AnchorHeadPayload::Anchored {
                        tenant_id,
                        latest_sequence,
                        latest_checkpoint_digest,
                        ..
                    }) => {
                        let replay_chain = match input.replay_evidence {
                            RestoreReplayEvidence::NotProvided => AssertedReplayChain::Incomplete,
                            RestoreReplayEvidence::Compacted { earliest_retained } => {
                                if earliest_retained == 0
                                    || earliest_retained > latest_sequence
                                    || (input.backup_epoch <= latest_sequence
                                        && earliest_retained <= input.backup_epoch)
                                {
                                    return RestoreAnchorRead::Unverifiable;
                                }
                                AssertedReplayChain::Incomplete
                            }
                            RestoreReplayEvidence::Entries(_)
                                if input.backup_epoch > latest_sequence =>
                            {
                                AssertedReplayChain::Incomplete
                            }
                            RestoreReplayEvidence::Entries(entries) => match self
                                .verify_replay_chain(
                                    input.expected_tenant,
                                    entries,
                                    input.backup_epoch,
                                    latest_sequence,
                                    &latest_checkpoint_digest,
                                ) {
                                Ok(chain) => chain,
                                Err(_) => return RestoreAnchorRead::Unverifiable,
                            },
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
    /// admission via [`munio_kernel::trust::restore_admission`].
    #[must_use]
    pub fn evaluate_restore_admission(&self, input: &RestoreAdmissionInput<'_>) -> RestoreDecision {
        let restore_anchor_read = self.to_restore_anchor_read(input);

        restore_admission(
            input.expected_tenant,
            input.backup_tenant,
            input.backup_epoch,
            input.backup_digest,
            input.local_epoch,
            &restore_anchor_read,
        )
    }

    fn build_restore_anchor_read_from_transport<T: AnchorTransport>(
        &self,
        transport: &T,
        nonce: AnchorNonce,
        expected_tenant: &TenantId,
        backup_epoch: u64,
    ) -> RestoreAnchorRead {
        let head_result = transport.read_fresh_head(expected_tenant, nonce);
        match &head_result {
            Err(
                AnchorTransportError::Unavailable(_)
                | AnchorTransportError::TimeoutUncertain(_)
                | AnchorTransportError::LockContention(_),
            ) => RestoreAnchorRead::Missing,
            Err(AnchorTransportError::Protocol(_)) => RestoreAnchorRead::Unverifiable,
            Ok(head) => match self.verify_fresh_head(head, expected_tenant, nonce) {
                Ok(AnchorHeadPayload::Empty { .. }) => RestoreAnchorRead::Missing,
                Ok(AnchorHeadPayload::Anchored {
                    tenant_id,
                    latest_sequence,
                    latest_checkpoint_digest,
                    ..
                }) => {
                    let replay_chain = if backup_epoch == 0 || backup_epoch > latest_sequence {
                        AssertedReplayChain::Incomplete
                    } else {
                        match transport.replay_from(expected_tenant, backup_epoch) {
                            Ok(entries) => match self.verify_replay_chain(
                                expected_tenant,
                                &entries,
                                backup_epoch,
                                latest_sequence,
                                &latest_checkpoint_digest,
                            ) {
                                Ok(chain) => chain,
                                Err(_) => return RestoreAnchorRead::Unverifiable,
                            },
                            Err(AnchorTransportError::Protocol(
                                TrustAnchorError::HistoryCompacted {
                                    earliest_retained, ..
                                },
                            )) => {
                                if earliest_retained == 0
                                    || earliest_retained > latest_sequence
                                    || earliest_retained <= backup_epoch
                                {
                                    return RestoreAnchorRead::Unverifiable;
                                }
                                AssertedReplayChain::Incomplete
                            }
                            Err(
                                AnchorTransportError::Unavailable(_)
                                | AnchorTransportError::TimeoutUncertain(_)
                                | AnchorTransportError::LockContention(_),
                            ) => AssertedReplayChain::Incomplete,
                            Err(AnchorTransportError::Protocol(_)) => {
                                return RestoreAnchorRead::Unverifiable;
                            }
                        }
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
        nonce: AnchorNonce,
        query: &LiveRestoreQuery<'_>,
    ) -> RestoreDecision {
        let restore_anchor_read = self.build_restore_anchor_read_from_transport(
            transport,
            nonce,
            query.expected_tenant,
            query.backup_epoch,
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
    /// Expected tenant scope being restored.
    pub expected_tenant: &'a TenantId,
    /// Fresh challenge nonce bound to `head_result`.
    pub expected_nonce: AnchorNonce,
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
    /// Anchor protocol or cryptographic pre-check failed.
    Anchor(TrustAnchorError),
    /// Local intent or floor persistence failed.
    LocalStore(E),
}

impl<E: fmt::Display> fmt::Display for CoordinatorError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FloorAdmissionDenied(err) => write!(f, "trust-floor admission denied: {err}"),
            Self::Anchor(err) => write!(f, "anchor coordinator error: {err}"),
            Self::LocalStore(err) => write!(f, "local floor intent store error: {err}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for CoordinatorError<E> {}

/// Two-phase anchor-first coordinator enforcing the non-negotiable write order:
/// `evaluate_trust_floor` -> `record_pending_intent` -> `anchor.append_checkpoint` ->
/// `verify_ack` -> `commit_advance` -> `local.commit_anchored_advance`.
pub struct AnchorFirstCoordinator<'a, T: AnchorTransport, N: NonceProvider> {
    transport: &'a mut T,
    verifier: AnchorVerifier<'a>,
    nonces: N,
    used_nonces: BTreeSet<AnchorNonce>,
    max_tracked_nonces: usize,
}

impl<'a, T: AnchorTransport, N: NonceProvider> AnchorFirstCoordinator<'a, T, N> {
    /// Construct a coordinator over an independent [`AnchorTransport`], [`AnchorVerifier`], and
    /// [`NonceProvider`].
    #[must_use]
    pub const fn new(transport: &'a mut T, verifier: AnchorVerifier<'a>, nonces: N) -> Self {
        Self {
            transport,
            verifier,
            nonces,
            used_nonces: BTreeSet::new(),
            max_tracked_nonces: DEFAULT_MAX_TRACKED_NONCES,
        }
    }

    /// Configure the maximum number of challenge nonces retained for in-process deduplication
    /// before failing closed with [`TrustAnchorError::CapacityExceeded`].
    ///
    /// Previously issued nonces are never silently evicted. Once the cap is reached, callers
    /// should construct a new coordinator backed by a CSPRNG [`NonceProvider`] (such as
    /// [`OsRngNonceProvider`]) to rotate the in-process deduplication set safely.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `max_tracked_nonces == 0`.
    pub fn with_max_tracked_nonces(
        mut self,
        max_tracked_nonces: usize,
    ) -> Result<Self, TrustAnchorError> {
        if max_tracked_nonces == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "max_tracked_nonces must be positive",
            ));
        }
        self.max_tracked_nonces = max_tracked_nonces;
        Ok(self)
    }

    fn next_unique_nonce(&mut self) -> Result<AnchorNonce, TrustAnchorError> {
        let nonce = self.nonces.next_nonce()?;
        if self.used_nonces.contains(&nonce) {
            return Err(TrustAnchorError::StaleNonce);
        }
        if self.used_nonces.len() >= self.max_tracked_nonces {
            return Err(TrustAnchorError::CapacityExceeded(
                "tracked nonce cache reached maximum capacity",
            ));
        }
        self.used_nonces.insert(nonce);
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
        let nonce = self.next_unique_nonce()?;
        Ok(self.verifier.evaluate_restore_admission_from_transport(
            self.transport,
            nonce,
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

        let current = local
            .current_floor(&record.tenant_id)
            .map_err(CoordinatorError::LocalStore)?;
        let candidate_cp = record.to_floor_checkpoint();
        // Always enforce local monotonicity before contacting the anchor or persisting a pending
        // intent so an unreachable anchor can never queue a stale or regressing candidate.
        evaluate_trust_floor(current.as_ref(), None, &candidate_cp)
            .map_err(CoordinatorError::FloorAdmissionDenied)?;

        let head_nonce = self.next_unique_nonce().map_err(CoordinatorError::Anchor)?;
        let anchor_checkpoint = match self
            .transport
            .read_fresh_head(&record.tenant_id, head_nonce)
        {
            Ok(signed_head) => {
                let verified_head = self
                    .verifier
                    .verify_fresh_head(&signed_head, &record.tenant_id, head_nonce)
                    .map_err(CoordinatorError::Anchor)?;
                verified_head.to_floor_checkpoint()
            }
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

        evaluate_trust_floor(current.as_ref(), anchor_checkpoint.as_ref(), &candidate_cp)
            .map_err(CoordinatorError::FloorAdmissionDenied)?;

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
            .replay_from(&record.tenant_id, record.sequence)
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

    fn submit_and_finalize<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        record: AnchoredFloorRecord,
        pending: &PendingAdvance,
    ) -> Result<AdvanceOutcome, CoordinatorError<L::Error>> {
        let candidate_cp = record.to_floor_checkpoint();
        let current = local
            .current_floor(&record.tenant_id)
            .map_err(CoordinatorError::LocalStore)?;
        if current.as_ref() == Some(&candidate_cp) {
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
            Err(AnchorTransportError::Protocol(err)) => {
                return Err(CoordinatorError::Anchor(err));
            }
        };

        let outcome = commit_advance(pending, &ack_state);
        if outcome == AdvanceOutcome::Committed
            && let Some(ack_rec) = verified_record
        {
            let latest_current = local
                .current_floor(&record.tenant_id)
                .map_err(CoordinatorError::LocalStore)?;
            if latest_current.as_ref() != Some(&candidate_cp) {
                evaluate_trust_floor(latest_current.as_ref(), None, &candidate_cp)
                    .map_err(CoordinatorError::FloorAdmissionDenied)?;
                local
                    .commit_anchored_advance(latest_current.as_ref(), candidate_cp, &ack_rec)
                    .map_err(CoordinatorError::LocalStore)?;
            }
            local
                .clear_pending_intent(&record.tenant_id)
                .map_err(CoordinatorError::LocalStore)?;
        }
        Ok(outcome)
    }
}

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

/// Production [`NonceProvider`] sourcing 256-bit nonces from the OS CSPRNG (`/dev/urandom` on
/// Unix).
///
/// Guarantees cryptographic unpredictability and cross-session / cross-restart collision
/// resistance so signed fresh-head responses cannot be replayed after client reconstruction.
/// Fails closed with [`TrustAnchorError::Io`] on non-Unix builds.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRngNonceProvider;

impl NonceProvider for OsRngNonceProvider {
    fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
        #[cfg(unix)]
        {
            use std::io::Read;

            use rustix::fs::{FileType, fstat};

            // `std::fs::File::open` unconditionally sets `O_RDONLY | O_CLOEXEC` on Unix.
            let mut file = std::fs::File::open("/dev/urandom")
                .map_err(|err| TrustAnchorError::Io(format!("open /dev/urandom: {err}")))?;
            let st = fstat(&file)
                .map_err(|err| TrustAnchorError::Io(format!("fstat /dev/urandom: {err}")))?;
            if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
                return Err(TrustAnchorError::Io(String::from(
                    "/dev/urandom is not a character device",
                )));
            }
            let mut bytes = [0u8; 32];
            file.read_exact(&mut bytes)
                .map_err(|err| TrustAnchorError::Io(format!("read /dev/urandom: {err}")))?;
            AnchorNonce::from_bytes(bytes)
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::Io(String::from(
                "OS CSPRNG nonce provider requires Unix /dev/urandom in this build",
            )))
        }
    }
}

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
    used_nonces: Mutex<BTreeSet<AnchorNonce>>,
    max_tracked_nonces: usize,
    trust_root_id: u64,
    role_id: u64,
    key_set_epoch: u64,
    genesis_floors: FloorVector,
}

impl<'a, T: AnchorTransport, N: NonceProvider> VerifiedFreshnessAnchorClient<'a, T, N> {
    /// Construct a verified [`FreshnessAnchor`] client bound to `(trust_root_id, role_id,
    /// key_set_epoch)` with zeroed default genesis floors and [`DEFAULT_MAX_TRACKED_NONCES`].
    #[must_use]
    pub const fn new(
        transport: T,
        verifier: AnchorVerifier<'a>,
        nonces: N,
        trust_root_id: u64,
        role_id: u64,
        key_set_epoch: u64,
    ) -> Self {
        Self {
            transport,
            verifier,
            nonces,
            used_nonces: Mutex::new(BTreeSet::new()),
            max_tracked_nonces: DEFAULT_MAX_TRACKED_NONCES,
            trust_root_id,
            role_id,
            key_set_epoch,
            genesis_floors: FloorVector {
                trust_floor: 0,
                revocation_epoch: 0,
                profile_epoch: 0,
                recovery_generation: 0,
            },
        }
    }

    /// Configure the explicit genesis [`FloorVector`] applied when
    /// [`FreshnessAnchor::acknowledge`] initializes an empty tenant log.
    #[must_use]
    pub const fn with_genesis_floors(mut self, genesis_floors: FloorVector) -> Self {
        self.genesis_floors = genesis_floors;
        self
    }

    /// Configure the maximum number of challenge nonces retained for in-process deduplication
    /// before failing closed with [`TrustAnchorError::CapacityExceeded`].
    ///
    /// Previously issued nonces are never silently evicted. Once the cap is reached, callers
    /// should construct a fresh client backed by a CSPRNG [`NonceProvider`] (such as
    /// [`OsRngNonceProvider`]) to rotate the in-process deduplication set safely.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `max_tracked_nonces == 0`.
    pub fn with_max_tracked_nonces(
        mut self,
        max_tracked_nonces: usize,
    ) -> Result<Self, TrustAnchorError> {
        if max_tracked_nonces == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "max_tracked_nonces must be positive",
            ));
        }
        self.max_tracked_nonces = max_tracked_nonces;
        Ok(self)
    }

    fn next_unique_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
        let nonce = self.nonces.next_nonce()?;
        let mut guard = self
            .used_nonces
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("nonce tracker lock poisoned")))?;
        if guard.contains(&nonce) {
            return Err(TrustAnchorError::StaleNonce);
        }
        if guard.len() >= self.max_tracked_nonces {
            return Err(TrustAnchorError::CapacityExceeded(
                "tracked nonce cache reached maximum capacity",
            ));
        }
        guard.insert(nonce);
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
        let nonce = self.next_unique_nonce()?;
        Ok(self.verifier.evaluate_restore_admission_from_transport(
            &self.transport,
            nonce,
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

fn map_transport_to_anchor_error(err: AnchorTransportError) -> TrustAnchorError {
    match err {
        AnchorTransportError::Protocol(inner) => inner,
        AnchorTransportError::LockContention(_) => TrustAnchorError::LockContention,
        AnchorTransportError::Unavailable(msg) | AnchorTransportError::TimeoutUncertain(msg) => {
            TrustAnchorError::Io(msg)
        }
    }
}

impl<T: AnchorTransport, N: NonceProvider> FreshnessAnchor
    for VerifiedFreshnessAnchorClient<'_, T, N>
{
    type Error = TrustAnchorError;

    fn latest_anchor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
        let nonce = self.next_unique_nonce()?;
        let head = self
            .transport
            .read_fresh_head(tenant_id, nonce)
            .map_err(map_transport_to_anchor_error)?;
        let verified = self.verifier.verify_fresh_head(&head, tenant_id, nonce)?;
        Ok(verified.to_floor_checkpoint())
    }

    fn acknowledge(&mut self, checkpoint: FloorCheckpoint) -> Result<(), Self::Error> {
        let nonce = self.next_unique_nonce()?;
        let head = self
            .transport
            .read_fresh_head(&checkpoint.tenant_id, nonce)
            .map_err(map_transport_to_anchor_error)?;
        let verified_head = self
            .verifier
            .verify_fresh_head(&head, &checkpoint.tenant_id, nonce)?;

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
                    .replay_from(&checkpoint.tenant_id, checkpoint.epoch)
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
                latest_checkpoint_digest,
                latest_floors,
                ..
            } => AnchoredFloorRecord {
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
            },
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

    fn gov_ids(keys: &[TrustedComponentKey]) -> Vec<String> {
        keys.iter().map(|k| k.key_id.clone()).collect()
    }

    #[cfg(unix)]
    #[test]
    fn verified_freshness_anchor_client_and_coordinator_end_to_end() -> Result<(), TrustAnchorError>
    {
        let dir = TempDir::new("munio-anchor-client")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "cli-gov");
        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cli");
        let auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_key_ids(gov_ids(&gov))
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
        );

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
                .with_excluded_governance_key_ids(gov_ids(&gov))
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
    }

    #[cfg(unix)]
    #[test]
    fn verifier_transport_coordinator_and_client_cover_all_error_branches()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-client-edges")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "c-edge-gov");
        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "c-edge");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_key_ids(gov_ids(&gov))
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
            verifier.to_anchor_read(Ok(empty_head.clone()), &t1, n1),
            AnchorRead::Missing
        );
        assert_eq!(
            verifier.to_anchor_read(
                Err(AnchorTransportError::Unavailable(String::from("off"))),
                &t1,
                n1
            ),
            AnchorRead::Missing
        );
        assert_eq!(
            verifier.to_anchor_read(
                Err(AnchorTransportError::TimeoutUncertain(String::from("t/o"))),
                &t1,
                n1
            ),
            AnchorRead::Missing
        );
        assert_eq!(
            verifier.to_anchor_read(
                Err(AnchorTransportError::Protocol(
                    TrustAnchorError::CorruptLog("bad")
                )),
                &t1,
                n1
            ),
            AnchorRead::Unverifiable
        );

        // Tampered head signature, payload mismatch, tenant mismatch, stale nonce.
        let mut bad_sig_head = empty_head.clone();
        bad_sig_head.envelope.components[0].signature[0] ^= 0xff;
        assert!(matches!(
            verifier.verify_fresh_head(&bad_sig_head, &t1, n1),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert_eq!(
            verifier.to_anchor_read(Ok(bad_sig_head.clone()), &t1, n1),
            AnchorRead::Unverifiable
        );

        let mut payload_mismatch_head = empty_head.clone();
        payload_mismatch_head.payload = AnchorHeadPayload::Empty {
            tenant_id: t1.clone(),
            nonce: n2,
        };
        assert!(matches!(
            verifier.verify_fresh_head(&payload_mismatch_head, &t1, n1),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert_eq!(
            verifier.verify_fresh_head(&empty_head, &t2, n1),
            Err(TrustAnchorError::TenantMismatch)
        );
        assert_eq!(
            verifier.verify_fresh_head(&empty_head, &t1, n2),
            Err(TrustAnchorError::StaleNonce)
        );
        assert_eq!(
            verifier.to_anchor_read(Ok(empty_head.clone()), &t1, n2),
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
            let dec = verifier.evaluate_restore_admission(&RestoreAdmissionInput {
                expected_tenant: &t1,
                expected_nonce: n1,
                backup_tenant: &t1,
                backup_epoch: 1,
                backup_digest: &d1,
                local_epoch: 0,
                head_result: head_res,
                replay_evidence: RestoreReplayEvidence::NotProvided,
            });
            assert_eq!(dec, RestoreDecision::Refused);
        }
        let stale_dec = verifier.evaluate_restore_admission(&RestoreAdmissionInput {
            expected_tenant: &t1,
            expected_nonce: n2,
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
        );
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
        );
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
        );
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
        );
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
                .with_excluded_governance_key_ids(gov_ids(&gov_mns2))
                .with_tail_authenticator(AnchorTailAuthenticator::genesis(
                    CryptoProfile::HybridDefenseInDepth,
                    pk_mns2.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let head_mns2 = auth_mns2.read_fresh_head(&t, n)?;
        let mns2_policy = AnchorCryptoPolicy::genesis(CryptoProfile::HybridDefenseInDepth, mns2)
            .with_governance_keys(&gov_mns2);
        let mns2_verifier = AnchorVerifier::new(mns2_policy, &pk_mns2, &DeterministicAnchorCrypto);
        assert!(matches!(
            mns2_verifier.verify_fresh_head(&head_mns2, &t, n),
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
                .with_excluded_governance_key_ids(gov_ids(&gov_mns3))
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk_mns3.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let head_mns3 = auth_mns3.read_fresh_head(&t, n)?;

        // Empty governance_keys MUST fail closed by default, and succeed only with explicit opt-in.
        let empty_gov_default = AnchorCryptoPolicy::default_hybrid_genesis();
        assert!(matches!(
            AnchorVerifier::new(empty_gov_default, &pk_mns3, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_mns3, &t, n),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        let empty_gov_opt_in =
            AnchorCryptoPolicy::default_hybrid_genesis().with_allow_empty_governance_keys(true);
        assert!(
            AnchorVerifier::new(empty_gov_opt_in, &pk_mns3, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_mns3, &t, n)
                .is_ok()
        );

        let mut ok_label_policy =
            AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov_mns3);
        ok_label_policy.observed_assurance_label = Some(AssuranceLabel::FullDiversity);
        assert!(
            AnchorVerifier::new(ok_label_policy, &pk_mns3, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_mns3, &t, n)
                .is_ok()
        );

        let mut wrong_label_policy =
            AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov_mns3);
        wrong_label_policy.observed_assurance_label = Some(AssuranceLabel::ReducedDiversity);
        assert!(matches!(
            AnchorVerifier::new(wrong_label_policy, &pk_mns3, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_mns3, &t, n),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        let cross_profile_policy = AnchorCryptoPolicy::genesis(CryptoProfile::Cnsa2_0, mns3)
            .with_governance_keys(&gov_mns3);
        assert!(matches!(
            AnchorVerifier::new(cross_profile_policy, &pk_mns3, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_mns3, &t, n),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        let mut non_genesis_policy =
            AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov_mns3);
        non_genesis_policy.profile_epoch = 1;
        assert!(matches!(
            AnchorVerifier::new(non_genesis_policy, &pk_mns3, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_mns3, &t, n),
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
                .with_excluded_governance_key_ids(gov_ids(&gov_cnsa))
                .with_tail_authenticator(AnchorTailAuthenticator::genesis(
                    CryptoProfile::Cnsa2_0,
                    pk_cnsa.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let head_cnsa = auth_cnsa.read_fresh_head(&t, n)?;
        let mut cnsa_policy = AnchorCryptoPolicy::genesis(CryptoProfile::Cnsa2_0, cnsa)
            .with_governance_keys(&gov_cnsa);
        cnsa_policy.observed_assurance_label = Some(AssuranceLabel::CnsaHashHedged);
        assert!(matches!(
            AnchorVerifier::new(cnsa_policy, &pk_cnsa, &DeterministicAnchorCrypto)
                .verify_fresh_head(&head_cnsa, &t, n),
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
                .with_excluded_governance_key_ids(gov_ids(&pk_gov_distinct))
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk_anchor.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let head = auth.read_fresh_head(&t, n)?;

        // Distinct governance keys pass separation check.
        let mut distinct_policy = AnchorCryptoPolicy::default_hybrid_genesis();
        distinct_policy.governance_keys = &pk_gov_distinct;
        let distinct_verifier =
            AnchorVerifier::new(distinct_policy, &pk_anchor, &DeterministicAnchorCrypto);
        assert!(distinct_verifier.verify_fresh_head(&head, &t, n).is_ok());

        // Overlap by key_id is refused.
        let mut id_overlap_gov = pk_gov_distinct.clone();
        id_overlap_gov[0].key_id = pk_anchor[0].key_id.clone();
        let mut id_overlap_policy = AnchorCryptoPolicy::default_hybrid_genesis();
        id_overlap_policy.governance_keys = &id_overlap_gov;
        let id_overlap_verifier =
            AnchorVerifier::new(id_overlap_policy, &pk_anchor, &DeterministicAnchorCrypto);
        assert!(matches!(
            id_overlap_verifier.verify_fresh_head(&head, &t, n),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // Overlap by public_key bytes (even with distinct key_id) is refused.
        let mut pk_overlap_gov = pk_gov_distinct.clone();
        pk_overlap_gov[0].public_key = pk_anchor[0].public_key.clone();
        let mut pk_overlap_policy = AnchorCryptoPolicy::default_hybrid_genesis();
        pk_overlap_policy.governance_keys = &pk_overlap_gov;
        let pk_overlap_verifier =
            AnchorVerifier::new(pk_overlap_policy, &pk_anchor, &DeterministicAnchorCrypto);
        assert!(matches!(
            pk_overlap_verifier.verify_fresh_head(&head, &t, n),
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
            distinct_verifier.verify_fresh_head(&wrong_domain_head, &t, n),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // Rollover marker verification checks signature, payload match, and tenant match.
        let payload = crate::model::RolloverMarkerPayload {
            tenant_id: t.clone(),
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
        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cas");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_key_ids(gov_ids(&gov))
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
        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "idem");
        let auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_key_ids(gov_ids(&gov))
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
        );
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
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_key_ids(gov_ids(&gov))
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
        );
        assert_eq!(
            client_diff_tr.acknowledge(cp1_same.clone()),
            Err(TrustAnchorError::Conflict { sequence: 1 })
        );

        let (sk_role, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "idem");
        let auth_role = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk_role)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_key_ids(gov_ids(&gov))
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
        );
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
        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rr");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_key_ids(gov_ids(&gov))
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
        let ok_read = verifier.to_restore_anchor_read(&RestoreAdmissionInput {
            expected_tenant: &t1,
            expected_nonce: n1,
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
        let incomplete_read = verifier.to_restore_anchor_read(&RestoreAdmissionInput {
            expected_tenant: &t1,
            expected_nonce: n1,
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
            verifier.to_restore_anchor_read(&RestoreAdmissionInput {
                expected_tenant: &t1,
                expected_nonce: n1,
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
            verifier.to_restore_anchor_read(&RestoreAdmissionInput {
                expected_tenant: &t1,
                expected_nonce: n1,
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
            verifier.to_restore_anchor_read(&RestoreAdmissionInput {
                expected_tenant: &t1,
                expected_nonce: n1,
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
                &t1,
                n1
            ),
            AnchorRead::Missing
        );
        assert_eq!(
            verifier.to_restore_anchor_read(&RestoreAdmissionInput {
                expected_tenant: &t1,
                expected_nonce: n1,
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
        );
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
        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hard");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_key_ids(gov_ids(&gov))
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
            let dec = verifier.evaluate_restore_admission(&RestoreAdmissionInput {
                expected_tenant: &t1,
                expected_nonce: n1,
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
        );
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
        let eq_read = verifier.to_restore_anchor_read(&RestoreAdmissionInput {
            expected_tenant: &t1,
            expected_nonce: n1,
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
        let gt_read = verifier.to_restore_anchor_read(&RestoreAdmissionInput {
            expected_tenant: &t1,
            expected_nonce: n1,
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
        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ch");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_key_ids(gov_ids(&gov))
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
        );
        assert_eq!(
            reconstructed_client.latest_anchor(&t1),
            Err(TrustAnchorError::StaleNonce)
        );

        // 2. Bounded nonce tracking on both AnchorFirstCoordinator and VerifiedFreshnessAnchorClient:
        // zero cap rejected, failed requests consume capacity, duplicate still returns StaleNonce,
        // and new nonce beyond capacity fails closed with CapacityExceeded before transport.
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
            )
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
        assert!(matches!(
            coord_cap.advance_floor(&mut cap_store, r1.clone()),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::CapacityExceeded(_)
            ))
        ));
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
        )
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
        assert!(matches!(
            cli_cap.latest_anchor(&t1),
            Err(TrustAnchorError::CapacityExceeded(_))
        ));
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
        )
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
                .with_excluded_governance_key_ids(gov_ids(&gov))
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk_fl.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let fl_verifier = AnchorVerifier::new(policy, &pk_fl, &DeterministicAnchorCrypto);
        let mut fl_client =
            VerifiedFreshnessAnchorClient::new(auth_fl, fl_verifier, OsRngNonceProvider, 1, 1, 1)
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
            verifier.to_restore_anchor_read(&RestoreAdmissionInput {
                expected_tenant: &t1,
                expected_nonce: n_live,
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
                verifier.to_restore_anchor_read(&RestoreAdmissionInput {
                    expected_tenant: &t1,
                    expected_nonce: n_live,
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
            VerifiedFreshnessAnchorClient::new(auth, verifier, OsRngNonceProvider, 1, 1, 1);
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
        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "live-edge-anchor");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_key_ids(gov_ids(&gov))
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
        assert_eq!(
            verifier.build_restore_anchor_read_from_transport(&exact_head_tr, fixed_nonce, &t1, 2),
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
            verifier.build_restore_anchor_read_from_transport(&exact_head_tr, fixed_nonce, &t1, 0),
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: t1.clone(),
                anchor_epoch: 2,
                anchor_digest: d2,
                replay_chain: AssertedReplayChain::Incomplete,
            }
        );
        assert_eq!(
            verifier.build_restore_anchor_read_from_transport(&exact_head_tr, fixed_nonce, &t1, 3),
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
                fixed_nonce,
                &t1,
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
                    fixed_nonce,
                    &t1,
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
        );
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
            );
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
}
